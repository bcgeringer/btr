/*
 * btr - a network diagnostic tool in the spirit of mtr: it combines
 * traceroute and ping, probing every hop to a destination continuously and
 * showing per-hop loss and latency.
 */
#include "btr.h"
#include "probe.h"

#include <errno.h>
#include <getopt.h>
#include <linux/capability.h>
#include <netdb.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>

static volatile sig_atomic_t got_signal;

static void on_signal(int sig)
{
    (void)sig;
    got_signal = 1;
}

static void usage(FILE *f)
{
    fprintf(f,
"Usage: btr [options] HOST\n"
"\n"
"Continuously trace the route to HOST and measure loss and latency at every hop.\n"
"\n"
"Probing:\n"
"  -4, --ipv4              use IPv4 only\n"
"  -6, --ipv6              use IPv6 only\n"
"  -u, --udp               send UDP probes instead of ICMP echo\n"
"  -T, --tcp               send TCP SYN probes (connection attempts)\n"
"      --icmp              require ICMP (fail instead of falling back to UDP)\n"
"  -P, --port PORT         TCP port (default 80), or UDP base port (default 33434)\n"
"  -i, --interval SECS     seconds between rounds (default 1, minimum 0.1)\n"
"  -Z, --timeout SECS      seconds before a probe counts as lost (default 3)\n"
"  -f, --first-ttl N       first hop to probe (default 1)\n"
"  -m, --max-ttl N         maximum number of hops (default 30, maximum %d)\n"
"  -s, --psize BYTES       packet size including IP header (default 64)\n"
"  -I, --interface IFACE   send probes from this network interface\n"
"  -a, --address ADDR      send probes from this source address\n"
"\n"
"Output:\n"
"  -r, --report            run COUNT rounds, then print a report\n"
"  -w, --report-wide       report without truncating host names\n"
"  -j, --json              run COUNT rounds, then print JSON\n"
"  -C, --csv               run COUNT rounds, then print CSV\n"
"  -c, --report-cycles N   rounds to run (default 10 for reports, else forever)\n"
"  -n, --no-dns            do not resolve host names\n"
"  -b, --show-ips          show both host names and IP addresses\n"
"\n"
"  -h, --help              show this help\n"
"  -v, --version           show version\n"
"\n"
"Without -r/-j/-C and on a terminal, btr runs an interactive display.\n"
"No root needed: btr uses unprivileged ICMP sockets when the system allows\n"
"them, raw sockets when it has CAP_NET_RAW, and UDP probes otherwise.\n"
"TCP probes wait at most 1 second for an answer (see the man page).\n",
            MAX_TTL_LIMIT);
}

static double parse_num(const char *s, const char *what, double lo, double hi)
{
    char *end;
    errno = 0;
    double v = strtod(s, &end);
    if (errno || end == s || *end || v < lo || v > hi) {
        fprintf(stderr, "btr: invalid %s '%s' (allowed %g to %g)\n", what, s, lo, hi);
        exit(2);
    }
    return v;
}

/* Sockets are open: give up setuid and file capabilities for good. */
static void drop_privileges(void)
{
    if (getegid() != getgid() && setgid(getgid()) != 0) {
        perror("btr: setgid");
        exit(1);
    }
    if (geteuid() != getuid() && setuid(getuid()) != 0) {
        perror("btr: setuid");
        exit(1);
    }
    struct __user_cap_header_struct hdr = { _LINUX_CAPABILITY_VERSION_3, 0 };
    struct __user_cap_data_struct data[2];
    memset(data, 0, sizeof data);
    if (getuid() != 0)
        syscall(SYS_capset, &hdr, data);
    prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
}

static int resolve_target(struct state *st)
{
    struct addrinfo hints = { .ai_family = st->cfg.family, .ai_socktype = SOCK_DGRAM };
    struct addrinfo *res = NULL;
    int rc = getaddrinfo(st->cfg.target, NULL, &hints, &res);
    if (rc != 0) {
        fprintf(stderr, "btr: %s: %s\n", st->cfg.target, gai_strerror(rc));
        return -1;
    }
    /* Prefer the first address the resolver returns (RFC 6724 order). */
    memcpy(&st->dst, res->ai_addr, res->ai_addrlen);
    st->dstlen = res->ai_addrlen;
    freeaddrinfo(res);
    addr_str(&st->dst, st->dst_str, sizeof st->dst_str);
    return 0;
}

/* ---- probe callbacks ---------------------------------------------------- */

static void on_reply(void *ctx, int ttl, const struct sockaddr_storage *from,
                     double rtt, enum reply_type type)
{
    hop_reply(ctx, ttl, from, rtt, type);
}

static void on_lost(void *ctx, int ttl)
{
    hop_lost(ctx, ttl);
}

/* ---- main loop ---------------------------------------------------------- */

struct sched {
    struct timespec round_start, next_send;
    double          gap_ms;
    int             ttl;
    int             done;          /* all requested rounds sent */
};

static void sched_restart(struct state *st, struct sched *s, const struct timespec *now)
{
    int end = st->dest_hop ? st->dest_hop : st->cfg.max_ttl;
    s->round_start = *now;
    s->next_send = *now;
    s->ttl = st->cfg.first_ttl;
    s->gap_ms = st->cfg.interval * 1000.0 / (end - st->cfg.first_ttl + 1);
}

/* Each round sends one probe per hop, spread evenly over the interval. */
static void sched_run(struct state *st, struct sched *s, struct prober *p,
                      const struct timespec *now)
{
    while (!s->done && !st->paused && !ts_before(now, &s->next_send)) {
        int end = st->dest_hop ? st->dest_hop : st->cfg.max_ttl;
        if (s->ttl > end) {
            st->rounds++;
            if (st->cfg.count && st->rounds >= (unsigned long)st->cfg.count) {
                s->done = 1;
                break;
            }
            ts_add_ms(&s->round_start, st->cfg.interval * 1000.0);
            if (ts_ms(&s->round_start, now) > st->cfg.interval * 1000.0)
                s->round_start = *now;   /* fell far behind (suspend?): resync */
            s->ttl = st->cfg.first_ttl;
            s->gap_ms = st->cfg.interval * 1000.0 / (end - st->cfg.first_ttl + 1);
            s->next_send = s->round_start;
            continue;
        }
        int rc = prober_send(p, s->ttl, now);
        if (rc < 0) {
            st->send_errno = st->last_send_errno = -rc;
            st->send_failures++;
        } else {
            st->send_errno = 0;
        }
        hop_sent(st, s->ttl);
        s->ttl++;
        s->next_send = s->round_start;
        ts_add_ms(&s->next_send, s->gap_ms * (s->ttl - st->cfg.first_ttl));
    }
}

int main(int argc, char **argv)
{
    static struct state st;
    struct config *cfg = &st.cfg;
    *cfg = (struct config){
        .family = AF_UNSPEC, .mode = MODE_ICMP, .first_ttl = 1, .max_ttl = 30,
        .interval = 1.0, .timeout = 3.0, .count = -1, .psize = 64, .port = 0,
        .output = OUT_TUI,
    };

    enum { OPT_ICMP = 256 };
    static const struct option longopts[] = {
        { "ipv4", no_argument, NULL, '4' },        { "ipv6", no_argument, NULL, '6' },
        { "udp", no_argument, NULL, 'u' },         { "icmp", no_argument, NULL, OPT_ICMP },
        { "tcp", no_argument, NULL, 'T' },
        { "port", required_argument, NULL, 'P' },  { "interval", required_argument, NULL, 'i' },
        { "timeout", required_argument, NULL, 'Z' },
        { "first-ttl", required_argument, NULL, 'f' },
        { "max-ttl", required_argument, NULL, 'm' },
        { "psize", required_argument, NULL, 's' },
        { "interface", required_argument, NULL, 'I' },
        { "address", required_argument, NULL, 'a' },
        { "report", no_argument, NULL, 'r' },      { "report-wide", no_argument, NULL, 'w' },
        { "json", no_argument, NULL, 'j' },        { "csv", no_argument, NULL, 'C' },
        { "report-cycles", required_argument, NULL, 'c' },
        { "no-dns", no_argument, NULL, 'n' },      { "show-ips", no_argument, NULL, 'b' },
        { "help", no_argument, NULL, 'h' },        { "version", no_argument, NULL, 'v' },
        { NULL, 0, NULL, 0 },
    };

    int c;
    while ((c = getopt_long(argc, argv, "46uTP:i:Z:f:m:s:I:a:rwjCc:nbhv", longopts, NULL)) != -1) {
        switch (c) {
        case '4': cfg->family = AF_INET; break;
        case '6': cfg->family = AF_INET6; break;
        case 'u': cfg->mode = MODE_UDP; cfg->mode_forced = 1; break;
        case 'T': cfg->mode = MODE_TCP; cfg->mode_forced = 1; break;
        case OPT_ICMP: cfg->mode = MODE_ICMP; cfg->mode_forced = 1; break;
        case 'P': cfg->port = (int)parse_num(optarg, "port", 1, 65535); break;
        case 'i': cfg->interval = parse_num(optarg, "interval", 0.1, 3600); break;
        case 'Z': cfg->timeout = parse_num(optarg, "timeout", 0.1, 60); break;
        case 'f': cfg->first_ttl = (int)parse_num(optarg, "first TTL", 1, MAX_TTL_LIMIT); break;
        case 'm': cfg->max_ttl = (int)parse_num(optarg, "max TTL", 1, MAX_TTL_LIMIT); break;
        case 's': cfg->psize = (int)parse_num(optarg, "packet size", 0, MAX_PSIZE); break;
        case 'I': cfg->iface = optarg; break;
        case 'a': cfg->srcaddr = optarg; break;
        case 'r': cfg->output = OUT_REPORT; break;
        case 'w': cfg->output = OUT_REPORT; cfg->wide = 1; break;
        case 'j': cfg->output = OUT_JSON; break;
        case 'C': cfg->output = OUT_CSV; break;
        case 'c': cfg->count = (int)parse_num(optarg, "cycle count", 1, 1e9); break;
        case 'n': cfg->no_dns = 1; break;
        case 'b': cfg->show_ips = 1; break;
        case 'h': usage(stdout); return 0;
        case 'v': printf("btr %s\n", BTR_VERSION); return 0;
        default:  usage(stderr); return 2;
        }
    }
    if (optind != argc - 1) {
        usage(stderr);
        return 2;
    }
    cfg->target = argv[optind];
    if (cfg->mode == MODE_TCP && cfg->port == 0)
        cfg->port = 80;
    if (cfg->mode != MODE_TCP) {
        /* UDP probes use ports PORT .. PORT+PROBE_RING-1 (also the ICMP fallback). */
        if (cfg->port == 0)
            cfg->port = 33434;
        if (cfg->port > 65535 - PROBE_RING) {
            fprintf(stderr, "btr: UDP base port must be at most %d\n", 65535 - PROBE_RING);
            return 2;
        }
    }
    if (cfg->first_ttl > cfg->max_ttl) {
        fprintf(stderr, "btr: first TTL (%d) is above max TTL (%d)\n", cfg->first_ttl,
                cfg->max_ttl);
        return 2;
    }
    if (cfg->output == OUT_TUI && (!isatty(STDIN_FILENO) || !isatty(STDOUT_FILENO)))
        cfg->output = OUT_REPORT;
    if (cfg->count < 0)
        cfg->count = cfg->output == OUT_TUI ? 0 : 10;

    if (resolve_target(&st) < 0)
        return 1;
    int min_psize = (st.dst.ss_family == AF_INET ? 20 : 40) + 8;
    if (cfg->psize < min_psize)
        cfg->psize = min_psize;

    static struct prober p;
    char err[512];
    if (prober_open(&p, cfg, &st.dst, st.dstlen, &st.fell_back, err, sizeof err) < 0) {
        fprintf(stderr, "btr: %s\n", err);
        return 1;
    }
    drop_privileges();
    st.kind = p.kind;
    if (p.kind == KIND_TCP) {
        /* One socket per in-flight probe: allow as many as the hard limit does. */
        struct rlimit rl;
        if (getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur < rl.rlim_max) {
            rl.rlim_cur = rl.rlim_max;
            setrlimit(RLIMIT_NOFILE, &rl);
        }
    }
    st.start_time = time(NULL);
    if (st.fell_back && cfg->output != OUT_TUI)
        fprintf(stderr, "btr: ICMP sockets not permitted, using UDP probes "
                        "(see 'btr --help')\n");

    dns_start(4);

    struct sigaction sa = { .sa_handler = on_signal };
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGHUP, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    int tui = cfg->output == OUT_TUI;
    if (tui) {
        tui_init();
        atexit(tui_restore);
    }

    struct timespec now, last_draw = { 0, 0 };
    ts_now(&now);
    struct sched s = { 0 };
    sched_restart(&st, &s, &now);
    int dirty = 1;

    while (!got_signal) {
        ts_now(&now);
        sched_run(&st, &s, &p, &now);
        prober_expire(&p, &now, cfg->timeout * 1000.0, on_lost, &st);

        if (s.done && prober_inflight(&p) == 0)
            break;

        if (tui && (dirty || ts_ms(&last_draw, &now) >= 1000.0) &&
            ts_ms(&last_draw, &now) >= 100.0) {
            tui_draw(&st);
            last_draw = now;
            dirty = 0;
        }

        /* Sleep until the next probe is due, a reply arrives, or 100 ms
         * pass (for timeouts and redraws). */
        int wait = 100;
        if (!s.done && !st.paused) {
            double d = ts_ms(&now, &s.next_send);
            if (d < wait) wait = d < 0 ? 0 : (int)d + 1;
        }
        static struct pollfd fds[PROBE_RING + 1];
        int nfds = 0;
        if (tui)
            fds[nfds++] = (struct pollfd){ .fd = STDIN_FILENO, .events = POLLIN };
        int first = nfds;
        nfds += prober_pollfds(&p, fds + first, PROBE_RING);
        int n = poll(fds, (nfds_t)nfds, wait);
        if (n < 0 && errno != EINTR)
            break;
        if (n <= 0)
            continue;

        prober_handle(&p, fds + first, nfds - first, on_reply, &st);
        dirty = 1;
        if (tui && fds[0].revents) {
            char keys[32];
            ssize_t k = read(STDIN_FILENO, keys, sizeof keys);
            if (k == 0 || (k < 0 && errno != EINTR && errno != EAGAIN))
                got_signal = 1;   /* terminal went away */
            for (ssize_t i = 0; i < k; i++) {
                enum tui_action a = tui_key(&st, (unsigned char)keys[i]);
                if (a == ACT_QUIT) {
                    got_signal = 1;
                } else if (a == ACT_RESET) {
                    hops_reset(&st);
                    prober_clear(&p);
                    ts_now(&now);
                    sched_restart(&st, &s, &now);
                } else if (a == ACT_PAUSE) {
                    st.paused = !st.paused;
                    if (!st.paused) {
                        ts_now(&now);
                        sched_restart(&st, &s, &now);
                    }
                }
                if (a != ACT_NONE) {
                    last_draw.tv_sec = 0;   /* redraw right away */
                    dirty = 1;
                }
            }
        }
    }

    if (tui) {
        tui_restore();
        return 0;
    }
    switch (cfg->output) {
    case OUT_JSON: print_json(&st); break;
    case OUT_CSV:  print_csv(&st); break;
    default:       print_report(&st); break;
    }
    if (st.send_failures)
        fprintf(stderr, "btr: %lu probe(s) could not be sent: %s\n", st.send_failures,
                strerror(st.last_send_errno));
    return 0;
}
