/* btr - a network diagnostic tool combining traceroute and ping. */
#ifndef BTR_H
#define BTR_H

#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <time.h>

#define BTR_VERSION   "0.1.0"
#define MAX_TTL_LIMIT 64
#define MAX_ADDRS     8      /* distinct responders tracked per hop (ECMP) */
#define HISTORY_LEN   256    /* per-hop sample history for the graph view */
#define PROBE_RING    4096   /* in-flight probe slots; also the probe id space */
#define MAX_PSIZE     9000

enum probe_mode { MODE_ICMP, MODE_UDP, MODE_TCP };
enum sock_kind  { KIND_ICMP_DGRAM, KIND_ICMP_RAW, KIND_UDP, KIND_TCP };
enum reply_type { REPLY_TTL, REPLY_DEST, REPLY_UNREACH };
enum output     { OUT_TUI, OUT_REPORT, OUT_JSON, OUT_CSV };

struct config {
    const char     *target;
    int             family;       /* AF_UNSPEC, AF_INET, AF_INET6 */
    enum probe_mode mode;
    int             mode_forced;  /* user asked for this mode explicitly */
    int             first_ttl;
    int             max_ttl;
    double          interval;     /* seconds per round */
    double          timeout;      /* seconds before a probe counts as lost */
    int             count;        /* rounds to run, 0 = forever */
    int             psize;        /* total packet size, IP header included */
    int             port;         /* UDP base port, or TCP destination port */
    int             no_dns;
    int             show_ips;
    int             wide;
    enum output     output;
    const char     *iface;
    const char     *srcaddr;
};

struct hop {
    struct sockaddr_storage addrs[MAX_ADDRS];
    int           naddrs;
    int           cur;            /* index of the most recent responder */
    unsigned long sent, recv, lost;
    double        last, best, worst, mean, m2;   /* ms; Welford mean/variance */
    float         hist[HISTORY_LEN];             /* rtt ms, <0 = lost */
    int           hist_pos, hist_n;
    int           unreach;        /* responder said "unreachable" */
};

struct state {
    struct config           cfg;
    struct sockaddr_storage dst;
    socklen_t               dstlen;
    char                    dst_str[64];
    struct hop              hops[MAX_TTL_LIMIT + 1];   /* indexed by TTL */
    int                     dest_hop;                  /* last hop of the path, 0 = unknown */
    int                     reached;                   /* the destination itself answered */
    int                     max_seen;                  /* highest TTL with a reply */
    unsigned long           rounds;
    int                     paused;
    enum sock_kind          kind;
    int                     fell_back;                 /* ICMP unavailable, using UDP */
    int                     send_errno;                /* last send failure, 0 = last send ok */
    int                     last_send_errno;           /* most recent failure ever seen */
    unsigned long           send_failures;
    time_t                  start_time;
};

/* util.c */
void   ts_now(struct timespec *t);
double ts_ms(const struct timespec *from, const struct timespec *to);
void   ts_add_ms(struct timespec *t, double ms);
int    ts_before(const struct timespec *a, const struct timespec *b);
int    addr_equal(const struct sockaddr_storage *a, const struct sockaddr_storage *b);
void   addr_str(const struct sockaddr_storage *a, char *buf, size_t len);
const char *kind_name(enum sock_kind k);

/* hops.c */
void   hops_reset(struct state *st);
void   hop_sent(struct state *st, int ttl);
void   hop_reply(struct state *st, int ttl, const struct sockaddr_storage *from,
                 double rtt, enum reply_type type);
void   hop_lost(struct state *st, int ttl);
int    hops_display_max(const struct state *st);
double hop_loss_pct(const struct hop *h);
double hop_stdev(const struct hop *h);

/* dns.c */
void   dns_start(int nthreads);
int    dns_lookup(const struct sockaddr_storage *a, char *buf, size_t len);
int    dns_lookup_sync(const struct sockaddr_storage *a, char *buf, size_t len);
void   hop_label(const struct state *st, const struct sockaddr_storage *a,
                 char *buf, size_t len, int sync);

/* report.c */
void   print_report(struct state *st);
void   print_json(struct state *st);
void   print_csv(struct state *st);

/* tui.c */
enum tui_action { ACT_NONE, ACT_QUIT, ACT_RESET, ACT_PAUSE, ACT_REDRAW };
void   tui_init(void);
void   tui_restore(void);
void   tui_draw(struct state *st);
enum tui_action tui_key(struct state *st, int ch);

#endif
