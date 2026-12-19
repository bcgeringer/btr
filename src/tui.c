/* Full-screen interactive display using plain ANSI escapes (no ncurses). */
#include "btr.h"

#include <langinfo.h>
#include <locale.h>
#include <netdb.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <unistd.h>

#define LABEL_LEN (NI_MAXHOST + 80)

static struct termios saved;
static int active, utf8, color;
static int view;       /* 0 = statistics, 1 = latency history graph */
static int show_help;

/* ---- output buffer ------------------------------------------------------ */

static char  *ob;
static size_t ob_len, ob_cap;

static void ob_put(const char *s, size_t n)
{
    if (ob_len + n > ob_cap) {
        size_t cap = ob_cap ? ob_cap : 16384;
        while (cap < ob_len + n) cap *= 2;
        char *nb = realloc(ob, cap);
        if (!nb) return;
        ob = nb;
        ob_cap = cap;
    }
    memcpy(ob + ob_len, s, n);
    ob_len += n;
}

static void ob_str(const char *s) { ob_put(s, strlen(s)); }

static void ob_printf(const char *fmt, ...)
{
    char tmp[1024];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(tmp, sizeof tmp, fmt, ap);
    va_end(ap);
    if (n > 0) ob_put(tmp, (size_t)n < sizeof tmp ? (size_t)n : sizeof tmp - 1);
}

static void ob_flush(void)
{
    size_t off = 0;
    while (off < ob_len) {
        ssize_t w = write(STDOUT_FILENO, ob + off, ob_len - off);
        if (w <= 0) break;
        off += (size_t)w;
    }
    ob_len = 0;
}

static void sgr(const char *code)
{
    if (color) ob_printf("\033[%sm", code);
}

/* End the current line: clear to its end, move to the next. */
static void eol(void) { ob_str("\033[K\r\n"); }

/* ---- terminal setup ----------------------------------------------------- */

void tui_init(void)
{
    setlocale(LC_CTYPE, "");
    utf8 = strcasecmp(nl_langinfo(CODESET), "UTF-8") == 0;
    color = getenv("NO_COLOR") == NULL;

    tcgetattr(STDIN_FILENO, &saved);
    struct termios raw = saved;
    raw.c_lflag &= ~(tcflag_t)(ICANON | ECHO);   /* keep ISIG: Ctrl-C still works */
    raw.c_cc[VMIN] = 0;
    raw.c_cc[VTIME] = 0;
    tcsetattr(STDIN_FILENO, TCSANOW, &raw);
    active = 1;
    ob_str("\033[?1049h\033[?25l\033[2J");
    ob_flush();
}

void tui_restore(void)
{
    if (!active) return;
    active = 0;
    ob_len = 0;
    ob_str("\033[0m\033[?25h\033[?1049l");
    ob_flush();
    tcsetattr(STDIN_FILENO, TCSANOW, &saved);
}

static void term_size(int *rows, int *cols)
{
    struct winsize ws;
    if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_row && ws.ws_col) {
        *rows = ws.ws_row;
        *cols = ws.ws_col;
    } else {
        *rows = 24;
        *cols = 80;
    }
}

/* ---- drawing ------------------------------------------------------------ */

static void draw_header(struct state *st, int cols)
{
    char host[256], now[32], left[512], right[160];
    if (gethostname(host, sizeof host) != 0) snprintf(host, sizeof host, "localhost");
    host[sizeof host - 1] = '\0';
    time_t t = time(NULL);
    struct tm tm;
    localtime_r(&t, &tm);
    strftime(now, sizeof now, "%Y-%m-%d %H:%M:%S", &tm);

    sgr("1");
    snprintf(left, sizeof left, " btr %s", BTR_VERSION);
    ob_printf("%-*s%s", cols - (int)strlen(now) - 1 > 0 ? cols - (int)strlen(now) - 1 : 0,
              left, now);
    sgr("0");
    eol();

    if (strcmp(st->cfg.target, st->dst_str) == 0)
        snprintf(left, sizeof left, " %s -> %s", host, st->dst_str);
    else
        snprintf(left, sizeof left, " %s -> %s (%s)", host, st->cfg.target, st->dst_str);
    char method[64];
    if (st->kind == KIND_TCP)
        snprintf(method, sizeof method, "TCP port %d", st->cfg.port);
    else
        snprintf(method, sizeof method, "%s", kind_name(st->kind));
    snprintf(right, sizeof right, "%s%s  round %lu%s", method,
             st->fell_back ? " [ICMP unavailable]" : "", st->rounds,
             st->paused ? "  PAUSED" : "");
    int pad = cols - (int)strlen(left) - (int)strlen(right) - 1;
    ob_printf("%.*s%*s%s", cols, left, pad > 1 ? pad : 1, "", pad > 1 ? right : "");
    eol();

    sgr("2");
    ob_printf("%.*s", cols,
              " Keys: q quit  p pause  r reset  d display  n DNS  b show IPs  ? help");
    sgr("0");
    eol();
    if (st->send_errno) {
        sgr("31");
        ob_printf(" Cannot send probes: %.*s", cols > 22 ? cols - 22 : 0, strerror(st->send_errno));
        sgr("0");
    }
    eol();
}

static void draw_help(int cols)
{
    static const char *lines[] = {
        "  q, Ctrl-C   quit",
        "  p, space    pause / resume probing",
        "  r           reset all statistics",
        "  d           switch between statistics and latency history",
        "  n           toggle reverse DNS",
        "  b           show hostnames and IP addresses together",
        "  ?, h        this help (any key closes it)",
        "",
        "  Loss%  lost / answered-or-timed-out probes      Snt  probes sent",
        "  Last, Avg, Best, Wrst, StDev   round-trip time in milliseconds",
        "",
        "  Loss at an intermediate hop that does not continue to later hops",
        "  usually means that router rate-limits ICMP replies, not real loss.",
    };
    for (size_t i = 0; i < sizeof lines / sizeof *lines; i++) {
        ob_printf("%.*s", cols, lines[i]);
        eol();
    }
}

static void put_host(const char *label, int width, int dim)
{
    if (dim) sgr("2");
    ob_printf("%-*.*s", width, width, label);
    if (dim) sgr("0");
}

static void put_loss(double loss)
{
    if (loss >= 50.0)     sgr("31");
    else if (loss > 0.0)  sgr("33");
    ob_printf("%6.1f%%", loss);
    if (loss > 0.0) sgr("0");
}

static double graph_scale(struct state *st, int maxh)
{
    double hi = 0;
    for (int t = st->cfg.first_ttl; t <= maxh; t++) {
        struct hop *h = &st->hops[t];
        for (int i = 0; i < h->hist_n; i++)
            if (h->hist[i] > hi) hi = h->hist[i];
    }
    return hi > 0 ? hi : 1;
}

static void draw_graph(const struct hop *h, int width, double scale)
{
    static const char *blocks[] = { "\u2581", "\u2582", "\u2583", "\u2584",
                                    "\u2585", "\u2586", "\u2587", "\u2588" };
    static const char ascii[] = "_.-=+*#@";
    int n = h->hist_n < width ? h->hist_n : width;
    for (int i = n - 1; i >= 0; i--) {
        float v = h->hist[(h->hist_pos - 1 - i + HISTORY_LEN) % HISTORY_LEN];
        if (v < 0) {
            sgr("31");
            ob_str("?");
            sgr("0");
            continue;
        }
        int lvl = (int)(v / scale * 7.999);
        if (lvl > 7) lvl = 7;
        if (lvl < 0) lvl = 0;
        if (utf8) ob_str(blocks[lvl]);
        else      ob_put(&ascii[lvl], 1);
    }
}

void tui_draw(struct state *st)
{
    int rows, cols;
    term_size(&rows, &cols);
    ob_str("\033[H");
    draw_header(st, cols);
    int used = 4;

    if (show_help) {
        draw_help(cols);
        ob_str("\033[J");
        ob_flush();
        return;
    }

    const int stats_w = 7 + 6 + 7 * 5;   /* Loss% Snt Last Avg Best Wrst StDev */
    int host_w = view == 0 ? cols - 5 - stats_w - 1 : (cols - 5) / 2;
    if (host_w < 12) host_w = 12;
    int graph_w = cols - 5 - host_w - 1;
    if (graph_w > HISTORY_LEN) graph_w = HISTORY_LEN;
    int maxh = hops_display_max(st);
    double scale = view == 1 ? graph_scale(st, maxh) : 1;

    sgr("1");
    if (view == 0)
        ob_printf("%5s%-*s%7s%6s%7s%7s%7s%7s%7s", "", host_w, "Host", "Loss%", "Snt", "Last",
                  "Avg", "Best", "Wrst", "StDev");
    else
        ob_printf("%5s%-*s %s (newest right, scale 0-%.0f ms)", "", host_w, "Host",
                  "Latency history", scale);
    sgr("0");
    eol();
    used++;

    char label[LABEL_LEN];
    for (int t = st->cfg.first_ttl; t <= maxh && used < rows; t++) {
        struct hop *h = &st->hops[t];
        ob_printf("%3d. ", t);
        if (h->naddrs == 0) {
            put_host("???", host_w, 1);
        } else {
            hop_label(st, &h->addrs[h->cur], label, sizeof label, 0);
            if (h->unreach)
                strncat(label, " !", sizeof label - strlen(label) - 1);
            put_host(label, host_w, 0);
        }
        if (view == 0) {
            put_loss(hop_loss_pct(h));
            ob_printf("%6lu", h->sent);
            if (h->recv)
                ob_printf("%7.1f%7.1f%7.1f%7.1f%7.1f", h->last, h->mean, h->best, h->worst,
                          hop_stdev(h));
        } else {
            ob_str(" ");
            draw_graph(h, graph_w, scale);
        }
        eol();
        used++;

        /* Other responders seen at this hop (load-balanced paths). */
        for (int i = 0; i < h->naddrs && used < rows; i++) {
            if (i == h->cur) continue;
            hop_label(st, &h->addrs[i], label, sizeof label, 0);
            ob_str("     ");
            put_host(label, host_w, 1);
            eol();
            used++;
        }
    }
    if (!st->reached && used < rows) {
        sgr("2");
        if (st->dest_hop)
            ob_printf("     (destination unreachable: hop %d answered with an ICMP error, marked !)",
                      st->dest_hop);
        else
            ob_printf("     (destination not reached yet, probing up to hop %d)", st->cfg.max_ttl);
        sgr("0");
        eol();
    }
    ob_str("\033[J");
    ob_flush();
}

enum tui_action tui_key(struct state *st, int ch)
{
    if (show_help) {
        show_help = 0;
        return ACT_REDRAW;
    }
    switch (ch) {
    case 'q': case 'Q':           return ACT_QUIT;
    case 'p': case 'P': case ' ': return ACT_PAUSE;
    case 'r': case 'R':           return ACT_RESET;
    case 'd': case 'D':           view = !view;                         return ACT_REDRAW;
    case 'n': case 'N':           st->cfg.no_dns = !st->cfg.no_dns;     return ACT_REDRAW;
    case 'b': case 'B':           st->cfg.show_ips = !st->cfg.show_ips; return ACT_REDRAW;
    case '?': case 'h': case 'H': show_help = 1;                        return ACT_REDRAW;
    }
    return ACT_NONE;
}
