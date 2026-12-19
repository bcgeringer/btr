/* Non-interactive output: text report, JSON and CSV. */
#include "btr.h"

#include <netdb.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#define LABEL_LEN (NI_MAXHOST + 80)

static void local_hostname(char *buf, size_t len)
{
    if (gethostname(buf, len) != 0)
        snprintf(buf, len, "localhost");
    buf[len - 1] = '\0';
}

static void iso_time(time_t t, char *buf, size_t len)
{
    struct tm tm;
    localtime_r(&t, &tm);
    strftime(buf, len, "%Y-%m-%dT%H:%M:%S%z", &tm);
}

void print_report(struct state *st)
{
    int maxh = hops_display_max(st);
    char host[256], ts[64], label[LABEL_LEN];
    local_hostname(host, sizeof host);
    iso_time(st->start_time, ts, sizeof ts);

    /* Host column: fixed width unless --report-wide asks for the full names. */
    int width = 28;
    if (st->cfg.wide) {
        for (int t = st->cfg.first_ttl; t <= maxh; t++)
            for (int i = 0; i < st->hops[t].naddrs; i++) {
                hop_label(st, &st->hops[t].addrs[i], label, sizeof label, 1);
                int l = (int)strlen(label);
                if (l > width) width = l;
            }
    }

    printf("Start: %s\n", ts);
    printf("HOST: %-*.*s %6s %5s %6s %6s %6s %6s %6s\n", width + 2, width + 2, host,
           "Loss%", "Snt", "Last", "Avg", "Best", "Wrst", "StDev");
    for (int t = st->cfg.first_ttl; t <= maxh; t++) {
        struct hop *h = &st->hops[t];
        if (h->naddrs == 0) {
            printf("%3d.|-- %-*s %5.1f%% %5lu %6s %6s %6s %6s %6s\n", t, width, "???",
                   hop_loss_pct(h), h->sent, "", "", "", "", "");
            continue;
        }
        hop_label(st, &h->addrs[h->cur], label, sizeof label, 1);
        if (h->unreach)
            strncat(label, " !", sizeof label - strlen(label) - 1);
        printf("%3d.|-- %-*.*s %5.1f%% %5lu %6.1f %6.1f %6.1f %6.1f %6.1f\n", t, width, width,
               label, hop_loss_pct(h), h->sent, h->last, h->mean, h->best, h->worst,
               hop_stdev(h));
        for (int i = 0; i < h->naddrs; i++) {
            if (i == h->cur) continue;
            hop_label(st, &h->addrs[i], label, sizeof label, 1);
            printf("    |   %.*s\n", width, label);
        }
    }
    if (!st->reached)
        printf("(destination %s not reached%s)\n", st->dst_str,
               st->dest_hop ? ": a router reported it unreachable (!)" : "");
}

static void json_str(const char *s)
{
    putchar('"');
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '"' || c == '\\') printf("\\%c", c);
        else if (c < 0x20)         printf("\\u%04x", c);
        else                       putchar(c);
    }
    putchar('"');
}

static void json_num(const char *key, double v, int have)
{
    printf(", \"%s\": ", key);
    if (have) printf("%.3f", v);
    else      printf("null");
}

void print_json(struct state *st)
{
    int maxh = hops_display_max(st);
    char ts[64], ip[64], name[NI_MAXHOST];
    iso_time(st->start_time, ts, sizeof ts);

    printf("{\n  \"target\": ");
    json_str(st->cfg.target);
    printf(",\n  \"address\": ");
    json_str(st->dst_str);
    printf(",\n  \"start\": ");
    json_str(ts);
    printf(",\n  \"method\": ");
    json_str(kind_name(st->kind));
    if (st->kind == KIND_TCP)
        printf(",\n  \"port\": %d", st->cfg.port);
    printf(",\n  \"rounds\": %lu,\n  \"reached\": %s,\n  \"hops\": [",
           st->rounds, st->reached ? "true" : "false");

    for (int t = st->cfg.first_ttl; t <= maxh; t++) {
        struct hop *h = &st->hops[t];
        printf("%s\n    {\"hop\": %d, \"hosts\": [", t == st->cfg.first_ttl ? "" : ",", t);
        for (int i = 0; i < h->naddrs; i++) {
            addr_str(&h->addrs[i], ip, sizeof ip);
            printf("%s{\"ip\": ", i ? ", " : "");
            json_str(ip);
            printf(", \"name\": ");
            if (!st->cfg.no_dns && dns_lookup_sync(&h->addrs[i], name, sizeof name))
                json_str(name);
            else
                printf("null");
            printf("}");
        }
        printf("], \"unreachable\": %s, \"sent\": %lu, \"received\": %lu, \"lost\": %lu", h->unreach ? "true" : "false", h->sent, h->recv, h->lost);
        json_num("loss_pct", hop_loss_pct(h), 1);
        json_num("last_ms", h->last, h->recv > 0);
        json_num("avg_ms", h->mean, h->recv > 0);
        json_num("best_ms", h->best, h->recv > 0);
        json_num("worst_ms", h->worst, h->recv > 0);
        json_num("stdev_ms", hop_stdev(h), h->recv > 1);
        printf("}");
    }
    printf("\n  ]\n}\n");
}

void print_csv(struct state *st)
{
    int maxh = hops_display_max(st);
    char ip[64], name[NI_MAXHOST];

    printf("hop,ip,name,loss_pct,sent,received,last_ms,avg_ms,best_ms,worst_ms,stdev_ms\n");
    for (int t = st->cfg.first_ttl; t <= maxh; t++) {
        struct hop *h = &st->hops[t];
        if (h->naddrs) {
            addr_str(&h->addrs[h->cur], ip, sizeof ip);
            if (st->cfg.no_dns || !dns_lookup_sync(&h->addrs[h->cur], name, sizeof name))
                name[0] = '\0';
        } else {
            snprintf(ip, sizeof ip, "???");
            name[0] = '\0';
        }
        printf("%d,%s,%s,%.1f,%lu,%lu", t, ip, name, hop_loss_pct(h), h->sent, h->recv);
        if (h->recv)
            printf(",%.3f,%.3f,%.3f,%.3f,%.3f\n", h->last, h->mean, h->best, h->worst,
                   hop_stdev(h));
        else
            printf(",,,,,\n");
    }
}
