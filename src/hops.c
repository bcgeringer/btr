#include "btr.h"

#include <math.h>
#include <string.h>

void hops_reset(struct state *st)
{
    memset(st->hops, 0, sizeof st->hops);
    st->dest_hop = 0;
    st->reached = 0;
    st->max_seen = 0;
    st->rounds = 0;
}

static int ttl_relevant(const struct state *st, int ttl)
{
    if (ttl < 1 || ttl > MAX_TTL_LIMIT)
        return 0;
    return st->dest_hop == 0 || ttl <= st->dest_hop;
}

static void hist_push(struct hop *h, float v)
{
    h->hist[h->hist_pos] = v;
    h->hist_pos = (h->hist_pos + 1) % HISTORY_LEN;
    if (h->hist_n < HISTORY_LEN)
        h->hist_n++;
}

void hop_sent(struct state *st, int ttl)
{
    if (ttl_relevant(st, ttl))
        st->hops[ttl].sent++;
}

static void note_addr(struct hop *h, const struct sockaddr_storage *from)
{
    for (int i = 0; i < h->naddrs; i++) {
        if (addr_equal(&h->addrs[i], from)) {
            h->cur = i;
            return;
        }
    }
    if (h->naddrs < MAX_ADDRS) {
        h->addrs[h->naddrs] = *from;
        h->cur = h->naddrs++;
    } else {
        /* Full: replace the oldest non-current slot round-robin. */
        int slot = (h->cur + 1) % MAX_ADDRS;
        h->addrs[slot] = *from;
        h->cur = slot;
    }
}

void hop_reply(struct state *st, int ttl, const struct sockaddr_storage *from,
               double rtt, enum reply_type type)
{
    if (type == REPLY_DEST || type == REPLY_UNREACH) {
        /* Nothing beyond this TTL can be reached: the path ends here. */
        if (st->dest_hop == 0 || ttl < st->dest_hop)
            st->dest_hop = ttl;
        if (type == REPLY_DEST)
            st->reached = 1;
    }
    if (!ttl_relevant(st, ttl))
        return;

    struct hop *h = &st->hops[ttl];
    note_addr(h, from);
    h->unreach = (type == REPLY_UNREACH);
    h->recv++;
    h->last = rtt;
    if (h->recv == 1 || rtt < h->best)  h->best = rtt;
    if (h->recv == 1 || rtt > h->worst) h->worst = rtt;
    double d = rtt - h->mean;
    h->mean += d / (double)h->recv;
    h->m2 += d * (rtt - h->mean);
    hist_push(h, (float)rtt);

    if (ttl > st->max_seen)
        st->max_seen = ttl;
}

void hop_lost(struct state *st, int ttl)
{
    if (!ttl_relevant(st, ttl))
        return;
    st->hops[ttl].lost++;
    hist_push(&st->hops[ttl], -1.0f);
}

int hops_display_max(const struct state *st)
{
    if (st->dest_hop)
        return st->dest_hop;
    /* One "???" row past the last reply shows that probing went further. */
    int m = st->max_seen + 1;
    if (m < st->cfg.first_ttl)
        m = st->cfg.first_ttl;
    return m > st->cfg.max_ttl ? st->cfg.max_ttl : m;
}

double hop_loss_pct(const struct hop *h)
{
    unsigned long done = h->recv + h->lost;
    return done ? 100.0 * (double)h->lost / (double)done : 0.0;
}

double hop_stdev(const struct hop *h)
{
    return h->recv > 1 ? sqrt(h->m2 / (double)(h->recv - 1)) : 0.0;
}
