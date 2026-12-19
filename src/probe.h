#ifndef BTR_PROBE_H
#define BTR_PROBE_H

#include "btr.h"

#include <poll.h>

struct probe_slot {
    int             active;
    int             ttl;
    struct timespec sent;
    int             fd;          /* TCP: this probe's own socket, else -1 */
    int             immediate;   /* TCP: connect() already finished (loopback) */
};

struct prober {
    int                     fd;
    int                     family;
    enum sock_kind          kind;
    uint16_t                ident;      /* ICMP id, raw sockets only */
    struct sockaddr_storage dst;
    socklen_t               dstlen;
    int                     psize;
    int                     base_port;
    double                  max_rtt_ms;   /* answers later than this are not trusted */
    const char             *iface;
    const char             *srcaddr;
    unsigned                counter;
    struct probe_slot       ring[PROBE_RING];
    unsigned                poll_slot[PROBE_RING];   /* TCP: pollfd index -> slot */
};

typedef void (*reply_fn)(void *ctx, int ttl, const struct sockaddr_storage *from,
                         double rtt_ms, enum reply_type type);
typedef void (*lost_fn)(void *ctx, int ttl);

/* Opens the probe socket. Returns 0, or -1 with a message in err.
 * *fell_back is set when ICMP was wanted but UDP had to be used. */
int  prober_open(struct prober *p, const struct config *cfg,
                 const struct sockaddr_storage *dst, socklen_t dstlen,
                 int *fell_back, char *err, size_t errlen);
int  prober_send(struct prober *p, int ttl, const struct timespec *now);
/* Fill fds with what to poll; returns the count. Then pass the polled
 * array back to prober_handle. */
int  prober_pollfds(struct prober *p, struct pollfd *fds, int max);
void prober_handle(struct prober *p, const struct pollfd *fds, int n, reply_fn fn, void *ctx);
void prober_expire(struct prober *p, const struct timespec *now, double timeout_ms,
                   lost_fn fn, void *ctx);
void prober_clear(struct prober *p);
int  prober_inflight(const struct prober *p);

#endif
