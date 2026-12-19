/*
 * Probe engine.
 *
 * Three ways of sending probes, tried in this order for ICMP mode:
 *
 *   KIND_ICMP_DGRAM  socket(SOCK_DGRAM, IPPROTO_ICMP[V6]): the unprivileged
 *                    "ping socket". Allowed for groups in
 *                    net.ipv4.ping_group_range (open by default on current
 *                    Debian, Ubuntu, Fedora and Arch through systemd). The
 *                    kernel picks the echo id and only gives us our own
 *                    replies. "TTL exceeded" errors come back on the socket
 *                    error queue (IP_RECVERR), with the router in
 *                    SO_EE_OFFENDER and our original ICMP header as payload.
 *
 *   KIND_ICMP_RAW    socket(SOCK_RAW): needs root or CAP_NET_RAW. We see all
 *                    ICMP for the host and match on our echo id.
 *
 *   KIND_UDP         plain UDP socket with IP_RECVERR: works for any user on
 *                    any Linux. The probe id is put in the destination port,
 *                    which the kernel hands back as msg_name on the error
 *                    queue.
 */
#include "probe.h"

#include <errno.h>
#include <linux/errqueue.h>
#include <netdb.h>
#include <netinet/icmp6.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#define ICMP4_ECHO_REQ   8
#define ICMP4_ECHO_REPLY 0
#define ICMP4_UNREACH    3
#define ICMP4_TIMXCEED   11
#define ICMP6_ECHO_REQ   128
#define ICMP6_ECHO_REPLY 129
#define ICMP6_UNREACH    1
#define ICMP6_TIMXCEED   3

/* From <linux/icmp.h>, which clashes with libc headers on some systems. */
#ifndef ICMP_FILTER
#define ICMP_FILTER 1
#endif
struct btr_icmp_filter { uint32_t data; };

static uint16_t inet_cksum(const void *data, size_t len)
{
    const uint8_t *b = data;
    uint32_t sum = 0;
    while (len > 1) {
        sum += (uint32_t)(b[0] << 8 | b[1]);
        b += 2;
        len -= 2;
    }
    if (len)
        sum += (uint32_t)(b[0] << 8);
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    return (uint16_t)~sum;
}

static int ip_hdr_len(int family)
{
    return family == AF_INET ? 20 : 40;
}

static int set_recverr(int fd, int family)
{
    int on = 1;
    if (family == AF_INET)
        return setsockopt(fd, SOL_IP, IP_RECVERR, &on, sizeof on);
    return setsockopt(fd, SOL_IPV6, IPV6_RECVERR, &on, sizeof on);
}

static int open_icmp(struct prober *p, int type)
{
    int proto = p->family == AF_INET ? IPPROTO_ICMP : IPPROTO_ICMPV6;
    int fd = socket(p->family, type | SOCK_NONBLOCK | SOCK_CLOEXEC, proto);
    if (fd < 0)
        return -1;

    if (type == SOCK_DGRAM) {
        if (set_recverr(fd, p->family) < 0) {
            close(fd);
            return -1;
        }
    } else if (p->family == AF_INET) {
        /* Only wake us for echo reply, unreachable and time exceeded. */
        struct btr_icmp_filter f = { .data = ~((1U << ICMP4_ECHO_REPLY) |
                                           (1U << ICMP4_UNREACH) |
                                           (1U << ICMP4_TIMXCEED)) };
        setsockopt(fd, SOL_RAW, ICMP_FILTER, &f, sizeof f);
    } else {
        struct icmp6_filter f;
        ICMP6_FILTER_SETBLOCKALL(&f);
        ICMP6_FILTER_SETPASS(ICMP6_ECHO_REPLY, &f);
        ICMP6_FILTER_SETPASS(ICMP6_UNREACH, &f);
        ICMP6_FILTER_SETPASS(ICMP6_TIMXCEED, &f);
        setsockopt(fd, IPPROTO_ICMPV6, ICMP6_FILTER, &f, sizeof f);
    }
    return fd;
}

static int open_udp(struct prober *p)
{
    int fd = socket(p->family, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_UDP);
    if (fd < 0)
        return -1;
    if (set_recverr(fd, p->family) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int bind_source(struct prober *p, const struct config *cfg, char *err, size_t errlen)
{
    if (cfg->iface) {
        if (setsockopt(p->fd, SOL_SOCKET, SO_BINDTODEVICE, cfg->iface,
                       (socklen_t)strlen(cfg->iface) + 1) < 0) {
            snprintf(err, errlen, "cannot bind to interface %s: %s",
                     cfg->iface, strerror(errno));
            return -1;
        }
    }
    if (cfg->srcaddr) {
        struct addrinfo hints = { .ai_family = p->family,
                                  .ai_flags = AI_NUMERICHOST | AI_PASSIVE };
        struct addrinfo *ai = NULL;
        int rc = getaddrinfo(cfg->srcaddr, NULL, &hints, &ai);
        if (rc != 0) {
            snprintf(err, errlen, "bad source address %s: %s", cfg->srcaddr, gai_strerror(rc));
            return -1;
        }
        rc = bind(p->fd, ai->ai_addr, ai->ai_addrlen);
        freeaddrinfo(ai);
        if (rc < 0) {
            snprintf(err, errlen, "cannot bind to %s: %s", cfg->srcaddr, strerror(errno));
            return -1;
        }
    }
    return 0;
}

int prober_open(struct prober *p, const struct config *cfg,
                const struct sockaddr_storage *dst, socklen_t dstlen,
                int *fell_back, char *err, size_t errlen)
{
    memset(p, 0, sizeof *p);
    p->fd = -1;
    p->family = dst->ss_family;
    p->dst = *dst;
    p->dstlen = dstlen;
    p->psize = cfg->psize;
    p->base_port = cfg->port;
    p->ident = (uint16_t)(getpid() & 0xffff);
    *fell_back = 0;

    if (cfg->mode == MODE_ICMP) {
        int dgram_errno, raw_errno;
        if ((p->fd = open_icmp(p, SOCK_DGRAM)) >= 0) {
            p->kind = KIND_ICMP_DGRAM;
        } else {
            dgram_errno = errno;
            if ((p->fd = open_icmp(p, SOCK_RAW)) >= 0) {
                p->kind = KIND_ICMP_RAW;
            } else {
                raw_errno = errno;
                if (cfg->mode_forced) {
                    snprintf(err, errlen,
                             "cannot open an ICMP socket (ping socket: %s; raw socket: %s).\n"
                             "Either allow your group in net.ipv4.ping_group_range, run\n"
                             "'sudo setcap cap_net_raw+ep $(command -v btr)', or use UDP mode (-u).",
                             strerror(dgram_errno), strerror(raw_errno));
                    return -1;
                }
                *fell_back = 1;
            }
        }
    }
    if (p->fd < 0) {
        if ((p->fd = open_udp(p)) < 0) {
            snprintf(err, errlen, "cannot open UDP socket: %s", strerror(errno));
            return -1;
        }
        p->kind = KIND_UDP;
    }
    if (bind_source(p, cfg, err, errlen) < 0) {
        close(p->fd);
        p->fd = -1;
        return -1;
    }
    return 0;
}

int prober_send(struct prober *p, int ttl, const struct timespec *now)
{
    unsigned id = p->counter++ % PROBE_RING;
    struct probe_slot *s = &p->ring[id];

    if (p->family == AF_INET)
        setsockopt(p->fd, SOL_IP, IP_TTL, &ttl, sizeof ttl);
    else
        setsockopt(p->fd, SOL_IPV6, IPV6_UNICAST_HOPS, &ttl, sizeof ttl);

    uint8_t buf[MAX_PSIZE];
    int payload = p->psize - ip_hdr_len(p->family) - 8;   /* 8 = ICMP or UDP header */
    if (payload < 0)
        payload = 0;
    struct sockaddr_storage to = p->dst;
    size_t len;

    if (p->kind == KIND_UDP) {
        len = (size_t)payload;
        for (size_t i = 0; i < len; i++)
            buf[i] = (uint8_t)(0x40 + (i & 0x3f));
        uint16_t port = htons((uint16_t)(p->base_port + (int)id));
        if (to.ss_family == AF_INET)
            ((struct sockaddr_in *)&to)->sin_port = port;
        else
            ((struct sockaddr_in6 *)&to)->sin6_port = port;
    } else {
        len = 8 + (size_t)payload;
        buf[0] = p->family == AF_INET ? ICMP4_ECHO_REQ : ICMP6_ECHO_REQ;
        buf[1] = 0;
        buf[2] = buf[3] = 0;
        buf[4] = (uint8_t)(p->ident >> 8);
        buf[5] = (uint8_t)p->ident;
        buf[6] = (uint8_t)(id >> 8);
        buf[7] = (uint8_t)id;
        for (size_t i = 8; i < len; i++)
            buf[i] = (uint8_t)(0x40 + (i & 0x3f));
        /* The kernel checksums ICMPv6 and ping sockets; raw ICMPv4 is on us. */
        if (p->kind == KIND_ICMP_RAW && p->family == AF_INET) {
            uint16_t c = inet_cksum(buf, len);
            buf[2] = (uint8_t)(c >> 8);
            buf[3] = (uint8_t)c;
        }
    }

    s->active = 1;
    s->ttl = ttl;
    s->sent = *now;
    if (sendto(p->fd, buf, len, 0, (struct sockaddr *)&to, p->dstlen) < 0)
        return -errno;   /* the slot stays active and will time out as lost */
    return 0;
}

static void deliver(struct prober *p, unsigned id, const struct sockaddr_storage *from,
                    enum reply_type type, reply_fn fn, void *ctx)
{
    if (id >= PROBE_RING)
        return;
    struct probe_slot *s = &p->ring[id];
    if (!s->active)
        return;
    struct timespec now;
    ts_now(&now);
    s->active = 0;
    fn(ctx, s->ttl, from, ts_ms(&s->sent, &now), type);
}

static enum reply_type unreach_type(const struct prober *p, const struct sockaddr_storage *from)
{
    return addr_equal(from, &p->dst) ? REPLY_DEST : REPLY_UNREACH;
}

/* Raw IPv4: buffer starts with the IP header. */
static void parse_raw4(struct prober *p, const uint8_t *b, size_t n,
                       const struct sockaddr_storage *from, reply_fn fn, void *ctx)
{
    if (n < 20) return;
    size_t ihl = (size_t)(b[0] & 0x0f) * 4;
    if (n < ihl + 8) return;
    const uint8_t *ic = b + ihl;
    unsigned id;

    if (ic[0] == ICMP4_ECHO_REPLY) {
        if ((uint16_t)(ic[4] << 8 | ic[5]) != p->ident) return;
        id = (unsigned)(ic[6] << 8 | ic[7]);
        deliver(p, id, from, REPLY_DEST, fn, ctx);
        return;
    }
    if (ic[0] != ICMP4_TIMXCEED && ic[0] != ICMP4_UNREACH) return;
    const uint8_t *in = ic + 8;
    if (n < ihl + 8 + 20) return;
    size_t iihl = (size_t)(in[0] & 0x0f) * 4;
    if (in[9] != IPPROTO_ICMP || n < ihl + 8 + iihl + 8) return;
    const uint8_t *orig = in + iihl;
    if (orig[0] != ICMP4_ECHO_REQ || (uint16_t)(orig[4] << 8 | orig[5]) != p->ident) return;
    id = (unsigned)(orig[6] << 8 | orig[7]);
    deliver(p, id, from, ic[0] == ICMP4_TIMXCEED ? REPLY_TTL : unreach_type(p, from), fn, ctx);
}

/* Raw IPv6: the kernel strips the IPv6 header; buffer starts with ICMPv6. */
static void parse_raw6(struct prober *p, const uint8_t *b, size_t n,
                       const struct sockaddr_storage *from, reply_fn fn, void *ctx)
{
    if (n < 8) return;
    unsigned id;
    if (b[0] == ICMP6_ECHO_REPLY) {
        if ((uint16_t)(b[4] << 8 | b[5]) != p->ident) return;
        id = (unsigned)(b[6] << 8 | b[7]);
        deliver(p, id, from, REPLY_DEST, fn, ctx);
        return;
    }
    if (b[0] != ICMP6_TIMXCEED && b[0] != ICMP6_UNREACH) return;
    if (n < 8 + 40 + 8) return;
    const uint8_t *in = b + 8;
    if (in[6] != IPPROTO_ICMPV6) return;   /* no extension header support */
    const uint8_t *orig = in + 40;
    if (orig[0] != ICMP6_ECHO_REQ || (uint16_t)(orig[4] << 8 | orig[5]) != p->ident) return;
    id = (unsigned)(orig[6] << 8 | orig[7]);
    deliver(p, id, from, b[0] == ICMP6_TIMXCEED ? REPLY_TTL : unreach_type(p, from), fn, ctx);
}

/* Error queue (ping and UDP sockets): one ICMP error per message. */
static void parse_errqueue(struct prober *p, struct msghdr *msg, const uint8_t *b, size_t n,
                           reply_fn fn, void *ctx)
{
    struct sock_extended_err *ee = NULL;
    for (struct cmsghdr *c = CMSG_FIRSTHDR(msg); c; c = CMSG_NXTHDR(msg, c)) {
        if ((c->cmsg_level == SOL_IP && c->cmsg_type == IP_RECVERR) ||
            (c->cmsg_level == SOL_IPV6 && c->cmsg_type == IPV6_RECVERR))
            ee = (struct sock_extended_err *)CMSG_DATA(c);
    }
    if (!ee)
        return;

    int ttl_exceeded, unreach;
    if (ee->ee_origin == SO_EE_ORIGIN_ICMP) {
        ttl_exceeded = ee->ee_type == ICMP4_TIMXCEED;
        unreach = ee->ee_type == ICMP4_UNREACH;
    } else if (ee->ee_origin == SO_EE_ORIGIN_ICMP6) {
        ttl_exceeded = ee->ee_type == ICMP6_TIMXCEED;
        unreach = ee->ee_type == ICMP6_UNREACH;
    } else {
        return;   /* local errors (EMSGSIZE etc.): the probe will time out */
    }
    if (!ttl_exceeded && !unreach)
        return;

    struct sockaddr_storage from;
    memset(&from, 0, sizeof from);
    const struct sockaddr *off = SO_EE_OFFENDER(ee);
    if (off->sa_family == AF_INET)
        memcpy(&from, off, sizeof(struct sockaddr_in));
    else if (off->sa_family == AF_INET6)
        memcpy(&from, off, sizeof(struct sockaddr_in6));
    else
        return;

    unsigned id;
    if (p->kind == KIND_UDP) {
        /* msg_name holds the original destination, port included. */
        const struct sockaddr_storage *orig = msg->msg_name;
        int port = orig->ss_family == AF_INET
                       ? ntohs(((const struct sockaddr_in *)orig)->sin_port)
                       : ntohs(((const struct sockaddr_in6 *)orig)->sin6_port);
        if (port < p->base_port)
            return;
        id = (unsigned)(port - p->base_port);
    } else {
        /* Payload is the ICMP echo request we sent. */
        if (n < 8 || b[0] != (p->family == AF_INET ? ICMP4_ECHO_REQ : ICMP6_ECHO_REQ))
            return;
        id = (unsigned)(b[6] << 8 | b[7]);
    }
    deliver(p, id, &from, ttl_exceeded ? REPLY_TTL : unreach_type(p, &from), fn, ctx);
}

/* Returns 1 if a message was consumed, 0 when the queue is empty. */
static int recv_one(struct prober *p, int flags, reply_fn fn, void *ctx)
{
    uint8_t buf[MAX_PSIZE + 128];
    union { char c[512]; struct cmsghdr align; } cbuf;
    struct sockaddr_storage from;
    struct iovec iov = { .iov_base = buf, .iov_len = sizeof buf };
    struct msghdr msg = {
        .msg_name = &from, .msg_namelen = sizeof from,
        .msg_iov = &iov, .msg_iovlen = 1,
        .msg_control = cbuf.c, .msg_controllen = sizeof cbuf.c,
    };
    memset(&from, 0, sizeof from);

    ssize_t n = recvmsg(p->fd, &msg, flags | MSG_DONTWAIT);
    if (n < 0)
        /* A pending ICMP error can surface once as e.g. EHOSTUNREACH on a
         * normal read; it is already queued for MSG_ERRQUEUE, so move on. */
        return errno == EAGAIN || errno == EWOULDBLOCK ? 0 : 1;

    if (flags & MSG_ERRQUEUE) {
        parse_errqueue(p, &msg, buf, (size_t)n, fn, ctx);
    } else if (p->kind == KIND_ICMP_RAW) {
        if (p->family == AF_INET)
            parse_raw4(p, buf, (size_t)n, &from, fn, ctx);
        else
            parse_raw6(p, buf, (size_t)n, &from, fn, ctx);
    } else if (p->kind == KIND_ICMP_DGRAM) {
        /* Echo reply; the kernel already matched it to this socket. */
        uint8_t want = p->family == AF_INET ? ICMP4_ECHO_REPLY : ICMP6_ECHO_REPLY;
        if (n >= 8 && buf[0] == want)
            deliver(p, (unsigned)(buf[6] << 8 | buf[7]), &from, REPLY_DEST, fn, ctx);
    }
    /* KIND_UDP: normal datagrams are not expected; drop them. */
    return 1;
}

void prober_recv(struct prober *p, reply_fn fn, void *ctx)
{
    for (int i = 0; i < 512 && recv_one(p, 0, fn, ctx); i++)
        ;
    if (p->kind != KIND_ICMP_RAW)
        for (int i = 0; i < 512 && recv_one(p, MSG_ERRQUEUE, fn, ctx); i++)
            ;
}

void prober_expire(struct prober *p, const struct timespec *now, double timeout_ms,
                   lost_fn fn, void *ctx)
{
    for (unsigned i = 0; i < PROBE_RING; i++) {
        struct probe_slot *s = &p->ring[i];
        if (s->active && ts_ms(&s->sent, now) >= timeout_ms) {
            s->active = 0;
            fn(ctx, s->ttl);
        }
    }
}

void prober_clear(struct prober *p)
{
    for (unsigned i = 0; i < PROBE_RING; i++)
        p->ring[i].active = 0;
}

int prober_inflight(const struct prober *p)
{
    int n = 0;
    for (unsigned i = 0; i < PROBE_RING; i++)
        n += p->ring[i].active;
    return n;
}
