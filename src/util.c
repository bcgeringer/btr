#include "btr.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>

void ts_now(struct timespec *t)
{
    clock_gettime(CLOCK_MONOTONIC, t);
}

double ts_ms(const struct timespec *from, const struct timespec *to)
{
    return (double)(to->tv_sec - from->tv_sec) * 1000.0 +
           (double)(to->tv_nsec - from->tv_nsec) / 1e6;
}

void ts_add_ms(struct timespec *t, double ms)
{
    long long ns = (long long)(ms * 1e6);
    t->tv_sec  += ns / 1000000000LL;
    t->tv_nsec += ns % 1000000000LL;
    if (t->tv_nsec >= 1000000000L) { t->tv_sec++; t->tv_nsec -= 1000000000L; }
    if (t->tv_nsec < 0)            { t->tv_sec--; t->tv_nsec += 1000000000L; }
}

int ts_before(const struct timespec *a, const struct timespec *b)
{
    return a->tv_sec < b->tv_sec || (a->tv_sec == b->tv_sec && a->tv_nsec < b->tv_nsec);
}

int addr_equal(const struct sockaddr_storage *a, const struct sockaddr_storage *b)
{
    if (a->ss_family != b->ss_family)
        return 0;
    if (a->ss_family == AF_INET)
        return ((const struct sockaddr_in *)a)->sin_addr.s_addr ==
               ((const struct sockaddr_in *)b)->sin_addr.s_addr;
    if (a->ss_family == AF_INET6)
        return memcmp(&((const struct sockaddr_in6 *)a)->sin6_addr,
                      &((const struct sockaddr_in6 *)b)->sin6_addr, 16) == 0;
    return 0;
}

void addr_str(const struct sockaddr_storage *a, char *buf, size_t len)
{
    const void *p = NULL;
    if (a->ss_family == AF_INET)
        p = &((const struct sockaddr_in *)a)->sin_addr;
    else if (a->ss_family == AF_INET6)
        p = &((const struct sockaddr_in6 *)a)->sin6_addr;
    if (!p || !inet_ntop(a->ss_family, p, buf, (socklen_t)len))
        snprintf(buf, len, "?");
}

const char *kind_name(enum sock_kind k)
{
    switch (k) {
    case KIND_ICMP_DGRAM: return "ICMP (unprivileged)";
    case KIND_ICMP_RAW:   return "ICMP (raw)";
    case KIND_UDP:        return "UDP";
    case KIND_TCP:        return "TCP";
    }
    return "?";
}
