/* Reverse DNS: a small cache served by worker threads, so slow lookups never
 * stall probing or the display. */
#include "btr.h"

#include <netdb.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>

#define DNS_CACHE 1024

enum { DNS_PENDING, DNS_RUNNING, DNS_OK, DNS_FAIL };

struct dns_entry {
    struct sockaddr_storage addr;
    int  state;
    char name[NI_MAXHOST];
};

static struct dns_entry cache[DNS_CACHE];
static int              ncache;
static pthread_mutex_t  lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t   work = PTHREAD_COND_INITIALIZER;
static int              started;

static socklen_t sa_len(const struct sockaddr_storage *a)
{
    return a->ss_family == AF_INET ? sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6);
}

static void resolve(const struct sockaddr_storage *a, char *name, size_t len, int *state)
{
    char host[NI_MAXHOST];
    if (getnameinfo((const struct sockaddr *)a, sa_len(a), host, sizeof host,
                    NULL, 0, NI_NAMEREQD) == 0) {
        snprintf(name, len, "%s", host);
        *state = DNS_OK;
    } else {
        *state = DNS_FAIL;
    }
}

static void *worker(void *arg)
{
    (void)arg;
    pthread_mutex_lock(&lock);
    for (;;) {
        struct dns_entry *e = NULL;
        for (int i = 0; i < ncache; i++)
            if (cache[i].state == DNS_PENDING) { e = &cache[i]; break; }
        if (!e) {
            pthread_cond_wait(&work, &lock);
            continue;
        }
        e->state = DNS_RUNNING;
        struct sockaddr_storage a = e->addr;
        pthread_mutex_unlock(&lock);

        char name[NI_MAXHOST];
        int state;
        resolve(&a, name, sizeof name, &state);

        pthread_mutex_lock(&lock);
        if (state == DNS_OK)
            memcpy(e->name, name, sizeof name);
        e->state = state;
    }
    return NULL;
}

void dns_start(int nthreads)
{
    for (int i = 0; i < nthreads; i++) {
        pthread_t t;
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
        if (pthread_create(&t, &attr, worker, NULL) == 0)
            started = 1;
        pthread_attr_destroy(&attr);
    }
}

static struct dns_entry *find(const struct sockaddr_storage *a)
{
    for (int i = 0; i < ncache; i++)
        if (addr_equal(&cache[i].addr, a))
            return &cache[i];
    return NULL;
}

/* Non-blocking: returns 1 with the name if known, else queues a lookup. */
int dns_lookup(const struct sockaddr_storage *a, char *buf, size_t len)
{
    int ok = 0;
    pthread_mutex_lock(&lock);
    struct dns_entry *e = find(a);
    if (!e && ncache < DNS_CACHE && started) {
        e = &cache[ncache++];
        e->addr = *a;
        e->state = DNS_PENDING;
        pthread_cond_signal(&work);
    }
    if (e && e->state == DNS_OK) {
        snprintf(buf, len, "%s", e->name);
        ok = 1;
    }
    pthread_mutex_unlock(&lock);
    return ok;
}

/* Blocking: used for reports, where the answer is needed now. */
int dns_lookup_sync(const struct sockaddr_storage *a, char *buf, size_t len)
{
    pthread_mutex_lock(&lock);
    struct dns_entry *e = find(a);
    if (e && (e->state == DNS_OK || e->state == DNS_FAIL)) {
        int ok = e->state == DNS_OK;
        if (ok)
            snprintf(buf, len, "%s", e->name);
        pthread_mutex_unlock(&lock);
        return ok;
    }
    pthread_mutex_unlock(&lock);

    char name[NI_MAXHOST];
    int state;
    resolve(a, name, sizeof name, &state);
    if (state == DNS_OK)
        snprintf(buf, len, "%s", name);
    return state == DNS_OK;
}

/* "name", "ip", or "name (ip)" depending on settings. */
void hop_label(const struct state *st, const struct sockaddr_storage *a,
               char *buf, size_t len, int sync)
{
    char ip[64], name[NI_MAXHOST];
    addr_str(a, ip, sizeof ip);
    int have = !st->cfg.no_dns &&
               (sync ? dns_lookup_sync(a, name, sizeof name) : dns_lookup(a, name, sizeof name));
    if (!have)
        snprintf(buf, len, "%s", ip);
    else if (st->cfg.show_ips)
        snprintf(buf, len, "%s (%s)", name, ip);
    else
        snprintf(buf, len, "%s", name);
}
