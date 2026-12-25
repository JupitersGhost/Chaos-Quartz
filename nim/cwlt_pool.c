/* Keys lab: see cwlt_pool.h. Experimental lane, zero credit, not installed. */
#include "cwlt_pool.h"
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

int cwlt_handshake2(int fd, const uint8_t board_pk[2592], uint8_t k_b2t[32], uint8_t *k_t2b_out,
                    double *ms_total, char *err, size_t errlen);

static double mono_ms(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1e3 + t.tv_nsec / 1e6;
}

const char *cwlt_pool_reason(cwlt_pool_result r)
{
    switch (r) {
    case CWLT_POOL_OK:           return "pool";
    case CWLT_POOL_FB_SOCKET:    return "fallback: socket";
    case CWLT_POOL_FB_SHORT:     return "fallback: short";
    case CWLT_POOL_FB_UNHEALTHY: return "fallback: unhealthy";
    case CWLT_POOL_FB_RESEED:    return "fallback: reseed-failed";
    }
    return "?";
}

/* Wait for fd to be ready for `ev` until the absolute deadline. 1 ready, 0 timeout, -1 error. */
static int wait_fd(int fd, short ev, double deadline)
{
    for (;;) {
        int left = (int)(deadline - mono_ms());
        if (left <= 0) return 0;
        struct pollfd p = { .fd = fd, .events = ev };
        int r = poll(&p, 1, left);
        if (r > 0) return (p.revents & (ev | POLLHUP | POLLERR)) ? 1 : -1;
        if (r == 0) return 0;
        if (errno != EINTR) return -1;
    }
}

/* Returns bytes read (0..n); -1 if the socket could not be used at all. */
static int draw(const char *path, uint8_t *out, size_t n, int timeout_ms)
{
    double deadline = mono_ms() + timeout_ms;
    struct sockaddr_un a = { .sun_family = AF_UNIX };
    if (!path || strlen(path) >= sizeof a.sun_path) return -1;
    strcpy(a.sun_path, path);
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) return -1;
    int r = connect(fd, (struct sockaddr *)&a, sizeof a);
    if (r != 0 && errno != EINPROGRESS && errno != EAGAIN) { close(fd); return -1; }
    if (r != 0) {
        int e = 0; socklen_t el = sizeof e;
        if (wait_fd(fd, POLLOUT, deadline) != 1 || getsockopt(fd, SOL_SOCKET, SO_ERROR, &e, &el) || e) { close(fd); return -1; }
    }
    char req[16];
    int rl = snprintf(req, sizeof req, "%zu\n", n);
    if (send(fd, req, (size_t)rl, MSG_NOSIGNAL) != rl) { close(fd); return -1; }
    size_t got = 0;
    while (got < n) {
        int w = wait_fd(fd, POLLIN, deadline);
        if (w != 1) break;
        ssize_t k = recv(fd, out + got, n - got, 0);
        if (k > 0) got += (size_t)k;
        else if (k == 0) break;                       /* the harvester sent what it had and closed */
        else if (errno != EINTR && errno != EAGAIN) break;
    }
    close(fd);
    return (int)got;
}

int cwlt_pool_reseed(EVP_RAND_CTX *priv, EVP_RAND_CTX *pub, const uint8_t *adin, size_t n)
{
    /* prediction_resistance = 1: OpenSSL pulls fresh entropy from its own sources (the OS) for
     * this reseed; entropy = NULL so our bytes are additional input only, never "entropy". */
    int a = priv && EVP_RAND_reseed(priv, 1, NULL, 0, adin, n) == 1;
    int b = pub && EVP_RAND_reseed(pub, 1, NULL, 0, adin, n) == 1;
    return a && b ? 0 : -1;
}

cwlt_pool_result cwlt_pool_mix(const char *sock_path, int pool_healthy, int timeout_ms, cwlt_pool_meta *meta)
{
    double t0 = mono_ms();
    uint8_t buf[CWLT_POOL_BYTES];
    cwlt_pool_result res;
    if (!pool_healthy) {
        res = CWLT_POOL_FB_UNHEALTHY;
    } else {
        int got = draw(sock_path, buf, sizeof buf, timeout_ms);
        if (got < 0) res = CWLT_POOL_FB_SOCKET;
        else if (got < (int)sizeof buf) res = got == 0 ? CWLT_POOL_FB_SOCKET : CWLT_POOL_FB_SHORT;
        else res = cwlt_pool_reseed(RAND_get0_private(NULL), RAND_get0_public(NULL), buf, sizeof buf)
                       ? CWLT_POOL_FB_RESEED : CWLT_POOL_OK;
    }
    OPENSSL_cleanse(buf, sizeof buf);
    if (meta) {
        meta->result = res;
        meta->bytes_used = res == CWLT_POOL_OK ? CWLT_POOL_BYTES : 0;
        meta->ms = mono_ms() - t0;
    }
    return res;
}

int cwlt_handshake2_pool(const char *sock_path, int pool_healthy, cwlt_pool_meta *meta,
                         int fd, const uint8_t board_pk[2592], uint8_t k_b2t[32], uint8_t *k_t2b_out,
                         double *ms_total, char *err, size_t errlen)
{
    cwlt_pool_mix(sock_path, pool_healthy, CWLT_POOL_TIMEOUT_MS, meta);
    /* Whatever the pool result, the handshake runs on OpenSSL's DRBGs as today. If a reseed
     * failed and OpenSSL can't restart the DRBG from the OS, keygen fails and so does this. */
    return cwlt_handshake2(fd, board_pk, k_b2t, k_t2b_out, ms_total, err, errlen);
}
