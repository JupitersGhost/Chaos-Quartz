/* Keys lab tests for cwlt_pool (sandbox only: fake harvest.sock servers in a temp folder, the
 * real harvest.sock only for the small two-reader test when asked with --live-sock PATH).
 * Prints "ok"/"FAIL" per check and only metadata: never pool bytes, key bytes or seeds. */
#include "cwlt_pool.h"
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/err.h>
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int fails;
#define CHECK(c, ...) do { if (c) { printf("  ok   "); } else { printf("  FAIL "); fails++; } printf(__VA_ARGS__); putchar('\n'); fflush(stdout); } while (0)

/* ── fake harvest.sock ─────────────────────────────────────────────────────────── */
enum { SRV_GOOD, SRV_SHORT, SRV_SILENT, SRV_CLOSE };
typedef struct { char path[108]; int mode, lfd, stop; pthread_t th; } fake_t;

static void *fake_loop(void *arg)
{
    fake_t *f = arg;
    while (!f->stop) {
        int c = accept(f->lfd, NULL, NULL);
        if (c < 0) continue;
        char line[32]; ssize_t k = recv(c, line, sizeof line - 1, 0);
        if (k > 0) {
            line[k] = 0;
            int want = atoi(line);
            uint8_t b[65536];
            if (want > (int)sizeof b) want = sizeof b;
            if (f->mode == SRV_GOOD) { RAND_bytes(b, want); send(c, b, (size_t)want, MSG_NOSIGNAL); }
            if (f->mode == SRV_SHORT) { RAND_bytes(b, 10); send(c, b, 10, MSG_NOSIGNAL); }
            if (f->mode == SRV_SILENT) { usleep(600 * 1000); }
        }
        close(c);
    }
    return NULL;
}

static void fake_start(fake_t *f, const char *dir, const char *name, int mode)
{
    memset(f, 0, sizeof *f);
    snprintf(f->path, sizeof f->path, "%s/%s", dir, name);
    f->mode = mode;
    unlink(f->path);
    struct sockaddr_un a = { .sun_family = AF_UNIX };
    strcpy(a.sun_path, f->path);
    f->lfd = socket(AF_UNIX, SOCK_STREAM, 0);
    bind(f->lfd, (struct sockaddr *)&a, sizeof a);
    listen(f->lfd, 64);
    struct timeval tv = { 0, 200000 };
    setsockopt(f->lfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);   /* so accept wakes to see stop */
    pthread_create(&f->th, NULL, fake_loop, f);
}

static void fake_stop(fake_t *f) { f->stop = 1; pthread_join(f->th, NULL); close(f->lfd); unlink(f->path); }

/* ── DRBG helpers (test-only TEST-RAND parents) ────────────────────────────────── */
static EVP_RAND_CTX *test_parent(uint8_t fill)
{
    EVP_RAND *r = EVP_RAND_fetch(NULL, "TEST-RAND", NULL);
    EVP_RAND_CTX *p = EVP_RAND_CTX_new(r, NULL);
    EVP_RAND_free(r);
    static uint8_t ent[4096];
    for (size_t i = 0; i < sizeof ent; i++) ent[i] = (uint8_t)(fill ^ (i * 131));
    unsigned int st = 256;
    OSSL_PARAM ps[] = { OSSL_PARAM_construct_uint(OSSL_RAND_PARAM_STRENGTH, &st),
                        OSSL_PARAM_construct_octet_string(OSSL_RAND_PARAM_TEST_ENTROPY, ent, sizeof ent),
                        OSSL_PARAM_construct_octet_string(OSSL_RAND_PARAM_TEST_NONCE, ent, 64), OSSL_PARAM_construct_end() };
    if (!p || !EVP_RAND_instantiate(p, st, 0, NULL, 0, ps)) return NULL;
    return p;
}
static void parent_set(EVP_RAND_CTX *p, uint8_t fill, size_t len)
{
    static uint8_t ent[4096];
    for (size_t i = 0; i < sizeof ent; i++) ent[i] = (uint8_t)(fill ^ (i * 131));
    OSSL_PARAM ps[] = { OSSL_PARAM_construct_octet_string(OSSL_RAND_PARAM_TEST_ENTROPY, ent, len), OSSL_PARAM_construct_end() };
    EVP_RAND_CTX_set_params(p, ps);
}
static EVP_RAND_CTX *child(EVP_RAND_CTX *p)
{
    EVP_RAND *r = EVP_RAND_fetch(NULL, "CTR-DRBG", NULL);
    EVP_RAND_CTX *c = EVP_RAND_CTX_new(r, p);
    EVP_RAND_free(r);
    OSSL_PARAM ps[] = { OSSL_PARAM_construct_utf8_string(OSSL_DRBG_PARAM_CIPHER, "AES-256-CTR", 0), OSSL_PARAM_construct_end() };
    if (!c || !EVP_RAND_instantiate(c, 256, 0, (const unsigned char *)"lab", 3, ps)) return NULL;
    return c;
}
/* One output after: instantiate (parent fill 1), parent -> os_fill, cwlt_pool_reseed(pool), generate. */
static int one(uint8_t os_fill, const uint8_t *pool, uint8_t out[32])
{
    EVP_RAND_CTX *p = test_parent(1), *a = child(p), *b = child(p);
    int ok = p && a && b;
    parent_set(p, os_fill, 4096);
    ok = ok && cwlt_pool_reseed(a, b, pool, 64) == 0 && EVP_RAND_generate(a, out, 32, 256, 0, NULL, 0) == 1;
    EVP_RAND_CTX_free(a); EVP_RAND_CTX_free(b); EVP_RAND_CTX_free(p);
    return ok;
}

static unsigned reseed_counter(EVP_RAND_CTX *c)
{
    unsigned v = 0;
    OSSL_PARAM ps[] = { OSSL_PARAM_construct_uint(OSSL_DRBG_PARAM_RESEED_COUNTER, &v), OSSL_PARAM_construct_end() };
    EVP_RAND_CTX_get_params(c, ps);
    return v;
}
static unsigned long long reseed_time(EVP_RAND_CTX *c)
{
    time_t v = 0;
    OSSL_PARAM ps[] = { OSSL_PARAM_construct_time_t(OSSL_DRBG_PARAM_RESEED_TIME, &v), OSSL_PARAM_construct_end() };
    EVP_RAND_CTX_get_params(c, ps);
    return (unsigned long long)v;
}

typedef struct { const char *sock; unsigned before, after; } thr_t;
static void *other_thread(void *arg)
{
    thr_t *t = arg; uint8_t b[32];
    for (int i = 0; i < 5; i++) RAND_priv_bytes(b, sizeof b);
    t->before = reseed_counter(RAND_get0_private(NULL));
    usleep(300 * 1000);           /* main thread runs cwlt_pool_mix meanwhile */
    t->after = reseed_counter(RAND_get0_private(NULL));
    OPENSSL_cleanse(b, sizeof b);
    return NULL;
}

static int cmp16(const void *a, const void *b) { return memcmp(a, b, 16); }

static double ms_now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1e3 + t.tv_nsec / 1e6; }

int main(int argc, char **argv)
{
    const char *dir = argc > 1 ? argv[1] : NULL;
    const char *live = argc > 3 && !strcmp(argv[2], "--live-sock") ? argv[3] : NULL;
    long draws = getenv("LAB_DRAWS") ? atol(getenv("LAB_DRAWS")) : 1000000;
    if (!dir) { fprintf(stderr, "usage: test_pool TMPDIR [--live-sock PATH]\n"); return 2; }
    printf("OpenSSL: %s\n", OpenSSL_version(OPENSSL_VERSION));
    uint8_t z[64] = {0}, x[64], o1[32], o2[32], o3[32];
    memset(x, 0x5a, sizeof x);   /* "attacker-chosen" pool bytes: a fixed, known pattern */

    printf("1. pinned OpenSSL behaviour (TEST-RAND parent, CTR-DRBG children)\n");
    CHECK(one(1, z, o1) && one(2, z, o2) && memcmp(o1, o2, 32), "pool all zeros: output still changes with the OS bytes");
    CHECK(one(1, x, o1) && one(2, x, o2) && memcmp(o1, o2, 32), "pool attacker-chosen: output still changes with the OS bytes");
    CHECK(one(1, z, o1) && one(1, x, o3) && memcmp(o1, o3, 32), "OS bytes fixed: output changes with the pool bytes");
    CHECK(one(1, x, o1) && one(1, x, o2) && !memcmp(o1, o2, 32), "control: same OS bytes and same pool give the same output (test DRBG is deterministic)");

    printf("2. the right generators are reseeded (this thread's private and public DRBGs)\n");
    {
        fake_t f; fake_start(&f, dir, "good.sock", SRV_GOOD);
        uint8_t b[32];
        for (int i = 0; i < 5; i++) { RAND_priv_bytes(b, 32); RAND_bytes(b, 32); }
        EVP_RAND_CTX *pr = RAND_get0_private(NULL), *pu = RAND_get0_public(NULL);
        unsigned cpr = reseed_counter(pr), cpu = reseed_counter(pu);
        thr_t t = { f.path, 0, 0 }; pthread_t th; pthread_create(&th, NULL, other_thread, &t);
        usleep(100 * 1000);
        cwlt_pool_meta m;
        cwlt_pool_result r = cwlt_pool_mix(f.path, 1, CWLT_POOL_TIMEOUT_MS, &m);
        unsigned apr = reseed_counter(pr), apu = reseed_counter(pu);
        pthread_join(th, NULL);
        CHECK(r == CWLT_POOL_OK && m.bytes_used == 64, "good socket: %s, %d bytes, %.1f ms", cwlt_pool_reason(m.result), m.bytes_used, m.ms);
        /* OpenSSL's reseed_counter counts reseeds (drbg.c: reseed_next_counter++ on each) */
        CHECK(apr == cpr + 1 && apu == cpu + 1, "this thread: private DRBG reseed count %u -> %u, public %u -> %u", cpr, apr, cpu, apu);
        CHECK(t.after == t.before, "other thread's private DRBG not reseeded (count %u -> %u)", t.before, t.after);
        (void)reseed_time;
        OPENSSL_cleanse(b, sizeof b);
        fake_stop(&f);
    }

    printf("3. fallbacks: the handshake path carries on with Linux alone\n");
    {
        cwlt_pool_meta m; char p[200]; snprintf(p, sizeof p, "%s/none.sock", dir);
        double t0 = ms_now();
        CHECK(cwlt_pool_mix(p, 1, CWLT_POOL_TIMEOUT_MS, &m) == CWLT_POOL_FB_SOCKET, "socket missing: %s (%.1f ms)", cwlt_pool_reason(m.result), ms_now() - t0);
        fake_t f;
        fake_start(&f, dir, "short.sock", SRV_SHORT);
        CHECK(cwlt_pool_mix(f.path, 1, CWLT_POOL_TIMEOUT_MS, &m) == CWLT_POOL_FB_SHORT && m.bytes_used == 0, "short read: %s, %d bytes used", cwlt_pool_reason(m.result), m.bytes_used);
        fake_stop(&f);
        fake_start(&f, dir, "silent.sock", SRV_SILENT);
        t0 = ms_now();
        cwlt_pool_result r = cwlt_pool_mix(f.path, 1, CWLT_POOL_TIMEOUT_MS, &m);
        double el = ms_now() - t0;
        CHECK(r == CWLT_POOL_FB_SOCKET && el < CWLT_POOL_TIMEOUT_MS + 50, "silent harvester: %s after %.0f ms (limit %d)", cwlt_pool_reason(m.result), el, CWLT_POOL_TIMEOUT_MS);
        fake_stop(&f);
        fake_start(&f, dir, "close.sock", SRV_CLOSE);
        CHECK(cwlt_pool_mix(f.path, 1, CWLT_POOL_TIMEOUT_MS, &m) == CWLT_POOL_FB_SOCKET, "harvester closes with nothing to give: %s", cwlt_pool_reason(m.result));
        fake_stop(&f);
        fake_start(&f, dir, "good2.sock", SRV_GOOD);
        CHECK(cwlt_pool_mix(f.path, 0, CWLT_POOL_TIMEOUT_MS, &m) == CWLT_POOL_FB_UNHEALTHY && m.bytes_used == 0, "pool unhealthy: %s, socket not read", cwlt_pool_reason(m.result));
        fake_stop(&f);
        uint8_t b[32];
        CHECK(RAND_priv_bytes(b, 32) == 1, "after every fallback, RAND_priv_bytes still works");
        OPENSSL_cleanse(b, sizeof b);
    }

    printf("4. a reseed that fails (test DRBG whose parent has run dry)\n");
    {
        EVP_RAND_CTX *p = test_parent(1), *a = child(p), *b = child(p);
        parent_set(p, 3, 0);                      /* no entropy left in the parent */
        int r = cwlt_pool_reseed(a, b, x, 64);
        uint8_t out[32]; memset(out, 0xEE, sizeof out);
        ERR_set_mark();
        int g = EVP_RAND_generate(a, out, 32, 256, 0, NULL, 0);
        ERR_pop_to_mark();
        int st = EVP_RAND_get_state(a);
        uint8_t ee[32]; memset(ee, 0xEE, sizeof ee);
        CHECK(r != 0, "reseed reports failure");
        CHECK(g != 1 && !memcmp(out, ee, 32), "next generate fails closed: no bytes written (state %d = %s)", st, st == EVP_RAND_STATE_ERROR ? "error" : st == EVP_RAND_STATE_READY ? "ready" : "other");
        parent_set(p, 4, 4096);                   /* the OS is back */
        ERR_set_mark();
        g = EVP_RAND_generate(a, out, 32, 256, 0, NULL, 0);
        ERR_pop_to_mark();
        printf("       after the parent has entropy again: generate %s\n", g == 1 ? "recovers" : "stays failed (also closed)");
        CHECK(g == 1 || EVP_RAND_get_state(a) == EVP_RAND_STATE_ERROR, "recovered or still failing closed, never weak output");
        OPENSSL_cleanse(out, sizeof out);
        EVP_RAND_CTX_free(a); EVP_RAND_CTX_free(b); EVP_RAND_CTX_free(p);
    }

    printf("5. %ld draws with a constant (all-zero) pool: no repeated output\n", draws);
    {
        uint8_t (*seen)[16] = malloc((size_t)draws * 16);
        uint8_t b[64];
        double t0 = ms_now();
        int ok = seen != NULL;
        for (long i = 0; ok && i < draws; i++) {
            ok = cwlt_pool_reseed(RAND_get0_private(NULL), RAND_get0_public(NULL), z, 64) == 0 && RAND_priv_bytes(b, 64) == 1;
            if (ok) memcpy(seen[i], b, 16);
        }
        double el = ms_now() - t0;
        long dups = 0;
        if (ok) { qsort(seen, (size_t)draws, 16, cmp16); for (long i = 1; i < draws; i++) dups += !memcmp(seen[i], seen[i - 1], 16); }
        CHECK(ok && dups == 0, "%ld reseed+64-byte draws, repeated first-16-byte values: %ld (%.1f us per reseed+draw)", draws, dups, el * 1e3 / draws);
        OPENSSL_cleanse(b, sizeof b);
        if (seen) { OPENSSL_cleanse(seen, (size_t)draws * 16); free(seen); }
    }

    printf("6. two processes drawing from one socket at once\n");
    {
        fake_t f; const char *sp = live;
        if (!sp) { fake_start(&f, dir, "two.sock", SRV_GOOD); sp = f.path; }
        int pipes[2][2]; pid_t pid[2];
        int n = live ? 100 : 2000;
        for (int k = 0; k < 2; k++) {
            pipe(pipes[k]);
            if ((pid[k] = fork()) == 0) {
                close(pipes[k][0]);
                for (int i = 0; i < n; i++) {
                    uint8_t b[64]; struct sockaddr_un a = { .sun_family = AF_UNIX };
                    strcpy(a.sun_path, sp);
                    int fd = socket(AF_UNIX, SOCK_STREAM, 0), got = 0;
                    if (connect(fd, (struct sockaddr *)&a, sizeof a) == 0 && send(fd, "64\n", 3, MSG_NOSIGNAL) == 3)
                        while (got < 64) { ssize_t r = recv(fd, b + got, 64 - got, 0); if (r <= 0) break; got += r; }
                    close(fd);
                    if (got == 64) write(pipes[k][1], b, 16);   /* 16-byte prefixes, to the parent only */
                    else usleep(50 * 1000);
                    OPENSSL_cleanse(b, sizeof b);
                }
                _exit(0);
            }
            close(pipes[k][1]);
        }
        uint8_t (*all)[16] = malloc((size_t)2 * n * 16); long cnt[2] = {0, 0}, tot = 0;
        for (int k = 0; k < 2; k++) {
            ssize_t r;
            while ((r = read(pipes[k][0], all[tot], 16)) == 16) { tot++; cnt[k]++; }
            close(pipes[k][0]); waitpid(pid[k], NULL, 0);
        }
        qsort(all, (size_t)tot, 16, cmp16);
        long dups = 0;
        for (long i = 1; i < tot; i++) dups += !memcmp(all[i], all[i - 1], 16);
        CHECK(tot > 0 && dups == 0, "%s: reader A got %ld, reader B %ld 64-byte draws; shared or repeated: %ld",
              live ? "live harvest.sock" : "fake socket", cnt[0], cnt[1], dups);
        OPENSSL_cleanse(all, (size_t)2 * n * 16); free(all);
        if (!live) fake_stop(&f);
    }

    printf("%s (%d failures)\n", fails ? "FAILED" : "ALL PASSED", fails);
    return fails ? 1 : 0;
}
