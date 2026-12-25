/* Chaos Quartz: SP 800-90A HMAC_DRBG (SHA-512), seeded and reseeded from Tessa's conditioned
 * output, for the batteries that need more bytes than Tessa makes (Crush, BigCrush, Dieharder,
 * PractRand to 1 TB).
 *
 * WHAT THIS TESTS: the DRBG construction (an SP 800-90C style RBG: entropy source -> DRBG),
 * which is what a Tessa entropy service would serve. It does NOT test the entropy sources: a
 * DRBG's output passes these batteries even with a poor seed. The sources are SP 800-90B's job
 * (Julia + NIST), and the raw conditioned output has its own suites (run-all.sh).
 *
 *   drbg --kat RSPFILE           check against NIST CAVP HMAC_DRBG vectors ([SHA-512], no
 *                                additional input; no_reseed and pr_false files)
 *   drbg [-r BYTES] [-n BYTES]   stream: instantiate from harvest.sock (32 B entropy + 16 B
 *                                nonce), reseed with 32 B every -r bytes (default 1 MiB),
 *                                write -n bytes (default forever) to stdout
 *   drbg -e FILE ...             take the seed material from FILE instead (lab use)
 * Each generate call returns 64 KiB (SP 800-90A allows up to 2^19 bits per request).
 * Build: cc -O2 -o drbg drbg.c -lcrypto
 */
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#define OUTLEN 64                       /* SHA-512 */
#define SOCK "harvest.sock" /* full path to tessa-harvest/harvest.sock on your machine */

typedef struct { uint8_t K[OUTLEN], V[OUTLEN]; uint64_t reseed_counter; } drbg_t;

static void hmac(const uint8_t *key, const uint8_t *a, size_t al, const uint8_t *b, size_t bl,
                 const uint8_t *c, size_t cl, const uint8_t *d, size_t dl, uint8_t out[OUTLEN])
{
    /* HMAC(key, a || b || c || d) */
    uint8_t buf[OUTLEN + 1 + 512];
    size_t n = 0;
    memcpy(buf + n, a, al); n += al;
    if (bl) { memcpy(buf + n, b, bl); n += bl; }
    if (cl) { memcpy(buf + n, c, cl); n += cl; }
    if (dl) { memcpy(buf + n, d, dl); n += dl; }
    unsigned int ol = OUTLEN;
    HMAC(EVP_sha512(), key, OUTLEN, buf, n, out, &ol);
}

/* 10.1.2.2 HMAC_DRBG_Update(provided_data, K, V); provided_data = p1 || p2 || p3 */
static void update(drbg_t *s, const uint8_t *p1, size_t l1, const uint8_t *p2, size_t l2,
                   const uint8_t *p3, size_t l3)
{
    uint8_t pd[512];
    size_t pl = 0;
    if (l1) { memcpy(pd + pl, p1, l1); pl += l1; }
    if (l2) { memcpy(pd + pl, p2, l2); pl += l2; }
    if (l3) { memcpy(pd + pl, p3, l3); pl += l3; }
    uint8_t z = 0x00, o = 0x01;
    hmac(s->K, s->V, OUTLEN, &z, 1, pd, pl, NULL, 0, s->K);
    hmac(s->K, s->V, OUTLEN, NULL, 0, NULL, 0, NULL, 0, s->V);
    if (pl == 0) return;
    hmac(s->K, s->V, OUTLEN, &o, 1, pd, pl, NULL, 0, s->K);
    hmac(s->K, s->V, OUTLEN, NULL, 0, NULL, 0, NULL, 0, s->V);
}

/* 10.1.2.3 instantiate */
static void instantiate(drbg_t *s, const uint8_t *ent, size_t el, const uint8_t *nonce, size_t nl,
                        const uint8_t *pers, size_t pl)
{
    memset(s->K, 0x00, OUTLEN);
    memset(s->V, 0x01, OUTLEN);
    update(s, ent, el, nonce, nl, pers, pl);
    s->reseed_counter = 1;
}

/* 10.1.2.4 reseed */
static void reseed(drbg_t *s, const uint8_t *ent, size_t el)
{
    update(s, ent, el, NULL, 0, NULL, 0);
    s->reseed_counter = 1;
}

/* 10.1.2.5 generate, no additional input */
static void generate(drbg_t *s, uint8_t *out, size_t n)
{
    size_t got = 0;
    while (got < n) {
        hmac(s->K, s->V, OUTLEN, NULL, 0, NULL, 0, NULL, 0, s->V);
        size_t k = n - got < OUTLEN ? n - got : OUTLEN;
        memcpy(out + got, s->V, k);
        got += k;
    }
    update(s, NULL, 0, NULL, 0, NULL, 0);
    s->reseed_counter++;
}

/* ── seed material ─────────────────────────────────────────────────────────────── */
static FILE *seedfile;

static void seed_bytes(uint8_t *buf, size_t n)
{
    size_t got = 0;
    if (seedfile) {
        if (fread(buf, 1, n, seedfile) != n) { fprintf(stderr, "drbg: seed file ran out\n"); exit(3); }
        return;
    }
    while (got < n) {                   /* harvest.sock: "N\n" -> up to N conditioned bytes */
        int fd = socket(AF_UNIX, SOCK_STREAM, 0);
        struct sockaddr_un a = { .sun_family = AF_UNIX };
        snprintf(a.sun_path, sizeof a.sun_path, "%s", SOCK);
        if (fd < 0 || connect(fd, (struct sockaddr *)&a, sizeof a) != 0) {
            if (fd >= 0) close(fd);
            fprintf(stderr, "drbg: harvest.sock not reachable, retrying\n");
            sleep(5);
            continue;
        }
        char req[32];
        int rl = snprintf(req, sizeof req, "%zu\n", n - got);
        if (write(fd, req, rl) != rl) { close(fd); sleep(1); continue; }
        ssize_t r;
        while (got < n && (r = read(fd, buf + got, n - got)) > 0) got += r;
        close(fd);
        if (got < n) sleep(1);          /* pool empty for now: wait for more */
    }
}

/* ── CAVP check ─────────────────────────────────────────────────────────────────── */
static size_t unhex(const char *h, uint8_t *out)
{
    size_t n = 0;
    while (isxdigit((unsigned char)h[0]) && isxdigit((unsigned char)h[1])) {
        unsigned v;
        sscanf(h, "%2x", &v);
        out[n++] = (uint8_t)v;
        h += 2;
    }
    return n;
}

static int kat(const char *path)
{
    FILE *f = fopen(path, "r");
    if (!f) { perror(path); return 2; }
    char line[4096];
    int in512 = 0, plain = 0, tests = 0, fails = 0, reseeded = 0;
    uint8_t ent[256], nonce[256], pers[256], want[1024], rent[256];
    size_t el = 0, nl = 0, pl = 0, rl = 0;
    while (fgets(line, sizeof line, f)) {
        if (line[0] == '[') {
            if (!strncmp(line, "[SHA-512]", 9)) in512 = 1, plain = 1;
            else if (!strncmp(line, "[SHA-", 5)) in512 = 0;
            else if (!strncmp(line, "[AdditionalInputLen", 19) && !strstr(line, "= 0]")) plain = 0;
            else if (!strncmp(line, "[PredictionResistance", 21) && !strstr(line, "False")) plain = 0;
            continue;
        }
        if (!in512 || !plain) continue;
        char *eq = strchr(line, '=');
        if (!eq) continue;
        const char *v = eq + 1 + (eq[1] == ' ');
        if (!strncmp(line, "COUNT =", 7)) rl = 0;
        else if (!strncmp(line, "EntropyInput =", 14)) el = unhex(v, ent);
        else if (!strncmp(line, "EntropyInputReseed =", 20)) rl = unhex(v, rent);
        else if (!strncmp(line, "Nonce =", 7)) nl = unhex(v, nonce);
        else if (!strncmp(line, "PersonalizationString =", 23)) pl = unhex(v, pers);
        else if (!strncmp(line, "ReturnedBits =", 14)) {
            size_t wl = unhex(v, want);
            drbg_t s;
            uint8_t got[1024];
            instantiate(&s, ent, el, nonce, nl, pers, pl);
            if (rl) reseed(&s, rent, rl), reseeded++;   /* pr_false files: reseed once before generating */
            generate(&s, got, wl);      /* CAVP: generate twice, compare the second */
            generate(&s, got, wl);
            tests++;
            if (memcmp(got, want, wl)) fails++;
        }
    }
    fclose(f);
    const char *tail = path + strlen(path);   /* last two path parts only: no home folder in reports */
    for (int k = 0; tail > path && k < 2; ) if (*--tail == '/' && ++k == 2) tail++;
    printf("HMAC_DRBG SHA-512 CAVP %s (no additional input, %d with a reseed): %d vectors, %d failed\n",
           tail, reseeded, tests, fails);
    return fails || !tests;
}

int main(int argc, char **argv)
{
    if (argc == 3 && !strcmp(argv[1], "--kat")) return kat(argv[2]);
    uint64_t every = 1 << 20, total = 0;
    int forever = 1;
    int opt;
    while ((opt = getopt(argc, argv, "r:n:e:")) != -1) {
        switch (opt) {
        case 'r': every = strtoull(optarg, NULL, 0); break;
        case 'n': total = strtoull(optarg, NULL, 0); forever = 0; break;
        case 'e': seedfile = fopen(optarg, "rb"); if (!seedfile) { perror(optarg); return 2; } break;
        default: fprintf(stderr, "usage: drbg --kat RSP | drbg [-r RESEED_BYTES] [-n BYTES] [-e SEEDFILE]\n"); return 2;
        }
    }
    if (every < 65536) every = 65536;
    drbg_t s;
    uint8_t ent[32], nonce[16];
    seed_bytes(ent, 32);
    seed_bytes(nonce, 16);
    const char pers[] = "Chaos Quartz HMAC_DRBG test stream";
    instantiate(&s, ent, 32, nonce, 16, (const uint8_t *)pers, sizeof pers - 1);
    static uint8_t out[65536];
    uint64_t since = 0, done = 0;
    while (forever || done < total) {
        if (since >= every) { seed_bytes(ent, 32); reseed(&s, ent, 32); since = 0; }
        size_t n = sizeof out;
        if (!forever && total - done < n) n = (size_t)(total - done);
        generate(&s, out, n);
        if (fwrite(out, 1, n, stdout) != n) return 0;   /* reader closed: done */
        since += n; done += n;
    }
    return 0;
}
