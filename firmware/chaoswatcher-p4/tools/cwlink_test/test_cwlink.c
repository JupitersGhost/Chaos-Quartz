/* Host interop test: board CWL1 core (mlkem-native, mldsa-native) against
 * Tessa's independent OpenSSL implementation (tessa-harvest/cwlink_tessa.c),
 * over a socketpair. Also: wrong pinned key, wrong board, tamper, replay. */
#include "cwlink_proto.h"
#include "cwlink_platform.h"
#include <pthread.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

int cwlt_identity(const char *dir, uint8_t pk[2592], char *err, size_t errlen);
int cwlt_handshake(int fd, const uint8_t board_pk[2592], uint8_t k_b2t[32], double *ms, char *err, size_t errlen);
int cwlt_handshake2(int fd, const uint8_t board_pk[2592], uint8_t k_b2t[32], uint8_t *k_t2b, double *ms, char *err, size_t errlen);
int cwlt_send_cmd(int fd, const uint8_t k_t2b[32], uint64_t *ctr, const uint8_t *pt, size_t n);
int cwlt_recv_data(int fd, const uint8_t k[32], uint64_t *last, uint8_t *pt, size_t cap, size_t *len, int to);
int cwlt_admin_sign(const uint8_t nonce[16], int op, const uint8_t *payload, size_t plen,
                    const uint8_t board_fpr[32], uint8_t sig[4627]);

/* Same construction as admin_ok() in components/cwlink/cwlink.c. */
static int board_admin_verify(const uint8_t *sig, const uint8_t nonce[16], uint8_t op,
                              const uint8_t *payload, size_t plen, const uint8_t bfpr[32],
                              const uint8_t *tessa_pk)
{
    uint8_t m[16 + 1 + 32 + 32];
    memcpy(m, nonce, 16);
    m[16] = op;
    cwp_sha3_256_2(payload, plen, NULL, 0, m + 17);
    memcpy(m + 49, bfpr, 32);
    return cw_mldsa_verify(sig, m, sizeof m, (const uint8_t *)"cwl1-admin", 10, tessa_pk);
}

static uint32_t now_ms(void)
{
    struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint32_t)(t.tv_sec * 1000 + t.tv_nsec / 1000000);
}
static int io_send(void *io, const uint8_t *b, size_t n)
{
    int fd = *(int *)io; size_t o = 0;
    while (o < n) { ssize_t k = send(fd, b + o, n - o, MSG_NOSIGNAL); if (k <= 0) return -1; o += k; }
    return 0;
}
static int io_recv(void *io, uint8_t *b, size_t n, int to)
{
    int fd = *(int *)io; size_t g = 0;
    while (g < n) {
        struct pollfd p = { fd, POLLIN, 0 };
        if (poll(&p, 1, to) <= 0) return -1;
        ssize_t k = recv(fd, b + g, n - g, 0); if (k <= 0) return -1; g += k;
    }
    return 0;
}

typedef struct { int fd; uint8_t board_pk[2592]; int rc; uint8_t k[32]; uint8_t kt[32]; char err[128]; double ms; } srv_t;
static void *server(void *a)
{
    srv_t *s = a;
    s->rc = cwlt_handshake2(s->fd, s->board_pk, s->k, s->kt, &s->ms, s->err, sizeof s->err);
    return NULL;
}

static uint8_t bpk[2592], bsk[4896], tpk[2592], otherpk[2592], othersk[4896];
static int fails;
#define CHECK(c, msg) do { if (c) printf("  ok   %s\n", msg); else { printf("  FAIL %s\n", msg); fails++; } } while (0)

static int run(const uint8_t *pinned_tessa, const uint8_t *board_pk_on_tessa, const uint8_t *bsk_used,
               const uint8_t *bpk_used, srv_t *s, cwl_sess_t *cs, int *cfd)
{
    int sv[2];
    socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
    memset(s, 0, sizeof *s);
    s->fd = sv[1];
    memcpy(s->board_pk, board_pk_on_tessa, 2592);
    pthread_t th; pthread_create(&th, NULL, server, s);
    cwl_io_t io = { io_send, io_recv, &sv[0] };
    cwl_hs_stats_t st;
    int rc = cwl_client_handshake(&io, bsk_used, bpk_used, pinned_tessa, cs, &st, now_ms);
    if (rc != CWL_OK) shutdown(sv[0], SHUT_RDWR);
    pthread_join(th, NULL);
    printf("  board rc=%d (%u ms: verify %u, encaps %u, sign %u) | tessa rc=%d %s (%.1f ms)\n",
           rc, st.ms_total, st.ms_verify, st.ms_encaps, st.ms_sign, s->rc, s->err, s->ms);
    *cfd = sv[0];
    return rc;
}

int main(int argc, char **argv)
{
    const char *dir = argc > 1 ? argv[1] : ".";
    char err[128];
    uint8_t seed[32];
    if (cwlt_identity(dir, tpk, err, sizeof err)) { printf("identity: %s\n", err); return 1; }
    cwlink_randombytes(seed, 32);
    if (cw_mldsa_keypair_internal(bpk, bsk, seed)) return 1;
    cwlink_randombytes(seed, 32);
    if (cw_mldsa_keypair_internal(otherpk, othersk, seed)) return 1;
    /* determinism of keypair_internal: same seed, same key */
    uint8_t pk2[2592], sk2[4896];
    cw_mldsa_keypair_internal(pk2, sk2, seed);
    CHECK(memcmp(pk2, otherpk, 2592) == 0, "ML-DSA-87 key regenerates identically from its 32-byte seed");

    srv_t s; cwl_sess_t cs; int fd;
    printf("1. correct keys\n");
    int rc = run(tpk, bpk, bsk, bpk, &s, &cs, &fd);
    CHECK(rc == CWL_OK && s.rc == 0, "handshake succeeds");
    CHECK(memcmp(cs.k_b2t, s.k, 32) == 0, "both sides derived the same board->Tessa key");
    uint8_t frame[200], wire[260], pt[300];
    size_t n, ptlen;
    uint64_t last = 0;
    for (int i = 0; i < 200; i++) frame[i] = (uint8_t)(i * 7);
    for (int i = 0; i < 3; i++) {
        n = cwl_seal_data(&cs, frame, sizeof frame, wire);
        io_send(&fd, wire, n);
        rc = cwlt_recv_data(s.fd, s.k, &last, pt, sizeof pt, &ptlen, 2000);
        CHECK(rc == 0 && ptlen == sizeof frame && memcmp(pt, frame, ptlen) == 0, "data frame decrypts to the same CHVS bytes");
    }
    printf("1b. commands Tessa->board (CHRQ media requests)\n");
    CHECK(memcmp(cs.k_t2b, s.kt, 32) == 0, "both sides derived the same Tessa->board key");
    {
        uint8_t rq[12] = { 'C','H','R','Q', 0x12,0x34,0x56,0x78, 2, 10, 0, 0 }, body[128], cpt[64];
        uint8_t len4[4];
        uint64_t tctr = 0;
        int ok = cwlt_send_cmd(s.fd, s.kt, &tctr, rq, sizeof rq) == 0;
        ok = ok && io_recv(&fd, len4, 4, 2000) == 0;
        uint32_t bl = ((uint32_t)len4[0] << 24) | (len4[1] << 16) | (len4[2] << 8) | len4[3];
        ok = ok && bl <= sizeof body && io_recv(&fd, body, bl, 2000) == 0;
        int m = ok ? cwl_open_cmd(&cs, body, bl, cpt, sizeof cpt) : -99;
        CHECK(m == 12 && memcmp(cpt, rq, 12) == 0, "command decrypts on the board to the same CHRQ bytes");
        CHECK(cwl_open_cmd(&cs, body, bl, cpt, sizeof cpt) == CWL_E_CONFIRM, "replaying the command is rejected");
        cwlt_send_cmd(s.fd, s.kt, &tctr, rq, sizeof rq);
        io_recv(&fd, len4, 4, 2000); io_recv(&fd, body, bl, 2000);
        body[15] ^= 1;
        CHECK(cwl_open_cmd(&cs, body, bl, cpt, sizeof cpt) == CWL_E_CRYPTO, "a flipped command bit is rejected");
        body[15] ^= 1;
        CHECK(cwl_open_cmd(&cs, body, bl, cpt, sizeof cpt) == 12, "the untampered command then opens");
        body[0] = 0x10;
        CHECK(cwl_open_cmd(&cs, body, bl, cpt, sizeof cpt) == CWL_E_PROTO, "a data-type message is not accepted as a command");
        {   /* a full-size CHAP (dashboard API) command round-trips */
            static uint8_t ap[1010], abody[1100], apt[1024];
            memcpy(ap, "CHAP", 4);
            for (size_t i = 4; i < sizeof ap; i++) ap[i] = (uint8_t)i;
            int ok2 = cwlt_send_cmd(s.fd, s.kt, &tctr, ap, sizeof ap) == 0;
            ok2 = ok2 && io_recv(&fd, len4, 4, 2000) == 0;
            uint32_t al = ((uint32_t)len4[0] << 24) | (len4[1] << 16) | (len4[2] << 8) | len4[3];
            ok2 = ok2 && al <= sizeof abody && io_recv(&fd, abody, al, 2000) == 0;
            int am = ok2 ? cwl_open_cmd(&cs, abody, al, apt, sizeof apt) : -99;
            CHECK(am == 1010 && memcmp(apt, ap, 1010) == 0, "a 1010-byte CHAP command opens on the board intact");
        }
        static uint8_t big[1100] = {0};
        CHECK(cwlt_send_cmd(s.fd, s.kt, &tctr, big, sizeof big) == -2, "Tessa refuses an oversized command");
    }
    printf("2. tampering and replay\n");
    n = cwl_seal_data(&cs, frame, sizeof frame, wire);
    uint8_t saved[260]; memcpy(saved, wire, n);
    wire[50] ^= 1;
    io_send(&fd, wire, n);
    rc = cwlt_recv_data(s.fd, s.k, &last, pt, sizeof pt, &ptlen, 2000);
    CHECK(rc == -3, "one flipped ciphertext bit is rejected");
    io_send(&fd, saved, n);
    rc = cwlt_recv_data(s.fd, s.k, &last, pt, sizeof pt, &ptlen, 2000);
    CHECK(rc == 0, "the untampered frame then decrypts");
    io_send(&fd, saved, n);
    rc = cwlt_recv_data(s.fd, s.k, &last, pt, sizeof pt, &ptlen, 2000);
    CHECK(rc == -4, "replaying it is rejected (counter did not increase)");
    memcpy(wire, saved, n); wire[12] ^= 1;      /* counter byte: changes nonce and AAD */
    io_send(&fd, wire, n);
    rc = cwlt_recv_data(s.fd, s.k, &last, pt, sizeof pt, &ptlen, 2000);
    CHECK(rc == -3, "editing the counter is rejected");
    close(fd); close(s.fd);

    printf("3. board has the wrong Tessa key pinned (impostor Tessa)\n");
    rc = run(otherpk, bpk, bsk, bpk, &s, &cs, &fd);
    CHECK(rc == CWL_E_SIG, "board refuses: Tessa's signature does not verify");
    close(fd); close(s.fd);

    printf("4. Tessa has a different board pinned (unknown board)\n");
    rc = run(tpk, otherpk, bsk, bpk, &s, &cs, &fd);
    CHECK(s.rc != 0 && rc != CWL_OK, "Tessa refuses: fingerprint does not match the pinned board");
    close(fd); close(s.fd);

    printf("5. impostor board claims the real board's fingerprint but signs with another key\n");
    rc = run(tpk, bpk, othersk, bpk, &s, &cs, &fd);
    CHECK(s.rc != 0 && rc != CWL_OK, "Tessa refuses: board signature invalid");
    close(fd); close(s.fd);

    printf("6. two handshakes never share keys\n");
    uint8_t k1[32];
    run(tpk, bpk, bsk, bpk, &s, &cs, &fd); memcpy(k1, cs.k_b2t, 32); close(fd); close(s.fd);
    run(tpk, bpk, bsk, bpk, &s, &cs, &fd); close(fd); close(s.fd);
    CHECK(memcmp(k1, cs.k_b2t, 32) != 0, "fresh session keys on every connection");

    printf("7. signed admin requests (re-pair / unpair / plaintext on)\n");
    {
        uint8_t nonce[16], bfpr[32], sig[4627];
        cwlink_randombytes(nonce, 16);
        cwl_fpr(bpk, bfpr);
        CHECK(cwlt_admin_sign(nonce, 1, otherpk, 2592, bfpr, sig) == 0, "Tessa signs a re-pair request");
        CHECK(board_admin_verify(sig, nonce, 1, otherpk, 2592, bfpr, tpk) == 0, "board accepts it with the paired key");
        CHECK(board_admin_verify(sig, nonce, 1, otherpk, 2592, bfpr, otherpk) != 0, "board rejects it against any other key");
        nonce[0] ^= 1;
        CHECK(board_admin_verify(sig, nonce, 1, otherpk, 2592, bfpr, tpk) != 0, "a stale nonce (replay) is rejected");
        nonce[0] ^= 1;
        CHECK(board_admin_verify(sig, nonce, 2, NULL, 0, bfpr, tpk) != 0, "the signature cannot be reused for another op");
        CHECK(cwlt_admin_sign(nonce, 2, NULL, 0, bfpr, sig) == 0 &&
              board_admin_verify(sig, nonce, 2, NULL, 0, bfpr, tpk) == 0, "unpair round-trips");
    }

    printf("%s (%d failures)\n", fails ? "FAILED" : "ALL PASSED", fails);
    return fails != 0;
}
