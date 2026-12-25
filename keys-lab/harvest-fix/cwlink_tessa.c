/*
 * CWL1, Tessa (server) side, on the system OpenSSL (3.5+/4.x: ML-KEM, ML-DSA).
 * Protocol: tessa-chaos-watcher/components/cwlink/include/cwlink_proto.h.
 * This is a separate implementation of the same spec on a different crypto
 * library (the board uses mlkem-native, mldsa-native and mbedTLS), so the
 * host interop test checks one against the other.
 *
 * Built into the Nim harvester with {.compile.} and -lcrypto.
 */
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/kdf.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <poll.h>
#include <errno.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <fcntl.h>

#define MLKEM_PK 1568
#define MLKEM_CT 1568
#define MLDSA_PK 2592
#define MLDSA_SIG 4627
#define M1_LEN (1 + 4 + 32 + 32 + 32)
#define M2_UNSIGNED (1 + 32 + MLKEM_PK + 32)
#define M2_LEN (M2_UNSIGNED + MLDSA_SIG)
#define M3_UNSIGNED (1 + MLKEM_CT)
#define M3_LEN (M3_UNSIGNED + MLDSA_SIG)
#define M4_LEN (1 + 7 + 16)

static void seterr(char *err, size_t n, const char *msg)
{
    if (err && n) snprintf(err, n, "%s", msg);
}

static double now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000.0 + ts.tv_nsec / 1e6;
}

static int recv_all(int fd, uint8_t *buf, size_t n, int timeout_ms)
{
    size_t got = 0;
    while (got < n) {
        struct pollfd p = { .fd = fd, .events = POLLIN };
        int r = poll(&p, 1, timeout_ms);
        if (r <= 0) return -1;
        ssize_t k = recv(fd, buf + got, n - got, 0);
        if (k <= 0) { if (k < 0 && errno == EINTR) continue; return -1; }
        got += (size_t)k;
    }
    return 0;
}

static int send_all(int fd, const uint8_t *buf, size_t n)
{
    size_t off = 0;
    while (off < n) {
        ssize_t k = send(fd, buf + off, n - off, MSG_NOSIGNAL);
        if (k <= 0) { if (k < 0 && errno == EINTR) continue; return -1; }
        off += (size_t)k;
    }
    return 0;
}

static uint32_t be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static int send_msg(int fd, const uint8_t *body, size_t n)
{
    uint8_t l[4] = { (uint8_t)(n >> 24), (uint8_t)(n >> 16), (uint8_t)(n >> 8), (uint8_t)n };
    return (send_all(fd, l, 4) || send_all(fd, body, n)) ? -1 : 0;
}

static int recv_msg(int fd, uint8_t *body, size_t want, uint8_t type, int timeout_ms)
{
    uint8_t l[4];
    if (recv_all(fd, l, 4, timeout_ms)) return -1;
    if (be32(l) != want) return -2;
    if (recv_all(fd, body, want, timeout_ms)) return -1;
    return body[0] == type ? 0 : -2;
}

static void sha3_256(const uint8_t *a, size_t al, const uint8_t *b, size_t bl, uint8_t out[32])
{
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    unsigned int n = 32;
    EVP_DigestInit_ex(c, EVP_sha3_256(), NULL);
    if (al) EVP_DigestUpdate(c, a, al);
    if (bl) EVP_DigestUpdate(c, b, bl);
    EVP_DigestFinal_ex(c, out, &n);
    EVP_MD_CTX_free(c);
}

static int hkdf(const uint8_t *salt, size_t sl, const uint8_t *ikm, size_t il, const char *info,
                uint8_t out[32])
{
    EVP_KDF *kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
    EVP_KDF_CTX *k = kdf ? EVP_KDF_CTX_new(kdf) : NULL;
    OSSL_PARAM p[5];
    p[0] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, "SHA3-256", 0);
    p[1] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, (void *)ikm, il);
    p[2] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, (void *)salt, sl);
    p[3] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, (void *)info, strlen(info));
    p[4] = OSSL_PARAM_construct_end();
    int ok = k && EVP_KDF_derive(k, out, 32, p) == 1;
    EVP_KDF_CTX_free(k);
    EVP_KDF_free(kdf);
    return ok ? 0 : -1;
}

static int mldsa_sign(EVP_PKEY *key, const uint8_t *m, size_t ml, const char *ctx, uint8_t sig[MLDSA_SIG])
{
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
    EVP_SIGNATURE *alg = EVP_SIGNATURE_fetch(NULL, "ML-DSA-87", NULL);
    OSSL_PARAM p[2] = {
        OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, (void *)ctx, strlen(ctx)),
        OSSL_PARAM_construct_end() };
    size_t sl = MLDSA_SIG;
    int ok = c && alg && EVP_PKEY_sign_message_init(c, alg, p) == 1 &&
             EVP_PKEY_sign(c, sig, &sl, m, ml) == 1 && sl == MLDSA_SIG;
    EVP_SIGNATURE_free(alg);
    EVP_PKEY_CTX_free(c);
    return ok ? 0 : -1;
}

static int mldsa_verify(const uint8_t pk[MLDSA_PK], const uint8_t *m, size_t ml, const char *ctx,
                        const uint8_t sig[MLDSA_SIG])
{
    EVP_PKEY *key = EVP_PKEY_new_raw_public_key_ex(NULL, "ML-DSA-87", NULL, pk, MLDSA_PK);
    EVP_PKEY_CTX *c = key ? EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL) : NULL;
    EVP_SIGNATURE *alg = EVP_SIGNATURE_fetch(NULL, "ML-DSA-87", NULL);
    OSSL_PARAM p[2] = {
        OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, (void *)ctx, strlen(ctx)),
        OSSL_PARAM_construct_end() };
    int ok = c && alg && EVP_PKEY_verify_message_init(c, alg, p) == 1 &&
             EVP_PKEY_verify(c, sig, MLDSA_SIG, m, ml) == 1;
    EVP_SIGNATURE_free(alg);
    EVP_PKEY_CTX_free(c);
    EVP_PKEY_free(key);
    return ok ? 0 : -1;
}

static int gcm(int enc, const uint8_t key[32], uint64_t ctr, const uint8_t *aad, size_t al,
               const uint8_t *in, size_t n, uint8_t *out, uint8_t tag[16])
{
    uint8_t iv[12] = { 0 };
    for (int i = 0; i < 8; i++) iv[4 + i] = (uint8_t)(ctr >> (56 - 8 * i));
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    int len, ok = c && EVP_CipherInit_ex(c, EVP_aes_256_gcm(), NULL, key, iv, enc) == 1;
    if (ok && al) ok = EVP_CipherUpdate(c, NULL, &len, aad, (int)al) == 1;
    if (ok && n) ok = EVP_CipherUpdate(c, out, &len, in, (int)n) == 1;
    if (ok && !enc) ok = EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_TAG, 16, tag) == 1;
    if (ok) ok = EVP_CipherFinal_ex(c, out + n, &len) == 1;
    if (ok && enc) ok = EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, 16, tag) == 1;
    EVP_CIPHER_CTX_free(c);
    return ok ? 0 : -1;
}

/* ── identity ── */

static EVP_PKEY *s_id;

/* Load dir/cwlink-tessa.key, or create it (0600) with its public key in
 * dir/cwlink-tessa.pub (raw 2592 bytes). Returns 0 and the raw public key. */
int cwlt_identity(const char *dir, uint8_t pk[MLDSA_PK], char *err, size_t errlen)
{
    char kp[512], pp[512];
    snprintf(kp, sizeof kp, "%s/cwlink-tessa.key", dir);
    snprintf(pp, sizeof pp, "%s/cwlink-tessa.pub", dir);
    if (!s_id) {
        FILE *f = fopen(kp, "r");
        if (f) {
            s_id = PEM_read_PrivateKey(f, NULL, NULL, NULL);
            fclose(f);
            if (!s_id) { seterr(err, errlen, "cannot read identity key"); return -1; }
        } else {
            s_id = EVP_PKEY_Q_keygen(NULL, NULL, "ML-DSA-87");
            if (!s_id) { seterr(err, errlen, "ML-DSA-87 keygen failed"); return -1; }
            /* O_EXCL: this call creates the file or fails, so an existing key is never touched,
             * and only a file this call created is ever removed. The key is kept in memory only
             * if it is safely on disk; otherwise the next call starts over instead of carrying
             * on with a key nobody can load again. */
            int fd = open(kp, O_WRONLY | O_CREAT | O_EXCL, 0600);
            if (fd < 0) {
                EVP_PKEY_free(s_id); s_id = NULL;
                seterr(err, errlen, "cannot create identity key file");
                return -1;
            }
            FILE *w = fdopen(fd, "w");
            int ok = w != NULL;
            if (ok) ok = PEM_write_PrivateKey(w, s_id, NULL, NULL, 0, NULL, NULL) == 1;
            if (ok) ok = fflush(w) == 0 && fsync(fd) == 0;
            if (w) { if (fclose(w) != 0) ok = 0; } else close(fd);
            if (!ok) {
                unlink(kp);              /* ours (O_EXCL above): a partial or empty key file */
                EVP_PKEY_free(s_id); s_id = NULL;
                seterr(err, errlen, "cannot write identity key");
                return -1;
            }
        }
    }
    size_t n = MLDSA_PK;
    if (EVP_PKEY_get_raw_public_key(s_id, pk, &n) != 1 || n != MLDSA_PK) {
        seterr(err, errlen, "identity key is not ML-DSA-87");
        return -1;
    }
    FILE *o = fopen(pp, "wb");
    if (o) { fwrite(pk, 1, MLDSA_PK, o); fclose(o); }
    return 0;
}

void cwlt_fpr(const uint8_t pk[MLDSA_PK], uint8_t out[32]) { sha3_256(pk, MLDSA_PK, NULL, 0, out); }

/* ── handshake ── */

/* Server handshake on a connected socket. board_pk is the pinned board key.
 * On success fills k_b2t (32 bytes) and returns 0. */
int cwlt_handshake2(int fd, const uint8_t board_pk[MLDSA_PK], uint8_t k_b2t[32], uint8_t *k_t2b_out,
                    double *ms_total, char *err, size_t errlen);

int cwlt_handshake(int fd, const uint8_t board_pk[MLDSA_PK], uint8_t k_b2t[32],
                   double *ms_total, char *err, size_t errlen)
{
    return cwlt_handshake2(fd, board_pk, k_b2t, NULL, ms_total, err, errlen);
}

/* As cwlt_handshake, and if k_t2b_out is not NULL also hands back the
 * Tessa->board key for command messages (cwlt_send_cmd). */
int cwlt_handshake2(int fd, const uint8_t board_pk[MLDSA_PK], uint8_t k_b2t[32], uint8_t *k_t2b_out,
                    double *ms_total, char *err, size_t errlen)
{
    int rc = -1;
    uint8_t m1[M1_LEN], m4[M4_LEN], h2[32], h3[32], salt[32], fpr[32];
    uint8_t ss[64];
    static uint8_t m2[M2_LEN], m3[M3_LEN], tb[32 + MLDSA_SIG + M3_UNSIGNED];  /* one TCP thread */
    EVP_PKEY *x = NULL, *kem = NULL, *peer = NULL;
    EVP_PKEY_CTX *c = NULL;
    double t0 = now_ms();
    size_t n;
    uint8_t k_t2b[32];

    if (!s_id) { seterr(err, errlen, "no identity loaded"); return -1; }
    int r = recv_msg(fd, m1, sizeof m1, 0x01, 10000);
    if (r) { seterr(err, errlen, r == -2 ? "bad M1" : "no M1"); goto out; }
    if (memcmp(m1 + 1, "CWL1", 4) != 0) { seterr(err, errlen, "bad magic"); goto out; }
    cwlt_fpr(board_pk, fpr);
    if (CRYPTO_memcmp(fpr, m1 + 69, 32) != 0) { seterr(err, errlen, "unknown board (fingerprint)"); goto out; }

    /* M2 */
    x = EVP_PKEY_Q_keygen(NULL, NULL, "X25519");
    kem = EVP_PKEY_Q_keygen(NULL, NULL, "ML-KEM-1024");
    if (!x || !kem) { seterr(err, errlen, "keygen failed"); goto out; }
    m2[0] = 0x02;
    n = 32;
    if (EVP_PKEY_get_raw_public_key(x, m2 + 1, &n) != 1 || n != 32) goto out;
    n = MLKEM_PK;
    if (EVP_PKEY_get_octet_string_param(kem, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, m2 + 33, MLKEM_PK, &n) != 1 ||
        n != MLKEM_PK) { seterr(err, errlen, "ML-KEM pk export"); goto out; }
    if (RAND_bytes(m2 + 33 + MLKEM_PK, 32) != 1) goto out;
    sha3_256(m1, sizeof m1, m2, M2_UNSIGNED, h2);
    if (mldsa_sign(s_id, h2, 32, "cwl1-tessa", m2 + M2_UNSIGNED)) { seterr(err, errlen, "sign failed"); goto out; }
    if (send_msg(fd, m2, M2_LEN)) { seterr(err, errlen, "send M2"); goto out; }

    /* M3 */
    r = recv_msg(fd, m3, M3_LEN, 0x03, 10000);
    if (r) { seterr(err, errlen, r == -2 ? "bad M3" : "no M3"); goto out; }
    memcpy(tb, h2, 32);
    memcpy(tb + 32, m2 + M2_UNSIGNED, MLDSA_SIG);
    memcpy(tb + 32 + MLDSA_SIG, m3, M3_UNSIGNED);
    sha3_256(tb, sizeof tb, NULL, 0, h3);
    if (mldsa_verify(board_pk, h3, 32, "cwl1-board", m3 + M3_UNSIGNED)) {
        seterr(err, errlen, "board signature invalid");
        goto out;
    }
    /* shared secrets: X25519 then ML-KEM */
    peer = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, m1 + 5, 32);
    c = EVP_PKEY_CTX_new_from_pkey(NULL, x, NULL);
    n = 32;
    if (!peer || !c || EVP_PKEY_derive_init(c) != 1 || EVP_PKEY_derive_set_peer(c, peer) != 1 ||
        EVP_PKEY_derive(c, ss, &n) != 1 || n != 32) { seterr(err, errlen, "X25519 failed"); goto out; }
    EVP_PKEY_CTX_free(c);
    c = EVP_PKEY_CTX_new_from_pkey(NULL, kem, NULL);
    n = 32;
    if (!c || EVP_PKEY_decapsulate_init(c, NULL) != 1 ||
        EVP_PKEY_decapsulate(c, ss + 32, &n, m3 + 1, MLKEM_CT) != 1 || n != 32) {
        seterr(err, errlen, "ML-KEM decaps failed");
        goto out;
    }
    sha3_256(h3, 32, m3 + M3_UNSIGNED, MLDSA_SIG, salt);
    if (hkdf(salt, 32, ss, 64, "cwl1 b2t", k_b2t) || hkdf(salt, 32, ss, 64, "cwl1 t2b", k_t2b)) {
        seterr(err, errlen, "HKDF failed");
        goto out;
    }
    /* M4: key confirmation */
    m4[0] = 0x04;
    if (gcm(1, k_t2b, 0, m4, 1, (const uint8_t *)"CWL1-OK", 7, m4 + 1, m4 + 8)) goto out;
    if (send_msg(fd, m4, sizeof m4)) { seterr(err, errlen, "send M4"); goto out; }
    if (k_t2b_out) memcpy(k_t2b_out, k_t2b, 32);
    rc = 0;
out:
    if (ms_total) *ms_total = now_ms() - t0;
    OPENSSL_cleanse(ss, sizeof ss);
    OPENSSL_cleanse(k_t2b, sizeof k_t2b);
    EVP_PKEY_CTX_free(c);
    EVP_PKEY_free(peer);
    EVP_PKEY_free(x);
    EVP_PKEY_free(kem);
    if (rc) OPENSSL_cleanse(k_b2t, 32);
    return rc;
}

/* Read one data message: 0 = ok (*ptlen set), 1 = timeout, -1 = closed/IO,
 * -2 = protocol, -3 = authentication failed, -4 = replayed/old counter. */
int cwlt_recv_data(int fd, const uint8_t k_b2t[32], uint64_t *last_ctr, uint8_t *pt, size_t ptcap,
                   size_t *ptlen, int timeout_ms)
{
    uint8_t l[4];
    static uint8_t body[8192];
    struct pollfd p = { .fd = fd, .events = POLLIN };
    int r = poll(&p, 1, timeout_ms);
    if (r == 0) return 1;
    if (r < 0) return -1;
    if (recv_all(fd, l, 4, 5000)) return -1;
    uint32_t n = be32(l);
    if (n < 1 + 8 + 16 || n > sizeof body || n - 25 > ptcap) return -2;
    if (recv_all(fd, body, n, 5000)) return -1;
    if (body[0] != 0x10) return -2;
    uint64_t ctr = 0;
    for (int i = 0; i < 8; i++) ctr = (ctr << 8) | body[1 + i];
    if (ctr <= *last_ctr) return -4;
    size_t m = n - 25;
    if (gcm(0, k_b2t, ctr, body, 9, body + 9, m, pt, body + 9 + m)) return -3;
    *last_ctr = ctr;
    *ptlen = m;
    return 0;
}

/* Send one command message (Tessa->board, type 0x11) under k_t2b. *ctr is the
 * last counter used on this connection (0 after the handshake: M4 used 0);
 * it is bumped before sealing so a counter is never reused. 0 = sent. */
int cwlt_send_cmd(int fd, const uint8_t k_t2b[32], uint64_t *ctr, const uint8_t *pt, size_t n)
{
    uint8_t body[1 + 8 + 1024 + 16];     /* CWL_MAX_CMD = 1024 */
    if (n > 1024) return -2;
    uint64_t c = ++*ctr;
    body[0] = 0x11;
    for (int i = 0; i < 8; i++) body[1 + i] = (uint8_t)(c >> (56 - 8 * i));
    if (gcm(1, k_t2b, c, body, 9, pt, n, body + 9, body + 9 + n)) return -3;
    return send_msg(fd, body, 1 + 8 + n + 16) ? -1 : 0;
}

/* ── admin (re-pair, unpair, plaintext fallback ON) ──
 * Signature by the loaded identity over
 *   admin_nonce(16) || op || SHA3-256(payload) || board_fpr(32), ctx "cwl1-admin".
 * nonce is the board's current admin_nonce (GET /api/link). op: 1 pair,
 * 2 unpair, 3 plain fallback on. Payload: the new Tessa pk for op 1, else empty. */
int cwlt_admin_sign(const uint8_t nonce[16], int op, const uint8_t *payload, size_t plen,
                    const uint8_t board_fpr[32], uint8_t sig[MLDSA_SIG])
{
    if (!s_id) return -1;
    uint8_t m[16 + 1 + 32 + 32];
    memcpy(m, nonce, 16);
    m[16] = (uint8_t)op;
    sha3_256(payload, plen, NULL, 0, m + 17);
    memcpy(m + 49, board_fpr, 32);
    return mldsa_sign(s_id, m, sizeof m, "cwl1-admin", sig);
}
