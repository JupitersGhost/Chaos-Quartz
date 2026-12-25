/* Keys lab sandbox: a stand-in ChaosWatcher for the experimental harvester, using the board's
 * own CWL1 client code (cwlink_proto.c, mlkem-native, mldsa-native) built for the host with the
 * host platform layer from tools/cwlink_test. Runs only inside the sandbox's own network
 * namespace, against 127.0.0.1:47999 (the mediaTest build's port), with throwaway keys:
 *   fake_cwl1_board init KEYDIR         make a test board key; write KEYDIR/cwlink-board.pub
 *                                       (the test harvester pins it) and KEYDIR/board.sk (0600)
 *   fake_cwl1_board tessa-id KEYDIR    make the test harvester identity (cwlt_identity, as the harvester does)
 *   fake_cwl1_board run KEYDIR N        N connections: handshake each, then close
 * Needs KEYDIR/cwlink-tessa.pub (the sandbox harvester's own test identity). */
#include "cwlink_proto.h"
#include "cw_pq.h"
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

int cwlink_randombytes(uint8_t *out, size_t n);
int cwlt_identity(const char *dir, uint8_t pk[2592], char *err, size_t errlen);

static uint32_t now_ms(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (uint32_t)(t.tv_sec * 1000 + t.tv_nsec / 1000000); }
static int io_send(void *io, const uint8_t *b, size_t n)
{
    int fd = *(int *)io; size_t o = 0;
    while (o < n) { ssize_t k = send(fd, b + o, n - o, MSG_NOSIGNAL); if (k <= 0) return -1; o += (size_t)k; }
    return 0;
}
static int io_recv(void *io, uint8_t *b, size_t n, int to)
{
    int fd = *(int *)io; size_t g = 0;
    while (g < n) {
        struct pollfd p = { fd, POLLIN, 0 };
        if (poll(&p, 1, to) <= 0) return -1;
        ssize_t k = recv(fd, b + g, n - g, 0); if (k <= 0) return -1; g += (size_t)k;
    }
    return 0;
}
static int rd(const char *p, uint8_t *b, size_t n) { FILE *f = fopen(p, "rb"); if (!f) return -1; size_t k = fread(b, 1, n, f); fclose(f); return k == n ? 0 : -1; }
static int wr(const char *p, const uint8_t *b, size_t n, int mode)
{
    int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, mode); if (fd < 0) return -1;
    ssize_t k = write(fd, b, n); close(fd); return k == (ssize_t)n ? 0 : -1;
}

int main(int argc, char **argv)
{
    static uint8_t pk[CW_MLDSA_PK], sk[CW_MLDSA_SK], tpk[CW_MLDSA_PK];
    char p[600];
    if (argc >= 3 && !strcmp(argv[1], "init")) {
        uint8_t seed[32];
        cwlink_randombytes(seed, 32);
        if (cw_mldsa_keypair_internal(pk, sk, seed)) return 1;
        snprintf(p, sizeof p, "%s/cwlink-board.pub", argv[2]);
        if (wr(p, pk, sizeof pk, 0644)) return 1;
        snprintf(p, sizeof p, "%s/board.sk", argv[2]);
        if (wr(p, sk, sizeof sk, 0600)) return 1;
        snprintf(p, sizeof p, "%s/board.pk", argv[2]);
        if (wr(p, pk, sizeof pk, 0600)) return 1;
        puts("test board key made");
        return 0;
    }
    if (argc >= 3 && !strcmp(argv[1], "tessa-id")) {   /* the sandbox harvester's test identity */
        char e[128];
        if (cwlt_identity(argv[2], tpk, e, sizeof e)) { printf("identity: %s\n", e); return 1; }
        puts("test Tessa identity ready");
        return 0;
    }
    if (argc < 4 || strcmp(argv[1], "run")) { fprintf(stderr, "usage: init KEYDIR | run KEYDIR N\n"); return 2; }
    snprintf(p, sizeof p, "%s/board.sk", argv[2]); if (rd(p, sk, sizeof sk)) return 1;
    snprintf(p, sizeof p, "%s/board.pk", argv[2]); if (rd(p, pk, sizeof pk)) return 1;
    snprintf(p, sizeof p, "%s/cwlink-tessa.pub", argv[2]); if (rd(p, tpk, sizeof tpk)) { puts("no test Tessa key yet"); return 1; }
    int n = atoi(argv[3]), ok = 0;
    for (int i = 0; i < n; i++) {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(47999) };
        inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
        if (connect(fd, (struct sockaddr *)&a, sizeof a)) { printf("connect %d failed\n", i); close(fd); sleep(1); continue; }
        cwl_io_t io = { io_send, io_recv, &fd };
        cwl_sess_t cs; cwl_hs_stats_t st;
        int rc = cwl_client_handshake(&io, sk, pk, tpk, &cs, &st, now_ms);
        printf("handshake %d: %s (%u ms)\n", i, rc == CWL_OK ? "ok" : "FAILED", st.ms_total);
        ok += rc == CWL_OK;
        usleep(500 * 1000);
        close(fd);
        usleep(1500 * 1000);       /* the harvester notices the drop, then the next connect */
    }
    printf("%d of %d handshakes ok\n", ok, n);
    return ok == n ? 0 : 1;
}
