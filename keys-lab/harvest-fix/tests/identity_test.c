/* cwlt_identity: a new key is kept only if it is safely on disk; an existing key is never
 * touched. Disk-full is simulated with RLIMIT_FSIZE (no root needed).
 * Build: cc -O2 -Wall identity_test.c ../cwlink_tessa.c -lcrypto -o identity_test && ./identity_test */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <signal.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/resource.h>
#include <sys/wait.h>

#define PK 2592
int cwlt_identity(const char *dir, uint8_t pk[PK], char *err, size_t errlen);

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("  FAIL " __VA_ARGS__); printf("\n"); } \
                           else { printf("  ok   " __VA_ARGS__); printf("\n"); } } while (0)

static long fsize(const char *p) { struct stat st; return stat(p, &st) == 0 ? (long)st.st_size : -1; }
static char *slurp(const char *p, long *n)
{
    FILE *f = fopen(p, "rb"); if (!f) return NULL;
    fseek(f, 0, SEEK_END); *n = ftell(f); fseek(f, 0, SEEK_SET);
    char *b = malloc(*n + 1); if (fread(b, 1, *n, f) != (size_t)*n) *n = -1; fclose(f); return b;
}

/* child mode, a fresh process: ./identity_test load DIR -> exit 0 and the pk on stdout, or 1 */
static int child_load(const char *dir)
{
    uint8_t pk[PK]; char err[200];
    struct rlimit lim = { 512, RLIM_INFINITY }; signal(SIGXFSZ, SIG_IGN);
    setrlimit(RLIMIT_FSIZE, &lim);           /* any write attempt would fail loudly */
    if (cwlt_identity(dir, pk, err, sizeof err) != 0) return 1;
    fwrite(pk, 1, PK, stdout);
    return 0;
}
static int run_child(const char *self, const char *dir, uint8_t out[PK])
{
    char cmd[1200]; snprintf(cmd, sizeof cmd, "'%s' load '%s'", self, dir);
    FILE *p = popen(cmd, "r"); if (!p) return -1;
    size_t n = fread(out, 1, PK, p);
    int st = pclose(p);
    return (WIFEXITED(st) && WEXITSTATUS(st) == 0 && n == PK) ? 0 : 1;
}

int main(int argc, char **argv)
{
    if (argc == 3 && strcmp(argv[1], "load") == 0) return child_load(argv[2]);
    char self[600]; ssize_t sl = readlink("/proc/self/exe", self, sizeof self - 1);
    if (sl <= 0) return 2;
    self[sl] = 0;
    char d[] = "/tmp/cq-ident-XXXXXX";
    const char *td = getenv("TMPDIR");
    char tmpl[512];
    snprintf(tmpl, sizeof tmpl, "%s/cq-ident-XXXXXX", td ? td : "/tmp");
    char *dir = mkdtemp(tmpl); (void)d;
    if (!dir) { perror("mkdtemp"); return 2; }
    char key[600], cmd[700]; snprintf(key, sizeof key, "%s/cwlink-tessa.key", dir);
    uint8_t pk1[PK], pk2[PK]; char err[200];

    printf("1. disk full while saving a new key\n");
    signal(SIGXFSZ, SIG_IGN);
    struct rlimit old, lim; getrlimit(RLIMIT_FSIZE, &old); lim = old; lim.rlim_cur = 512;
    setrlimit(RLIMIT_FSIZE, &lim);
    int r = cwlt_identity(dir, pk1, err, sizeof err);
    setrlimit(RLIMIT_FSIZE, &old);
    CHECK(r != 0, "returns an error (%s)", r ? err : "returned 0");
    CHECK(fsize(key) < 0, "leaves no key file behind (size %ld)", fsize(key));

    printf("2. the next call starts over (no key carried on in memory only)\n");
    r = cwlt_identity(dir, pk1, err, sizeof err);
    CHECK(r == 0, "a fresh key is made and saved (%s)", r ? err : "ok");
    struct stat st; stat(key, &st);
    CHECK(fsize(key) > 1000 && (st.st_mode & 0777) == 0600, "key file %ld bytes, mode %o", fsize(key), st.st_mode & 0777);

    printf("3. an existing identity key is never touched\n");
    long n0, n1; char *before = slurp(key, &n0);
    setrlimit(RLIMIT_FSIZE, &lim);
    r = cwlt_identity(dir, pk2, err, sizeof err);      /* s_id loaded already: same key */
    setrlimit(RLIMIT_FSIZE, &old);
    char *after = slurp(key, &n1);
    CHECK(r == 0 && memcmp(pk1, pk2, PK) == 0, "same public key on the next call");
    CHECK(n0 == n1 && memcmp(before, after, n0) == 0, "key file unchanged");
    free(before); free(after);

    printf("4. a new process with a key on disk loads it and leaves it alone\n");
    before = slurp(key, &n0);
    r = run_child(self, dir, pk2);
    after = slurp(key, &n1);
    CHECK(r == 0 && memcmp(pk1, pk2, PK) == 0, "loads the same key");
    CHECK(n0 == n1 && memcmp(before, after, n0) == 0, "key file unchanged");
    free(before); free(after);

    printf("5. an unreadable key on disk is an error, never replaced\n");
    FILE *g = fopen(key, "w"); fputs("not a key\n", g); fclose(g);
    before = slurp(key, &n0);
    r = run_child(self, dir, pk2);
    after = slurp(key, &n1);
    CHECK(r == 1, "returns an error");
    CHECK(n0 == n1 && memcmp(before, after, n0) == 0, "file unchanged");
    free(before); free(after);

    snprintf(cmd, sizeof cmd, "rm -rf -- '%s'", dir);
    if (system(cmd) != 0) printf("  (couldn't remove %s)\n", dir);
    printf(fails ? "FAILED (%d)\n" : "ALL PASSED\n", fails);
    return fails != 0;
}
