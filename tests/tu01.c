/* Chaos Quartz: TestU01 driver for the harvester's conditioned output.
 *
 *   tu01 small|crush|big FILE|-     32-bit words from a file or stdin (a pipe from the socket)
 *   tu01 rabbit|alphabit|fips FILE  TestU01's own file batteries, on the first N bits of FILE
 *   tu01 count small                how many words a battery takes (fed by a counter-free PRNG)
 *
 * Never wraps: if the data runs out, it stops with an error rather than reuse bytes, because a
 * battery fed repeated data tests the repetition, not the source.
 * Build: cc -O2 -o tu01 tu01.c -I$O/include -L$O/lib64 -ltestu01 -lprobdist -lmylib -lm
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include "unif01.h"
#include "bbattery.h"

static FILE *in;
static unsigned long long words;
static unsigned int next32(void)
{
    unsigned char b[4];
    if (fread(b, 1, 4, in) != 4) {
        fprintf(stderr, "tu01: data ran out after %llu words (%llu bytes): need a bigger capture\n",
                words, words * 4);
        exit(3);
    }
    words++;
    return (unsigned)b[0] << 24 | (unsigned)b[1] << 16 | (unsigned)b[2] << 8 | b[3];
}

/* xorshift64*: only to measure how much data a battery reads (tu01 count) */
static unsigned long long xs = 0x9E3779B97F4A7C15ull;
static unsigned int counted(void)
{
    xs ^= xs >> 12; xs ^= xs << 25; xs ^= xs >> 27; words++;
    return (unsigned)((xs * 0x2545F4914F6CDD1Dull) >> 32);
}

int main(int argc, char **argv)
{
    if (argc < 3) {
        fprintf(stderr, "usage: tu01 small|crush|big FILE|- | tu01 rabbit|alphabit|fips FILE | tu01 count small|crush|big\n");
        return 2;
    }
    const char *b = argv[1], *f = argv[2];
    if (!strcmp(b, "count")) {
        unif01_Gen *g = unif01_CreateExternGenBits("count", counted);
        if (!strcmp(f, "small")) bbattery_SmallCrush(g);
        else if (!strcmp(f, "crush")) bbattery_Crush(g);
        else bbattery_BigCrush(g);
        printf("TU01-COUNT %s words %llu bytes %llu\n", f, words, words * 4);
        return 0;
    }
    if (!strcmp(b, "rabbit") || !strcmp(b, "alphabit") || !strcmp(b, "fips")) {
        struct stat st;
        if (stat(f, &st) != 0) { perror(f); return 2; }
        double bits = (double)st.st_size * 8;
        if (!strcmp(b, "rabbit")) bbattery_RabbitFile((char *)f, bits);
        else if (!strcmp(b, "alphabit")) bbattery_AlphabitFile((char *)f, bits);
        else bbattery_FIPS_140_2File((char *)f);
        return 0;
    }
    in = strcmp(f, "-") ? fopen(f, "rb") : stdin;
    if (!in) { perror(f); return 2; }
    unif01_Gen *g = unif01_CreateExternGenBits("tessa-harvest", next32);
    if (!strcmp(b, "small")) bbattery_SmallCrush(g);
    else if (!strcmp(b, "crush")) bbattery_Crush(g);
    else if (!strcmp(b, "big")) bbattery_BigCrush(g);
    else { fprintf(stderr, "tu01: unknown battery %s\n", b); return 2; }
    printf("TU01-USED %s words %llu bytes %llu\n", b, words, words * 4);
    return 0;
}
