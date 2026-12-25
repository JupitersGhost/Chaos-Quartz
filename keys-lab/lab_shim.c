/* Interop shim (lab only): test_cwlink.c is compiled with -Dcwlt_handshake2=cwlt_handshake2_lab,
 * so its Tessa side goes through cwlt_pool_mix first. LAB_SOCK names the pool socket (a fake one
 * in the sandbox); unset means "no pool" (the fallback path). The metadata goes to stderr. */
#include "cwlt_pool.h"
#include <stdio.h>
#include <stdlib.h>
int cwlt_handshake2_lab(int fd, const uint8_t board_pk[2592], uint8_t k_b2t[32], uint8_t *k_t2b_out,
                        double *ms_total, char *err, size_t errlen)
{
    cwlt_pool_meta m;
    const char *s = getenv("LAB_SOCK");
    int rc = cwlt_handshake2_pool(s ? s : "/nonexistent/harvest.sock", 1, &m, fd, board_pk, k_b2t, k_t2b_out, ms_total, err, errlen);
    fprintf(stderr, "lab: %s, %d bytes, mix %.2f ms, handshake rc %d\n", cwlt_pool_reason(m.result), m.bytes_used, m.ms, rc);
    return rc;
}
