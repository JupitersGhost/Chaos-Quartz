#!/bin/sh
# Host interop test for the CWL1 link. Needs gcc and OpenSSL >= 3.5 dev headers.
set -e
H=$(cd "$(dirname "$0")" && pwd)
C=$H/../../components/cwlink
T=$H/../../../tessa-harvest
OUT=${1:-/tmp/cwlink_test}
gcc -O2 -Wall -Wextra -I$C/include -I$C/pq/mlkem -I$C/pq/mldsa \
    $H/test_cwlink.c $H/platform_openssl.c $C/cwlink_proto.c \
    $C/pq/cw_pq_mlkem.c $C/pq/cw_pq_mldsa.c $T/cwlink_tessa.c \
    -lcrypto -lpthread -o "$OUT"
echo "built $OUT"
