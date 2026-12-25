#!/usr/bin/env bash
# Fetch the published test vectors the offline NIST suite (nist-offline/) checks against.
# The vectors are not kept in git: this script downloads them from their publishers, at pinned
# versions, and keeps them only if every file matches the SHA-256 sums that ARE in git.
#
#   tests/fetch-vectors.sh            (writes tests/vectors/; CQ_VECTORS=DIR to write elsewhere)
#
#   NIST ACVP-Server, commit 3adf0837 (gen-val/json-files/<set>/internalProjection.json)
#   NIST CAVP SP 800-90A DRBG vectors (drbgtestvectors.zip: CTR_DRBG.rsp, HMAC_DRBG.rsp)
#   RFC 7748 (X25519 test vectors)
#
# Nothing is kept if any sum differs. It runs once and does not retry.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
V=${CQ_VECTORS:-$here/vectors}
COMMIT=3adf0837732eab0f801b387692b2db2166687208
A=$here/vectors/acvp-$COMMIT          # the sums and SOURCE files tracked in git
C=$here/vectors/cavp-drbg
R=$here/vectors/rfc7748
RAW=https://raw.githubusercontent.com/usnistgov/ACVP-Server/$COMMIT
CAVP_ZIP=https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/drbg/drbgtestvectors.zip
RFC=https://www.rfc-editor.org/rfc/rfc7748.txt
for f in "$A/SHA256SUMS" "$A/SOURCE" "$C/SHA256SUMS" "$C/SOURCE-zips.sha256" "$R/SHA256SUMS"; do
  [[ -r $f ]] || { echo "missing $f (it is tracked in git)"; exit 1; }
done
for t in curl unzip sha256sum; do command -v "$t" >/dev/null || { echo "needs $t"; exit 1; }; done

T=$(mktemp -d)
trap 'rm -rf -- "${T:?}"' EXIT
get() { echo "  $1"; curl -fsSL --proto '=https' --max-time 300 -o "$2" "$1"; }

echo "NIST ACVP-Server at $COMMIT"
mkdir -p "$T/acvp"
while read -r _ p; do
  p=${p#./}
  case $p in
    SOURCE) cp "$A/SOURCE" "$T/acvp/SOURCE"; continue ;;
    README-ACVP-Server.md) src=README.md ;;
    *) src=gen-val/json-files/$p ;;
  esac
  mkdir -p "$T/acvp/$(dirname "$p")"
  get "$RAW/$src" "$T/acvp/$p"
done < "$A/SHA256SUMS"
(cd "$T/acvp" && sha256sum -c --quiet "$A/SHA256SUMS") || { echo "ACVP files do not match the pinned sums: nothing kept"; exit 1; }

echo "NIST CAVP DRBG vectors"
get "$CAVP_ZIP" "$T/drbgtestvectors.zip"
mkdir -p "$T/zips" "$T/cavp"
unzip -q "$T/drbgtestvectors.zip" -d "$T/zips"
cp "$T/drbgtestvectors.zip" "$T/zips/"
(cd "$T/zips" && sha256sum -c --quiet "$C/SOURCE-zips.sha256") || { echo "CAVP zips do not match the pinned sums: nothing kept"; exit 1; }
while read -r _ p; do
  d=$(dirname "$p")
  unzip -q -j "$T/zips/drbgvectors_$d.zip" "$(basename "$p")" -d "$T/cavp/$d"
done < "$C/SHA256SUMS"
(cd "$T/cavp" && sha256sum -c --quiet "$C/SHA256SUMS") || { echo "CAVP files do not match the pinned sums: nothing kept"; exit 1; }

echo "RFC 7748"
mkdir -p "$T/rfc"
get "$RFC" "$T/rfc/rfc7748.txt"
(cd "$T/rfc" && sha256sum -c --quiet "$R/SHA256SUMS") || { echo "RFC 7748 text does not match the pinned sum: nothing kept"; exit 1; }

# every file checked: copy them into place (the sums and SOURCE files there stay as they are)
mkdir -p "$V/acvp-$COMMIT" "$V/cavp-drbg" "$V/rfc7748"
cp -r "$T/acvp/." "$V/acvp-$COMMIT/"
cp -r "$T/cavp/." "$V/cavp-drbg/"
cp "$T/rfc/rfc7748.txt" "$V/rfc7748/"
for f in "$C/SHA256SUMS" "$C/SOURCE" "$C/SOURCE-zips.sha256"; do [[ -e $V/cavp-drbg/$(basename "$f") ]] || cp "$f" "$V/cavp-drbg/"; done
for f in "$A/SHA256SUMS"; do [[ -e $V/acvp-$COMMIT/$(basename "$f") ]] || cp "$f" "$V/acvp-$COMMIT/"; done
for f in "$R/SHA256SUMS" "$R/SOURCE"; do [[ -e $V/rfc7748/$(basename "$f") ]] || cp "$f" "$V/rfc7748/"; done
echo "all vectors match their pinned sums; written to $V"
