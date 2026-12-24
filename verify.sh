#!/usr/bin/env bash
# Chaos Quartz: check a fresh clone on an ordinary Linux machine, no special hardware.
#
#   ./verify.sh              everything a stranger can build and run
#   ./verify.sh --offline    the same, but don't download NIST's DRBG test vectors
#
# What it does, each step printing PASS, SKIP (a tool is missing) or FAIL:
#   tools      the versions of the tools it finds
#   scanner    the public-copy scanner's own tests (55 planted fakes)
#   harvester  builds the Nim harvester and lists its sources
#   cwlink     builds and runs the CWL1 post-quantum link interop test (board C vs Tessa C)
#   cq-ent     the ESP32 firmware's shared crate: host tests (cargo)
#   gpu        builds the GPU race prototype (needs Vulkan headers and glslc)
#   drbg       builds the HMAC_DRBG and checks it against NIST CAVP vectors (downloaded,
#              SHA-256 pinned; or point CAVP_ZIP at a copy of drbgtestvectors.zip)
#   synthetic  fixed-seed healthy, stuck, biased, repeating and run samples through the health
#              tests: Python, the harvester's own Nim code, and the proved Rattle binary when one
#              is present (QUARTZ_HEALTH=path, or rattle/validator/build/quartz-health-proved)
#   tree       the checkout is unchanged afterwards (everything builds in a temp folder)
#
# Exit status: 0 if nothing failed (skips are fine), 1 if anything failed.
set -uo pipefail
cd "$(dirname "$0")"
ROOT=$(pwd)
OFFLINE=0
for a in "$@"; do
  case $a in
    --offline) OFFLINE=1 ;;
    -h|--help) sed -n '2,24p' "$0"; exit 0 ;;
    *) echo "unknown option: $a"; exit 2 ;;
  esac
done

T=$(mktemp -d "${TMPDIR:-/tmp}/cq-verify.XXXXXX")
trap 'rm -rf "${T:?}"' EXIT
NPASS=0 NSKIP=0 NFAIL=0
pass() { printf 'PASS  %-10s %s\n' "$1" "$2"; NPASS=$((NPASS + 1)); }
skip() { printf 'SKIP  %-10s %s\n' "$1" "$2"; NSKIP=$((NSKIP + 1)); }
fail() { printf 'FAIL  %-10s %s\n' "$1" "$2"; NFAIL=$((NFAIL + 1)); }
have() { command -v "$1" >/dev/null 2>&1; }
log() { sed 's/^/      | /' "$1" | tail -n "${2:-15}"; }
STATUS0=""
if have git && git rev-parse --is-inside-work-tree >/dev/null 2>&1; then STATUS0=$(git status --porcelain); fi

# ── tools ──
echo "== tools"
ver() {  # name, command...
  local n=$1; shift
  if have "$n"; then printf '      %-8s %s\n' "$n" "$("$@" 2>&1 | head -n1)"; else printf '      %-8s (not found)\n' "$n"; fi
}
ver python3 python3 --version
ver cc cc --version
ver nim nim --version
ver openssl openssl version
ver cargo cargo --version
ver perl perl -e 'print "perl $^V\n"'
ver glslc glslc --version
ver curl curl --version
ver julia julia --version
if have python3; then pass tools "python3 found (the one hard requirement)"; else fail tools "python3 is required"; fi

# OpenSSL >= 3.5 dev headers (ML-KEM and ML-DSA live there)
OSSL_OK=0
if have cc; then
  printf '#include <openssl/opensslv.h>\n#if OPENSSL_VERSION_NUMBER < 0x30500000L\n#error old\n#endif\nint main(void){return 0;}\n' > "$T/ossl.c"
  cc "$T/ossl.c" -o "$T/ossl" 2>/dev/null && OSSL_OK=1
fi

# ── scanner ──
echo "== scanner"
if have perl; then
  if bash scripts/test-scan.sh > "$T/scan.log" 2>&1; then pass scanner "$(tail -n1 "$T/scan.log")"
  else fail scanner "test-scan.sh failed"; log "$T/scan.log"; fi
else skip scanner "perl not found"; fi

# ── harvester ──
echo "== harvester"
if ! have nim; then skip harvester "nim not found"
elif [ $OSSL_OK = 0 ]; then skip harvester "needs OpenSSL >= 3.5 dev headers (cwlink_tessa.c)"
else
  mkdir -p "$T/h" && cp nim/* "$T/h/"
  if (cd "$T/h" && nim c -d:release --threads:on --hints:off --nimcache:"$T/h/nc" -o:"$T/h/harvest" harvest.nim) > "$T/h.log" 2>&1; then
    n=$("$T/h/harvest" list 2>/dev/null | grep -cE '^ *[a-z0-9-]+ ' || true)
    if [ "$n" -gt 0 ]; then pass harvester "builds; harvest list shows $n sources"
    else fail harvester "built, but harvest list printed no sources"; fi
  else fail harvester "build failed"; log "$T/h.log"; fi
fi

# ── cwlink ──
echo "== cwlink"
if ! have gcc; then skip cwlink "gcc not found"
elif [ $OSSL_OK = 0 ]; then skip cwlink "needs OpenSSL >= 3.5 dev headers"
elif sh firmware/chaoswatcher-p4/tools/cwlink_test/build.sh "$T/cwlink_test" > "$T/cw.log" 2>&1; then
  # run it in the temp folder: the test makes a throwaway Tessa identity key in the current folder
  if (cd "$T" && ./cwlink_test) > "$T/cwr.log" 2>&1 && grep -q "ALL PASSED" "$T/cwr.log"; then pass cwlink "interop test: ALL PASSED"
  else fail cwlink "interop test did not pass"; log "$T/cwr.log"; fi
else fail cwlink "build failed"; log "$T/cw.log"; fi

# ── cq-ent ──
echo "== cq-ent"
if ! have cargo; then skip cq-ent "cargo not found"
elif CARGO_TARGET_DIR="$T/cargo" cargo test --quiet --manifest-path embassy/cq-ent/Cargo.toml > "$T/ce.log" 2>&1; then
  pass cq-ent "$(grep -h 'test result' "$T/ce.log" | awk '{p+=$4; f+=$6} END {print p " passed, " f " failed"}')"
else fail cq-ent "cargo test failed"; log "$T/ce.log" 25; fi

# ── gpu ──
echo "== gpu"
if ! have glslc || ! have cc; then skip gpu "glslc or cc not found (Vulkan SDK)"
elif ! printf '#include <vulkan/vulkan.h>\nint main(void){return 0;}\n' | cc -x c - -o "$T/vk" 2>/dev/null; then skip gpu "Vulkan headers not found"
else
  mkdir -p "$T/g" && cp gpu/* "$T/g/"
  if have spirv-val; then mk="make -C $T/g"; else mk="make -C $T/g gpurace"; fi
  if $mk > "$T/g.log" 2>&1; then pass gpu "gpurace builds (running it needs a GPU)"
  else fail gpu "build failed"; log "$T/g.log"; fi
fi

# ── drbg ──
echo "== drbg"
CAVP_SHA=5f7e5658ebd5b4e6785a7b12fa32333511d2acc2f2d9c5ae1ffa16b699377769
CAVP_URL=https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/drbg/drbgtestvectors.zip
if ! have cc; then skip drbg "cc not found"
elif ! cc -O2 -o "$T/drbg" tests/drbg.c -lcrypto > "$T/d.log" 2>&1; then fail drbg "build failed"; log "$T/d.log"
else
  Z=${CAVP_ZIP:-}
  if [ -z "$Z" ] && [ $OFFLINE = 0 ] && have curl; then
    curl -fsSL --max-time 120 -o "$T/cavp.zip" "$CAVP_URL" 2>"$T/curl.log" && Z=$T/cavp.zip
  fi
  if [ -z "$Z" ]; then skip drbg "builds; no vectors (offline, no curl, or the download failed; set CAVP_ZIP)"
  elif [ "$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$Z")" != "$CAVP_SHA" ]; then
    fail drbg "drbgtestvectors.zip SHA-256 is not the pinned one: refusing to use it"
  else
    python3 - "$Z" "$T" <<'EOF'
import io, sys, zipfile
outer = zipfile.ZipFile(sys.argv[1])
for kind in ("no_reseed", "pr_false"):
    inner = zipfile.ZipFile(io.BytesIO(outer.read(f"drbgvectors_{kind}.zip")))
    name = next(n for n in inner.namelist() if n.endswith("HMAC_DRBG.rsp"))
    open(f"{sys.argv[2]}/{kind}.rsp", "wb").write(inner.read(name))
EOF
    ok=1 msg=""
    for kind in no_reseed pr_false; do
      r=$("$T/drbg" --kat "$T/$kind.rsp" 2>&1 | tail -n1)
      msg="$msg $kind: $r;"
      echo "$r" | grep -qE '[1-9][0-9]* vectors, 0 failed' || ok=0
    done
    if [ $ok = 1 ]; then pass drbg "CAVP HMAC_DRBG SHA-512:$msg"; else fail drbg "CAVP vectors:$msg"; fi
  fi
fi

# ── synthetic ──
echo "== synthetic"
SYN=tests/synthetic
python3 -I $SYN/gen.py "$T/syn"
if python3 -I $SYN/check.py "$T/syn" $SYN/expected.json python > "$T/sp.log" 2>&1; then pass synthetic "python: all 5 cases match expected.json"
else fail synthetic "python differs from expected.json"; fi
log "$T/sp.log" 5
if ! have nim; then skip synthetic "nim not found: harvester Nim code not replayed"
elif (cd rattle/nimreplay && nim c -d:release --hints:off --nimcache:"$T/nnc" -o:"$T/nim_health" nim_health.nim) > "$T/nb.log" 2>&1; then
  if python3 -I $SYN/check.py "$T/syn" $SYN/expected.json cmd "$T/nim_health" > "$T/sn.log" 2>&1; then pass synthetic "harvester Nim code (daemon.nim compiled verbatim): all 5 match"
  else fail synthetic "harvester Nim code differs from expected.json"; fi
  log "$T/sn.log" 5
else fail synthetic "nim_health build failed"; log "$T/nb.log"; fi
RB=${QUARTZ_HEALTH:-rattle/validator/build/quartz-health-proved}
if [ -x "$RB" ]; then
  if python3 -I $SYN/check.py "$T/syn" $SYN/expected.json cmd "$RB" > "$T/sr.log" 2>&1; then pass synthetic "Rattle binary $(basename "$RB"): all 5 match"
  else fail synthetic "Rattle binary differs from expected.json"; fi
  log "$T/sr.log" 5
else skip synthetic "no Rattle binary (building it needs the Rattle toolchain: see rattle/validator/README.md)"; fi

# ── tree ──
echo "== tree"
if [ -n "${STATUS0+x}" ] && have git && git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  if [ "$(git status --porcelain)" = "$STATUS0" ]; then pass tree "checkout unchanged"; else fail tree "the run changed files in the checkout"; git status --short | head; fi
else skip tree "not a git checkout"; fi

echo
echo "verify: $NPASS passed, $NSKIP skipped, $NFAIL failed"
[ $NFAIL = 0 ]
