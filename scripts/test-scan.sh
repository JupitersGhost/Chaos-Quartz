#!/usr/bin/env bash
# Plant test for scan-public.sh: plants one fake example of each excluded kind into a scratch
# tree and checks the scanner catches it (exit 1, the right rule), that a clean tree passes
# (exit 0), and that a broken run fails closed (exit 2). Every fake value here is made up and is
# assembled at run time, so this file itself scans clean.
#
#   scripts/test-scan.sh            (exit 0 = every case behaved)
set -uo pipefail
H=$(cd "$(dirname "$0")" && pwd)
SCAN="$H/scan-public.sh"
T=$(mktemp -d); trap 'rm -rf -- "${T:?}"' EXIT
pass=0; fail=0

base() { rm -rf -- "${T:?}/tree"; mkdir -p "$T/tree/src" "$T/tree/docs/images"
         printf 'fn main() { println!("hello"); }\n' > "$T/tree/src/main.rs"; }
expect() { # name, want-exit, want-rule-or-empty, extra args...
  local name=$1 want=$2 rule=$3; shift 3
  local out rc; out=$("$SCAN" "$@" "$T/tree" 2>&1); rc=$?
  if [ "$rc" -eq "$want" ] && { [ -z "$rule" ] || grep -q -- " $rule " <<< "$out"; }; then
    pass=$((pass + 1)); printf '  ok    %s\n' "$name"
  else
    fail=$((fail + 1)); printf '  FAIL  %s (exit %s, wanted %s %s)\n%s\n' "$name" "$rc" "$want" "$rule" "$out"
  fi
}
plant() { # name, rule, file, text
  base; mkdir -p "$(dirname "$T/tree/$3")"; printf '%s\n' "$4" > "$T/tree/$3"; expect "$1" 1 "$2"
}
plantfile() { # name, rule, path (content: harmless text)
  base; mkdir -p "$(dirname "$T/tree/$3")"; printf 'x\n' > "$T/tree/$3"; expect "$1" 1 "$2"
}

base; expect "clean tree passes" 0 ""

h=home; u=someone; d=media
plant "home path"           home-path    src/a.py  "p = \"/$h/$u/Documents/thing\""
plant "macOS home path"     home-path    src/a.sh  "cd /Users/$u/src"
plant "drive mount path"    drive-path   src/a.sh  "rsync x /run/$d/$u/MyDisk/"
plant "drive label"         drive-label  src/fstab "LABEL""=Backup1 /mnt ext4"
plant "LAN IPv4"            private-ip   src/a.go  "addr := \"192.""168.7.33:80\""
plant "10/8 IPv4"           private-ip   src/a.go  "addr := \"10.""20.30.40\""
plant "tailnet IPv4"        private-ip   src/a.go  "listen 100.""101.5.6"
plant "MAC address"         mac          src/a.rs  "const P4: &str = \"3c:""84:27:aa:10:fe\";"
plant "MAC with dashes"     mac          src/a.md  "board 3C-""84-27-AA-10-FE"
plant "chip id"             chip-id      src/a.txt "Chip ""ID: 0x3c8427aa10fe"
plant "USB serial path"     usb-serial   src/a.sh  "PORT=/dev/serial/by-""id/usb-Espressif_ABC123-if00"
plant "Wi-Fi SSID"          wifi-cred    src/a.h   "#define X 1 // ssid""=\"CoffeeShop5G\""
plant "Wi-Fi password"      wifi-cred    src/a.c   "wifi_pass""word: \"hunter22hunter\""
plant "Kconfig SSID"        wifi-kconfig src/sdk.defaults "CONFIG_EXAMPLE_WIFI_SS""ID=\"CoffeeShop5G\""
plant "tailnet host name"   hostname     src/a.md  "open http://myhost.tail1234.ts"".net/"
plant "LAN host name"       hostname     src/a.md  "ssh nas.l""an"
plant "e-mail"              email        src/a.md  "mail me: someone.fake""@mailhost.test"
plant "Discord ID"          discord-id   src/a.go  "const ch = 11223344""5566778899"
plant "Discord token"       discord-tok  src/a.env.txt "token MTAxMjM0NTY3ODkwMTIzNDU2Nzg5.GAb""cde.abcdefghijklmnopqrstuvwxyz012345"
plant "Discord webhook"     webhook      src/a.py  "url = 'https://discord.com/api/web""hooks/1/abc'"
plant "PEM private key"     private-key  src/k.txt "-----BEGIN ""PRIVATE KEY-----"
plant "OpenSSH key"         private-key  src/k.txt "-----BEGIN ""OPENSSH PRIVATE KEY-----"
plant "ssh public key"      ssh-key      src/k.txt "ssh-ed25519 AAAA""C3NzaC1lZDI1NTE5AAAAIFakeFakeFakeFakeFake"
plant "GitHub token"        api-token    src/a.sh  "GH=gh""p_0123456789abcdefghijABCDEFGHIJ"
plant "AWS key id"          api-token    src/a.sh  "id AK""IAABCDEFGHIJKLMNOP"
plant "env secret"          env-secret   src/run.sh "DISCORD_TO""KEN=abcdef123456"
plant "shell prompt"        prompt       src/a.md  "someone@my""box:~$ ls"
base; printf 'image: registry.example/fedora@sha256:%s\n' "$(printf 'ab%.0s' $(seq 32))" > "$T/tree/src/ci.yml"; expect "image digest is not a prompt" 0 ""
plantfile ".env file"       file-kind    .env
plantfile "secrets.h"       file-kind    main/secrets.h
plantfile "firmware image"  file-kind    build/app.bin
plantfile "ELF"             file-kind    out/fw.elf
plantfile "key file"        file-kind    keys/link.key
plantfile "raw dump"        file-kind    dumps/cam.raw
plantfile "movement log"    file-kind    log/motion-20260101.jsonl
plantfile "calibration"     file-kind    state/spots.json
plantfile "room layout"     file-kind    state/room-layout.json
plantfile "flash backup"    file-kind    backup/flash-full-2026.img
plantfile "backup file"     file-kind    src/main.rs.bak5
plantfile "audio"           file-kind    media/clip.wav

base; printf '\x7fELF\x00\x01\x02\x00\x00' > "$T/tree/src/blob"; expect "unnamed binary" 1 binary
base; printf 'x' > "$T/tree/src/photo.jpg"; expect "image outside docs" 1 image-place
base; printf '\xff\xd8\xff\xe1\x00\x10Exif\x00\x00MM\x00*' > "$T/tree/docs/images/p.jpg"; expect "image with EXIF" 1 image-meta
base; printf '\x89PNG\r\n\x1a\n\x00\x00\x00\x05tEXtGPS\x00' > "$T/tree/docs/images/p.png"; expect "PNG with text chunk" 1 image-meta
base; ln -s /etc/hostname "$T/tree/src/link"; expect "symlink" 1 symlink

# commit metadata (the pre-push hook passes messages and author lines with --msg)
base; printf 'Fix it\n\nAuthor: someone <me''@mailhost.test>\n' > "$T/msg"; expect "commit message e-mail" 1 email --msg "$T/msg"
base; printf 'Snapshot\n\nAuthor: x <1+x''@users.noreply.github.com>\n' > "$T/msg"; expect "noreply author passes" 0 "" --msg "$T/msg"

# deny list (private values live only in the private workspace; here a made-up one)
base; printf 'see the zebra-lamp corner\n' > "$T/tree/src/a.md"; printf '# test\nzebra-lamp\n' > "$T/deny"
expect "deny-list value" 1 private --deny "$T/deny"
base; printf 'ZEBRA-LAMP\n' > "$T/tree/src/a.md"; expect "deny-list ignores case" 1 private --deny "$T/deny"

# waivers: narrow, and never for keys
base; mkdir -p "$T/tree/scripts"; printf '/* 10.''1.2.2 update */\n' > "$T/tree/src/d.c"
printf 'private-ip\tsrc/d.c\t10.''1.2.2\n' > "$T/tree/scripts/scan-waivers.txt"; expect "waiver allows exact match" 0 ""
printf '/* 10.''1.2.9 */\n' >> "$T/tree/src/d.c"; expect "waiver is exact" 1 private-ip
base; mkdir -p "$T/tree/scripts"; printf -- '-----BEGIN ''PRIVATE KEY-----\n' > "$T/tree/src/k.txt"
printf 'private-key\tsrc/**\t*\n' > "$T/tree/scripts/scan-waivers.txt"; expect "keys can't be waived" 1 private-key

# fails closed
out=$("$SCAN" "$T/nonexistent" 2>&1); rc=$?
if [ "$rc" -eq 2 ]; then pass=$((pass + 1)); echo "  ok    missing folder fails closed (exit 2)"; else fail=$((fail + 1)); echo "  FAIL  missing folder: exit $rc"; fi
base; out=$("$SCAN" --deny "$T/no-such-deny" "$T/tree" 2>&1); rc=$?
if [ "$rc" -eq 2 ]; then pass=$((pass + 1)); echo "  ok    unreadable deny list fails closed (exit 2)"; else fail=$((fail + 1)); echo "  FAIL  unreadable deny list: exit $rc"; fi
mkdir -p "$T/empty"; out=$("$SCAN" "$T/empty" 2>&1); rc=$?
if [ "$rc" -eq 2 ]; then pass=$((pass + 1)); echo "  ok    empty tree fails closed (exit 2)"; else fail=$((fail + 1)); echo "  FAIL  empty tree: exit $rc"; fi

echo "test-scan: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
