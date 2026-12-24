#!/usr/bin/env bash
# Chaos Quartz public-copy scanner. Fails closed.
#
#   scripts/scan-public.sh [--deny FILE] [--msg FILE]... DIR
#
# Scans every file under DIR (except .git) for things that must never be published:
# home paths and usernames in paths, removable-drive mount paths, private and tailnet IPv4
# addresses, MAC addresses, chip IDs and USB serials, Wi-Fi SSIDs and passwords, private host
# names, e-mail addresses, Discord IDs, tokens and webhooks, private keys and API tokens,
# binaries and firmware images, raw dumps, logs, calibration and layout files, and images with
# metadata. --msg FILE scans a text file too (commit messages, author lines).
#
# --deny FILE adds fixed strings (one per line, # comments) that must not appear, case
# insensitive. The real private values live only in the private workspace; this public script
# holds none of them, only generic patterns.
#
# Exit 0 = clean. Exit 1 = findings (printed with the value masked). Exit 2 = the scan itself
# could not run properly; treat that as a failure too.
set -euo pipefail
export LC_ALL=C

die() { echo "scan-public: $*" >&2; exit 2; }
DENY=""; MSGS=()
while [ $# -gt 1 ]; do
  case "$1" in
    --deny) DENY=$2; shift 2 ;;
    --msg) MSGS+=("$2"); shift 2 ;;
    *) break ;;
  esac
done
[ $# -eq 1 ] || die "usage: scan-public.sh [--deny FILE] [--msg FILE]... DIR"
DIR=$1
[ -d "$DIR" ] || die "no such folder: $DIR"
[ -z "$DENY" ] || [ -r "$DENY" ] || die "deny list not readable"
command -v perl >/dev/null || die "perl is needed"
for f in "${MSGS[@]+"${MSGS[@]}"}"; do [ -r "$f" ] || die "message file not readable: $f"; done

# ---- 1. file names and kinds --------------------------------------------------------------
# Never publish these, whatever they contain.
BADNAME='(^|/)(\.env(\..*)?|secrets\.h|nvs(\.bin|\.csv)?|sdkconfig(\.old)?|spots\.json|movement\.json|status\.json|[^/]*\.(bin|elf|uf2|img|key|pem|p12|pfx|der|keystore|jsonl|wav|mp3|flac|raw|pcap|pcapng|h264|mjpeg|sqlite|db)|[^/]*(calib|layout|room)[^/]*\.(json|toml|ya?ml|csv)|motion-[0-9]{8}[^/]*|flash[-_](full|backup)[^/]*|[^/]*\.bak[^/]*|[^/]*~)$'
# Images are allowed only under docs/images/ and julia/results/plots/, and only without metadata.
IMG='\.(png|jpe?g|gif|webp)$'

findings=0
report() { # rule, file, line, value
  local v=$4
  if [ ${#v} -gt 6 ]; then v="${v:0:3}…${v: -2}"; fi
  printf '  %-14s %s:%s  [%s]\n' "$1" "$2" "$3" "$v"
  findings=$((findings + 1))
}

files=()
while IFS= read -r -d '' f; do files+=("${f#"$DIR"/}"); done \
  < <(find "$DIR" -path "$DIR/.git" -prune -o \( -type f -o -type l \) -print0)
[ ${#files[@]} -gt 0 ] || die "no files found in $DIR"

text=()
for f in "${files[@]}"; do
  p="$DIR/$f"
  if [ -L "$p" ]; then report symlink "$f" 0 "link"; continue; fi
  if [[ "$f" =~ $BADNAME ]]; then report file-kind "$f" 0 "${f##*/}"; continue; fi
  if [[ "$f" =~ $IMG ]]; then
    [[ "$f" == docs/images/* || "$f" == julia/results/plots/* ]] || { report image-place "$f" 0 "${f##*/}"; continue; }
    # JPEG APP1 Exif/XMP, PNG eXIf/tEXt/iTXt/zTXt chunks, GPS tags anywhere.
    if perl -0777 -ne 'exit((/Exif\0\0|http:\/\/ns\.adobe\.com\/xap|eXIf|tEXt|iTXt|zTXt|GPSLatitude/) ? 0 : 1)' "$p"; then
      report image-meta "$f" 0 "${f##*/}"
    fi
    continue
  fi
  if [ -s "$p" ] && ! grep -qI . "$p"; then report binary "$f" 0 "${f##*/}"; continue; fi
  text+=("$f")
done

# ---- 2. content patterns ------------------------------------------------------------------
# One perl pass over every text file. Each rule: name, pattern, allowed matches.
# Placeholders that are meant to be public (aa:bb:cc:dd:ee:ff, 192.168.X.X, ~/, $HOME,
# noreply addresses, example.com) are allowed.
scan_text() { # files...
  perl -e '
    use strict; use warnings;
    my @rules = (
      ["home-path",   qr{(?<![\w.-])(?:/home|/Users)/[A-Za-z0-9._-]+},                    qr{^/(?:home|Users)/(?:USER|user|you|runner|builder)$}],
      ["drive-path",  qr{(?<![\w.-])/(?:run/)?media/[A-Za-z0-9._-]+(?:/[A-Za-z0-9._ -]+)?}, qr{^/(?:run/)?media/(?:USER|user)(?:/(?:BACKUP-DISK|DISK))?$}],
      ["drive-label", qr{\b(?:LABEL|PARTLABEL)=[^\s"]+},                         qr{^$}],
      ["private-ip",  qr{(?<![\d.])(?:10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])|192\.168|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])|169\.254)\.\d{1,3}\.\d{1,3}(?![\d.])}, qr{^$}],
      ["mac",         qr{(?<![0-9A-Fa-f:-])(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f:-])}, qr{^(?i:aa:bb:cc:dd:ee:ff|xx:xx:xx:xx:xx:xx|00:00:00:00:00:00|ff:ff:ff:ff:ff:ff|01:23:45:67:89:ab)$}],
      ["chip-id",     qr{(?i)\b(?:chip[ _-]?id|efuse[ _-]?mac|base[ _-]?mac|serial[ _-]?(?:no|num(?:ber)?)|unique[ _-]?id)\b["\x27]?\s*[:=]\s*["\x27]?(?:0x)?[0-9A-Fa-f:]{8,}}, qr{^$}],
      ["usb-serial",  qr{/dev/serial/by[-]id/[^\s"\x27]+},                         qr{^$}],
      ["wifi-cred",   qr{(?i)\b(?:wifi_?)?(?:ssid|psk|passphrase|password|passwd|pass)\b["\x27]?\s*[:=]\s*["\x27][^"\x27\s]+["\x27]}, qr{^$}],
      ["wifi-kconfig",qr{CONFIG_\w*(?:SSID|PASSWORD|PSK)="[^"]+"},                qr{^$}],
      ["hostname",    qr{(?i)\b[a-z0-9][a-z0-9-]*\.(?:ts\.net|local|lan|home\.arpa|internal|localdomain)\b}, qr{(?i)^(?:localhost\.localdomain|[a-z0-9-]*\.local)$}],
      ["email",       qr{[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}}, qr{(?i)(?:\@users\.noreply\.github\.com|\@example\.(?:com|org|net))$}],
      ["discord-id",  qr{(?<![0-9A-Za-z._+-])[1-9]\d{16,18}(?![0-9A-Za-z._])},    qr{^(?:9223372036854775807|9223372036854775808)$}],
      ["discord-tok", qr{\b[MNO][A-Za-z0-9_-]{23,28}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,}}, qr{^$}],
      ["webhook",     qr{(?i)discord(?:app)?\.com/api/webhooks/\S+},              qr{^$}],
      ["private-key", qr{-----BEGIN[ ](?:[A-Z]+[ ])*PRIVATE[ ]KEY-----|-----BEGIN[ ]OPENSSH|-----BEGIN[ ]PGP[ ]PRIVATE}, qr{^$}],
      ["ssh-key",     qr{\bssh-(?:rsa|ed25519|dss) AAAA[0-9A-Za-z+/]{20,}},       qr{^$}],
      ["api-token",   qr{\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|xox[abpr]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{30,})\b}, qr{^$}],
      ["env-secret",  qr{(?m)^\s*(?:export\s+)?[A-Z0-9_]*(?:TOKEN|SECRET|API_?KEY|PASSWORD|PASSWD)\s*=\s*["\x27]?[^\s"\x27\$]{6,}}, qr{^$}],
      ["prompt",      qr{\b[a-z_][a-z0-9_-]*@[a-z0-9][a-z0-9-]+(?=:|\s+[~/])}, qr{^(?:user\@host|you\@host|tessa\@localhost|[a-z0-9_-]+\@sha(?:256|512))$}],   # name@sha256: is an image digest, not a prompt
    );
    my @deny;
    if (my $d = $ENV{CQ_DENY}) {
      open(my $fh, "<", $d) or exit 2;
      while (<$fh>) { chomp; s/\r$//; next if /^\s*(#|$)/; push @deny, $_; }
      close $fh;
    }
    # Reviewed waivers (scripts/scan-waivers.txt in the scanned tree): rule, path glob, exact
    # match or *. Only these rules can be waived; keys, tokens and the private list never.
    my %waivable = map { $_ => 1 } qw(email private-ip discord-id mac hostname drive-path home-path);
    my @waive;
    if (my $w = $ENV{CQ_WAIVE}) {
      if (open(my $fh, "<", $w)) {
        while (<$fh>) {
          chomp; s/\r$//; next if /^\s*(#|$)/;
          my ($r, $g, $m) = split /\t+/;
          next unless defined $m && $waivable{$r};
          my $gre = quotemeta($g); $gre =~ s/\\\*\\\*/.*/g; $gre =~ s/\\\*/[^\/]*/g;
          push @waive, [$r, qr{^$gre$}, $m];
        }
        close $fh;
      } else { exit 2; }
    }
    my $denyre = @deny ? join("|", map { quotemeta } @deny) : undef;
    $denyre = qr{(?i)(?:$denyre)} if defined $denyre;
    my $n = 0;
    for my $f (@ARGV) {
      open(my $fh, "<", $f) or do { print "ERR\t$f\n"; next; };
      my $ln = 0;
      while (my $l = <$fh>) {
        $ln++;
        for my $r (@rules) {
          my ($name, $re, $ok) = @$r;
          while ($l =~ /($re)/g) {
            my $m = $1;
            next if $m =~ $ok;
            next if grep { $_->[0] eq $name && $f =~ $_->[1] && ($_->[2] eq "*" || $_->[2] eq $m) } @waive;
            next if $f eq "scripts/scan-waivers.txt" && grep { $_->[0] eq $name && $_->[2] eq $m } @waive;
            print "$name\t$f\t$ln\t$m\n"; $n++;
          }
        }
        if (defined $denyre) {
          while ($l =~ /($denyre)/g) { print "private\t$f\t$ln\t$1\n"; $n++; }
        }
      }
      close $fh;
    }
    exit 0;
  ' -- "$@"
}

if [ ${#text[@]} -gt 0 ] || [ ${#MSGS[@]} -gt 0 ]; then
  WAIVE=""; [ -f "$DIR/scripts/scan-waivers.txt" ] && WAIVE=$(realpath "$DIR/scripts/scan-waivers.txt")
  out=$( cd "$DIR" && CQ_WAIVE="$WAIVE" CQ_DENY="${DENY:+$(cd "$OLDPWD" && realpath "$DENY")}" scan_text "${text[@]+"${text[@]}"}" ) || die "content scan failed"
  if [ ${#MSGS[@]} -gt 0 ]; then
    for m in "${MSGS[@]}"; do
      mo=$( CQ_DENY="${DENY:+$(realpath "$DENY")}" scan_text "$m" ) || die "message scan failed"
      out+=$'\n'"$mo"
    done
  fi
  while IFS=$'\t' read -r rule file line val; do
    [ -n "$rule" ] || continue
    [ "$rule" = ERR ] && die "could not read $file"
    report "$rule" "$file" "$line" "$val"
  done <<< "$out"
fi

if [ "$findings" -gt 0 ]; then
  echo "scan-public: FAILED, $findings finding(s) above (values masked)"
  exit 1
fi
echo "scan-public: clean (${#files[@]} files, ${#text[@]} text${MSGS[0]+, ${#MSGS[@]} message file(s)})"
