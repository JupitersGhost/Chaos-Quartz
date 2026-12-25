## ChaosWatcher USB serial records (see tessa-chaos-watcher/components/entropy/include/cw_serial.h).
##
##   SYNC A5 5A C3 3C | FRAME | CRC32 (big endian, IEEE/zlib) over FRAME
##     CHVS | u32 plen | u16 meta_len | meta JSON | conditioned bytes | u64 ns   (P4 output)
##     CHRW | u32 plen | u16 meta_len | meta JSON | raw sample bytes  | u64 ns   (lab dump)
##     CHLG | u16 len  | log text
##     CHMD | u32 req_id | u8 kind | u8 flags | u16 seq | u16 len | bytes   (media reply chunk)
##   and the one record Tessa sends: CHRQ | u32 req_id | u8 kind | u8 seconds | u16 0 (chrqRecord)
##
## Pure parser, no I/O: feed it bytes, get records back. Anything between records (ROM and
## bootloader text, a panic dump) is counted as text. A bad CRC or an impossible length skips one
## byte and resyncs on the next SYNC. Mirrors tools/cwserial/cwserial.py byte for byte.

import std/strutils

const
  Sync* = "\xA5\x5A\xC3\x3C"
  MaxPlen* = 65536

type
  RecKind* = enum rkChvs, rkRaw, rkLog, rkMedia
  Rec* = object
    kind*: RecKind
    meta*: string          # JSON text (CHVS / CHRW)
    data*: string          # payload bytes, or log text
    devNs*: uint64         # the P4's u64 trailer (CHVS / CHRW)
    reqId*: uint32         # CHMD: request this chunk answers
    mkind*, flags*, seq*: int  # CHMD: 1 photo / 2 audio, bit0 last / bit1 error, chunk number
  ChvsStats* = object
    chvs*, raw*, log*, crcBad*, resyncBytes*, textBytes*, rawSamples*, chvsPayload*: int
    media*, mediaBytes*: int
  ChvsParser* = object
    buf: string
    st*: ChvsStats

var crcTab: array[256, uint32]
for i in 0 .. 255:
  var c = uint32(i)
  for k in 0 .. 7:
    c = if (c and 1) != 0: 0xEDB88320'u32 xor (c shr 1) else: c shr 1
  crcTab[i] = c

proc crc32*(s: openArray[char]): uint32 =
  var c = 0xFFFFFFFF'u32
  for ch in s: c = crcTab[(c xor uint32(ord(ch))) and 0xff] xor (c shr 8)
  c xor 0xFFFFFFFF'u32

proc be16(s: string, i: int): int = (ord(s[i]) shl 8) or ord(s[i+1])
proc be32(s: string, i: int): int =
  (ord(s[i]) shl 24) or (ord(s[i+1]) shl 16) or (ord(s[i+2]) shl 8) or ord(s[i+3])
proc be64(s: string, i: int): uint64 =
  for k in 0 .. 7: result = (result shl 8) or uint64(ord(s[i+k]))

proc tryRecord(p: var ChvsParser, out1: var seq[Rec]): int =
  ## buf starts with SYNC. 1 = record taken, 0 = need more bytes, -1 = not a record (skip a byte)
  let b = p.buf
  if b.len < 8: return 0
  let magic = b[4 ..< 8]
  var flen: int
  if magic == "CHVS" or magic == "CHRW":
    if b.len < 12: return 0
    let plen = be32(b, 8)
    if plen < 2 or plen > MaxPlen: return -1
    flen = 8 + plen + 8
  elif magic == "CHLG":
    if b.len < 10: return 0
    flen = 6 + be16(b, 8)
  elif magic == "CHMD":
    if b.len < 18: return 0
    let n = be16(b, 16)
    if n > 4096: return -1
    flen = 14 + n
  else:
    return -1
  if b.len < 4 + flen + 4: return 0
  if crc32(b.toOpenArray(4, 4 + flen - 1)).int != be32(b, 4 + flen):
    inc p.st.crcBad
    return -1
  let f = b[4 ..< 4 + flen]
  p.buf = b[8 + flen .. ^1]
  if magic == "CHMD":
    inc p.st.media
    p.st.mediaBytes += flen - 14
    out1.add Rec(kind: rkMedia, data: f[14 .. ^1], reqId: uint32(be32(f, 4)),
                 mkind: ord(f[8]), flags: ord(f[9]), seq: be16(f, 10))
    return 1
  if magic == "CHLG":
    inc p.st.log
    out1.add Rec(kind: rkLog, data: f[6 .. ^1])
    return 1
  let plen = be32(f, 4)
  let ml = be16(f, 8)
  if ml > plen - 2:
    inc p.st.crcBad
    return 1
  var r = Rec(meta: f[10 ..< 10 + ml], data: f[10 + ml ..< 8 + plen], devNs: be64(f, 8 + plen))
  if magic == "CHVS":
    r.kind = rkChvs
    inc p.st.chvs
    p.st.chvsPayload += r.data.len
  else:
    r.kind = rkRaw
    inc p.st.raw
    p.st.rawSamples += r.data.len
  out1.add r
  1

proc chrqRecord*(id: uint32, kind, seconds: int): string =
  ## Tessa -> board media request, framed like every other record.
  var f = "CHRQ"
  for k in [24, 16, 8, 0]: f.add char((id shr k) and 0xff)
  f.add char(kind and 0xff)
  f.add char(seconds and 0xff)
  f.add "\0\0"
  let c = crc32(f)
  result = Sync & f
  for k in [24, 16, 8, 0]: result.add char((c shr k) and 0xff)

proc chapFrame*(id: uint32, post: bool, path, body: string): string =
  ## Tessa -> board dashboard API request, unframed (the CWL1 link seals it as is).
  ## CHAP | u32 req_id | u8 method (0 GET, 1 POST) | u8 0 | u16 path_len | u16 body_len | path | body
  result = "CHAP"
  for k in [24, 16, 8, 0]: result.add char((id shr k) and 0xff)
  result.add char(if post: 1 else: 0)
  result.add '\0'
  for v in [path.len, body.len]:
    result.add char((v shr 8) and 0xff)
    result.add char(v and 0xff)
  result.add path
  result.add body

proc hostRecord*(frame: string): string =
  ## SYNC | frame | CRC32, for any Tessa -> board frame on the USB cable.
  let c = crc32(frame)
  result = Sync & frame
  for k in [24, 16, 8, 0]: result.add char((c shr k) and 0xff)

proc feed*(p: var ChvsParser, data: string): seq[Rec] =
  p.buf.add data
  while true:
    let i = p.buf.find(Sync)
    if i < 0:
      let keep = min(3, p.buf.len)          # a SYNC may be split across reads
      p.st.textBytes += p.buf.len - keep
      p.buf = p.buf[p.buf.len - keep .. ^1]
      return
    if i > 0:
      p.st.textBytes += i
      p.buf = p.buf[i .. ^1]
    let r = p.tryRecord(result)
    if r == 0: return
    if r < 0:
      inc p.st.resyncBytes
      p.buf = p.buf[1 .. ^1]

# ── Wi-Fi sink (TCP) ─────────────────────────────────────────────────────────────────────────
# Over TCP the board sends bare CHVS frames back to back: no SYNC, no CRC (TCP already checks).
# A frame that does not start with "CHVS" or has an impossible length means the stream is
# desynchronised; we skip to the next "CHVS" and count the skipped bytes.

type
  TcpStats* = object
    frames*, payload*, badBytes*: int
  ChvsTcpParser* = object
    buf: string
    st*: TcpStats

proc feedTcp*(p: var ChvsTcpParser, data: string): seq[Rec] =
  p.buf.add data
  while p.buf.len >= 10:
    if not p.buf.startsWith("CHVS"):
      var i = p.buf.find("CHVS", 1)
      if i < 0: i = max(1, p.buf.len - 3)
      p.st.badBytes += i
      p.buf = p.buf[i .. ^1]
      continue
    let plen = be32(p.buf, 4)
    let ml = be16(p.buf, 8)
    if plen < 2 or plen > MaxPlen or ml > plen - 2:
      inc p.st.badBytes
      p.buf = p.buf[1 .. ^1]
      continue
    let flen = 8 + plen + 8
    if p.buf.len < flen: return
    let f = p.buf[0 ..< flen]
    p.buf = p.buf[flen .. ^1]
    let r = Rec(kind: rkChvs, meta: f[10 ..< 10 + ml], data: f[10 + ml ..< 8 + plen],
                devNs: be64(f, 8 + plen))
    inc p.st.frames
    p.st.payload += r.data.len
    result.add r

when isMainModule:
  # nim c -r chvs.nim FILE  -> parse a capture and print counts in cwserial.py's format
  import std/os
  let path = paramStr(1)
  var p: ChvsParser
  let all = readFile(path)
  var i = 0
  var chunk = 1
  while i < all.len:                      # odd, growing chunk sizes to exercise split records
    let n = min(chunk, all.len - i)
    discard p.feed(all[i ..< i + n])
    i += n
    chunk = (chunk * 7 + 13) mod 4093 + 1
  let s = p.st
  echo "chvs=", s.chvs, " raw=", s.raw, " log=", s.log, " crc_bad=", s.crcBad,
       " resync_bytes=", s.resyncBytes, " text_bytes=", s.textBytes,
       " raw_samples=", s.rawSamples, " chvs_payload=", s.chvsPayload
