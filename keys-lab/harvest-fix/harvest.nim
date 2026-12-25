## tessa-harvest, phase 1: raw sample dumper.
## Writes one byte per sample (8-bit symbols) plus a .json sidecar,
## ready for `ea_non_iid -a -v <file> 8`.

import std/[os, osproc, streams, strutils, times, json, nativesockets, locks]
from std/posix import fcntl, F_SETFD, FD_CLOEXEC, posix_memalign, pread, Timespec, clock_gettime, ClockId, O_RDONLY, O_RDWR
import score, sha3, chvs
import std/[termios, httpclient]

{.passC: "-mrdrnd -mrdseed".}
proc rdrand64(v: ptr culonglong): cint {.importc: "_rdrand64_step", header: "<immintrin.h>".}
proc rdseed64(v: ptr culonglong): cint {.importc: "_rdseed64_step", header: "<immintrin.h>".}
proc rdtsc(): uint64 {.importc: "__rdtsc", header: "x86intrin.h".}

const
  DropMs = 250          # throw away the open/plug pop at the start of audio
  Chunk = 4096          # frames read from arecord at a time
  DefaultN = 1_000_000  # SP 800-90B asks for at least 1M samples

type
  Kind = enum kAudio, kFile, kRdrand, kRdseed, kVideo, kJitter, kSys, kDisk, kChvs, kChvsTime, kChvsWifi, kGpu
  Source = object
    name, device, note: string
    kind: Kind
    rate, channels: int
    bits: int             # keep only the low `bits` bits of each audio sample (0 = 8)
    mmap: bool            # read via mmap (the H4 webcam returns I/O errors on plain reads)

const RealSources = [
  Source(name: "mic-usb", kind: kAudio, device: "micusb_share", rate: 48000, channels: 1,
         note: "USB mic (PCM2902), low byte of each sample"),
  # H4 is stereo-only and applies a fixed digital gain (low bytes step by 9).
  # plughw mono averages L+R, which scores higher (3.55 vs 2.73), and reads via mmap.
  Source(name: "mic-cam", kind: kAudio, device: "plughw:CARD=H4,DEV=0", rate: 48000, channels: 1, mmap: true,
         note: "webcam mic, plughw L+R average, low byte"),
  Source(name: "alc892", kind: kAudio, device: "hw:CARD=PCH,DEV=0", rate: 48000, channels: 2, bits: 4,
         note: "onboard input, nothing plugged in, left channel low 4 bits"),
  Source(name: "rear", kind: kAudio, device: "hw:CARD=PCH,DEV=2", rate: 48000, channels: 2, bits: 4,
         note: "onboard rear line-in (own ADC, Capture,1 at 46), nothing plugged in, left channel low 4 bits"),
  # Privacy rule: only the lowest bit of sampled pixels is kept, in memory. Frames are never written.
  Source(name: "cam", kind: kVideo, device: "/dev/video0",
         note: "webcam YUYV 640x480, low 4 bits of frame-to-frame luma change, rotating every-97th pixel; dark frames measured not used"),
  Source(name: "tpm", kind: kFile, device: "/dev/hwrng", note: "TPM RNG via kernel hwrng"),
  Source(name: "jitter", kind: kJitter,
         note: "CPU timing jitter: bits 1-8 of the TSC delta around a 64-step data-dependent walk of a 16 MiB buffer"),
  # The old "hdd" source (kDisk: random O_DIRECT seeks on BACKUP-DISK every 12 s) is retired, the maintainer's
  # call 2026-12-23: it kept the drive's heads busy all day for very little credit. In its place,
  # a passive reader that never touches the drive: tessa-diskwatch times activity something else
  # causes, from /sys/block/<dev>/stat. Experimental lane: stir only, zero credit, until assessed.
  Source(name: "hdd-idle", kind: kFile, device: "~/Documents/tessa-bot/tessa-diskwatch/disk.fifo",
         note: "experimental: passive backup-disk activity timing (tessa-diskwatch, /sys/block stat only, never reads or wakes the drive); stir only"),
  Source(name: "sys", kind: kSys,
         note: "stir only: per-line /proc/interrupts deltas, hwmon temperature and Wi-Fi level changes, every 100 ms"),
  Source(name: "rdrand", kind: kRdrand, note: "RDRAND 64-bit outputs, conditioned by the CPU"),
  # ChaosWatcher (ESP32-P4) over USB serial. Its blocks are already SHA3-512 conditioned on the
  # board (the first conditioning); Tessa health-tests them and stirs them into her own pool (the
  # second). Raw P4 samples only ever arrive as lab dumps (CHRW), which go to disk, never a pool.
  Source(name: "p4", kind: kChvs, device: "/dev/ttyACM0",
         note: "ChaosWatcher ESP32-P4 via USB serial: SHA3-512-conditioned CHVS blocks"),
  # The Wi-Fi route is plaintext TCP: anyone on the LAN can read those blocks, and bytes an
  # observer has seen are not secret entropy. So Wi-Fi blocks get their own row, stir only, until
  # the link is encrypted. Fed by the daemon's TCP listener, no thread of its own.
  Source(name: "p4-wifi", kind: kChvsWifi, device: "tcp:47001",
         note: "ChaosWatcher CHVS blocks over plaintext Wi-Fi TCP (unpaired only): stirred at 0 credit; once paired, encrypted blocks go to the p4 row and plaintext is refused"),
  Source(name: "p4-usbtime", kind: kChvsTime, device: "/dev/ttyACM0",
         note: "candidate: bits 6-13 of (host arrival ns - P4 timestamp ns) per CHVS record; stir only"),
  Source(name: "rdseed", kind: kRdseed, note: "RDSEED 64-bit outputs, conditioned by the CPU"),
  # GPU race (gpu/gpurace): workgroups race on shared atomics; low byte of each workgroup's
  # shader-clock cycle count. Device chosen by name. gpurace backs off whenever any other
  # process uses the card and resumes after 30 s idle, so it never slows the text brain.
  Source(name: "gpu-w5500", kind: kGpu, device: "W5500",
         note: "GPU race: low byte of each workgroup's shader-clock cycles over contended atomics; one 5 ms burst a second, backs off while anything else uses the card"),
  # Wi-Fi CSI movement sensor (an original ESP32 on USB, read by tessa-motion). Per packet: the low
  # 2 bits of 32 subcarriers' I values plus the low byte of the packet-arrival delta. Stir only
  # until assessed. If tessa-motion isn't running, this row just waits (0 samples).
  Source(name: "csi", kind: kFile, device: "~/Documents/tessa-bot/tessa-motion/csi.fifo",
         note: "candidate: Wi-Fi CSI sensor, low 2 bits of subcarrier I values + packet timing low byte; stir only"),
  # On-board entropy of the two CSI sensors (firmware -5, 2026-12-24): each board health-tests its
  # RNG and CSI samples (SP 800-90B RCT/APT) and conditions them with SHA3-512; tessa-motion passes
  # each 64-byte block to a FIFO. Experimental lane: stir only, zero credit, until assessed.
  Source(name: "esp32", kind: kFile, device: "~/Documents/tessa-bot/tessa-motion/esp32.fifo",
         note: "experimental: original ESP32 CSI sensor, on-board SHA3-512 blocks (RNG + CSI bits + CSI timing); stir only"),
  Source(name: "esp32-s3", kind: kFile, device: "~/Documents/tessa-bot/tessa-motion/esp32-s3.fifo",
         note: "experimental: ESP32-S3 CSI sensor, on-board SHA3-512 blocks (RNG + CSI bits + CSI timing); stir only"),
  # Movement (tessa-motion, 2026-12-24): for every CSI packet on all 4 links, the low byte of
  # Tessa's arrival time minus the board's own timestamp (drift tracked, so the boards' packet
  # timing cancels), plus each link's 2 s motion feature and movement event times. Observable by
  # anyone nearby, so never secret; experimental lane, stir only, zero credit.
  Source(name: "movement", kind: kFile, device: "~/Documents/tessa-bot/tessa-motion/movement.fifo",
         note: "experimental: movement sensing, Tessa-side USB delay of CSI packets (Tessa clock minus board clock, 4 links) + motion features + event times; observable, never secret; stir only"),
]

when defined(capTest):
  # test build only: two fake mics on ALSA "null" (silence; run with a claims file without them), so the handoff
  # can be exercised beside the live daemon without touching its devices
  const Sources = [
    Source(name: "mic-usb", kind: kAudio, device: "null", rate: 48000, channels: 1, note: "test"),
    Source(name: "mic-cam", kind: kAudio, device: "null", rate: 48000, channels: 1, note: "test")]
elif defined(mediaTest):
  # test build only: the P4 on a pseudo-terminal (a fake board answers CHRQ with CHMD), so the
  # USB media path can be exercised beside the live daemon without touching /dev/ttyACM0
  const mediaPty {.strdefine.} = ""
  const Sources = [
    Source(name: "p4", kind: kChvs, device: mediaPty, note: "test"),
    Source(name: "p4-wifi", kind: kChvsWifi, note: "test")]
else:
  const Sources = RealSources

var spawnLock: Lock
initLock(spawnLock)

proc spawnCapture(cmd: string, args: openArray[string], limit = 0): Process =
  ## startProcess leaves our ends of the child's pipes inheritable, so a capture started by another
  ## thread could inherit them and keep a pipe open after we die (arecord then blocks forever on a
  ## full pipe, holding the mic). Spawn under a lock and mark our ends close-on-exec right away.
  ## limit > 0: hard wall-clock cap in seconds, via coreutils timeout (SIGTERM, then SIGKILL 3 s
  ## later). A wedged device then ends the read with EOF -> IOError -> a counted source error,
  ## retried next cycle, instead of holding the camera or mic for hours (seen: a 7 h webcam read).
  withLock spawnLock:
    if limit > 0:
      result = startProcess("timeout", args = @["--kill-after=3", $limit & "s", cmd] & @args,
                            options = {poUsePath})
    else:
      result = startProcess(cmd, args = args, options = {poUsePath})
    for fd in [result.inputHandle, result.outputHandle, result.errorHandle]:
      discard fcntl(cint(fd), F_SETFD, FD_CLOEXEC)

proc recordPcm(s: Source, seconds: int): string =
  ## Raw S16_LE PCM (s.channels, s.rate) for a capture request: this window goes to the
  ## requester only and never to the pool. The open pop (DropMs) is cut like dumpAudio does.
  let skip = s.rate * DropMs div 1000
  var args = @["-q", "-D", s.device, "-f", "S16_LE", "-r", $s.rate,
               "-c", $s.channels, "-t", "raw", "-s", $(skip + s.rate * seconds)]
  if s.mmap: args.add "--mmap"
  let p = spawnCapture("arecord", args, limit = seconds + 10)
  defer: p.close()
  let want = (skip + s.rate * seconds) * 2 * s.channels
  var raw = newStringOfCap(want)
  var buf = newString(65536)
  while raw.len < want:
    let r = p.outputStream.readData(buf[0].addr, min(buf.len, want - raw.len))
    if r <= 0: break
    raw.add buf[0 ..< r]
  discard p.waitForExit()
  let cut = skip * 2 * s.channels
  if raw.len <= cut + s.rate * 2 * s.channels div 2:
    raise newException(IOError, "arecord gave too little audio: " & p.errorStream.readAll().strip())
  result = raw[cut .. ^1]
  for i in 0 ..< raw.len: raw[i] = '\0'

proc wavFile(pcm: string, rate, channels: int): string =
  ## 16-bit PCM WAV around pcm
  proc le32(v: int): string =
    result = newString(4)
    for i in 0 .. 3: result[i] = char((v shr (8 * i)) and 0xff)
  proc le16(v: int): string = le32(v)[0 .. 1]
  result = "RIFF" & le32(36 + pcm.len) & "WAVEfmt " & le32(16) & le16(1) & le16(channels) &
           le32(rate) & le32(rate * channels * 2) & le16(channels * 2) & le16(16) &
           "data" & le32(pcm.len) & pcm

proc dumpAudio(s: Source, n: int, extra: JsonNode): string =
  var args = @["-q", "-D", s.device, "-f", "S16_LE", "-r", $s.rate,
               "-c", $s.channels, "-t", "raw"]
  if s.mmap: args.add "--mmap"
  var skip = s.rate * DropMs div 1000
  # fixed length, so arecord always ends by itself: every chunk we will read, plus one spare
  args.add ["-s", $(((skip + n + Chunk - 1) div Chunk + 1) * Chunk)]
  let p = spawnCapture("arecord", args, limit = (skip + n) div s.rate + 10)
  defer: p.close()
  let frameBytes = 2 * s.channels
  let bits = if s.bits == 0: 8 else: s.bits
  let mask = uint8((1 shl bits) - 1)
  var buf = newString(frameBytes * Chunk)
  result = newStringOfCap(n)
  while result.len < n:
    # pipes can return short reads: keep reading until the chunk is full
    var got = 0
    while got < buf.len:
      let r = p.outputStream.readData(buf[got].addr, buf.len - got)
      if r <= 0:
        let err = p.errorStream.readAll().strip()
        raise newException(IOError, "arecord stopped early: " & err)
      got += r
    let frames = got div frameBytes
    for i in 0 ..< frames:
      if skip > 0: dec skip; continue
      # little endian: first byte = low byte, channel 0
      result.add char(uint8(ord(buf[i * frameBytes])) and mask)
      if result.len == n: break
  p.terminate()
  discard p.waitForExit()
  extra["dropped_ms"] = %DropMs
  extra["bits_per_symbol"] = %bits

const
  VidW = 640
  VidH = 480
  VidFrame = VidW * VidH * 2   # YUYV: Y U Y V ..., luma at even bytes
  VidStride = 97               # sample every 97th pixel (prime, so no row alignment)
  VidSettle = 15               # frames skipped while auto-exposure settles
  DarkMax = 4                  # a frame whose brightest pixel is <= this counts as dark
  DarkMean = 5.0               # ...and so does a near-black one (mean luma under this)
  DarkGiveUp = 300             # stop after this many dark frames in a row (~14 s)

proc dumpVideo(s: Source, n: int, extra: JsonNode): string =
  let args = ["-d", s.device, "--set-fmt-video=width=640,height=480,pixelformat=YUYV",
              "--stream-mmap", "--stream-to=-"]
  # 30 s covers the settle frames and a full dark give-up even at a dim, slow frame rate;
  # big assessment dumps get about 1 s per 3000 samples (one frame) on top
  let p = spawnCapture("v4l2-ctl", args, limit = 30 + n div 3000)
  var frame = newString(VidFrame)
  var prev = newString(VidFrame)
  var frames, dark, lit, darkRun, dups, dupRun = 0
  var zeroFrac = newJArray()       # share of dY == 0 per lit frame pair, first 40 (numbers only)
  var ySum, litSum, lsbFlips, lsbPairs = 0.0
  var yMin = 255
  var yMax = 0
  result = newStringOfCap(n)
  try:
    while result.len < n:
      var got = 0
      while got < VidFrame:
        let r = p.outputStream.readData(frame[got].addr, VidFrame - got)
        if r <= 0:
          raise newException(IOError, "v4l2-ctl stopped early: " & p.errorStream.readAll().strip())
        got += r
      inc frames
      if frames <= VidSettle: continue
      var fMax = 0
      var fMin = 255
      var fSum = 0
      for i in countup(0, VidFrame - 2, 2):
        let y = ord(frame[i])
        fSum += y
        if y > fMax: fMax = y
        if y < fMin: fMin = y
      let fMean = fSum / (VidW * VidH)
      ySum += fMean
      yMin = min(yMin, fMin)
      yMax = max(yMax, fMax)
      if fMax <= DarkMax or fMean < DarkMean:
        inc dark
        inc darkRun
        if darkRun >= DarkGiveUp:
          extra["dark_abort"] = %true
          break
        continue
      darkRun = 0
      if lit > 0 and frame == prev:
        inc dups                      # driver repeated a frame: no new noise, skip it
        inc dupRun
        if dupRun >= DarkGiveUp:      # frozen camera sending one frame forever
          raise newException(IOError, "webcam frozen: " & $dupRun & " identical frames in a row")
        continue
      dupRun = 0
      litSum += fMean
      if lit > 0:
        var zeros, pairs = 0
        # raw sample = temporal noise: dY between this lit frame and the last one,
        # at pixel positions that rotate every frame (a static scene repeats otherwise)
        let start = 2 * (lit mod VidStride)
        for i in countup(start, VidFrame - 2, 2 * VidStride):
          let dy = ord(frame[i]) - ord(prev[i])
          inc pairs
          if dy == 0: inc zeros
          lsbPairs += 1
          if (dy and 1) != 0: lsbFlips += 1
          result.add char(dy and 0x0f)      # low 4 bits, two's complement
          if result.len == n: break
        if zeroFrac.len < 40 and pairs > 0: zeroFrac.add %(float(zeros * 1000 div pairs) / 1000)
      inc lit
      swap(frame, prev)
  finally:
    p.terminate()
    discard p.waitForExit()
    p.close()
    # put the camera back the way the system had it
    withLock spawnLock:     # a fork here must not inherit another thread's pipe either
      discard execCmd("v4l2-ctl -d " & s.device & " --set-fmt-video=width=1280,height=720,pixelformat=MJPG")
    zeroMem(frame[0].addr, frame.len)
    zeroMem(prev[0].addr, prev.len)
  let measured = max(1, frames - VidSettle)
  extra["bits_per_symbol"] = %4
  extra["frames_seen"] = %frames
  extra["frames_dark"] = %dark
  extra["frames_lit"] = %lit
  extra["frames_dup"] = %dups
  extra["dy_zero_frac"] = zeroFrac
  extra["dark"] = %(lit == 0)
  extra["y_mean"] = %(ySum / measured.float)                       # all frames, incl. dark
  extra["y_mean_lit"] = %(if lit > 0: litSum / lit.float else: 0.0)
  extra["y_min"] = %yMin
  extra["y_max"] = %yMax
  extra["lsb_flip_rate"] = %(if lsbPairs > 0: lsbFlips / lsbPairs else: 0.0)
  extra["credited_bits"] = %0   # assessment dumps never credit; the daemon decides credit

proc dumpFile(s: Source, n: int): string =
  var f = open(s.device, fmRead)
  defer: f.close()
  result = newString(n)
  var off = 0
  while off < n:
    let got = f.readBuffer(result[off].addr, n - off)
    if got <= 0: raise newException(IOError, "short read from " & s.device)
    off += got

proc dumpCpu(s: Source, n: int, extra: JsonNode): string =
  result = newStringOfCap(n + 8)
  var fails = 0
  var v: culonglong
  while result.len < n:
    let ok = if s.kind == kRdrand: rdrand64(v.addr) else: rdseed64(v.addr)
    if ok == 0:
      inc fails
      if fails > 100_000_000: raise newException(IOError, s.name & " keeps failing")
      continue
    for b in 0 ..< 8: result.add char((v shr (8 * b)) and 0xff)
  result.setLen(n)
  extra["retries"] = %fails

const
  JitBits = 24          # 16 MiB buffer: bigger than the 9 MiB L3, so many steps go to DRAM
  JitMem = 1 shl JitBits
  JitSteps = 64         # memory steps per sample
  JitWarm = 4096        # samples thrown away first (cold caches, frequency ramp)

var jitSink {.volatile.}: uint8   # keeps the compiler from optimising the walk away
var jitMem {.threadvar.}: seq[uint8]
var jitIdx {.threadvar.}: int

proc dumpJitter(s: Source, n: int, extra: JsonNode): string =
  ## Raw noise = low 8 bits of the time a fixed amount of memory work takes. The work is the same
  ## every sample; only cache, DRAM refresh, bus and interrupt timing make the delta vary.
  ## No folding or whitening here, so the 90B assessment sees the raw timer noise.
  ## The buffer lives for the whole thread, so page faults only hit the warm-up.
  var skip = 0
  if jitMem.len == 0:
    jitMem = newSeq[uint8](JitMem)
    for i in countup(0, JitMem - 1, 4096): jitMem[i] = uint8(i shr 12)   # fault every page in
    skip = JitWarm
  var idx = jitIdx
  var acc: uint8
  var prev = rdtsc()
  var deltas: seq[int]
  result = newStringOfCap(n)
  for i in 0 ..< n + skip:
    for k in 0 ..< JitSteps:
      # next index depends on the data just read, so loads are serial and the prefetcher can't
      # guess them: each step waits on a real cache or DRAM access
      idx = int(((uint32(idx) xor uint32(acc) xor uint32(k)) * 2654435761'u32) shr (32 - JitBits))
      jitMem[idx] = jitMem[idx] + acc + 1
      acc = acc xor jitMem[idx]
    let t = rdtsc()
    let d = int(t - prev)
    prev = t
    if i < skip: continue
    result.add char((d shr 1) and 0xff)   # this TSC counts in steps of 2: bit 0 is always 0
    if deltas.len < 65536: deltas.add d
  jitSink = acc
  jitIdx = idx
  if deltas.len > 0:
    var sum = 0
    for d in deltas: sum += d
    extra["tsc_delta_mean"] = %(sum div deltas.len)
    extra["tsc_delta_min"] = %min(deltas)
    extra["tsc_delta_max"] = %max(deltas)
  extra["mem_bytes"] = %JitMem
  extra["steps_per_sample"] = %JitSteps

var sysPrev {.threadvar.}: seq[int]

proc sysReadings(): seq[int] =
  ## interrupt totals per line (all CPUs), then every hwmon temperature, then Wi-Fi level
  for line in lines("/proc/interrupts"):
    let parts = line.splitWhitespace()
    if parts.len < 2 or not parts[0].endsWith(":"): continue
    var total = 0
    for p in parts[1 .. ^1]:
      try: total += parseInt(p) except ValueError: break
    result.add total
  for f in walkFiles("/sys/class/hwmon/hwmon*/temp*_input"):
    try: result.add parseInt(readFile(f).strip()) except CatchableError: result.add 0
  try:
    for line in lines("/proc/net/wireless"):
      let parts = line.splitWhitespace()
      if parts.len > 3 and parts[0].endsWith(":"):
        result.add int(parseFloat(parts[3].strip(chars = {'.'})))
  except CatchableError: discard

proc dumpSys(s: Source, n: int, extra: JsonNode): string =
  ## Stir-only seasoning. Outsiders can see or nudge these (network and USB interrupts, room
  ## temperature), so they never get credit. One byte per reading that changed: low byte of the delta.
  result = newStringOfCap(n)
  var rounds = 0
  while result.len < n:
    let r = sysReadings()
    if sysPrev.len == r.len:
      for i, v in r:
        if v != sysPrev[i]: result.add char((v - sysPrev[i]) and 0xff)
    sysPrev = r
    inc rounds
    if result.len < n: sleep(100)
  result.setLen(n)
  extra["rounds"] = %rounds

const
  DiskMinFile = 500 shl 20   # only big files, so offsets spread over the platter
  DiskBlock = 4096
  ODirect = 0o40000.cint     # O_DIRECT on x86_64 Linux (bypass the page cache: every read seeks)
  ClockRaw = 4.cint          # CLOCK_MONOTONIC_RAW
  OCloexec = 0o2000000.cint

var diskFiles {.threadvar.}: seq[(string, int64)]
var diskState {.threadvar.}: uint64

proc posixOpen(path: cstring, flags: cint): cint {.importc: "open", header: "fcntl.h", varargs.}
proc posixClose(fd: cint): cint {.importc: "close", header: "unistd.h".}
proc cFree(p: pointer) {.importc: "free", header: "stdlib.h".}

proc nowRaw(): int64 =
  var ts: Timespec
  discard clock_gettime(cast[ClockId](ClockRaw), ts)
  int64(ts.tv_sec) * 1_000_000_000 + int64(ts.tv_nsec)

proc dumpDisk(s: Source, n: int, extra: JsonNode): string =
  ## Raw noise = bits 4-11 of how long a 4 KiB uncached read takes (seek, rotation, air
  ## turbulence; the low ns digits would mostly be CPU timer jitter). The offsets come from a
  ## generator seeded by RDRAND: they decide where the head goes but are never output or credited.
  if diskFiles.len == 0:
    for f in walkDirRec(s.device):
      try:
        let sz = getFileSize(f)
        if sz >= DiskMinFile: diskFiles.add (f, sz)
      except OSError: discard
    if diskFiles.len == 0: raise newException(IOError, "no files of 500 MB+ under " & s.device)
  if diskState == 0:
    var v: culonglong
    for _ in 0 ..< 100:
      if rdrand64(v.addr) != 0: break
    diskState = uint64(v) or 1
  var buf: pointer
  if posix_memalign(buf.addr, DiskBlock, DiskBlock) != 0: raise newException(IOError, "posix_memalign")
  defer: cFree(buf)
  var fds = newSeq[cint](diskFiles.len)
  for i in 0 ..< fds.len: fds[i] = -1
  defer:
    for fd in fds:
      if fd >= 0: discard posixClose(fd)
  result = newStringOfCap(n)
  var tries, cached = 0
  while result.len < n and tries < 4 * n:   # (gives up early if nearly everything is cached)
    inc tries
    diskState = diskState xor (diskState shl 13); diskState = diskState xor (diskState shr 7)
    diskState = diskState xor (diskState shl 17)
    let fi = int(diskState mod uint64(diskFiles.len))
    if fds[fi] < 0:
      fds[fi] = posixOpen(diskFiles[fi][0].cstring, O_RDONLY or ODirect or OCloexec)
      if fds[fi] < 0:
        let f = diskFiles[fi][0]
        diskFiles.setLen(0)       # disk unmounted or files moved: rescan on the next try
        raise newException(IOError, "cannot open " & f)
    let blocks = diskFiles[fi][1] div DiskBlock
    let off = int64((diskState shr 20) mod uint64(blocks)) * DiskBlock
    let t0 = nowRaw()
    let got = pread(fds[fi], buf, DiskBlock, off)
    let dt = nowRaw() - t0
    if got != DiskBlock: raise newException(IOError, "short read from " & diskFiles[fi][0])
    if dt < 1_000_000:
      # ntfs-3g reads the disk through the block buffer cache, so O_DIRECT doesn't stop a block
      # read before from coming back from RAM in microseconds. Those are CPU timing, not seeks.
      inc cached
      continue
    result.add char((dt shr 4) and 0xff)
  extra["files"] = %diskFiles.len
  extra["reads"] = %tries
  extra["cache_hits_dropped"] = %cached

proc symbolBits*(s: Source): int =
  ## bits per stored symbol, as the health tests and the 90B tools must read the samples:
  ## audio keeps its low `bits` bits, the webcam its low 4 bits of luma change, the rest 8
  if s.kind == kAudio and s.bits != 0: s.bits
  elif s.kind == kVideo: 4
  else: 8

proc sample(s: Source, n: int, extra: JsonNode): string =
  case s.kind
  of kAudio: dumpAudio(s, n, extra)
  of kFile: dumpFile(s, n)
  of kRdrand, kRdseed: dumpCpu(s, n, extra)
  of kVideo: dumpVideo(s, n, extra)
  of kJitter: dumpJitter(s, n, extra)
  of kSys: dumpSys(s, n, extra)
  of kDisk: dumpDisk(s, n, extra)
  of kChvs, kChvsTime, kChvsWifi:
    raise newException(IOError, "the P4 is sampled with `harvest p4dump SOURCE N`")
  of kGpu:
    raise newException(IOError, "the GPU is sampled with `gpu/gpurace -n N -c FILE`")

proc dump(s: Source, n: int, outDir: string) =
  createDir(outDir)
  let stamp = now().utc.format("yyyyMMdd'-'HHmmss")
  let base = outDir / (s.name & "-" & stamp)
  var extra = newJObject()
  let t0 = epochTime()
  let data = sample(s, n, extra)
  let secs = epochTime() - t0
  if data.len < n:
    # not enough samples (e.g. the room is dark): keep the measurements, skip the .bin
    var meta = %*{"source": s.name, "note": s.note, "device": s.device, "samples": data.len,
                  "requested": n, "complete": false, "seconds": secs, "utc": stamp,
                  "host": getHostname()}
    for k, v in extra: meta[k] = v
    writeFile(base & ".json", meta.pretty & "\n")
    echo alignLeft(s.name, 8), " incomplete: ", data.len, " of ", n, " samples -> ", base, ".json"
    return
  writeFile(base & ".bin", data)
  var meta = %*{"source": s.name, "note": s.note, "device": s.device,
                "samples": n, "bits_per_symbol": symbolBits(s), "seconds": secs,
                "utc": stamp, "host": getHostname()}
  for k, v in extra: meta[k] = v
  writeFile(base & ".json", meta.pretty & "\n")
  echo alignLeft(s.name, 8), " ", n, " samples in ", formatFloat(secs, ffDecimal, 1),
       " s -> ", base, ".bin"

proc restart(s: Source, rows, cols: int, outDir: string) =
  ## SP 800-90B 3.1.4 restart data: `rows` fresh starts of the source, `cols` samples each,
  ## written row-major for ea_restart. Audio re-opens the device every row.
  createDir(outDir)
  let stamp = now().utc.format("yyyyMMdd'-'HHmmss")
  let base = outDir / ("restart-" & s.name & "-" & stamp)
  var data = newStringOfCap(rows * cols)
  let t0 = epochTime()
  for r in 0 ..< rows:
    let row = sample(s, cols, newJObject())
    if row.len != cols: raise newException(IOError, "row " & $r & " came back short")
    data.add row
  writeFile(base & ".bin", data)
  let bits = symbolBits(s)
  writeFile(base & ".json", (%*{"source": s.name, "rows": rows, "cols": cols,
    "bits_per_symbol": bits, "seconds": epochTime() - t0, "utc": stamp}).pretty & "\n")
  echo alignLeft(s.name, 8), " ", rows, "x", cols, " restart samples -> ", base, ".bin"

# ── ChaosWatcher serial port ────────────────────────────────────────────────────────────────
let P4Baud = B2000000        # importc'd, so not a const
when defined(mediaTest):        # test build: a fake board on loopback, beside the live daemon
  const
    P4TcpPort = 47999
    P4TcpPeer = "127.0.0.1"
else:
  const
    P4TcpPort = 47001        # ChaosWatcher's Wi-Fi CHVS sink points here (sink_host = Tessa)
    P4TcpPeer = "192.168.X.X"   # the only address allowed to connect
const
  P4DataDir = "data"
  P4TcpIdle = 660.0        # s without a frame before we drop the link (board sends every ~1-3 s)
  P4LogMax = 1 shl 20      # bytes per CHLG log file before it rotates to .1
  P4KeyDir = "keys"        # CWL1 identity (cwlink-tessa.key, 0600) and the pinned board key
  CwlPkLen = 2592          # ML-DSA-87 public key
  CwlSigLen = 4627

# CWL1 post-quantum link, Tessa side (OpenSSL): see cwlink_tessa.c
{.compile: "cwlink_tessa.c".}
{.passL: "-lcrypto".}
# EXPERIMENTAL LANE (keys lab, zero credit): Tessa's pool as additional input to the OpenSSL
# DRBGs right before each CWL1 handshake. cwlink_tessa.c itself is unchanged.
{.compile: "cwlt_pool.c".}
type CwltPoolMeta {.importc: "cwlt_pool_meta", header: "cwlt_pool.h".} = object
  result: cint
  bytes_used: cint
  ms: cdouble
proc cwlt_pool_mix(sock: cstring, healthy: cint, timeoutMs: cint, meta: ptr CwltPoolMeta): cint {.importc, header: "cwlt_pool.h".}
proc cwlt_pool_reason(r: cint): cstring {.importc, header: "cwlt_pool.h".}
proc cwlt_identity(dir: cstring, pk: ptr uint8, err: cstring, errlen: csize_t): cint {.importc.}
proc cwlt_fpr(pk: ptr uint8, outp: ptr uint8) {.importc.}
proc cwlt_handshake(fd: cint, boardPk: ptr uint8, k: ptr uint8, ms: ptr cdouble, err: cstring,
                    errlen: csize_t): cint {.importc.}
proc cwlt_handshake2(fd: cint, boardPk: ptr uint8, k: ptr uint8, kt: ptr uint8, ms: ptr cdouble,
                     err: cstring, errlen: csize_t): cint {.importc.}
proc cwlt_send_cmd(fd: cint, kt: ptr uint8, ctr: ptr uint64, pt: ptr uint8, n: csize_t): cint {.importc.}
proc cwlt_recv_data(fd: cint, k: ptr uint8, lastCtr: ptr uint64, pt: ptr uint8, cap: csize_t,
                    ptlen: ptr csize_t, timeoutMs: cint): cint {.importc.}
proc cwlt_admin_sign(nonce: ptr uint8, op: cint, payload: ptr uint8, plen: csize_t,
                     boardFpr: ptr uint8, sig: ptr uint8): cint {.importc.}

proc posixRead(fd: cint, buf: pointer, n: csize_t): int {.importc: "read", header: "unistd.h".}
proc posixFcntl(fd: cint, cmd: cint): cint {.importc: "fcntl", header: "fcntl.h", varargs.}
var O_NOCTTY {.importc, header: "fcntl.h".}: cint
var O_NONBLOCK {.importc, header: "fcntl.h".}: cint
var F_GETFL {.importc, header: "fcntl.h".}: cint
var F_SETFL {.importc, header: "fcntl.h".}: cint
var CLOCK_MONOTONIC_RAW {.importc, header: "time.h".}: ClockId
var CRTSCTS {.importc, header: "<termios.h>".}: Cflag

proc monoRawNs(): int64 =
  var ts: Timespec
  discard clock_gettime(CLOCK_MONOTONIC_RAW, ts)
  int64(ts.tv_sec) * 1_000_000_000 + int64(ts.tv_nsec)

proc openP4(path: string): cint =
  ## Raw, 2 Mbaud (read, plus the occasional CHRQ write). The board's auto-reset circuit hangs off DTR/RTS, and Linux raises
  ## both when a port is opened. We never touch them, and we clear HUPCL so closing the port does
  ## not drop them either: after the first open they simply stay up, so restarting the daemon
  ## does not reset the P4 again. CLOCAL so open() never waits for carrier.
  # O_CLOEXEC: arecord / v4l2-ctl children must not inherit the port (they did, and kept
  # /dev/ttyACM0 open for a moment after the daemon exited).
  # O_RDWR: Tessa writes CHRQ media requests to the board (the only thing it ever sends).
  result = posixOpen(path.cstring, O_RDWR or O_NOCTTY or O_NONBLOCK or O_CLOEXEC)
  if result < 0: raise newException(IOError, "offline: cannot open " & path & ": " & osErrorMsg(osLastError()))
  var t: Termios
  if tcGetAttr(result, t.addr) != 0:
    discard posixClose(result)
    raise newException(IOError, "offline: tcgetattr failed on " & path)
  t.c_iflag = 0
  t.c_oflag = 0
  t.c_lflag = 0
  t.c_cflag = (t.c_cflag and not (CSIZE or PARENB or CSTOPB or HUPCL or CRTSCTS)) or CS8 or CREAD or CLOCAL
  t.c_cc[VMIN] = 0.char
  t.c_cc[VTIME] = 2.char                 # read returns after 0.2 s with whatever arrived
  discard cfSetIspeed(t.addr, P4Baud)
  discard cfSetOspeed(t.addr, P4Baud)
  if tcSetAttr(result, TCSANOW, t.addr) != 0:
    discard posixClose(result)
    raise newException(IOError, "offline: tcsetattr failed on " & path)
  discard posixFcntl(result, F_SETFL, posixFcntl(result, F_GETFL) and not O_NONBLOCK)

proc posixWrite(fd: cint, buf: pointer, n: csize_t): int {.importc: "write", header: "unistd.h".}

proc writeP4(fd: cint, data: string): bool =
  ## one small record; a short or failed write is reported, never retried half-way
  posixWrite(fd, data[0].unsafeAddr, csize_t(data.len)) == data.len

proc readP4(fd: cint): string =
  ## one read of up to 64 KiB; "" on timeout; raises if the device went away
  result = newString(65536)
  let n = posixRead(fd, result[0].addr, 65536)
  if n < 0: raise newException(IOError, "offline: read failed: " & osErrorMsg(osLastError()))
  result.setLen(n)

proc p4LogAppendRaw(text: string) =
  createDir(P4DataDir)
  let path = P4DataDir / "p4-log.txt"
  if fileExists(path) and getFileSize(path) > P4LogMax:
    moveFile(path, path & ".1")
  var line = text.strip(leading = false)
  let j = line.find("joining '")            # wifi.c logs the SSID at boot; never keep it
  if j >= 0: line = line[0 ..< j] & "joining '<redacted>'"
  var f = open(path, fmAppend)
  defer: f.close()
  f.write(now().utc.format("yyyy-MM-dd'T'HH:mm:ss'Z'"), " ", line, "\n")

proc p4LogAppend(text: string): bool =
  ## Keep a P4 log line on disk. A failure here (full disk, say) is a disk problem, not a lost
  ## USB port: it never raises, the caller counts it and the serial thread keeps reading.
  try:
    p4LogAppendRaw(text)
    result = true
  except CatchableError:
    result = false

proc p4RawAppend(r: Rec): string =
  ## Lab dump chunk -> data/p4-<src>-d<id>.bin (+ .json). Returns the .bin path.
  let m = try: parseJson(r.meta) except CatchableError: newJObject()
  let src = m{"src"}.getStr("unknown")
  let id = m{"dump_id"}.getInt(0)
  let restart = m{"restart"}.getBool(false)
  createDir(P4DataDir)
  let base = P4DataDir / ("p4-" & src & (if restart: "-restart" else: "") & "-d" & $id)
  if m{"offset"}.getInt(-1) == 0 and fileExists(base & ".bin"):
    removeFile(base & ".bin")            # the board restarts dump ids after a reboot
  var f = open(base & ".bin", fmAppend)
  f.write(r.data)
  f.close()
  writeFile(base & ".json", (%*{"source": "p4-" & src, "device": "ChaosWatcher ESP32-P4",
    "samples": getFileSize(base & ".bin"), "requested": m{"total"}.getInt(0),
    "bits_per_symbol": 8, "dump_id": id, "fw": m{"fw"}.getStr(""),
    "note": (if restart: "SP 800-90B restart test: row r = first cols samples after restart r " &
               "(rows x cols, row-major, for ea_restart)"
             else: "raw pre-conditioning samples from the P4 lab dump (CHRW), never pooled"),
    "rows": m{"rows"}.getInt(0), "cols": m{"cols"}.getInt(0), "rows_done": m{"row"}.getInt(-1) + 1,
    "utc": now().utc.format("yyyy-MM-dd'T'HH:mm:ss'Z'"), "host": getHostname()}).pretty & "\n")
  base & ".bin"

include daemon

proc p4dump(src: string, n: int, host: string, sockPath: string, rows = 0, cols = 0) =
  ## Ask the P4 for a lab dump over Wi-Fi, collect it from the serial port. If the daemon is
  ## running it holds the port and writes the CHRW chunks itself; we only watch the file.
  ## Otherwise we open the port here (CHVS blocks that arrive meanwhile are not used).
  let client = newHttpClient(timeout = 8000)
  client.headers = newHttpHeaders({"Content-Type": "application/json"})
  let resp = if rows > 0:
      client.request("http://" & host & "/api/restarttest", httpMethod = HttpPost,
                     body = $(%*{"source": src, "rows": rows, "cols": cols}))
    else:
      client.request("http://" & host & "/api/rawdump", httpMethod = HttpPost,
                     body = $(%*{"source": src, "samples": n}))
  if not resp.code.is2xx:
    quit "p4dump: board refused (" & $resp.code & "): " & resp.body &
         "\n  (is the serial route on? POST http://" & host & "/api/serial {\"enabled\":true})"
  let stats = parseJson(client.getContent("http://" & host & "/api/stats"))
  let id = stats{"serial"}{"dump"}{"id"}.getInt(0)
  let path = P4DataDir / ("p4-" & src & (if rows > 0: "-restart" else: "") & "-d" & $id & ".bin")
  echo "p4dump: dump ", id, " of ", n, " ", src, " samples started -> ", path
  let probe = newSocket(AF_UNIX, SOCK_STREAM, IPPROTO_IP)
  var daemonUp = false
  try:
    probe.connectUnix(sockPath)
    daemonUp = true
  except OSError: discard
  probe.close()
  var fd: cint = -1
  var p: ChvsParser
  if not daemonUp:
    fd = openP4("/dev/ttyACM0")
  let t0 = epochTime()
  var last = -1
  var lastChange = epochTime()
  var lastPrint = 0.0
  while true:
    if fd >= 0:
      for r in p.feed(readP4(fd)):
        if r.kind == rkRaw: discard p4RawAppend(r)
    else:
      sleep(500)
    let have = if fileExists(path): int(getFileSize(path)) else: 0
    if have != last:
      last = have
      lastChange = epochTime()
    if have >= n: break
    if epochTime() - lastPrint >= 10:
      lastPrint = epochTime()
      echo "  ", have, "/", n, " samples, ", int(epochTime() - t0), " s"
    if epochTime() - lastChange > (if rows > 0: 180.0 else: 120.0):
      if fd >= 0: discard posixClose(fd)
      quit "p4dump: no progress for 2 minutes, stopping at " & $have & " samples"
  if fd >= 0: discard posixClose(fd)
  echo "p4dump: ", n, " samples in ", int(epochTime() - t0), " s -> ", path
  if rows > 0:
    echo "  next: ea_restart -v ", path, " 8 <H_I>   (H_I = the source's ea_non_iid result)"
  else:
    echo "  next: ea_non_iid -a -v ", path, " 8"

type P4LogWatch = object
  ## Watches the board's USB serial log (CHLG lines). The daemon, if running, holds the port and
  ## appends to data/p4-log.txt; otherwise we read the port here. Start it BEFORE the request
  ## whose log line we want, so a fast reply cannot slip past.
  fd: cint
  p: ChvsParser
  path: string
  off: int64

proc startLogWatch(sockPath: string): P4LogWatch =
  result.fd = -1
  result.path = P4DataDir / "p4-log.txt"
  let probe = newSocket(AF_UNIX, SOCK_STREAM, IPPROTO_IP)
  var daemonUp = false
  try:
    probe.connectUnix(sockPath)
    daemonUp = true
  except OSError: discard
  probe.close()
  if daemonUp:
    result.off = if fileExists(result.path): getFileSize(result.path) else: 0
  else:
    result.fd = openP4("/dev/ttyACM0")
    sleep(3000)                                # opening the port can reset the board
    discard readP4(result.fd)

proc waitLog(w: var P4LogWatch, needle: seq[string], secs: float): string =
  let t0 = epochTime()
  defer:
    if w.fd >= 0: discard posixClose(w.fd)
    w.fd = -1
  while epochTime() - t0 < secs:
    var lines: seq[string]
    if w.fd >= 0:
      for r in w.p.feed(readP4(w.fd)):
        if r.kind == rkLog: lines.add r.data
    else:
      sleep(300)
      if fileExists(w.path):
        let sz = getFileSize(w.path)
        if sz < w.off: w.off = 0               # rotated
        if sz > w.off:
          var f = open(w.path)
          f.setFilePos(w.off)
          lines = f.readAll().splitLines()
          w.off = sz
          f.close()
    for l in lines:
      var ok = true
      for n in needle:
        if not l.contains(n): ok = false
      if ok: return l
  ""

proc linkGet(client: HttpClient, host: string, pk = false): JsonNode =
  parseJson(client.getContent("http://" & host & "/api/link" & (if pk: "?pk=1" else: "")))

proc adminSig(op: int, payload: string, st: JsonNode): string =
  ## signature for a board admin op (needed once it is paired), hex
  let nonce = parseHexStr(st{"admin_nonce"}.getStr)
  let bf = parseHexStr(st{"board_fpr"}.getStr)
  if nonce.len != 16 or bf.len != 32: quit "board status has no admin_nonce/board_fpr"
  var sig = newString(CwlSigLen)
  let pl = if payload.len > 0: cast[ptr uint8](payload[0].unsafeAddr) else: nil
  if cwlt_admin_sign(cast[ptr uint8](nonce[0].unsafeAddr), cint(op), pl, csize_t(payload.len),
                     cast[ptr uint8](bf[0].unsafeAddr), cast[ptr uint8](sig[0].addr)) != 0:
    quit "signing failed"
  toHex(sig)

proc loadIdentity(): string =
  createDir(P4KeyDir)
  setFilePermissions(P4KeyDir, {fpUserRead, fpUserWrite, fpUserExec})
  result = newString(CwlPkLen)
  var e = newString(160)
  if cwlt_identity(P4KeyDir, cast[ptr uint8](result[0].addr), e.cstring, 160) != 0:
    quit "identity: " & $e.cstring

proc fprHex(pk: string): string =
  var f = newString(32)
  cwlt_fpr(cast[ptr uint8](pk[0].unsafeAddr), cast[ptr uint8](f[0].addr))
  toHex(f).toLowerAscii

proc p4pair(host, sockPath: string) =
  ## Pair Tessa and the board for the CWL1 link. The request goes over plain HTTP, so it is
  ## checked out of band: the board prints both fingerprints on USB serial, and the board key is
  ## pinned only if those match what HTTP returned and what we sent.
  let tpk = loadIdentity()
  let tf = fprHex(tpk)
  echo "Tessa identity: ML-DSA-87, fingerprint ", tf
  let client = newHttpClient(timeout = 15000)
  client.headers = newHttpHeaders({"Content-Type": "application/json"})
  let st = linkGet(client, host)
  if not st{"identity"}.getBool(false):
    quit "board has no link identity yet (it makes one from its first gated entropy block; wait a minute)"
  var body = %*{"tessa_pk": toHex(tpk)}
  if st{"paired"}.getBool(false):
    echo "board is already paired (tessa fpr ", st{"tessa_fpr"}.getStr[0 ..< 16], "...): signing a re-pair"
    body["sig"] = %adminSig(1, tpk, st)
  var watch = startLogWatch(sockPath)
  let resp = client.request("http://" & host & "/api/link/pair", httpMethod = HttpPost, body = $body)
  if not resp.code.is2xx: quit "board refused (" & $resp.code & "): " & resp.body
  let r = parseJson(resp.body)
  let bpk = parseHexStr(r{"board_pk"}.getStr)
  if bpk.len != CwlPkLen: quit "board returned no public key"
  let bf = fprHex(bpk)
  if r{"board_fpr"}.getStr != bf: quit "board_fpr does not match the returned key: NOT pinned"
  if r{"tessa_fpr"}.getStr != tf: quit "board pinned a different Tessa key than we sent: NOT pinned"
  echo "HTTP says board fingerprint ", bf
  echo "checking the board's USB serial log for the same fingerprints ..."
  let line = watch.waitLog(@["PAIRED", "tessa_fpr=" & tf, "board_fpr=" & bf], 30)
  if line == "":
    quit "no matching PAIRED line on USB serial within 30 s (serial route on?): board key NOT pinned"
  createDir(P4KeyDir)
  let tmp = P4KeyDir / "cwlink-board.pub.tmp"
  writeFile(tmp, bpk)
  moveFile(tmp, P4KeyDir / "cwlink-board.pub")
  echo "USB serial confirms. Pinned keys/cwlink-board.pub."
  echo "  tessa_fpr ", tf
  echo "  board_fpr ", bf
  echo "From now on Tessa refuses plaintext from the board and the board sends only CWL1."

proc p4unpair(host: string) =
  discard loadIdentity()
  let client = newHttpClient(timeout = 15000)
  client.headers = newHttpHeaders({"Content-Type": "application/json"})
  let st = linkGet(client, host)
  if st{"paired"}.getBool(false):
    let resp = client.request("http://" & host & "/api/link/unpair", httpMethod = HttpPost,
                              body = $(%*{"sig": adminSig(2, "", st)}))
    if not resp.code.is2xx: quit "board refused (" & $resp.code & "): " & resp.body
    echo "board unpaired"
  let path = P4KeyDir / "cwlink-board.pub"
  if fileExists(path):
    moveFile(path, path & ".unpaired-" & now().utc.format("yyyyMMdd'T'HHmmss"))
    echo "Tessa unpinned the board key (kept as ", path, ".unpaired-*)"

proc p4plain(host: string, on: bool) =
  discard loadIdentity()
  let client = newHttpClient(timeout = 15000)
  client.headers = newHttpHeaders({"Content-Type": "application/json"})
  let st = linkGet(client, host)
  var body = %*{"plain_fallback": on}
  if on and st{"paired"}.getBool(false): body["sig"] = %adminSig(3, "", st)
  let resp = client.request("http://" & host & "/api/link/config", httpMethod = HttpPost, body = $body)
  if not resp.code.is2xx: quit "board refused (" & $resp.code & "): " & resp.body
  echo resp.body

proc usage() =
  echo "usage: harvest list"
  echo "       harvest dump <source|all> [samples=", DefaultN, "] [outdir=dumps]"
  echo "       harvest restart SOURCE [rows=1000] [cols=1000] [outdir=dumps]"
  echo "       harvest score [dumps=dumps] [claims=claims.json] [out=status.json]"
  echo "       harvest daemon [claims=claims.json] [status=status.json] [socket=harvest.sock]"
  echo "       harvest p4dump SOURCE [samples=1000000] [host=chaoswatcher.local] [socket=harvest.sock]"
  echo "              SOURCE: camera mic adc thermal timing (raw P4 samples over USB, to data/)"
  echo "       harvest p4restart SOURCE [rows=1000] [cols=1000] [host=chaoswatcher.local] [socket=harvest.sock]"
  echo "              SP 800-90B restart test: board restarts SOURCE rows times, cols samples each"
  echo "       harvest p4pair [host=chaoswatcher.local] [socket=harvest.sock]"
  echo "              pair the post-quantum Wi-Fi link; fingerprints checked over USB serial"
  echo "       harvest p4unpair [host=chaoswatcher.local]"
  echo "       harvest p4plain on|off [host=chaoswatcher.local]   (board plaintext fallback)"
  quit 1

when isMainModule:
  let args = commandLineParams()
  if args.len == 0: usage()
  case args[0]
  of "list":
    for s in Sources: echo alignLeft(s.name, 8), " ", s.note
  of "dump":
    if args.len < 2: usage()
    let n = if args.len > 2: parseInt(args[2]) else: DefaultN
    let outDir = if args.len > 3: args[3] else: "dumps"
    var hit = false
    for s in Sources:
      if args[1] == "all" or args[1] == s.name:
        hit = true
        try: dump(s, n, outDir)
        except CatchableError as e: echo alignLeft(s.name, 8), " FAILED: ", e.msg
    if not hit: echo "unknown source: ", args[1]; usage()
  of "restart":
    if args.len < 2: usage()
    let rows = if args.len > 2: parseInt(args[2]) else: 1000
    let cols = if args.len > 3: parseInt(args[3]) else: 1000
    let outDir = if args.len > 4: args[4] else: "dumps"
    var hit = false
    for s in Sources:
      if args[1] == s.name:
        hit = true
        try: restart(s, rows, cols, outDir)
        except CatchableError as e: echo alignLeft(s.name, 8), " FAILED: ", e.msg
    if not hit: echo "unknown source: ", args[1]; usage()
  of "score":
    let dir = if args.len > 1: args[1] else: "dumps"
    let claims = if args.len > 2: args[2] else: "claims.json"
    let outp = if args.len > 3: args[3] else: "status.json"
    score(dir, claims, outp)
    echo "wrote ", outp
  of "daemon":
    let claims = if args.len > 1: args[1] else: "claims.json"
    let status = if args.len > 2: args[2] else: "status.json"
    let sock = if args.len > 3: args[3] else: "harvest.sock"
    daemon(claims, status, sock)
  of "p4dump":
    if args.len < 2: usage()
    let n = if args.len > 2: parseInt(args[2]) else: DefaultN
    let host = if args.len > 3: args[3] else: "chaoswatcher.local"
    let sock = if args.len > 4: args[4] else: "harvest.sock"
    p4dump(args[1], n, host, sock)
  of "p4restart":
    if args.len < 2: usage()
    let rows = if args.len > 2: parseInt(args[2]) else: 1000
    let cols = if args.len > 3: parseInt(args[3]) else: 1000
    let host = if args.len > 4: args[4] else: "chaoswatcher.local"
    let sock = if args.len > 5: args[5] else: "harvest.sock"
    p4dump(args[1], rows * cols, host, sock, rows, cols)
  of "p4pair":
    p4pair(if args.len > 1: args[1] else: "chaoswatcher.local",
           if args.len > 2: args[2] else: "harvest.sock")
  of "p4unpair":
    p4unpair(if args.len > 1: args[1] else: "chaoswatcher.local")
  of "symbols":     # bits per stored symbol of each source, as dumps and restart files record it
    for s in Sources: echo s.name, " ", symbolBits(s)
  of "p4plain":
    if args.len < 2 or args[1] notin ["on", "off"]: usage()
    p4plain(if args.len > 2: args[2] else: "chaoswatcher.local", args[1] == "on")
  else: usage()
