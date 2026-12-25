## tessa-harvest phase 3: live daemon. Included by harvest.nim (shares Sources and samplers).
##
##   source threads ──chunks──▶ main loop: window stats + online RCT/APT per source
##                                 └─▶ round-robin pool (4096 samples) ‖ stir ─SHA3-512─▶ output buffer
##   main loop also: writes status.json every StatusEvery s, serves bytes on a unix socket.
##
## Credit per sample = min(99% lower bound of the source's last 8192 samples, claim),
## only while the source is warm (a full window seen) and has not failed a health test
## in the last Cooldown seconds. Conditioned output entropy is derived, as in `score`.

import std/[net, math, base64, tables, atomics, sets, deques]
from std/posix import signal, SIGTERM, getpid, kill, exitnow, Pid

const
  AudioChunk = 48000        # samples per audio capture (1 s; each capture is a fresh start)
  FileChunk = 512           # bytes per hwrng read
  CamEvery = 600.0          # seconds between webcam checks
  CamSamples = 65536        # samples per webcam check (about 21 lit frames)
  JitBurst = 1024           # jitter samples per burst (about 5 ms of work)
  DiskBurst = 200           # HDD reads per burst (about 2 s of seeking)
  DiskPause = 10000         # ms between bursts: ~18 reads/s on average, gentle on the backup disk
  JitPause = 100            # ms between jitter bursts (keeps it to about 5% of one core)
  QueueCap = 262144         # max queued samples per credited source; oldest are dropped past this
  StirCap = 4096            # stir sources only give 64 bytes a block, so keep just the freshest
  OutCap = 1 shl 20         # conditioned bytes kept for the socket; oldest dropped past this
  StatusEvery = 10.0        # seconds between status.json writes
  Cooldown = 60.0           # seconds a source sits out after persistent health-test failures
  FailBurst = 3             # failures within FailSpan seconds = persistent (fewer = intermittent)
  FailSpan = 60.0
  DPool = 4096
  DChunk = 64
  DStir = 64
  DMinCredit = 1024.0
  # Online health-test false-alarm rate, log2 per sample. The fleet's 2^-20 is fine for slow
  # sources, but a 48 kHz mic sitting at its claim would then false-alarm about every 22 s.
  # 2^-30 (inside SP 800-90B 4.4's 2^-20 .. 2^-40 range) is about one per 6 h per mic and still
  # trips on a stuck source within a few samples. Offline `harvest score` keeps the fleet's 2^-20.
  OnlineAlpha = -30.0
  GpuRace = "gpu/gpurace"   # relative to the daemon's working directory (race.spv beside it)
  GpuPeriodMs = 1000        # one burst a second ...
  GpuBurst = 32             # ... of 32 dispatches (about 5 ms of GPU, 2048 samples)
  GpuChunk = 2048

type
  Msg = object
    src: int
    data: string
    meta: string            # JSON text for the webcam's room state, else ""
    info: string            # JSON text shown as-is in the status row (P4 link stats), else ""
    err: string

var chan: Channel[Msg]
var stopFlag: bool

# Capture handoff (harvest.sock {"cmd":"capture",...}): the main loop asks a source's own thread
# for N seconds, the thread records them instead of a pool chunk and hands them back. Those
# samples are diverted, never teed: anything posted to Discord is public and must not be pooled.
const
  MaxCapSrc = 32
  CapMaxSeconds = 15
type CapRes = object
  src: int
  ok: bool
  err: string
  pcm: string
var capReq: array[MaxCapSrc, Channel[int]]
var capDone: Channel[CapRes]

# ChaosWatcher media over the USB cable (CHRQ out, CHMD back; see chvs.nim). The main loop
# queues a request, the P4 serial thread writes it to the port and reassembles the reply.
# Nothing here is entropy: CHMD records never reach the pool, and the board keeps the mic
# samples it sends out of its own tap while a capture runs.
const
  MediaPhoto = 1
  MediaAudio = 2
  MediaApi = 3            # dashboard API (CHAP out, CHMD kind 3 back)
  ApiPathMax = 96
  ApiBodyMax = 900
  ApiMaxPending = 4
  BoardMicRate = 16000
type
  BoardReq = object
    id: uint32
    kind, secs: int
    frame: string         # MediaApi: the CHAP frame (unframed); else empty
  BoardRes = object
    id: uint32
    kind: int
    ok: bool
    err: string
    data: string
    via: string           # "usb" or "link"
var boardReq: Channel[BoardReq]       # to the P4 serial thread (USB cable, preferred)
var boardReqLink: Channel[BoardReq]   # to the TCP thread (CWL1 link, encrypted fallback)
var boardDone: Channel[BoardRes]
var linkUp: Atomic[bool]              # a CWL1 session is live and can carry commands
# keys lab (experimental lane): pool input to the CWL1 session keys
var poolHealthy: Atomic[bool]         # set by writeStatus: some credited source is healthy now
var poolSock: array[512, char]        # harvest.sock path, set once before the link thread starts
const PoolOffFile = "pool-keys.off"   # off switch: if this file exists, no pool input (Linux alone)

proc mediaChunk(asmT: var Table[uint32, BoardRes], next: var Table[uint32, int], id: uint32,
                flags, seq: int, data: string) =
  ## One CHMD chunk (either route): append in order, finish on LAST or ERR, hand back.
  if id notin asmT: return             # late chunk of a request we gave up on
  var a = asmT[id]
  var fin = false
  if (flags and 2) != 0:
    a.err = "ChaosWatcher: " & data
    fin = true
  elif seq != next[id]:
    a.err = "lost a chunk (got " & $seq & ", wanted " & $next[id] & ")"
    fin = true
  else:
    a.data.add data
    next[id] = seq + 1
    if (flags and 1) != 0:
      a.ok = true
      fin = true
  if fin:
    if not a.ok: a.data = ""
    boardDone.send a
    asmT.del id
    next.del id
  else:
    asmT[id] = a

proc chrqFrame(id: uint32, kind, secs: int): string =
  ## CHRQ without SYNC/CRC, for the CWL1 link (AES-GCM authenticates it)
  result = "CHRQ"
  for k in [24, 16, 8, 0]: result.add char((id shr k) and 0xff)
  result.add char(kind and 0xff)
  result.add char(secs and 0xff)
  result.add "\0\0"

proc p4Info(p: ChvsParser, usb: int): string =
  let s = p.st
  $(%*{"link_records": s.chvs + s.raw + s.log, "link_chvs": s.chvs, "link_logs": s.log,
       "link_raw_chunks": s.raw, "link_crc_bad": s.crcBad, "link_text_bytes": s.textBytes,
       "usbtime_samples": usb, "serial_frames": s.chvs})

type LinkSt = object
  ## CWL1 (post-quantum encrypted) side of the Wi-Fi listener
  paired: bool
  boardFpr: string
  hsOk, hsFail, plainRefused, unpairedPq, authFail, replay: int
  lastHsMs: float
  lastErr: string
  encrypted: bool                     # the current connection is a CWL1 session
  poolOk, poolFb: int                 # keys lab: handshakes with / without pool input
  poolLast: string                    # last result: "pool" or "fallback: <why>" or "off (pool-keys.off)"
  poolMs: float
  poolUtc: string

proc tcpInfo(p: ChvsTcpParser, peer: string, conns, refused: int, lk: LinkSt, pq: ChvsTcpParser): string =
  $(%*{"tcp_frames": p.st.frames, "tcp_payload": p.st.payload, "tcp_bad_bytes": p.st.badBytes,
       "tcp_connected": peer != "", "tcp_peer": peer, "tcp_conns": conns, "tcp_refused": refused,
       "tcp_port": P4TcpPort,
       "pq": {"paired": lk.paired, "board_fpr": lk.boardFpr, "encrypted_now": lk.encrypted,
              "frames": pq.st.frames, "payload": pq.st.payload, "bad_bytes": pq.st.badBytes,
              "handshakes_ok": lk.hsOk, "handshakes_failed": lk.hsFail,
              "last_handshake_ms": round(lk.lastHsMs * 10) / 10, "last_error": lk.lastErr,
              "plaintext_refused": lk.plainRefused, "pq_while_unpaired": lk.unpairedPq,
              "auth_failed": lk.authFail, "replays": lk.replay,
              "suite": "CWL1: X25519+ML-KEM-1024, ML-DSA-87, AES-256-GCM",
              "pool_input": {"handshakes_with_pool": lk.poolOk, "handshakes_without": lk.poolFb,
                             "last": lk.poolLast, "last_utc": lk.poolUtc,
                             "last_ms": round(lk.poolMs * 100) / 100,
                             "bytes_per_handshake": 64, "off_switch": PoolOffFile,
                             "note": "experimental lane: additional input to OpenSSL's DRBG reseed, zero credit"}}})

type PollFd {.importc: "struct pollfd", header: "<poll.h>", pure, final.} = object
  fd: cint
  events, revents: cshort
proc cPoll(fds: ptr PollFd, n: culong, timeout: cint): cint {.importc: "poll", header: "<poll.h>".}
proc cRecv(fd: cint, buf: pointer, n: csize_t, flags: cint): int {.importc: "recv", header: "<sys/socket.h>".}
var MSG_PEEK {.importc, header: "<sys/socket.h>".}: cint

proc recvSome(s: Socket, buf: var string, ms: int): int =
  ## up to buf.len bytes, whatever has arrived: -1 on timeout, 0 on close. (std/net's recv with a
  ## timeout insists on filling the whole buffer and drops what it read when the timeout hits.)
  var pfd = PollFd(fd: cint(s.getFd), events: 1)          # POLLIN
  let r = cPoll(pfd.addr, 1, cint(ms))
  if r == 0: return -1
  if r < 0: raise newException(OSError, "poll failed")
  result = cRecv(cint(s.getFd), buf[0].addr, csize_t(buf.len), 0)
  if result < 0: raise newException(OSError, "recv failed: " & osErrorMsg(osLastError()))

proc peek4(s: Socket, ms: int): string =
  ## the first 4 bytes of a new connection, left in the socket ("" on timeout or close)
  let until = epochTime() + ms / 1000
  var b = newString(4)
  while epochTime() < until:
    var pfd = PollFd(fd: cint(s.getFd), events: 1)
    if cPoll(pfd.addr, 1, 100) <= 0: continue
    let n = cRecv(cint(s.getFd), b[0].addr, 4, MSG_PEEK)
    if n <= 0: return ""
    if n == 4: return b
  ""

proc loadBoardPk(pk: var string, fpr: var string, mtime: var Time): bool =
  ## keys/cwlink-board.pub exists = paired. Re-read when p4pair changes it.
  let path = P4KeyDir / "cwlink-board.pub"
  if not fileExists(path):
    pk = ""; fpr = ""
    return false
  let m = getLastModificationTime(path)
  if m != mtime or pk.len == 0:
    mtime = m
    pk = readFile(path)
    if pk.len != CwlPkLen:
      pk = ""; fpr = ""
      return false
    var f = newString(32)
    cwlt_fpr(cast[ptr uint8](pk[0].addr), cast[ptr uint8](f[0].addr))
    fpr = toHex(f).toLowerAscii
  true

proc p4TcpThread(idx: int) {.thread.} =
  ## The P4's Wi-Fi sink, one TCP connection, P4TcpPeer only. If the board reconnects while we
  ## still hold a stale connection (Wi-Fi blip), the new one wins.
  ##  - Not paired: bare CHVS frames, into the p4-wifi row (stir only: anyone on the LAN can read
  ##    plaintext, and bytes an observer has seen are not secret entropy).
  ##  - Paired (keys/cwlink-board.pub present): only CWL1. Plaintext is refused outright. After
  ##    the post-quantum handshake each decrypted CHVS frame goes to the board's credited "p4"
  ##    row, through the same board-verdict gate, health tests and share cap as the USB route.
  var server: Socket
  var client: Socket
  var peer = ""
  var p, pq: ChvsTcpParser
  var conns, refused = 0
  var lastFrame, lastInfo = 0.0
  var buf = newString(16384)
  var lk: LinkSt
  var boardPk, idErr = ""
  var pkTime: Time
  var key = newString(32)
  var keyT = newString(32)        # Tessa->board key, for sealed media requests
  var cmdCtr: uint64 = 0
  var lastCtr: uint64 = 0
  var mediaAsm: Table[uint32, BoardRes]
  var mediaNext: Table[uint32, int]
  var tessaPk = newString(CwlPkLen)
  var haveId = false
  var serialIdx = idx
  for j, o in Sources:
    if o.kind == kChvs: serialIdx = j
  proc dropClient() =
    if not client.isNil: client.close()
    client = nil; peer = ""
    lk.encrypted = false
    linkUp.store(false)
    for i in 0 ..< key.len: key[i] = '\0'
    for i in 0 ..< keyT.len: keyT[i] = '\0'
    cmdCtr = 0
    for id, a in mediaAsm:
      boardDone.send BoardRes(id: id, kind: a.kind, via: "link", err: "the encrypted link dropped mid-capture")
    mediaAsm.clear(); mediaNext.clear()
  while not stopFlag:
    try:
      lk.paired = loadBoardPk(boardPk, lk.boardFpr, pkTime)
      if server.isNil:
        server = newSocket(AF_INET, SOCK_STREAM, IPPROTO_TCP, buffered = false)
        server.setSockOpt(OptReuseAddr, true)
        server.bindAddr(Port(P4TcpPort), "0.0.0.0")
        server.listen(4)
        server.getFd.setBlocking(false)
      # take any waiting connection (non-blocking accept)
      while true:
        var c: Socket
        var a: string
        try:
          server.acceptAddr(c, a, flags = {})
        except OSError:
          break
        if a != P4TcpPeer:
          inc refused
          c.close()
          continue
        dropClient()
        c.getFd.setBlocking(true)
        inc conns
        let head = c.peek4(5000)
        if head == "CHVS":
          if lk.paired:
            inc lk.plainRefused          # paired: a plaintext board is an impostor or misconfigured
            lk.lastErr = "plaintext refused (paired)"
            c.close()
            continue
          client = c; peer = a
          p = ChvsTcpParser(st: p.st)    # fresh framing, keep the counters
          lastFrame = epochTime()
        elif head.len == 4:
          if not lk.paired:
            inc lk.unpairedPq
            lk.lastErr = "CWL1 hello but no board key (run harvest p4pair)"
            c.close()
            continue
          if not haveId:
            var e = newString(160)
            haveId = cwlt_identity(P4KeyDir, cast[ptr uint8](tessaPk[0].addr), e.cstring, 160) == 0
            if not haveId:
              idErr = $e.cstring
              lk.lastErr = "identity: " & idErr
              c.close()
              continue
          var ms: cdouble
          var e = newString(160)
          # keys lab: pool bytes into this thread's OpenSSL DRBGs, right before the handshake
          if fileExists(PoolOffFile):
            lk.poolLast = "off (" & PoolOffFile & ")"; lk.poolMs = 0
            inc lk.poolFb
          else:
            var pm: CwltPoolMeta
            var healthy = poolHealthy.load
            var sockC = cast[cstring](poolSock[0].addr)
            when defined(mediaTest):
              # sandbox build only: a fake pool socket and health flag, so the pool path can be
              # exercised without the live harvester's sources (never in the real build)
              let fs = getEnv("CQ_POOL_SOCK")
              if fs.len > 0: sockC = fs.cstring
              if getEnv("CQ_POOL_HEALTHY") == "1": healthy = true
            let pr = cwlt_pool_mix(sockC, cint(healthy), 250, pm.addr)
            lk.poolLast = $cwlt_pool_reason(pr); lk.poolMs = float(pm.ms)
            if pr == 0: inc lk.poolOk else: inc lk.poolFb
          lk.poolUtc = now().utc.format("yyyy-MM-dd'T'HH:mm:ss'Z'")
          let rc = cwlt_handshake2(cint(c.getFd), cast[ptr uint8](boardPk[0].addr),
                                   cast[ptr uint8](key[0].addr), cast[ptr uint8](keyT[0].addr),
                                   ms.addr, e.cstring, 160)
          if rc != 0:
            inc lk.hsFail
            lk.lastErr = "handshake: " & $e.cstring
            c.close()
            continue
          inc lk.hsOk
          lk.lastHsMs = float(ms)
          lk.lastErr = ""
          lk.encrypted = true
          lastCtr = 0
          cmdCtr = 0
          linkUp.store(true)
          client = c; peer = a
          lastFrame = epochTime()
        else:
          c.close()                      # said nothing within 5 s
      if client.isNil:
        sleep(250)
      elif lk.encrypted:
        while true:                     # media requests the USB route couldn't take
          let (has, rq) = boardReqLink.tryRecv()
          if not has: break
          let f = if rq.kind == MediaApi: rq.frame else: chrqFrame(rq.id, rq.kind, rq.secs)
          if cwlt_send_cmd(cint(client.getFd), cast[ptr uint8](keyT[0].addr), cmdCtr.addr,
                           cast[ptr uint8](f[0].unsafeAddr), csize_t(f.len)) == 0:
            mediaAsm[rq.id] = BoardRes(id: rq.id, kind: rq.kind, via: "link")
            mediaNext[rq.id] = 0
          else:
            boardDone.send BoardRes(id: rq.id, kind: rq.kind, via: "link", err: "couldn't send over the encrypted link")
        var n: csize_t
        let rc = cwlt_recv_data(cint(client.getFd), cast[ptr uint8](key[0].addr), lastCtr.addr,
                                cast[ptr uint8](buf[0].addr), csize_t(buf.len), n.addr, 250)
        if rc == 0 and int(n) >= 14 and buf[0 ..< 4] == "CHMD":
          # a sealed media chunk: same header as on USB, no SYNC/CRC (GCM authenticated it)
          let ln = (ord(buf[12]) shl 8) or ord(buf[13])
          if 14 + ln == int(n):
            let id = (uint32(ord(buf[4])) shl 24) or (uint32(ord(buf[5])) shl 16) or
                     (uint32(ord(buf[6])) shl 8) or uint32(ord(buf[7]))
            mediaChunk(mediaAsm, mediaNext, id, ord(buf[9]), (ord(buf[10]) shl 8) or ord(buf[11]),
                       buf[14 ..< int(n)])
          lastFrame = epochTime()
        elif rc == 0:
          var one = ChvsTcpParser(st: pq.st)   # one sealed message = exactly one CHVS frame
          for r in one.feedTcp(buf[0 ..< int(n)]):
            chan.send Msg(src: serialIdx, data: r.data, meta: r.meta)
            lastFrame = epochTime()
          pq.st = one.st
        elif rc < 0:
          if rc == -3: inc lk.authFail
          if rc == -4: inc lk.replay
          lk.lastErr = (case rc
                        of -3: "frame failed authentication"
                        of -4: "replayed frame"
                        of -2: "protocol error"
                        else: "connection closed")
          dropClient()
      else:
        let n = client.recvSome(buf, 250)
        if n == 0:
          dropClient()
        elif n > 0:
          for r in p.feedTcp(buf[0 ..< n]):
            chan.send Msg(src: idx, data: r.data, meta: r.meta)
            lastFrame = epochTime()
      if not client.isNil and epochTime() - lastFrame > P4TcpIdle:
        dropClient()
    except CatchableError as e:
      dropClient()
      if e.msg.contains("Address already in use") or server.isNil:
        if not server.isNil: server.close()
        server = nil
        chan.send Msg(src: idx, err: "tcp " & $P4TcpPort & ": " & e.msg)
        sleep(5000)
    let t = epochTime()
    if t - lastInfo >= 5.0:
      lastInfo = t
      chan.send Msg(src: idx, info: tcpInfo(p, peer, conns, refused, lk, pq))
  dropClient()
  if not server.isNil: server.close()

proc sourceThread(idx: int) {.thread.} =
  let s = Sources[idx]
  var lastCam = -CamEvery
  var hw: File              # hwrng stays open: reopening per read cut the TPM rate about 8x
  var hwOpen = false
  var p4fd: cint = -1       # the P4 port is opened once and held: every open can reset the board
  var diskFails = 0            # P4 log/dump lines not saved since the last good write
  var p4: ChvsParser
  var usbIdx = -1
  var usbN = 0
  var lastInfo = 0.0
  var gp: Process           # gpurace child (kGpu)
  var mediaAsm: Table[uint32, BoardRes]   # P4 media replies being reassembled
  var mediaNext: Table[uint32, int]       # next chunk number expected
  for j, o in Sources:
    if o.kind == kChvsTime: usbIdx = j
  while not stopFlag:
    try:
      case s.kind
      of kChvs:
        if p4fd < 0:
          p4fd = openP4(s.device)
          p4 = ChvsParser()
        while true:                     # media requests from harvest.sock clients
          let (has, rq) = boardReq.tryRecv()
          if not has: break
          let rec = if rq.kind == MediaApi: hostRecord(rq.frame) else: chrqRecord(rq.id, rq.kind, rq.secs)
          if writeP4(p4fd, rec):
            mediaAsm[rq.id] = BoardRes(id: rq.id, kind: rq.kind, via: "usb")
            mediaNext[rq.id] = 0
          else:
            boardDone.send BoardRes(id: rq.id, kind: rq.kind, err: "couldn't write to the ChaosWatcher USB port")
        let got = readP4(p4fd)
        let arrival = monoRawNs()
        if got.len > 0:
          var usb = ""
          for r in p4.feed(got):
            case r.kind
            of rkChvs:
              chan.send Msg(src: idx, data: r.data, meta: r.meta)
              # USB timing candidate: host arrival minus the P4's own clock. The constant offset
              # and slow drift between the two clocks move the high bits; bits 6-13 (64 ns .. 16 us)
              # carry the per-record jitter of USB polling, the CH343 and the host's wakeup.
              let delta = arrival - int64(r.devNs)
              usb.add char((delta shr 6) and 0xff)
            of rkRaw:
              # a lab dump chunk that can't be saved fails that dump only, never the port
              try: discard p4RawAppend(r)
              except CatchableError as e:
                inc diskFails
                if diskFails == 1: echo "harvest daemon: p4 lab dump not saved (", e.msg, "); the port keeps running"
            of rkLog:
              if p4LogAppend(r.data):
                if diskFails > 0:
                  echo "harvest daemon: p4 log writes work again after ", diskFails, " failed"
                  diskFails = 0
              else:
                inc diskFails
                if diskFails == 1: echo "harvest daemon: p4 log line not saved (disk?); the port keeps running"
            of rkMedia:
              mediaChunk(mediaAsm, mediaNext, r.reqId, r.flags, r.seq, r.data)
          if usb.len > 0 and usbIdx >= 0:
            usbN += usb.len
            chan.send Msg(src: usbIdx, data: usb)
        let t = epochTime()
        if t - lastInfo >= 5.0:
          lastInfo = t
          chan.send Msg(src: idx, info: p4Info(p4, usbN))
      of kChvsTime, kChvsWifi:
        return              # fed by the p4 serial thread / the TCP listener
      of kAudio:
        let (want, secs) = capReq[idx].tryRecv()
        if want:
          try:
            capDone.send CapRes(src: idx, ok: true, pcm: recordPcm(s, secs))
          except CatchableError as e:
            capDone.send CapRes(src: idx, ok: false, err: e.msg)
          continue
        chan.send Msg(src: idx, data: dumpAudio(s, AudioChunk, newJObject()))
      of kFile:
        if not hwOpen:
          hw = open(s.device, fmRead)
          hwOpen = true
        var d = newString(FileChunk)
        var off = 0
        while off < FileChunk:
          let got = hw.readBuffer(d[off].addr, FileChunk - off)
          if got <= 0: raise newException(IOError, "short read from " & s.device)
          off += got
        chan.send Msg(src: idx, data: d)
      of kVideo:
        let t = epochTime()
        if t - lastCam >= CamEvery:
          lastCam = t
          var extra = newJObject()
          let d = dumpVideo(s, CamSamples, extra)
          chan.send Msg(src: idx, data: d, meta: $extra)
        else:
          sleep(1000)
      of kDisk:
        chan.send Msg(src: idx, data: dumpDisk(s, DiskBurst, newJObject()))
        sleep(DiskPause)
      of kSys:
        chan.send Msg(src: idx, data: dumpSys(s, 64, newJObject()))
      of kJitter:
        chan.send Msg(src: idx, data: dumpJitter(s, JitBurst, newJObject()))
        sleep(JitPause)
      of kRdrand, kRdseed:
        return              # generated on demand in the main loop
      of kGpu:
        # one long-lived gpurace in stream mode; it gates itself and dies with us (PDEATHSIG)
        if gp.isNil:
          gp = spawnCapture(GpuRace, ["-S", $GpuPeriodMs, "-b", $GpuBurst, "-d", s.device, "-q"])
        var d = newString(GpuChunk)
        let got = gp.outputStream.readData(d[0].addr, GpuChunk)
        if got <= 0:
          let code = gp.waitForExit()
          gp.close(); gp = nil
          raise newException(IOError, "gpurace exited (" & $code & ")")
        d.setLen(got)
        chan.send Msg(src: idx, data: d)
    except CatchableError as e:
      if s.kind == kGpu:
        if not gp.isNil:
          gp.terminate(); discard gp.waitForExit(); gp.close(); gp = nil
        chan.send Msg(src: idx, err: e.msg)
        sleep(60000)        # no such GPU, driver trouble: try again in a minute
        continue
      if hwOpen:
        hw.close()
        hwOpen = false
      if p4fd >= 0:
        discard posixClose(p4fd)
        p4fd = -1
      for id, a in mediaAsm:
        boardDone.send BoardRes(id: id, kind: a.kind, err: "ChaosWatcher USB port went away: " & e.msg)
      mediaAsm.clear(); mediaNext.clear()
      chan.send Msg(src: idx, err: e.msg)
      if s.kind == kChvs and usbIdx >= 0: chan.send Msg(src: usbIdx, err: e.msg)
      sleep(5000)           # back off, then try the device again
  if p4fd >= 0: discard posixClose(p4fd)

type Live = object
  name, role, claimFrom, note: string
  bits: int
  claim: float
  window: string          # last RawWindow samples
  queue: string           # samples waiting for the pool, from qHead on
  qHead: int              # read position in queue (taking from the front used to copy the whole
                          # queue every 64 samples: about a third of the daemon's CPU)
  seen, dropped, errors: int
  rctRun, rctFails, aptFails: int
  rctLast: int
  aptRef, aptHits, aptPos: int
  rctCut, aptCut, aptW: int
  lastFail: float
  failTimes: seq[float]
  lastErr, lastFailInfo, lastFailAt: string
  rejected: bool          # the newest chunk was thrown out by a health test (or while benched)
  lastData: float         # when data last arrived (either P4 route)
  offline: bool           # a removable device (the P4) is unplugged or not answering
  win: Stats
  room: JsonNode
  info: JsonNode
  creditFixed: float      # credit at exactly this (b/sample) instead of min(lb, claim); 0 = off
  shareMax: float         # max fraction of an output block's credited bits from this source; 0 = off
  boardOk, boardBad: int  # P4 blocks the board itself called healthy / not (bad ones are dropped)
  dupBlocks: int          # board blocks seen before (same bytes): dropped, never credited
  recent: HashSet[string] # the last DupWindow board blocks, to spot a repeat
  recentQ: Deque[string]
  boardWhy: string
  capExcluded: int        # bytes captured for harvest.sock clients, kept out of the pool
  captures: int

proc qLen(L: Live): int = L.queue.len - L.qHead

proc qClear(L: var Live) =
  L.queue.setLen(0)
  L.qHead = 0

proc qAdd(L: var Live, d: string, cap = QueueCap): int =
  ## append a chunk; returns how many of the oldest samples were dropped to stay under cap
  if L.qHead > 0:                       # compact once per incoming chunk, not once per take
    L.queue = L.queue[L.qHead .. ^1]
    L.qHead = 0
  L.queue.add d
  result = max(0, L.queue.len - cap)
  L.qHead = result

proc qTake(L: var Live, n: int, dst: var string) =
  let at = dst.len
  dst.setLen(at + n)
  copyMem(dst[at].addr, L.queue[L.qHead].addr, n)
  L.qHead += n

proc healthOk(L: Live, t: float): bool = t - L.lastFail >= Cooldown

proc registerFail(L: var Live, t: float) =
  ## Every failure throws away the samples waiting for the pool. One failure in a busy source
  ## can be a false alarm (alpha = 2^-20 per sample), so only FailBurst failures within FailSpan
  ## seconds bench the source for Cooldown seconds.
  L.qClear()
  L.failTimes.add t
  while L.failTimes.len > 0 and t - L.failTimes[0] > FailSpan: L.failTimes.delete(0)
  if L.failTimes.len > FailBurst: L.failTimes.delete(0)   # only the last FailBurst matter (a stuck
                                                          # source fails every sample)
  if L.failTimes.len >= FailBurst: L.lastFail = t

proc feedHealth(L: var Live, b: int, t: float) =
  ## SP 800-90B 4.4.1 RCT and 4.4.2 APT, online, one sample at a time
  if L.claim <= 0: return
  if b == L.rctLast:
    inc L.rctRun
    if L.rctRun >= L.rctCut:
      inc L.rctFails
      L.lastFailInfo = "rct: " & $L.rctRun & " x " & $b & " in chunk from sample " & $L.seen
      L.lastFailAt = now().utc.format("yyyy-MM-dd'T'HH:mm:ss'Z'")
      registerFail(L, t)
      L.rctRun = 1
  else:
    L.rctLast = b
    L.rctRun = 1
  if L.aptPos == 0:
    L.aptRef = b
    L.aptHits = 1
  elif b == L.aptRef:
    inc L.aptHits
    if L.aptHits == L.aptCut:
      inc L.aptFails
      L.lastFailInfo = "apt: " & $L.aptHits & " x " & $b & " in " & $L.aptW & " in chunk from sample " & $L.seen
      L.lastFailAt = now().utc.format("yyyy-MM-dd'T'HH:mm:ss'Z'")
      registerFail(L, t)
  inc L.aptPos
  if L.aptPos >= L.aptW: L.aptPos = 0

proc credit(L: Live, t: float): float =
  if L.role != "credit" or L.claim <= 0 or L.window.len < RawWindow or not L.healthOk(t): 0.0
  elif L.creditFixed > 0: min(L.win.minHlb, L.creditFixed)
  else: min(L.win.minHlb, L.claim)

proc boardVerdict(meta: string): string =
  ## "" if the P4's own block meta says it was healthy, else why not
  let m = try: parseJson(meta) except CatchableError: return "meta unreadable"
  if not m{"healthy"}.getBool(false): return "board: a source unhealthy"
  if not m{"full_entropy"}.getBool(false): return "board: not full entropy"
  if m{"h_in_bits"}.getFloat(0) < DMinCredit: return "board: credit budget"
  ""

proc writeStatus(path: string, lives: var seq[Live], t, started: float, blocks, gated, outTotal: int,
                 hInSum, hOutSum: float, condWin: string, contrib: JsonNode, sockPath: string,
                 bitsBy: JsonNode = newJObject()) =
  var rows = newJArray()
  for L in lives.mitems:
    while L.failTimes.len > 0 and t - L.failTimes[0] > FailSpan: L.failTimes.delete(0)
  var anyOk = false
  for L in lives:
    if credit(L, t) > 0: anyOk = true     # a credited source with a full window that passes its health tests
  poolHealthy.store(anyOk)
  for L in lives:
    var row = %*{"name": L.name, "role": L.role, "claim_h": L.claim, "bits_per_symbol": L.bits,
                 "samples": L.window.len, "seen": L.seen, "queued": L.qLen,
                 "dropped": L.dropped, "errors": L.errors,
                 "rct_cutoff": L.rctCut, "apt_cutoff": L.aptCut,
                 "rct_fails": L.rctFails, "apt_fails": L.aptFails,
                 "recent_fails": L.failTimes.len,
                 "healthy": L.claim > 0 and L.healthOk(t),
                 "credit_per_symbol": (if L.rejected and L.qLen == 0: 0.0
                                       else: round(credit(L, t) * 1000) / 1000),
                 "rejected": L.rejected,
                 "claim_from": L.claimFrom, "note": L.note}
    if L.captures > 0:
      row["captures"] = %L.captures
      row["captured_excluded"] = %L.capExcluded
    if L.creditFixed > 0: row["credit_fixed"] = %L.creditFixed
    if L.shareMax > 0: row["share_max"] = %L.shareMax
    if L.boardOk + L.boardBad > 0:
      row["board_ok_blocks"] = %L.boardOk
      row["board_unhealthy_blocks"] = %L.boardBad
      if L.boardWhy != "": row["board_last_reason"] = %L.boardWhy
    if L.dupBlocks > 0 or L.boardOk + L.boardBad > 0:
      row["repeated_blocks_dropped"] = %L.dupBlocks
    if L.window.len > 0:
      row["raw_shannon"] = %(round(L.win.shannon * 1000) / 1000)
      row["raw_minH"] = %(round(L.win.minH * 1000) / 1000)
      row["raw_minH_lb"] = %(round(L.win.minHlb * 1000) / 1000)
    if L.lastErr != "": row["last_error"] = %L.lastErr
    if L.lastFailInfo != "":
      row["last_fail"] = %(L.lastFailInfo & " (" & L.lastFailAt & ")")
    if L.info != nil:
      for k, v in L.info: row[k] = v
    if L.room != nil:
      for k in ["dark", "y_mean_lit", "lsb_flip_rate", "frames_lit", "frames_dark", "frames_dup",
                "dy_zero_frac"]:
        if L.room.hasKey(k): row[k] = L.room[k]
      row["dump"] = %("live check " & L.room{"checked"}.getStr(""))
    let st = if L.offline: "offline"
             elif L.lastErr != "" and L.seen == 0: "error"
             elif L.room != nil and L.room{"dark"}.getBool(false): "dark"
             elif L.name == "p4-wifi" and not L.info.isNil and
                  L.info{"pq"}{"paired"}.getBool(false): "paired: plaintext refused"
             elif L.claim <= 0 and L.role == "stir": "stir only"
             elif L.claim <= 0: "unassessed"
             elif not L.healthOk(t): "health fail"
             elif L.rejected and L.qLen == 0: "rejected"
             elif L.window.len < RawWindow: "warming"
             elif L.role == "credit": "credited"
             else: "stir only"
    row["status"] = %st
    rows.add row
  var p4Serial, p4Tcp = 0                 # board-approved P4 blocks per route
  for i, L in lives:
    if Sources[i].kind == kChvs: p4Serial += L.boardOk
    elif Sources[i].kind == kChvsWifi: p4Tcp += L.boardOk
  let emitted = blocks - gated
  let hOut = if emitted > 0: hOutSum / float(emitted) else: 0.0
  var bwin = newSeq[byte](condWin.len)
  for i, c in condWin: bwin[i] = byte(c)
  let cs = stats(bwin, 8)
  var cond = %*{"bytes": condWin.len, "cond_shannon": round(cs.shannon * 1000) / 1000,
                "cond_minH": round(cs.minH * 1000) / 1000, "cond_minH_lb": round(cs.minHlb * 1000) / 1000}
  if condWin.len >= 1280: cond["chiSq"] = %(round(chiSquare(bwin) * 1000) / 1000)
  let res = %*{"node": getHostname(), "utc": now().utc.format("yyyy-MM-dd'T'HH:mm:ss'Z'"),
    "estimator": "mcv-90b-6.3.1", "ci": 0.99, "raw_window": RawWindow, "cond_window": CondWindow,
    "alg": "sha3-512", "basis": "live daemon, up " & $int(t - started) & " s",
    "socket": sockPath, "sources": rows,
    "pool": {"pool_samples": DPool, "blocks": blocks, "blocks_gated": gated,
             "min_credit_bits": DMinCredit, "contributed_samples": contrib,
             "credited_bits_by_source": bitsBy,
             "p4_credited_serial": p4Serial, "p4_stir_tcp": p4Tcp,
             "h_in_bits": round((if emitted > 0: hInSum / float(emitted) else: 0.0) * 1000) / 1000,
             "h_out_bits": round(hOut * 1000) / 1000, "minH": round(hOut / 64.0 * 1000) / 1000,
             "minH_basis": "sp800-90b-3.1.5.1.2", "full_entropy": emitted > 0 and hOut >= condOutputEntropy(1e9) - 1e-6,
             "out_bytes_total": outTotal},
    "conditioned": cond}
  let tmp = path & ".tmp"
  let text = res.pretty & "\n"
  writeFile(tmp, text)
  # writeFile doesn't notice a short write (full disk): never rename a cut-off file into place
  if getFileSize(tmp) != text.len:
    raise newException(IOError, "status.json.tmp is " & $getFileSize(tmp) & " of " & $text.len & " bytes (disk full?)")
  moveFile(tmp, path)       # atomic rename, so the bot never reads half a file

const DupWindow = 65536      # board blocks remembered for the repeat check (about 9 h at 2 a second)
const ClientLineMs = 150      # how long a new harvest.sock client gets to send its request line
var statusFailing = false   # main thread only

proc writeStatusSafe(path: string, lives: var seq[Live], t, started: float, blocks, gated, outTotal: int,
                     hInSum, hOutSum: float, condWin: string, contrib: JsonNode, sockPath: string,
                     bitsBy: JsonNode) =
  ## status.json is for the bot and the dash; failing to write it (full disk, say) must never
  ## stop the harvester. Log once when it starts failing and once when it works again.
  try:
    writeStatus(path, lives, t, started, blocks, gated, outTotal, hInSum, hOutSum, condWin,
                contrib, sockPath, bitsBy)
    if statusFailing:
      echo "harvest daemon: status.json written again"
      statusFailing = false
  except CatchableError as e:
    if not statusFailing:
      echo "harvest daemon: can't write status.json (", e.msg, "); still serving"
      statusFailing = true
    try: removeFile(path & ".tmp")     # don't leave a half-written temp file behind
    except CatchableError: discard

proc cpuStir(kind: Kind, n: int): string =
  var v: culonglong
  result = newStringOfCap(n + 8)
  var tries = 0
  while result.len < n and tries < 10000:
    inc tries
    let ok = if kind == kRdrand: rdrand64(v.addr) else: rdseed64(v.addr)
    if ok == 0: continue
    for b in 0 ..< 8: result.add char((v shr (8 * b)) and 0xff)
  if result.len > n: result.setLen(n)

proc daemon(claimsPath, statusPath, sockPath: string) =
  let claims = parseFile(claimsPath)["sources"]
  var lives: seq[Live]
  for s in Sources:
    let c = claims{s.name}
    let claim = if c.isNil: 0.0 else: c{"h"}.getFloat(0)
    let role = if c.isNil: "stir" else: c{"role"}.getStr("credit")
    let bits = symbolBits(s)
    let w = if bits == 1: 1024 else: 512
    lives.add Live(name: s.name, role: role, bits: bits, claim: claim, aptW: w,
                   claimFrom: (if c.isNil: "" else: c{"from"}.getStr("")),
                   note: (if c.isNil: "" else: c{"note"}.getStr("")),
                   rctCut: (if claim > 0: rctCutoff(claim, OnlineAlpha) else: 0),
                   aptCut: (if claim > 0: aptCutoff(claim, w, OnlineAlpha) else: 0), rctLast: -1,
                   lastFail: -1e9,
                   creditFixed: (if c.isNil: 0.0 else: c{"credit_fixed"}.getFloat(0)),
                   shareMax: (if c.isNil: 0.0 else: c{"share_max"}.getFloat(0)))
  # refuse to start twice; otherwise clear a stale socket left by a crash
  let probe = newSocket(AF_UNIX, SOCK_STREAM, IPPROTO_IP)
  var busy = false
  try:
    probe.connectUnix(sockPath)
    busy = true
  except OSError: discard
  probe.close()
  if busy: quit "harvest daemon: another daemon is already serving " & sockPath
  removeFile(sockPath)
  let server = newSocket(AF_UNIX, SOCK_STREAM, IPPROTO_IP)
  server.bindUnix(sockPath)
  server.listen()
  server.getFd.setBlocking(false)

  # only now touch the devices, so a refused second start never opens a mic
  chan.open()
  capDone.open()
  boardReq.open()
  boardReqLink.open()
  boardDone.open()
  var nextMediaId = uint32(getpid()) shl 16    # distinct across daemon restarts
  var p4Idx = -1
  for i, s in Sources:
    if s.kind == kChvs: p4Idx = i
  for i in 0 ..< min(Sources.len, MaxCapSrc): capReq[i].open()
  type Pending = object
    client: Socket
    src: int
    deadline: float
    mediaId: uint32       # ChaosWatcher request (src = -1 media, -2 dashboard API), else 0
    mkind: int            # ChaosWatcher: MediaPhoto / MediaAudio / MediaApi
  var pending: seq[Pending]
  # ChaosWatcher photo/audio go one at a time (the board has a single media worker): the one on
  # the wire is mediaInflight, the rest wait in mediaQ instead of being refused as busy, so a bot
  # capture slots in between the dashboard's back-to-back photos and clips.
  var mediaQ: seq[BoardReq]
  var mediaInflight = 0'u32
  const MediaQMax = 3
  var threads: seq[Thread[int]]
  threads.setLen(Sources.len)
  for i, s in Sources:
    if s.kind notin {kRdrand, kRdseed, kChvsTime, kChvsWifi}: createThread(threads[i], sourceThread, i)
  block:
    let sp = absolutePath(sockPath)
    for i in 0 ..< min(sp.len, poolSock.len - 1): poolSock[i] = sp[i]
  var tcpThr: Thread[int]
  var tcpOn = false
  for i, s in Sources:
    if s.kind == kChvsWifi:
      createThread(tcpThr, p4TcpThread, i)
      tcpOn = true
  setControlCHook(proc() {.noconv.} = stopFlag = true)
  signal(SIGTERM, proc(sig: cint) {.noconv.} = stopFlag = true)

  let started = epochTime()
  var lastStatus = 0.0
  var outBuf, condWin: string
  var blocks, gated, outTotal, rr = 0
  var hInSum, hOutSum = 0.0
  var contrib = newJObject()
  var pool = newStringOfCap(DPool + 4 * DStir)
  var hIn = 0.0
  var hCapped = 0.0       # credited bits this block from sources with a share cap
  var bitsBy = newJObject()  # credited bits per source, emitted blocks only
  var blockBits = newJObject()
  echo "harvest daemon: ", Sources.len, " sources, status ", statusPath, ", socket ", sockPath
  while not stopFlag:
    let t = epochTime()
    # 1. drain source chunks
    var gotAny = false
    while true:
      let (ok, m) = chan.tryRecv()
      if not ok: break
      gotAny = true
      var L = addr lives[m.src]
      if m.err != "":
        inc L.errors
        L.lastErr = m.err
        # the P4 has two routes: the serial port being absent is not "offline" while Wi-Fi delivers
        if m.err.startsWith("offline") and t - L.lastData > 30: L.offline = true
        continue
      if m.info != "":
        if L.info.isNil: L.info = newJObject()
        for k, v in parseJson(m.info): L.info[k] = v     # serial and tcp threads report separately
        continue
      L.lastData = t
      if L.offline:
        L.offline = false
        L.lastErr = ""
      if Sources[m.src].kind in {kChvs, kChvsWifi}:
        # dual conditioning: the board conditioned this block; take it only if the board's own
        # health tests and credit gate passed it. Otherwise it never reaches the queue.
        let why = if m.meta == "": "no board meta" else: boardVerdict(m.meta)
        if why != "":
          inc L.boardBad
          L.boardWhy = why
          L.seen += m.data.len
          continue
        # A block that arrives twice (over USB and over the link, or a replay) is the same
        # entropy: the first copy counts, every repeat is dropped. This can
        # only lower credit. 64 random bytes repeat by chance with probability 2^-512.
        if m.data in L.recent:
          inc L.dupBlocks
          L.seen += m.data.len
          continue
        L.recent.incl m.data
        L.recentQ.addLast m.data
        if L.recentQ.len > DupWindow: L.recent.excl L.recentQ.popFirst()
        inc L.boardOk
      elif m.meta != "":
        L.room = parseJson(m.meta)
        L.room["checked"] = %now().utc.format("yyyy-MM-dd'T'HH:mm:ss'Z'")
      let failsBefore = L.rctFails + L.aptFails
      for c in m.data: feedHealth(L[], ord(c), t)
      let chunkFailed = L.rctFails + L.aptFails > failsBefore
      L.seen += m.data.len
      L.window.add m.data
      if L.window.len > RawWindow: L.window = L.window[^RawWindow .. ^1]
      var bw = newSeq[byte](L.window.len)
      for i, c in L.window: bw[i] = byte(c)
      L.win = stats(bw, L.bits)
      L.rejected = L.role == "credit" and L.claim > 0 and (chunkFailed or not L[].healthOk(t))
      if L.role == "credit" and L[].healthOk(t) and not chunkFailed:
        L.dropped += L[].qAdd(m.data)
      elif L.role == "credit" and not L[].healthOk(t):
        L[].qClear()        # never pool samples from a benched source
      # stir sources with a health-test reference claim (the P4) are only stirred while healthy
      if L.role == "stir" and (L.claim <= 0 or (L[].healthOk(t) and not chunkFailed)):
        discard L[].qAdd(m.data, StirCap)

    # 2. build blocks round-robin from credited sources that have samples
    while true:
      var progressed = false
      let base = rr
      for step in 0 ..< lives.len:
        let i = (base + step) mod lives.len
        let cr = credit(lives[i], t)
        if cr <= 0 or lives[i].qLen == 0: continue
        var take = min(min(DChunk, lives[i].qLen), DPool - pool.len)
        if lives[i].shareMax > 0:
          # never let this source carry more than shareMax of the block's credited bits:
          # capped / (others + capped) <= s  <=>  capped <= s/(1-s) * others
          let others = hIn - hCapped
          let room = lives[i].shareMax / (1 - lives[i].shareMax) * others - hCapped
          take = min(take, int(room / cr))
          if take <= 0: continue
          hCapped += float(take) * cr
        lives[i].qTake(take, pool)
        hIn += float(take) * cr
        blockBits[lives[i].name] = %(blockBits{lives[i].name}.getFloat(0) + float(take) * cr)
        contrib[lives[i].name] = %(contrib{lives[i].name}.getInt(0) + take)
        progressed = true
        rr = i + 1
        if pool.len >= DPool: break
      if pool.len >= DPool:
        for i, s in Sources:
          if lives[i].role != "stir": continue
          if s.kind in {kRdrand, kRdseed}:
            let st = cpuStir(s.kind, DStir)
            pool.add st
            # cpu stir sources get the same window stats and health tests as the rest
            for c in st: feedHealth(lives[i], ord(c), t)
            lives[i].seen += st.len
            lives[i].window.add st
            if lives[i].window.len > RawWindow: lives[i].window = lives[i].window[^RawWindow .. ^1]
            if blocks mod 64 == 0:
              var bw = newSeq[byte](lives[i].window.len)
              for j, c in lives[i].window: bw[j] = byte(c)
              lives[i].win = stats(bw, 8)
          elif lives[i].qLen >= DStir:
            lives[i].qTake(DStir, pool)
        inc blocks
        if hIn >= DMinCredit:
          var pb = newSeq[byte](pool.len)
          for i, c in pool: pb[i] = byte(c)
          let d = sha3_512(pb)
          for b in d:
            outBuf.add char(b)
            condWin.add char(b)
          outTotal += 64
          hInSum += hIn
          for k, v in blockBits: bitsBy[k] = %(bitsBy{k}.getFloat(0) + v.getFloat)
          hOutSum += condOutputEntropy(hIn)
          if condWin.len > CondWindow: condWin = condWin[^CondWindow .. ^1]
          if outBuf.len > OutCap: outBuf = outBuf[^OutCap .. ^1]
        else:
          inc gated
        for i in 0 ..< pool.len: pool[i] = '\0'   # wipe raw input
        pool.setLen(0)
        hIn = 0
        hCapped = 0
        blockBits = newJObject()
      if not progressed: break

    # 3. serve the socket: client sends "N\n", gets up to N conditioned bytes, each byte once
    # (close the client only if accept gave us one: a fresh Socket holds fd 0, and closing that
    #  every loop used to close whatever file the threads had just opened as fd 0)
    var client: Socket
    new(client)
    var accepted = false
    try:
      server.accept(client)
      accepted = true
      # local clients send their one line right after connecting; a silent one must not hold the
      # main loop (it used to wait 1 s per such client), so give it ClientLineMs and move on
      let line = client.recvLine(timeout = ClientLineMs).strip()
      if line.startsWith("{"):
        # {"cmd":"capture","kind":"audio","source":"mic-usb","seconds":5}
        var reply = ""
        try:
          let j = parseJson(line)
          let src = j{"source"}.getStr("")
          let secs = j{"seconds"}.getInt(5)
          let kind = j{"kind"}.getStr("")
          var idx = -1
          for i, s in Sources:
            if s.name == src and s.kind == kAudio and i < MaxCapSrc: idx = i
          if j{"cmd"}.getStr("") == "api":
            # {"cmd":"api","method":"GET"|"POST","path":"/api/stats","body":"{...}"}
            # The tailnet dashboard's settings and stats: USB first, else the CWL1 tunnel.
            let meth = j{"method"}.getStr("GET")
            let path = j{"path"}.getStr("")
            let body = j{"body"}.getStr("")
            var napi = 0
            for p in pending:
              if p.src == -2: inc napi
            if p4Idx < 0:
              reply = $(%*{"ok": false, "error": "no ChaosWatcher source configured"})
            elif lives[p4Idx].offline and not linkUp.load:
              reply = $(%*{"ok": false, "error": "the ChaosWatcher isn't on USB and the encrypted link is down"})
            elif meth notin ["GET", "POST"] or not path.startsWith("/api/") or
                 path.len > ApiPathMax or body.len > ApiBodyMax or
                 (meth == "GET" and body.len > 0):
              reply = $(%*{"ok": false, "error": "bad api request"})
            elif napi >= ApiMaxPending:
              reply = $(%*{"ok": false, "error": "too many api requests waiting"})
            else:
              inc nextMediaId
              let rq = BoardReq(id: nextMediaId, kind: MediaApi,
                                frame: chapFrame(nextMediaId, meth == "POST", path, body))
              if not lives[p4Idx].offline: boardReq.send rq
              else: boardReqLink.send rq
              pending.add Pending(client: client, src: -2, deadline: t + 10.0,
                                  mediaId: nextMediaId, mkind: MediaApi)
              accepted = false
          elif j{"cmd"}.getStr("") != "capture":
            reply = $(%*{"ok": false, "error": "bad request"})
          elif src == "chaoswatcher":
            # {"cmd":"capture","kind":"photo"|"audio","source":"chaoswatcher","seconds":5}
            var photoId = 0'u32          # a photo already on its way or waiting: share it
            for p in pending:
              if p.src == -1 and p.mkind == MediaPhoto: photoId = p.mediaId
            let busy = mediaQ.len >= MediaQMax
            if p4Idx >= 0 and kind == "photo" and photoId != 0:
              pending.add Pending(client: client, src: -1, deadline: t + 20.0,
                                  mediaId: photoId, mkind: MediaPhoto)
              accepted = false
            elif p4Idx < 0:
              reply = $(%*{"ok": false, "error": "no ChaosWatcher source configured"})
            elif lives[p4Idx].offline and not linkUp.load:
              reply = $(%*{"ok": false, "error": "the ChaosWatcher isn't on USB and the encrypted link is down"})
            elif kind notin ["photo", "audio"]:
              reply = $(%*{"ok": false, "error": "the ChaosWatcher does photo or audio"})
            elif kind == "audio" and (secs < 1 or secs > CapMaxSeconds):
              reply = $(%*{"ok": false, "error": "seconds must be 1.." & $CapMaxSeconds})
            elif busy:
              reply = $(%*{"ok": false, "error": "chaoswatcher is already capturing"})
            else:
              inc nextMediaId
              let mk = if kind == "photo": MediaPhoto else: MediaAudio
              let rq = BoardReq(id: nextMediaId, kind: mk, secs: (if mk == MediaAudio: secs else: 0))
              var wait = if mk == MediaAudio: float(secs) + 20 else: 20.0
              if mediaInflight == 0:
                if not lives[p4Idx].offline: boardReq.send rq   # USB first
                else: boardReqLink.send rq                      # else the CWL1 tunnel, never plaintext
                mediaInflight = rq.id
              else:
                mediaQ.add rq
                wait += 20.0 * float(mediaQ.len) + 15.0         # time for the ones ahead of it
              pending.add Pending(client: client, src: -1, deadline: t + wait, mediaId: nextMediaId, mkind: mk)
              accepted = false
          elif kind != "audio":
            reply = $(%*{"ok": false, "error": "only audio captures are served here"})
          elif idx < 0:
            reply = $(%*{"ok": false, "error": "no audio source named " & src})
          elif secs < 1 or secs > CapMaxSeconds:
            reply = $(%*{"ok": false, "error": "seconds must be 1.." & $CapMaxSeconds})
          else:
            var busy = false
            for p in pending:
              if p.src == idx: busy = true
            if busy:
              reply = $(%*{"ok": false, "error": src & " is already capturing"})
            else:
              capReq[idx].send secs
              pending.add Pending(client: client, src: idx, deadline: t + float(secs) + 20)
              accepted = false          # kept open until the source thread answers
        except JsonParsingError, KeyError, ValueError:
          reply = $(%*{"ok": false, "error": "bad request"})
        if reply != "": client.send(reply & "\n")
      else:
        let want = try: max(0, min(parseInt(line), 65536)) except ValueError: 0
        let n = min(want, outBuf.len)
        if n > 0:
          client.send(outBuf[0 ..< n])
          outBuf = outBuf[n .. ^1]
    except OSError, TimeoutError: discard
    if accepted: client.close()

    # 3b. finished captures: WAV back to the waiting client, the samples themselves never pooled
    while true:
      let (ok, r) = capDone.tryRecv()
      if not ok: break
      var k = -1
      for i, p in pending:
        if p.src == r.src: k = i
      var L = addr lives[r.src]
      if r.ok:
        inc L.captures
        L.capExcluded += r.pcm.len
      if k < 0: continue
      let s = Sources[r.src]
      let msg = if r.ok:
          $(%*{"ok": true, "mime": "audio/wav", "name": s.name & ".wav", "rate": s.rate,
               "channels": s.channels, "bytes": r.pcm.len,
               "data": base64.encode(wavFile(r.pcm, s.rate, s.channels))})
        else: $(%*{"ok": false, "error": r.err})
      try: pending[k].client.send(msg & "\n")
      except OSError: discard
      pending[k].client.close()
      pending.delete(k)
    # 3c. finished ChaosWatcher media: JPEG or WAV back over the socket, never pooled
    while true:
      let (ok, r) = boardDone.tryRecv()
      if not ok: break
      if r.id == mediaInflight: mediaInflight = 0
      if r.ok and p4Idx >= 0 and r.kind != MediaApi:
        inc lives[p4Idx].captures
        lives[p4Idx].capExcluded += r.data.len
      var any = false
      for p in pending:
        if p.src < 0 and p.mediaId == r.id: any = true
      if not any: continue
      let msg =
        if not r.ok: $(%*{"ok": false, "error": r.err})
        elif r.kind == MediaApi:
          if r.data.len < 2:
            $(%*{"ok": false, "error": "the ChaosWatcher sent a short API reply"})
          else:
            $(%*{"ok": true, "status": (ord(r.data[0]) shl 8) or ord(r.data[1]),
                 "body": r.data[2 .. ^1], "transport": r.via})
        elif r.kind == MediaPhoto:
          if r.data.len < 4 or r.data[0] != '\xFF' or r.data[1] != '\xD8':
            $(%*{"ok": false, "error": "the ChaosWatcher sent something that isn't a JPEG"})
          else:
            $(%*{"ok": true, "mime": "image/jpeg", "name": "chaoswatcher.jpg", "bytes": r.data.len,
                 "transport": r.via, "data": base64.encode(r.data)})
        else:
          $(%*{"ok": true, "mime": "audio/wav", "name": "chaoswatcher.wav", "rate": BoardMicRate,
               "channels": 1, "bytes": r.data.len, "transport": r.via,
               "data": base64.encode(wavFile(r.data, BoardMicRate, 1))})
      var k = 0
      while k < pending.len:
        if pending[k].src < 0 and pending[k].mediaId == r.id:
          try: pending[k].client.send(msg & "\n")
          except OSError: discard
          pending[k].client.close()
          pending.delete(k)
        else: inc k
    var i = 0
    while i < pending.len:
      if t > pending[i].deadline:
        if pending[i].src == -1 and pending[i].mediaId == mediaInflight:
          mediaInflight = 0               # the board never answered: let the next one go
        try: pending[i].client.send($(%*{"ok": false, "error": "capture timed out"}) & "\n")
        except OSError: discard
        pending[i].client.close()
        pending.delete(i)
      else: inc i
    # next waiting ChaosWatcher capture, if its asker is still there
    while mediaInflight == 0 and mediaQ.len > 0:
      let rq = mediaQ[0]
      mediaQ.delete(0)
      var waited = false
      for p in pending:
        if p.src == -1 and p.mediaId == rq.id: waited = true
      if not waited: continue
      if p4Idx >= 0 and not lives[p4Idx].offline: boardReq.send rq
      elif linkUp.load: boardReqLink.send rq
      else:
        boardDone.send BoardRes(id: rq.id, kind: rq.kind, err: "the ChaosWatcher isn't on USB and the encrypted link is down")
        continue
      mediaInflight = rq.id

    # 4. status
    if t - lastStatus >= StatusEvery:
      lastStatus = t
      writeStatusSafe(statusPath, lives, t, started, blocks, gated, outTotal, hInSum, hOutSum,
                      condWin, contrib, sockPath, bitsBy)
    if not gotAny: sleep(50)

  # clean stop (SIGTERM or Ctrl-C): final status, drop the socket, let captures finish
  echo "harvest daemon: stopping"
  writeStatusSafe(statusPath, lives, epochTime(), started, blocks, gated, outTotal, hInSum, hOutSum,
                  condWin, contrib, sockPath, bitsBy)
  server.close()
  removeFile(sockPath)
  for b in mitems(outBuf): b = '\0'
  let deadline = epochTime() + 3.0      # audio threads end within one capture (about 1 s)
  for i, s in Sources:
    if s.kind in {kAudio, kFile}:
      while threads[i].running and epochTime() < deadline: sleep(50)
  if tcpOn:                             # closes the listening socket so a restart can rebind
    while tcpThr.running and epochTime() < deadline: sleep(50)
  # A capture that never returns (the H4 webcam mic's arecord can block forever when the camera
  # is in a bad state) used to keep the daemon from exiting: quit waited on that thread. Stop our
  # own children (arecord, v4l2-ctl, gpurace) and leave with _exit: status and socket are done.
  let me = getpid()
  for kd in walkDirs("/proc/[0-9]*"):
    try:
      let st = readFile(kd / "stat")
      let fields = st[st.rfind(')') + 2 .. ^1].splitWhitespace()
      if fields.len > 1 and parseInt(fields[1]) == int(me):
        discard kill(Pid(parseInt(kd.extractFilename)), SIGTERM)
    except CatchableError: discard
  exitnow(0)
