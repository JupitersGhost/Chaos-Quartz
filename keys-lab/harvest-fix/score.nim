## tessa-harvest scoring: per-source raw stats, health tests, SHA3-512 conditioning.
## Mirrors the fleet's reporting model (ChaosWatcher / Kagura):
##   measured telemetry (Shannon, MCV point + 99% lower bound) is never a claim;
##   credit = min(window lower bound, offline-assessed claim);
##   conditioned output entropy is DERIVED (SP 800-90B 3.1.5.1.2), not estimated.

import std/[os, json, math, algorithm, times, nativesockets]
import sha3

const
  RawWindow* = 8192         # fleet raw scoring window (samples)
  CondWindow* = 16384       # fleet conditioned-output window (bytes)
  PoolSamples = 4096        # raw samples per conditioned block
  Chunk = 64                # round-robin chunk taken from each source
  StirBytes = 64            # bytes taken from each stir-only source per block
  MinCredit = 1024.0        # gate: credited bits a block needs (2x SHA3-512 output)
  OutBits = 512.0           # SHA3-512 output width = narrowest internal width
  Alpha = -20.0             # health-test false-positive rate, log2 (alpha = 2^-20)
  Z99 = 2.5758293035489     # one-sided 99% bound, as used by 90B 6.3.1

type
  Stats* = object
    n*: int
    shannon*, minH*, minHlb*: float

proc stats*(data: openArray[byte], bits: int): Stats =
  ## Shannon and SP 800-90B 6.3.1 MCV over `data`, symbols of `bits` bits.
  var counts: array[256, int]
  for b in data: inc counts[int(b)]
  let n = data.len
  result.n = n
  if n < 2: return
  var mx = 0
  for c in counts:
    if c > 0:
      let p = c / n
      result.shannon -= p * log2(p)
    mx = max(mx, c)
  let p = mx / n
  let pu = min(1.0, p + Z99 * sqrt(p * (1 - p) / float(n - 1)))
  result.minH = min(float(bits), -log2(p))
  result.minHlb = min(float(bits), -log2(pu))

proc chiSquare*(data: openArray[byte]): float =
  var counts: array[256, int]
  for b in data: inc counts[int(b)]
  let e = data.len / 256
  for c in counts: result += (float(c) - e) * (float(c) - e) / e

proc rctCutoff*(h: float, alpha = Alpha): int = 1 + int(ceil(-alpha / h))

proc aptCutoff*(h: float, w: int, alpha = Alpha): int =
  ## B = 1 (the reference sample) + matches among the other w-1 samples, so the cutoff is
  ## 1 + smallest k with P(X <= k) >= 1 - alpha, X ~ Binomial(w-1, 2^-h)
  let p = pow(2.0, -h)
  let t = w - 1
  let target = 1.0 - pow(2.0, alpha)
  var cdf = 0.0
  for k in 0 .. t:
    let lp = lgamma(float(t + 1)) - lgamma(float(k + 1)) - lgamma(float(t - k + 1)) +
             float(k) * ln(p) + float(t - k) * ln(1 - p)
    cdf += exp(lp)
    if cdf >= target: return k + 1
  w

proc health(data: openArray[byte], h: float, bits: int): (int, int) =
  ## counts RCT and APT failures over the whole sequence
  if h <= 0 or data.len == 0: return (0, 0)
  let w = if bits == 1: 1024 else: 512
  let rc = rctCutoff(h)
  let ac = aptCutoff(h, w)
  var rctFails, aptFails = 0
  var run = 1
  for i in 1 ..< data.len:
    if data[i] == data[i-1]:
      inc run
      if run == rc: inc rctFails
    else: run = 1
  var i = 0
  while i + w <= data.len:
    var hits = 0
    for j in i ..< i + w:
      if data[j] == data[i]: inc hits
    if hits >= ac: inc aptFails
    i += w
  (rctFails, aptFails)

proc condOutputEntropy*(hIn: float): float =
  ## SP 800-90B 3.1.5.1.2 with n = nw = 512 (fleet form): min(h_in, n' - log2 U)
  let n2 = OutBits
  let u = 1.0 + sqrt(2.0 * n2 * ln(2.0))
  min(hIn, n2 - log2(u))

proc latestDump(dir, name: string): string =
  ## newest "NAME-YYYYMMDD-HHMMSS.json" in dir (timestamps sort as text)
  var found: seq[string]
  for f in walkFiles(dir / (name & "-*.json")):
    let tail = f.extractFilename[name.len + 1 .. ^1]
    if tail.len == 20 and tail[8] == '-': found.add f
  if found.len == 0: return ""
  found.sort()
  found[^1]

proc readBytes(path: string): seq[byte] =
  let s = readFile(path)
  result = newSeq[byte](s.len)
  if s.len > 0: copyMem(result[0].addr, s[0].unsafeAddr, s.len)

proc round3(x: float): float = round(x * 1000) / 1000

type Src = object
  name, role: string
  bits: int
  data: seq[byte]
  credit: float      # credited bits per sample
  cursor: int

proc score*(dir, claimsPath, outPath: string) =
  let claims = parseFile(claimsPath)
  var res = %*{"node": getHostname(), "utc": now().utc.format("yyyy-MM-dd'T'HH:mm:ss'Z'"),
               "estimator": "mcv-90b-6.3.1", "ci": 0.99, "raw_window": RawWindow,
               "cond_window": CondWindow, "alg": "sha3-512", "claims_file": claimsPath,
               "basis": "offline dumps (phase 1); live daemon is phase 3"}
  var srcs: seq[Src]
  var rows = newJArray()
  for name, c in claims["sources"]:
    let role = c{"role"}.getStr("credit")
    let claimH = c{"h"}.getFloat(0)
    var row = %*{"name": name, "role": role, "claim_h": claimH,
                 "claim_from": c{"from"}.getStr(""), "note": c{"note"}.getStr("")}
    let meta = latestDump(dir, name)
    if meta == "":
      row["status"] = %"no dump"
      rows.add row
      continue
    let m = parseFile(meta)
    let bits = m{"bits_per_symbol"}.getInt(8)
    row["bits_per_symbol"] = %bits
    row["dump"] = %meta.extractFilename.changeFileExt("")
    for k in ["dark", "y_mean_lit", "lsb_flip_rate", "frames_lit", "frames_dark"]:
      if m.hasKey(k): row[k] = m[k]
    let bin = meta.changeFileExt("bin")
    if not fileExists(bin):
      row["status"] = %(if m{"dark"}.getBool(false): "dark" else: "no samples")
      row["credit_per_symbol"] = %0.0
      rows.add row
      continue
    let data = readBytes(bin)
    let win = stats(data.toOpenArray(0, min(data.len, RawWindow) - 1), bits)
    let full = stats(data, bits)
    let (rf, af) = health(data, claimH, bits)
    let healthy = claimH > 0 and rf == 0 and af == 0
    var credit = 0.0
    if role == "credit" and healthy: credit = min(win.minHlb, claimH)
    row["samples"] = %data.len
    row["raw_shannon"] = %round3(win.shannon)
    row["raw_minH"] = %round3(win.minH)
    row["raw_minH_lb"] = %round3(win.minHlb)
    row["full_minH"] = %round3(full.minH)
    row["full_minH_lb"] = %round3(full.minHlb)
    row["rct_cutoff"] = %(if claimH > 0: rctCutoff(claimH) else: 0)
    row["apt_cutoff"] = %(if claimH > 0: aptCutoff(claimH, if bits == 1: 1024 else: 512) else: 0)
    row["rct_fails"] = %rf
    row["apt_fails"] = %af
    row["healthy"] = %healthy
    row["credit_per_symbol"] = %round3(credit)
    row["status"] = %(if claimH <= 0: "unassessed" elif not healthy: "health fail"
                      elif role == "credit": "credited" else: "stir only")
    rows.add row
    if role == "credit" and credit > 0 or role == "stir":
      srcs.add Src(name: name, role: role, bits: bits, data: data, credit: credit)
  res["sources"] = rows

  # ── conditioning: round-robin pool from credited sources, stir from the rest ──
  var condOut: seq[byte]
  var blocks, gated = 0
  var hInSum, hOutSum = 0.0
  var contrib = newJObject()
  let credited = block:
    var s: seq[int]
    for i, x in srcs:
      if x.role == "credit": s.add i
    s
  var k = 0                 # round-robin position carries across blocks, so shares stay even
  if credited.len > 0:
    block outer:
      while condOut.len < CondWindow:
        var pool: seq[byte]
        var hIn = 0.0
        while pool.len < PoolSamples:
          let si = credited[k mod credited.len]
          inc k
          let take = min(Chunk, PoolSamples - pool.len)
          if srcs[si].cursor + take > srcs[si].data.len: break outer
          for j in 0 ..< take: pool.add srcs[si].data[srcs[si].cursor + j]
          srcs[si].cursor += take
          hIn += float(take) * srcs[si].credit
          contrib[srcs[si].name] = %(contrib{srcs[si].name}.getInt(0) + take)
        for x in srcs.mitems:
          if x.role == "stir" and x.cursor + StirBytes <= x.data.len:
            for j in 0 ..< StirBytes: pool.add x.data[x.cursor + j]
            x.cursor += StirBytes
        inc blocks
        if hIn < MinCredit:
          inc gated
          continue
        let d = sha3_512(pool)
        for b in d: condOut.add b
        hInSum += hIn
        hOutSum += condOutputEntropy(hIn)
  let emitted = blocks - gated
  let hOut = if emitted > 0: hOutSum / float(emitted) else: 0.0
  res["pool"] = %*{"pool_samples": PoolSamples, "blocks": blocks, "blocks_gated": gated,
                   "min_credit_bits": MinCredit, "contributed_samples": contrib,
                   "h_in_bits": round3(if emitted > 0: hInSum / float(emitted) else: 0.0),
                   "h_out_bits": round3(hOut), "minH": round3(hOut / 64.0),
                   "minH_basis": "sp800-90b-3.1.5.1.2",
                   "full_entropy": hOut >= condOutputEntropy(1e9) - 1e-6}
  let cs = stats(condOut, 8)
  var cond = %*{"bytes": condOut.len, "cond_shannon": round3(cs.shannon),
                "cond_minH": round3(cs.minH), "cond_minH_lb": round3(cs.minHlb),
                "note": "telemetry only: a conditioner that breaks shows up here; never a claim"}
  if condOut.len >= 1280: cond["chiSq"] = %round3(chiSquare(condOut))   # fleet chiSq_sufficient
  res["conditioned"] = cond
  writeFile(outPath, res.pretty & "\n")
