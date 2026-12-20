## Chaos Quartz: run the live daemon's own online health tests on raw samples.
##
## This is not a re-implementation. At compile time it reads ../../nim/daemon.nim (the harvester's
## daemon, unchanged) and compiles two slices of it verbatim: the `const` block and everything from
## `type Live = object` up to `proc credit(` (the Live state, registerFail and feedHealth). The
## cutoffs come from the harvester's own score.nim. So the replay checks Rattle against the exact
## Nim code the daemon runs.
##
##   nim_health BITS RCT_CUT APT_CUT < samples     one JSON line per 4096-sample block, then a total
##                                                 (the same lines as the Rattle binary prints)
##   nim_health cut H W                            score.nim's rctCutoff/aptCutoff at alpha 2^-30
##
## Build: nim c -d:release --hints:off -o:nim_health nim_health.nim   (from this folder)
import std/[macros, strutils, json, times, os]
import ../../nim/score

const DaemonPath {.strdefine.} = "../../nim/daemon.nim"

macro daemonSlices(): untyped =
  let src = staticRead(DaemonPath)
  let c0 = src.find("\nconst\n")
  let c1 = src.find("\ntype", c0 + 1)
  let l0 = src.find("\ntype Live = object")
  let l1 = src.find("\nproc credit(")
  if c0 < 0 or c1 < 0 or l0 < 0 or l1 < 0:
    error("daemon.nim no longer has the expected markers; update nim_health.nim")
  result = parseStmt(src[c0 + 1 ..< c1] & "\n" & src[l0 + 1 ..< l1])

daemonSlices()

const Block = 4096

proc run(bits, rc, ac: int) =
  let data = stdin.readAll()
  var L = Live(name: "replay", bits: bits, claim: 1.0, rctCut: rc, aptCut: ac,
               aptW: (if bits == 1: 1024 else: 512), rctLast: -1)
  let mask = if bits == 8: 255 else: (1 shl bits) - 1
  var i, n = 0
  while i < data.len:
    let chunk = data[i ..< min(i + Block, data.len)]
    let r0 = L.rctFails
    let a0 = L.aptFails
    for c in chunk:
      feedHealth(L, ord(c) and mask, 0.0)
      inc L.seen
    echo $(%*{"block": n, "samples": chunk.len, "rct_fails": L.rctFails - r0,
              "apt_fails": L.aptFails - a0, "healthy": L.rctFails == r0 and L.aptFails == a0})
    i += Block
    inc n
  echo $(%*{"total": true, "samples": data.len, "rct_cut": rc, "apt_cut": ac,
            "rct_fails": L.rctFails, "apt_fails": L.aptFails,
            "healthy": L.rctFails == 0 and L.aptFails == 0})

let a = commandLineParams()
if a.len == 3 and a[0] == "cut":
  let h = parseFloat(a[1])
  echo $(%*{"rct_cut": rctCutoff(h, OnlineAlpha), "apt_cut": aptCutoff(h, parseInt(a[2]), OnlineAlpha)})
elif a.len == 3:
  run(parseInt(a[0]), parseInt(a[1]), parseInt(a[2]))
else:
  quit("usage: nim_health BITS RCT_CUT APT_CUT < samples | nim_health cut H W", 2)
