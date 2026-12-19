## Minimal SHA3-512 (FIPS 202), no dependencies. Verified against Python hashlib.

const RC: array[24, uint64] = [
  0x0000000000000001'u64, 0x0000000000008082'u64, 0x800000000000808A'u64, 0x8000000080008000'u64,
  0x000000000000808B'u64, 0x0000000080000001'u64, 0x8000000080008081'u64, 0x8000000000008009'u64,
  0x000000000000008A'u64, 0x0000000000000088'u64, 0x0000000080008009'u64, 0x000000008000000A'u64,
  0x000000008000808B'u64, 0x800000000000008B'u64, 0x8000000000008089'u64, 0x8000000000008003'u64,
  0x8000000000008002'u64, 0x8000000000000080'u64, 0x000000000000800A'u64, 0x800000008000000A'u64,
  0x8000000080008081'u64, 0x8000000000008080'u64, 0x0000000080000001'u64, 0x8000000080008008'u64]
const Rot: array[25, int] = [0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39,
                             41, 45, 15, 21, 8, 18, 2, 61, 56, 14]

proc rotl(x: uint64, n: int): uint64 {.inline.} =
  if n == 0: x else: (x shl n) or (x shr (64 - n))

proc keccakF(a: var array[25, uint64]) =
  var b: array[25, uint64]
  var c, d: array[5, uint64]
  for round in 0 ..< 24:
    for x in 0 ..< 5: c[x] = a[x] xor a[x+5] xor a[x+10] xor a[x+15] xor a[x+20]
    for x in 0 ..< 5: d[x] = c[(x+4) mod 5] xor rotl(c[(x+1) mod 5], 1)
    for i in 0 ..< 25: a[i] = a[i] xor d[i mod 5]
    for x in 0 ..< 5:
      for y in 0 ..< 5:
        b[y + 5 * ((2*x + 3*y) mod 5)] = rotl(a[x + 5*y], Rot[x + 5*y])
    for x in 0 ..< 5:
      for y in 0 ..< 5:
        a[x + 5*y] = b[x + 5*y] xor ((not b[(x+1) mod 5 + 5*y]) and b[(x+2) mod 5 + 5*y])
    a[0] = a[0] xor RC[round]

proc sha3_512*(data: openArray[byte]): array[64, byte] =
  const rate = 72
  var st: array[25, uint64]
  var blk: array[rate, byte]
  var off = 0
  while true:
    let take = min(rate, data.len - off)
    for i in 0 ..< rate: blk[i] = 0
    for i in 0 ..< take: blk[i] = data[off + i]
    if take < rate:
      blk[take] = blk[take] xor 0x06
      blk[rate - 1] = blk[rate - 1] xor 0x80
    for i in 0 ..< rate div 8:
      var w = 0'u64
      for j in 0 ..< 8: w = w or (uint64(blk[i*8 + j]) shl (8*j))
      st[i] = st[i] xor w
    keccakF(st)
    if take < rate: break
    off += rate
  for i in 0 ..< 64: result[i] = byte((st[i div 8] shr (8 * (i mod 8))) and 0xff)
