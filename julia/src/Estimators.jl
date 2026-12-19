# Chaos Quartz: independent SP 800-90B (section 6.3) non-IID min-entropy estimators.
#
# Written from the standard, with the NIST reference implementation (ea_non_iid,
# SP800-90B_EntropyAssessment commit 87c104d) consulted for its exact conventions
# (tie-breaking, dictionary limits, search bounds), so the two can be compared
# number for number. All estimates are min-entropy in bits per symbol.
#
# Read-only: this code only reads sample files. It never touches the harvester.

module Estimators

using SuffixArrays

export Sample, load_sample, non_iid, mcv, collision, markov, compression, tuple_lrs,
       multi_mcw, lag, multi_mmc, lz78y

const Z = 2.5758293035489008          # ZALPHA, the 99% upper bound

"""A sample as ea_non_iid sees it: literal symbols mapped down to 0..k-1, and the
bitstring made from the unmapped symbols, most significant bit first."""
struct Sample
    raw::Vector{UInt8}       # masked to `bits`
    lit::Vector{UInt8}       # mapped to 0..k-1
    k::Int                   # distinct symbols
    bits::Int                # bits per symbol
    bs::Vector{UInt8}        # bitstring (0/1), length bits*N (or raw if bits == 1)
end

function load_sample(data::Vector{UInt8}, bits::Int)
    mask = UInt8((1 << bits) - 1)
    raw = data .& mask
    seen = falses(256)
    for x in raw
        seen[x+1] = true
    end
    map = zeros(UInt8, 256)
    k = 0
    for v in 0:255
        if seen[v+1]
            map[v+1] = UInt8(k)
            k += 1
        end
    end
    lit = maximum(raw) + 1 > k ? UInt8[map[x+1] for x in raw] : copy(raw)
    if bits == 1
        bs = raw
    else
        bs = Vector{UInt8}(undef, length(raw) * bits)
        @inbounds for (i, x) in enumerate(raw), j in 0:bits-1
            bs[(i-1)*bits+j+1] = (x >> (bits - 1 - j)) & 0x01
        end
    end
    Sample(raw, lit, k, bits, bs)
end

ubound(p, n) = min(1.0, p + Z * sqrt(p * (1 - p) / (n - 1)))

# 6.3.1 Most common value
function mcv(s::AbstractVector{UInt8})
    c = zeros(Int, 256)
    for x in s
        c[x+1] += 1
    end
    n = length(s)
    p = maximum(c) / n
    pu = ubound(p, n)
    (h = -log2(pu), p_hat = p, p_u = pu)
end

# 6.3.2 Collision (bitstrings)
function collision(s::AbstractVector{UInt8})
    len = length(s)
    i, v, ss = 0, 0, 0.0
    while i < len - 1
        if s[i+1] == s[i+2]
            t = 2
        elseif i < len - 2
            t = 3
        else
            break
        end
        v += 1
        ss += t * t
        i += t
    end
    X = i / v
    sig = sqrt((ss - i * X) / (v - 1))
    X -= Z * sig / sqrt(v)
    X = max(X, 2.0)
    if X < 2.5
        p = 0.5 + sqrt(1.25 - 0.5 * X)
        (h = -log2(p), X = X)
    else
        (h = 1.0, X = X)
    end
end

# 6.3.3 Markov (bitstrings)
function markov(s::AbstractVector{UInt8})
    len = length(s)
    C0 = C00 = C10 = 0
    @inbounds for i in 1:len-1
        if s[i] == 0
            C0 += 1
            s[i+1] == 0 && (C00 += 1)
        elseif s[i+1] == 0
            C10 += 1
        end
    end
    C1 = len - 1 - C0
    P00, P01 = C0 > 0 ? (C00 / C0, 1 - C00 / C0) : (0.0, 0.0)
    P10, P11 = C1 > 0 ? (C10 / C1, 1 - C10 / C1) : (0.0, 0.0)
    s[len] == 0 && (C0 += 1)
    P0 = C0 / len
    P1 = 1 - P0
    H = 128.0
    P00 > 0 && (H = min(H, -log2(P0) - 127log2(P00)))
    (P01 > 0 && P10 > 0) && (H = min(H, -log2(P0) - 64log2(P01) - 63log2(P10)))
    (P01 > 0 && P11 > 0) && (H = min(H, -log2(P0) - log2(P01) - 126log2(P11)))
    (P10 > 0 && P00 > 0) && (H = min(H, -log2(P1) - log2(P10) - 126log2(P00)))
    (P10 > 0 && P01 > 0) && (H = min(H, -log2(P1) - 64log2(P10) - 63log2(P01)))
    P11 > 0 && (H = min(H, -log2(P1) - 127log2(P11)))
    (h = min(H / 128, 1.0),)
end

# 6.3.4 Compression (bitstrings), Maurer-style with the reference's G()
function G(z, d, nb)
    v = nb - d
    Ai = 0.0; first = 0.0
    Bterm = Float64(1 - z)
    Bi = Bterm
    for i in 2:d
        Ai += log2(i) * Bi
        Bi *= Bterm
    end
    Ad1 = Ai
    trunc = false
    for i in d+1:nb-1
        ai = log2(i) * Bi
        Ai += ai
        sc = (nb - i) * ai
        if sc > 0
            first += sc
        else
            trunc = true
            break
        end
        Bi *= Bterm
    end
    first += (nb - d) * Ad1
    trunc || (Ai += log2(nb) * Bi)
    1 / v * z * (z * first + (Ai - Ad1))
end
com_exp(p, k, d, nb) = G(p, d, nb) + (k - 1) * G((1 - p) / (k - 1), d, nb)

function bisect_decreasing(f, target, lo, hi)
    # f is decreasing in p on [lo, hi]; find p with f(p) = target
    for _ in 1:200
        mid = (lo + hi) / 2
        (mid == lo || mid == hi) && break
        f(mid) > target ? (lo = mid) : (hi = mid)
    end
    (lo + hi) / 2
end

function compression(s::AbstractVector{UInt8})
    b, d = 6, 1000
    k = 1 << b
    nb = length(s) ÷ b
    nb <= d && return (h = -1.0,)
    dict = zeros(Int, k)
    blk(i) = (x = 0; @inbounds for j in 0:b-1; x |= Int(s[i*b+j+1] & 1) << (b - j - 1); end; x)
    for i in 0:d-1
        dict[blk(i)+1] = i + 1
    end
    v = nb - d
    X = 0.0; sg = 0.0
    for i in d:nb-1
        bl = blk(i) + 1
        l = log2(i + 1 - dict[bl])
        X += l; sg += l * l
        dict[bl] = i + 1
    end
    X /= v
    sigma = 0.5907 * sqrt(sg / (v - 1) - X * X)
    X -= Z * sigma / sqrt(v)
    if com_exp(1 / k, k, d, nb) > X
        p = bisect_decreasing(p -> com_exp(p, k, d, nb), X, 1 / k, 1.0)
        p > 1 / k && return (h = -log2(p) / b, X = X, p = p)
    end
    (h = 1.0, X = X)
end

# LCP array (Kasai) from a 1-based suffix array
function lcp_kasai(s::AbstractVector{UInt8}, sa::Vector{Int})
    n = length(s)
    rank = Vector{Int}(undef, n)
    @inbounds for i in 1:n
        rank[sa[i]] = i
    end
    lcp = zeros(Int, n)          # lcp[i] = LCP(sa[i-1], sa[i]); lcp[1] = 0
    h = 0
    @inbounds for i in 1:n
        r = rank[i]
        if r > 1
            j = sa[r-1]
            while i + h <= n && j + h <= n && s[i+h] == s[j+h]
                h += 1
            end
            lcp[r] = h
            h > 0 && (h -= 1)
        else
            h = 0
        end
    end
    lcp
end

# 6.3.5 t-tuple and 6.3.6 LRS, both from one suffix array
function tuple_lrs(s::AbstractVector{UInt8})
    n = length(s)
    sa = Int.(suffixsort(s))
    lcp = lcp_kasai(s, sa)
    v = maximum(lcp)
    v == 0 && return (t_tuple = -1.0, lrs = -1.0, t = 0, u = 1, v = 0)
    # For each length W: Q[W] = largest number of suffixes sharing a W-prefix,
    # S[W] = sum over W-tuples of C(count, 2). A run of r consecutive lcp >= W
    # is a W-tuple seen r+1 times. Done with one stack pass over lcp.
    Q = ones(Int, v)
    S = zeros(Float64, v)
    # stack of (height, start index); group sizes computed when popped
    hs = Int[]; st = Int[]
    @inbounds for i in 2:n+1
        cur = i <= n ? lcp[i] : 0
        start = i
        while !isempty(hs) && hs[end] > cur
            h = pop!(hs); s0 = pop!(st)
            cnt = i - s0 + 1            # suffixes sa[s0-1 .. i-1]
            lowerh = max(cur, isempty(hs) ? 0 : hs[end])
            for W in lowerh+1:h
                Q[W] = max(Q[W], cnt)
                S[W] += cnt * (cnt - 1) / 2
            end
            start = s0
        end
        if cur > 0 && (isempty(hs) || hs[end] < cur)
            push!(hs, cur); push!(st, start)
        end
    end
    u = 1
    while u <= v && Q[u] >= 35
        u += 1
    end
    Pmax = -1.0
    for i in 1:u-1
        Pmax = max(Pmax, (Q[i] / (n - i + 1))^(1 / i))
    end
    tt = Pmax > 0 ? -log2(ubound(Pmax, n)) : -1.0
    lr = -1.0
    if v >= u
        Pm = 0.0
        for i in u:v
            ch = (n - i) * (n - i + 1) / 2
            Pm = max(Pm, (S[i] / ch)^(1 / i))
        end
        lr = -log2(ubound(Pm, n))
    end
    (t_tuple = tt, lrs = lr, t = u - 1, u = u, v = v)
end

# Prediction estimate (6.3.7 to 6.3.10), with the reference's local bound
function pred_fn(p, r, N)
    q = 1 - p
    x = 1.0; xl = 0.0
    for _ in 0:65
        (x - xl) > eps(x) || break
        xl = x
        x = 1 + q * p^r * x^(r + 1)
    end
    log(1 - p * x) - log((r + 1 - r * x) * q) - (N + 1) * log(x)
end

function prediction(C, N, maxrun, k)
    cur = 1 / k
    pg = C / N
    pgp = pg > 0 ? min(1.0, pg + Z * sqrt(pg * (1 - pg) / (N - 1))) : 1 - 0.01^(1 / N)
    cur = max(cur, pgp)
    pl = -1.0
    r = maxrun + 1
    if cur < 1 && pred_fn(cur, r, N) > log(0.99)
        # pred_fn decreases in p; find where it reaches log(0.99)
        lo, hi = cur, 1.0
        for _ in 1:1076
            mid = (lo + hi) / 2
            (mid == lo || mid == hi) && break
            pred_fn(mid, r, N) > log(0.99) ? (lo = mid) : (hi = mid)
        end
        pl = hi
        cur = max(cur, pl)
    end
    (h = -log2(cur), C = C, N = N, r = r, p_global = pgp, p_local = pl)
end

# 6.3.7 MultiMCW
function multi_mcw(s::AbstractVector{UInt8}, k::Int)
    W = (63, 255, 1023, 4095)
    L = length(s)
    L < W[end] + 1 && return (h = -1.0,)
    cnt = zeros(Int, 4, 256)
    pos = fill(-1, 4, 256)
    freq = zeros(Int, 4)
    score = zeros(Int, 4)
    winner = 1
    C = run = maxrun = 0
    best(j) = begin
        b = -1; bc = -1; bp = -2
        @inbounds for x in 0:k-1
            c = cnt[j, x+1]
            if c > bc || (c == bc && pos[j, x+1] > bp)
                b, bc, bp = x, c, pos[j, x+1]
            end
        end
        b
    end
    # fill each window with its first W[j] symbols
    @inbounds for j in 1:4, i in 0:W[j]-1
        cnt[j, s[i+1]+1] += 1
        pos[j, s[i+1]+1] = i
    end
    for j in 1:4
        freq[j] = best(j)
    end
    @inbounds for i in W[1]:L-1
        x = s[i+1]
        if freq[winner] == x
            C += 1; run += 1; maxrun = max(maxrun, run)
        else
            run = 0
        end
        for j in 1:4
            if i >= W[j] && freq[j] == x
                score[j] += 1
                score[j] >= score[winner] && (winner = j)
            end
        end
        for j in 1:4
            if i >= W[j]
                cnt[j, s[i-W[j]+1]+1] -= 1
                cnt[j, x+1] += 1
                pos[j, x+1] = i
                freq[j] = best(j)
            end
        end
    end
    prediction(C, L - W[1], maxrun, k)
end

# 6.3.8 Lag
function lag(s::AbstractVector{UInt8}, k::Int)
    D = 128
    L = length(s)
    score = zeros(Int, D)
    winner = 1; high = 0
    C = run = maxrun = 0
    @inbounds for i in 2:L
        x = s[i]
        if x == s[i-winner]
            C += 1; run += 1; maxrun = max(maxrun, run)
        else
            run = 0
        end
        for d in 1:min(D, i - 1)
            if s[i-d] == x
                score[d] += 1
                if score[d] >= high
                    winner = d; high = score[d]
                end
            end
        end
    end
    prediction(C, L - 1, maxrun, k)
end

# Postfix counts with the reference's tie rule (larger symbol wins a tie)
mutable struct Post
    c::Dict{UInt8,Int}
    best::Int
    pred::UInt8
end
Post() = Post(Dict{UInt8,Int}(), 0, 0x00)
function inc!(p::Post, x::UInt8, makenew::Bool)
    if haskey(p.c, x)
        n = (p.c[x] += 1); new = false
    elseif makenew
        n = p.c[x] = 1; new = true
    else
        return false
    end
    if n > p.best || (n == p.best && x > p.pred)
        p.pred = x; p.best = n
    end
    new
end

# context key: symbols s[a..b] (at most 16) packed one byte each, plus the length
@inline function ctx(s, a, b)
    x = UInt128(b - a + 1)
    @inbounds for i in a:b
        x = (x << 8) | s[i]
    end
    x
end

# 6.3.9 MultiMMC
function multi_mmc(s::AbstractVector{UInt8}, k::Int; binary::Bool = k == 2)
    D, MAX = 16, 100000
    L = length(s)
    L < 3 && return (h = -1.0,)
    M = [Dict{UInt128,Post}() for _ in 1:D]
    entries = zeros(Int, D)
    N = L - 2
    for d in 1:D
        if d - 1 < N
            p = get!(Post, M[d], ctx(s, 1, d))
            inc!(p, s[d+1], true)
            entries[d] = 1
        end
    end
    score = zeros(Int, D)
    winner = 1
    C = run = maxrun = 0
    for i in 3:L
        found = false
        curw = winner
        cp = nothing
        for d in 1:min(D, i - 2)
            key = ctx(s, i - d, i - 1)
            if d == 1 || found
                cp = get(M[d], key, nothing)
                found = cp !== nothing && cp.best > 0
            end
            if found
                if cp.pred == s[i]
                    score[d] += 1
                    score[d] >= score[winner] && (winner = d)
                    if d == curw
                        C += 1; run += 1; maxrun = max(maxrun, run)
                    end
                elseif d == curw
                    run = 0
                end
                inc!(cp, s[i], entries[d] < MAX) && (entries[d] += 1)
            elseif entries[d] < MAX
                p = get!(Post, M[d], key)
                if binary
                    # the reference's bit version sets the count to 1 here
                    p.c[s[i]] = 1
                    (1 > p.best || (1 == p.best && s[i] > p.pred)) && (p.pred = s[i]; p.best = 1)
                else
                    inc!(p, s[i], true)
                end
                entries[d] += 1
            end
        end
    end
    prediction(C, N, maxrun, k)
end

# 6.3.10 LZ78Y
function lz78y(s::AbstractVector{UInt8}, k::Int)
    B, MAX = 16, 65536
    L = length(s)
    L < B + 2 && return (h = -1.0,)
    Dd = [Dict{UInt128,Post}() for _ in 1:B]
    size = 0
    for j in 1:B
        p = get!(Post, Dd[j], ctx(s, B - j + 1, B))
        inc!(p, s[B+1], true)
        size += 1
    end
    C = run = maxrun = 0
    for i in B+2:L
        have = false; pred = 0x00; mx = 0
        for j in B:-1:1
            key = ctx(s, i - j, i - 1)
            cp = get(Dd[j], key, nothing)
            if cp !== nothing && cp.best > 0
                if cp.best > mx
                    mx = cp.best; pred = cp.pred; have = true
                end
                inc!(cp, s[i], true)
            elseif size < MAX
                p = get!(Post, Dd[j], key)
                inc!(p, s[i], true)
                size += 1
            end
        end
        if have && pred == s[i]
            C += 1; run += 1; maxrun = max(maxrun, run)
        else
            run = 0
        end
    end
    prediction(C, L - B - 1, maxrun, k)
end

"""All non-IID estimators, as ea_non_iid runs them. Returns a Dict of results
(bits per symbol for literal, bits per bit for bitstring) and the final H."""
function non_iid(S::Sample)
    r = Dict{String,Float64}()
    binary_only = S.k == 2 && S.bits == 1
    if !binary_only
        b = S.bs
        r["mcv_bits"] = mcv(b).h
        r["collision_bits"] = collision(b).h
        r["markov_bits"] = markov(b).h
        r["compression_bits"] = compression(b).h
        tl = tuple_lrs(b)
        r["t_tuple_bits"] = tl.t_tuple
        r["lrs_bits"] = tl.lrs
        r["multi_mcw_bits"] = multi_mcw(b, 2).h
        r["lag_bits"] = lag(b, 2).h
        r["multi_mmc_bits"] = multi_mmc(b, 2).h
        r["lz78y_bits"] = lz78y(b, 2).h
    end
    l = S.lit
    r["mcv"] = mcv(l).h
    if binary_only
        r["collision"] = collision(l).h
        r["markov"] = markov(l).h
        r["compression"] = compression(l).h
    end
    tl = tuple_lrs(l)
    r["t_tuple"] = tl.t_tuple
    r["lrs"] = tl.lrs
    r["multi_mcw"] = multi_mcw(l, S.k).h
    r["lag"] = lag(l, S.k).h
    r["multi_mmc"] = multi_mmc(l, S.k).h
    r["lz78y"] = lz78y(l, S.k).h
    lit = [v for (k, v) in r if !endswith(k, "_bits") && v >= 0]
    bit = [v for (k, v) in r if endswith(k, "_bits") && v >= 0]
    Ho = minimum(lit)
    Hb = isempty(bit) ? NaN : minimum(bit)
    r["H_original"] = Ho
    r["H_bitstring"] = Hb
    r["H"] = isnan(Hb) ? Ho : min(Ho, S.bits * Hb)
    r
end

end
