# Chaos Quartz: quick statistical screens beside the 90B estimators.
# These are screens, not the 90B IID claim: the permutation subset uses fewer
# shuffles than SP 800-90B section 5.1 asks for, on the first 100k symbols.
module Screens

using Random, Statistics, StatsBase, FFTW, HypothesisTests

export autocorr_screen, spectral_screen, permutation_screen, chisq_screen, mutual_info

"Autocorrelation at lags 1..maxlag; flags lags beyond 4/sqrt(n)."
function autocorr_screen(x::AbstractVector{UInt8}; maxlag = 32)
    y = Float64.(x)
    n = length(y)
    a = autocor(y, 1:maxlag)
    lim = 4 / sqrt(n)
    (lags = collect(1:maxlag), r = a, limit = lim, flagged = findall(abs.(a) .> lim))
end

"Biggest spectral line relative to the mean power (a tone, like mains hum, stands out)."
function spectral_screen(x::AbstractVector{UInt8}; n = 1 << 16)
    m = min(n, 1 << floor(Int, log2(length(x))))
    y = Float64.(x[1:m]); y .-= mean(y)
    P = abs2.(rfft(y))[2:end]
    pk = argmax(P)
    ratio = P[pk] / mean(P)
    # for white noise the biggest of m/2 exponential bins is about log(m/2) times the mean
    (peak_ratio = ratio, peak_freq = pk / m, expected = log(m / 2), flagged = ratio > 3 * log(m / 2))
end

"Chi-square goodness of fit against uniform over the symbols seen."
function chisq_screen(x::AbstractVector{UInt8})
    c = counts(Int.(x), 0:255)
    c = c[c .> 0]
    length(c) < 2 && return (p = NaN,)
    (p = pvalue(ChisqTest(c)),)
end

# a subset of the 90B permutation statistics
function stats(x::Vector{Float64})
    n = length(x)
    m = mean(x)
    s = cumsum(x .- m)
    exc = maximum(abs.(s))
    d = sign.(diff(x))
    runs = 1 + count(i -> d[i] != d[i-1], 2:length(d))
    lr = 1; cur = 1
    for i in 2:length(d)
        cur = d[i] == d[i-1] ? cur + 1 : 1
        lr = max(lr, cur)
    end
    incs = count(>(0), d)
    med = median(x)
    b = x .>= med
    mruns = 1 + count(i -> b[i] != b[i-1], 2:n)
    cov1 = sum(x[i] * x[i+1] for i in 1:n-1)
    cov8 = sum(x[i] * x[i+8] for i in 1:n-8)
    [exc, runs, lr, max(incs, length(d) - incs), mruns, cov1, cov8]
end
const STAT_NAMES = ["excursion", "directional runs", "longest directional run",
                    "increases/decreases", "runs about the median", "covariance lag 1", "covariance lag 8"]

"Rank of the real statistics among `perms` shuffles. 0 or perms (the extremes) flags it."
function permutation_screen(x::AbstractVector{UInt8}; n = 100_000, perms = 200, seed = 0x51)
    y = Float64.(x[1:min(n, length(x))])
    t0 = stats(y)
    rng = Xoshiro(seed)
    below = zeros(Int, length(t0)); equal = zeros(Int, length(t0))
    z = copy(y)
    for _ in 1:perms
        shuffle!(rng, z)
        t = stats(z)
        below .+= t .< t0
        equal .+= t .== t0
    end
    flags = [(below[i] + equal[i] == 0) || (below[i] == perms) for i in eachindex(t0)]
    Dict(STAT_NAMES[i] => Dict("rank" => below[i], "ties" => equal[i], "flag" => flags[i]) for i in eachindex(t0)),
        count(flags)
end

"Mutual information (bits) between two symbol streams, index-aligned."
function mutual_info(a::AbstractVector{UInt8}, b::AbstractVector{UInt8}; n = 200_000)
    m = min(n, length(a), length(b))
    J = zeros(Int, 256, 256)
    @inbounds for i in 1:m
        J[a[i]+1, b[i]+1] += 1
    end
    pa = vec(sum(J, dims = 2)) ./ m; pb = vec(sum(J, dims = 1)) ./ m
    mi = 0.0
    @inbounds for i in 1:256, j in 1:256
        J[i, j] == 0 && continue
        p = J[i, j] / m
        mi += p * log2(p / (pa[i] * pb[j]))
    end
    # bias of the plug-in estimate for independent streams: (ka-1)(kb-1)/(2m ln2)
    ka = count(>(0), pa); kb = count(>(0), pb)
    (mi = mi, bias = (ka - 1) * (kb - 1) / (2m * log(2)))
end

end
