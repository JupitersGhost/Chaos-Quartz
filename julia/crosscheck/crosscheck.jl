# Cross-check: NIST ea_non_iid vs the Julia estimators on four fixed-seed synthetic files.
# Every estimator must be present in both and agree within TOL. Exit 0 only if all agree.
# Usage: julia --project=.. crosscheck.jl [--ea PATH] [--out DIR] [--keep]
using Printf, Dates
include(joinpath(@__DIR__, "..", "src", "Estimators.jl")); using .Estimators
include(joinpath(@__DIR__, "..", "src", "NistOut.jl")); using .NistOut

const TOL = 1e-5
const N = 1_000_000

# splitmix64: a fixed stream that does not depend on the Julia version
mutable struct SM; s::UInt64; end
function nxt!(r::SM)
    r.s += 0x9e3779b97f4a7c15
    z = r.s
    z = (z ⊻ (z >> 30)) * 0xbf58476d1ce4e5b9
    z = (z ⊻ (z >> 27)) * 0x94d049bb133111eb
    z ⊻ (z >> 31)
end
unif(r::SM) = (nxt!(r) >> 11) * 2.0^-53
byte(r::SM) = UInt8(nxt!(r) & 0xff)

function biased(seed)           # 8-bit: 0x00 with p 0.3 extra, else uniform
    r = SM(seed); [unif(r) < 0.3 ? 0x00 : byte(r) for _ in 1:N]
end
function markov4(seed)          # 4-bit walk: step -1/0/+1 with p 0.25/0.5/0.25, mod 16
    r = SM(seed); x = 0; out = Vector{UInt8}(undef, N)
    for i in 1:N
        u = unif(r); x = mod(x + (u < 0.25 ? -1 : u < 0.75 ? 0 : 1), 16); out[i] = UInt8(x)
    end
    out
end
function sticky(seed)           # 1-bit: repeat the last bit with p 0.8
    r = SM(seed); b = 0x00; out = Vector{UInt8}(undef, N)
    for i in 1:N
        unif(r) < 0.8 || (b = byte(r) & 0x01); out[i] = b
    end
    out
end
function period97(seed)         # 8-bit: a fixed 97-byte pattern, each byte replaced by noise with p 0.1
    r = SM(seed); base = [byte(r) for _ in 1:97]
    [unif(r) < 0.1 ? byte(r) : base[(i-1)%97+1] for i in 1:N]
end

const CASES = [("biased-bytes", biased, 0x5eed0001, 8), ("markov-walk-4bit", markov4, 0x5eed0002, 4),
               ("sticky-bit", sticky, 0x5eed0003, 1), ("noisy-period-97", period97, 0x5eed0004, 8)]

expected(bits) = bits == 1 ?
    ["mcv", "collision", "markov", "compression", "t_tuple", "lrs", "multi_mcw", "lag", "multi_mmc", "lz78y", "H_original", "H"] :
    vcat(["mcv", "t_tuple", "lrs", "multi_mcw", "lag", "multi_mmc", "lz78y"],
         [k * "_bits" for k in ("mcv", "collision", "markov", "compression", "t_tuple", "lrs", "multi_mcw", "lag", "multi_mmc", "lz78y")],
         ["H_original", "H_bitstring", "H"])

function main()
    ea = expanduser("~/.local/bin/ea_non_iid"); out = joinpath(@__DIR__, "results"); keep = false
    i = 1
    while i <= length(ARGS)
        a = ARGS[i]
        a == "--ea" ? (ea = ARGS[i+=1]) : a == "--out" ? (out = ARGS[i+=1]) : a == "--keep" ? (keep = true) :
            (println(stderr, "unknown argument $a"); exit(2))
        i += 1
    end
    isfile(ea) || (println("FAIL: ea_non_iid not found at $ea (not run, not a pass)"); exit(1))
    mkpath(out); dir = mktempdir(); bad = 0
    stamp = Dates.format(now(UTC), "yyyymmddTHHMMSSZ")
    rep = open(joinpath(out, "crosscheck-$stamp.txt"), "w")
    say(s) = (println(s); println(rep, s); flush(rep))
    say("crosscheck $stamp  tolerance $TOL  samples $N  ea $ea")
    for (name, gen, seed, bits) in CASES
        f = joinpath(dir, name * ".bin"); data = gen(seed); write(f, data)
        txt = try read(Cmd(`nice -n 19 $ea -v $(basename(f)) $bits`; dir = dir), String)
              catch e; "" end
        nv = parse_ea(txt).vals
        jv = non_iid(load_sample(data, bits))
        want = expected(bits)
        say(@sprintf("\n%s (%d-bit, seed 0x%x)", name, bits, seed))
        isempty(txt) && (say("  FAIL: ea_non_iid did not run"); bad += 1; continue)
        for k in want
            # binary input: NIST prints only H_original, which is its final H (no bit-string pass)
            n = bits == 1 && k == "H" ? get(nv, "H_original", nothing) : get(nv, k, nothing)
            j = get(jv, k, nothing)
            if n === nothing || j === nothing
                say(@sprintf("  %-18s MISSING in %s", k, n === nothing ? "NIST" : "Julia")); bad += 1; continue
            end
            d = abs(j - n); ok = d <= TOL; ok || (bad += 1)
            say(@sprintf("  %-18s nist %.6f  julia %.6f  diff %.2e  %s", k, n, j, d, ok ? "agree" : "DIFFER"))
        end
        extra = setdiff(keys(nv), want)
        isempty(extra) || (say("  unexpected NIST keys: " * join(sort(collect(extra)), ", ")); bad += 1)
    end
    say(bad == 0 ? "\nALL AGREE (every estimator present, |diff| <= $TOL)" : "\nFAILED ($bad)")
    close(rep)
    keep ? println("files kept in $dir") : rm(dir; recursive = true)
    exit(bad == 0 ? 0 : 1)
end

main()
