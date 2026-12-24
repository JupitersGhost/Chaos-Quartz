#!/usr/bin/env julia
# Chaos Quartz Julia validator, run 1 of many.
#
# Reads (never writes) the harvester's sample files and its NIST results:
#   tessa-harvest/data/ea-*.txt      verbose ea_non_iid runs (matched to files by SHA-256)
#   tessa-harvest/assess-*.txt       short ea_non_iid runs (H values) for dumps/
#   tessa-harvest/dumps/*.bin        raw dumps (+ .json with bits per symbol)
#   tessa-harvest/claims.json        the credited claims (frozen baseline)
#   tessa-harvest/status.json        the live Nim health tests
# Writes only inside chaos-quartz/julia/results/:
#   summary.json (for the control room), history.jsonl (drift), plots/*.png
#
# It never feeds the pool and never changes a claim.

using ArgParse, JSON, SHA, Dates, Printf, Statistics
include(joinpath(@__DIR__, "..", "src", "Estimators.jl")); using .Estimators
include(joinpath(@__DIR__, "..", "src", "Screens.jl")); using .Screens

const KEYS = Dict(
    "Most Common Value Estimate" => "mcv", "Collision Test Estimate" => "collision",
    "Markov Test Estimate" => "markov", "Compression Test Estimate" => "compression",
    "T-Tuple Test Estimate" => "t_tuple", "LRS Test Estimate" => "lrs",
    "Multi Most Common in Window (MultiMCW) Prediction Test Estimate" => "multi_mcw",
    "Lag Prediction Test Estimate" => "lag",
    "Multi Markov Model with Counting (MultiMMC) Prediction Test Estimate" => "multi_mmc",
    "LZ78Y Prediction Test Estimate" => "lz78y")

"Parse an ea_non_iid output: estimator values, H values, sha, bits."
function parse_ea(txt::AbstractString)
    r = Dict{String,Float64}()
    sha = match(r"SHA-256 hash ([0-9a-f]{64})", txt)
    bits = match(r"distinct (\d+)-bit-wide", txt)
    for m in eachmatch(r"^\s*(.+?) Estimate( \(bit string\))? = ([0-9.]+) /"m, txt)
        name = m.captures[1] * " Estimate"
        haskey(KEYS, name) || continue
        r[KEYS[name]*(m.captures[2] === nothing ? "" : "_bits")] = parse(Float64, m.captures[3])
    end
    for (k, pat) in (("H_original", r"H_original: ([0-9.]+)"), ("H_bitstring", r"H_bitstring: ([0-9.]+)"),
                     ("H", r"min\(H_original, \d+ X H_bitstring\): ([0-9.]+)"))
        m = match(pat, txt); m === nothing || (r[k] = parse(Float64, m.captures[1]))
    end
    w = match(r"min\(H_original, (\d+) X", txt)
    (vals = r, sha = sha === nothing ? nothing : sha.captures[1],
     bits = bits !== nothing ? parse(Int, bits.captures[1]) : (w === nothing ? nothing : parse(Int, w.captures[1])))
end

function agree(j, n; tol = 1e-5)
    # ea_non_iid prints 6 decimals; anything within rounding is agreement
    d = abs(j - n)
    d <= tol ? "agree" : d <= 1e-2 ? "close" : "differ"
end

function main()
    s = ArgParseSettings(description = "Chaos Quartz Julia validator (read-only)")
    @add_arg_table! s begin
        "--harvest"; default = joinpath(homedir(), "Documents/tessa-bot/tessa-harvest")
        "--out"; default = joinpath(@__DIR__, "..", "results")
        "--max-files"; arg_type = Int; default = 1000
        "--no-plots"; action = :store_true
        "--fresh"; action = :store_true; help = "ignore the per-file cache and recompute everything"
        "--plots-only"; action = :store_true; help = "redraw plots from the last summary.json"
    end
    a = parse_args(s)
    H = a["harvest"]; out = abspath(a["out"]); mkpath(joinpath(out, "plots"))
    a["plots-only"] && return make_plots(JSON.parsefile(joinpath(out, "summary.json")), out)
    t0 = time()
    # every candidate file, by SHA-256
    files = String[]
    for d in ("data", "dumps", joinpath("dumps", "old"))
        p = joinpath(H, d); isdir(p) || continue
        append!(files, filter(f -> endswith(f, ".bin"), joinpath.(p, readdir(p))))
    end
    sha = Dict{String,String}(); shaof = Dict{String,String}()
    for f in files
        h = bytes2hex(open(sha256, f))
        sha[h] = f; shaof[f] = h
    end
    cachedir = joinpath(out, "cache"); mkpath(cachedir)
    jobs = Dict{String,Any}()   # path => job
    # 1) verbose NIST runs, matched by hash
    #    from the harvester's data/ and from results/nist-extra/ (runs made here, nothing written to H)
    for (dir, label) in ((joinpath(H, "data"), "data/"), (joinpath(out, "nist-extra"), "nist-extra/"))
        isdir(dir) || continue
        for f in filter(f -> startswith(f, "ea-") && endswith(f, ".txt"), readdir(dir))
            e = parse_ea(read(joinpath(dir, f), String))
            (e.sha === nothing || !haskey(sha, e.sha) || e.bits === nothing) && continue
            k = sha[e.sha] * "|" * string(e.bits)
            label == "nist-extra/" && haskey(jobs, k) && continue   # data/ keeps its old last-wins order
            jobs[k] = (path = sha[e.sha], bits = e.bits, nist = e.vals, nist_from = label * f)
        end
    end
    # 2) short NIST runs from assess-*.txt
    for f in filter(f -> startswith(f, "assess") && endswith(f, ".txt"), readdir(H))
        txt = read(joinpath(H, f), String)
        for blk in split(txt, r"^== "m)[2:end]
            path = strip(first(split(blk, '\n')))
            p = joinpath(H, path)
            isfile(p) || (p = joinpath(H, "dumps", "old", basename(path)))
            isfile(p) || continue
            e = parse_ea(blk)
            (e.bits === nothing || !haskey(e.vals, "H")) && continue
            k = p * "|" * string(e.bits)
            haskey(jobs, k) || (jobs[k] = (path = p, bits = e.bits, nist = e.vals, nist_from = f))
        end
    end
    # 3) dumps without a NIST run: Julia only, bits from the dump's json
    for f in filter(f -> endswith(f, ".bin"), readdir(joinpath(H, "dumps")))
        p = joinpath(H, "dumps", f); j = replace(p, ".bin" => ".json")
        any(startswith(k, p * "|") for k in keys(jobs)) && continue
        bits = isfile(j) ? get(JSON.parsefile(j), "bits_per_symbol", 8) : 8
        jobs[p*"|"*string(bits)] = (path = p, bits = bits, nist = Dict{String,Float64}(), nist_from = nothing)
    end
    claims = JSON.parsefile(joinpath(H, "claims.json"))["sources"]
    live = Dict(s["name"] => s for s in JSON.parsefile(joinpath(H, "status.json"))["sources"])

    results = Any[]
    syms = Dict{String,Vector{UInt8}}()
    n_agree = n_close = n_differ = 0
    for (i, k) in enumerate(sort(collect(keys(jobs))))
        i > a["max-files"] && break
        job = jobs[k]
        data = read(job.path)
        S = load_sample(data, job.bits)
        cf = joinpath(cachedir, shaof[job.path] * "-" * string(job.bits) * ".json")
        cached = !a["fresh"] && isfile(cf)
        if cached
            r = Dict{String,Float64}(k => Float64(v) for (k, v) in JSON.parsefile(cf)); t = 0.0
        else
            t = @elapsed r = non_iid(S)
            open(io -> JSON.print(io, r), cf, "w")
        end
        cmp = Dict{String,Any}()
        for (name, nv) in job.nist
            haskey(r, name) || continue
            v = agree(r[name], nv)
            v == "agree" ? (n_agree += 1) : v == "close" ? (n_close += 1) : (n_differ += 1)
            cmp[name] = Dict("julia" => r[name], "nist" => nv, "diff" => r[name] - nv, "verdict" => v)
        end
        ac = autocorr_screen(S.lit); sp = spectral_screen(S.lit); cs = chisq_screen(S.lit)
        perm, pflags = permutation_screen(S.lit)
        rel = relpath(job.path, H)
        src = replace(basename(job.path), r"-\d{8}-\d{6}\.bin$" => "", r"\.bin$" => "")
        syms[rel] = S.lit
        push!(results, Dict(
            "file" => rel, "source" => src, "bits" => job.bits, "samples" => length(data), "k" => S.k,
            "julia" => r, "nist_from" => job.nist_from, "compare" => cmp,
            "worst" => isempty(cmp) ? "julia only" : any(v["verdict"] == "differ" for v in values(cmp)) ? "differ" :
                       any(v["verdict"] == "close" for v in values(cmp)) ? "close" : "agree",
            "autocorr_flagged_lags" => ac.flagged, "autocorr_max" => maximum(abs.(ac.r)), "autocorr_limit" => ac.limit,
            "spectral_peak_ratio" => sp.peak_ratio, "spectral_flag" => sp.flagged,
            "chisq_p" => cs.p, "permutation" => perm, "permutation_flags" => pflags,
            "seconds" => t))
        @printf("%-58s bits %d  H %.6f  %s  (%s)\n", rel, job.bits, r["H"], results[end]["worst"], cached ? "cached" : @sprintf("%.1f s", t))
        flush(stdout)
    end
    # cross-file structure screen (files were NOT captured at the same time)
    names = sort(collect(keys(syms)))
    mi = Dict{String,Any}()
    for i in eachindex(names), j in i+1:length(names)
        m = mutual_info(syms[names[i]], syms[names[j]])
        m.mi > 4 * m.bias + 1e-3 && (mi[names[i]*" ~ "*names[j]] = Dict("mi_bits" => m.mi, "bias" => m.bias))
    end
    # claims vs the newest Julia H per source (dumps were taken under different conditions)
    claimcmp = Dict{String,Any}()
    for (src, c) in claims
        rs = filter(r -> r["source"] == src && !occursin("/old/", r["file"]), results)
        isempty(rs) && continue
        newest = last(sort(rs, by = r -> basename(r["file"])))   # names end in -YYYYmmdd-HHMMSS
        claimcmp[src] = Dict("claim_h" => c["h"], "role" => c["role"], "julia_h" => newest["julia"]["H"],
                             "file" => newest["file"], "claim_within" => c["h"] <= newest["julia"]["H"] + 1e-6)
    end
    nimlive = Dict(n => Dict("status" => get(s, "status", ""), "healthy" => get(s, "healthy", false),
                             "rct_fails" => get(s, "rct_fails", 0), "apt_fails" => get(s, "apt_fails", 0))
                   for (n, s) in live)
    nim_ok = all(v["rct_fails"] == 0 && v["apt_fails"] == 0 for v in values(nimlive))
    summary = Dict(
        "utc" => Dates.format(now(UTC), "yyyy-mm-ddTHH:MM:SSZ"), "seconds" => round(time() - t0, digits = 1),
        "validators" => Dict(
            "nim_live" => Dict("state" => nim_ok ? "ok" : "check", "note" => "harvester's own RCT/APT, live"),
            "nist_cpp" => Dict("state" => "reference", "runs" => count(r -> r["nist_from"] !== nothing, results)),
            "julia" => Dict("state" => n_differ == 0 ? (n_close == 0 ? "agree" : "close") : "differ",
                            "agree" => n_agree, "close" => n_close, "differ" => n_differ, "files" => length(results)),
            "rattle" => Dict("state" => "pending", "note" => "proven RCT/APT replay: compiler bootstrap first")),
        "files" => results, "claims" => claimcmp, "nim_live" => nimlive, "shared_structure" => mi,
        "note" => "Read-only. Screens use the first 100k symbols and 200 shuffles: screening, not the 90B IID claim.")
    open(joinpath(out, "summary.json"), "w") do io
        JSON.print(io, summary, 1)
    end
    open(joinpath(out, "history.jsonl"), "a") do io
        for r in results
            JSON.print(io, Dict("utc" => summary["utc"], "file" => r["file"], "source" => r["source"],
                                "H" => r["julia"]["H"], "H_original" => r["julia"]["H_original"],
                                "H_bitstring" => r["julia"]["H_bitstring"], "worst" => r["worst"]))
            println(io)
        end
    end
    a["no-plots"] || make_plots(summary, out)
    @printf("\nJulia vs NIST: %d agree, %d close, %d differ, over %d files (%.0f s)\n",
            n_agree, n_close, n_differ, length(results), time() - t0)
end

function make_plots(summary, out)
    @eval Main using CairoMakie
    mkpath(joinpath(out, "plots"))
    Base.invokelatest(draw_plots, summary, out)
end

function draw_plots(summary, out)
    M = Main.CairoMakie
    Figure, Axis, lines!, scatter!, barplot!, save = M.Figure, M.Axis, M.lines!, M.scatter!, M.barplot!, M.save
    rs = summary["files"]
    # 1) every compared estimator: Julia against NIST
    xs = Float64[]; ys = Float64[]
    for r in rs, (k, v) in r["compare"]
        push!(xs, v["nist"]); push!(ys, v["julia"])
    end
    f = Figure(size = (700, 520), backgroundcolor = :transparent)
    ax = Axis(f[1, 1], title = "Julia vs NIST ea_non_iid, every estimator", xlabel = "NIST (bits)", ylabel = "Julia (bits)")
    isempty(xs) || (lines!(ax, [0, maximum(xs)], [0, maximum(xs)], color = :gray); scatter!(ax, xs, ys, color = "#2fb380"))
    save(joinpath(out, "plots", "agreement.png"), f)
    # 2) H per file with its claim
    srt = sort(rs, by = r -> r["file"])
    f = Figure(size = (900, 520))
    ax = Axis(f[1, 1], title = "Min-entropy per symbol (Julia), claims in violet", xticks = (1:length(srt), [r["source"] for r in srt]),
              xticklabelrotation = pi / 3, ylabel = "bits per symbol")
    barplot!(ax, 1:length(srt), [r["julia"]["H"] for r in srt], color = "#2fb380")
    cl = summary["claims"]
    for (i, r) in enumerate(srt)
        haskey(cl, r["source"]) && scatter!(ax, [i], [cl[r["source"]]["claim_h"]], color = "#6a3fc4", marker = :hline, markersize = 30)
    end
    save(joinpath(out, "plots", "h_by_file.png"), f)
end

main()
