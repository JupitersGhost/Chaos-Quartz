"Parse ea_non_iid output into estimator keys (shared by validate.jl and crosscheck)."
module NistOut
export KEYS, parse_ea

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

end
