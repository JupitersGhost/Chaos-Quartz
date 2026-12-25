# Chaos Quartz: the Julia SP 800-90B non-IID estimators (julia/src/Estimators.jl) on a list of
# sample files, for comparison with NIST's ea_non_iid. Input: lines "PATH<TAB>BITS".
# Output: lines "PATH<TAB>H_original". Reads only; writes nothing.
include(joinpath(@__DIR__, "..", "..", "julia", "src", "Estimators.jl")); using .Estimators
for line in eachline(ARGS[1])
    p = split(line, '\t'); length(p) == 2 || continue
    S = load_sample(read(p[1]), parse(Int, p[2]))
    r = non_iid(S)
    println(p[1], '\t', r["H_original"]); flush(stdout)
end
