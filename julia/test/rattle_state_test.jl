# julia --project=. test/rattle_state_test.jl
# The Rattle row is "agree" only with matching hashes, no difference and at least one file.
using Test, JSON
include(joinpath(@__DIR__, "..", "bin", "rattle_state.jl"))
function case(proof, replay)
    d = mktempdir()
    proof === nothing || open(io -> JSON.print(io, proof), joinpath(d, "proof.json"), "w")
    replay === nothing || open(io -> JSON.print(io, replay), joinpath(d, "replay.json"), "w")
    rattle_state(d)["state"]
end
h = "ab"^32
@testset "rattle_state" begin
    @test case(Dict("binary_sha256" => h, "todo" => [1, 2]), Dict("binary_sha256" => h, "agree" => 36, "differ" => 0)) == "agree"
    @test case(Dict("binary_sha256" => h), Dict("binary_sha256" => "cd"^32, "agree" => 36, "differ" => 0)) == "mismatch"
    @test case(Dict("binary_sha256" => h), Dict("binary_sha256" => h, "agree" => 35, "differ" => 1)) == "differ"
    @test case(Dict("binary_sha256" => h), Dict("binary_sha256" => h, "agree" => 0, "differ" => 0)) == "unproven"
    @test case(Dict("binary_sha256" => h), Dict("binary_sha256" => h, "agree" => 3)) == "unproven"   # no differ count
    @test case(Dict(), Dict("binary_sha256" => h, "agree" => 3, "differ" => 0)) == "unproven"
    @test case(nothing, Dict("binary_sha256" => h, "agree" => 3, "differ" => 0)) == "missing"
    # the repo's own files, as published
    real = joinpath(@__DIR__, "..", "..", "rattle")
    isfile(joinpath(real, "replay.json")) && @test rattle_state(real)["state"] == "agree"
    # validate.jl takes the row from these files, never a fixed word
    src = read(joinpath(@__DIR__, "..", "bin", "validate.jl"), String)
    @test occursin("rattle_state(", src) && !occursin("\"state\" => \"pending\"", src)
end
