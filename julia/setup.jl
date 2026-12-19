using Pkg
Pkg.activate(@__DIR__)
Pkg.add(["StatsBase", "HypothesisTests", "Distributions", "FFTW", "JSON3", "DataFrames", "CSV", "CairoMakie", "BenchmarkTools", "ArgParse"])
Pkg.precompile()
