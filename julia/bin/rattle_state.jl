# The Rattle row of the validators summary, from the files the proved checker leaves behind:
#   rattle/proof.json   what was proved, and the SHA-256 of the binary that was checked
#   rattle/replay.json  that same binary replayed against the harvester's own health tests
# "agree" only if both files name the same binary hash, the replay found no difference and
# compared at least one file. Anything else says what is wrong; nothing here is ever assumed.
using JSON

function rattle_state(dir::AbstractString)
    pf, rf = joinpath(dir, "proof.json"), joinpath(dir, "replay.json")
    (isfile(pf) && isfile(rf)) || return Dict("state" => "missing", "note" => "no proof.json and replay.json in $dir")
    p, r = try
        JSON.parsefile(pf), JSON.parsefile(rf)
    catch e
        return Dict("state" => "unreadable", "note" => sprint(showerror, e))
    end
    hp, hr = get(p, "binary_sha256", ""), get(r, "binary_sha256", "")
    ag, df = get(r, "agree", 0), get(r, "differ", -1)
    open_items = length(get(p, "todo", []))
    base = Dict("binary_sha256" => hr, "agree" => ag, "differ" => df, "proved" => length(get(p, "proved", [])),
                "open" => open_items, "checked" => get(p, "checked", ""))
    st, note = if isempty(hp) || isempty(hr)
        "unproven", "a binary hash is missing"
    elseif hp != hr
        "mismatch", "the replayed binary is not the proved one"
    elseif df isa Integer && df > 0
        "differ", "$df file(s) differ from the harvester's health tests"
    elseif !(df isa Integer) || df < 0 || !(ag isa Integer) || ag <= 0
        "unproven", "the replay compared no files"
    else
        "agree", "proved binary replays $ag file(s) exactly like the harvester; $open_items theorem(s) still open"
    end
    merge(base, Dict("state" => st, "note" => note))
end
