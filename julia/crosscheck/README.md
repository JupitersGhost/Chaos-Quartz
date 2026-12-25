# crosscheck: NIST ea_non_iid vs the Julia estimators on known synthetic data

    julia --project=.. crosscheck.jl [--ea PATH] [--out DIR] [--keep]

Makes four 1,000,000-symbol files from a fixed splitmix64 seed (the same bytes on every
machine and Julia version), runs `ea_non_iid -v` and the Julia `non_iid` on each, and
requires every estimator to be present in both and to agree within 1e-5:

| file | bits | structure |
|---|---|---|
| biased-bytes | 8 | 0x00 with p 0.3 extra, else uniform |
| markov-walk-4bit | 4 | walk of -1/0/+1 (p 0.25/0.5/0.25) mod 16 |
| sticky-bit | 1 | repeats the last bit with p 0.8 |
| noisy-period-97 | 8 | a 97-byte pattern, each byte replaced by noise with p 0.1 |

72 values in all (20 per 4- or 8-bit file, 12 for the binary one, where NIST's final H is
H_original). Exit 0 only if all agree; a missing tool or value is a failure, never a pass.
Reports go to `results/`. The files are deleted afterwards unless `--keep`.
