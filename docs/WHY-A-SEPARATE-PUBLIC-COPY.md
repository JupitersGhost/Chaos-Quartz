# Why this is a separate public copy

Chaos Quartz runs in a home lab. The working copy on the lab machine is the real system: it has
device paths, network addresses, board identities, keys, raw sensor dumps, logs and the
movement sensor's calibration in it, because the system needs them to run. None of that should be
public, and most of it would be useless to anyone else anyway.

So there are two copies:

- **The private workspace** is the one that runs. It is never edited to make it publishable,
  so publishing can't break the live system or change what it measures.
- **This repository** is made from the private workspace by an export script. The script copies
  an allowlist of source files, rewrites machine-specific values in the copies, scans the result
  and commits it. Pushing is a separate, manual step.

## Two layers: an allowlist, then a scan

**The allowlist decides what can come in.** The export copies only named folders and file
types: the harvester sources, the validators, the proofs, the firmware sources and the tests.
Anything not on the list stays out by default, so a new file in the private workspace (a log, a
dump, a key) doesn't get published just because it exists.

**The scan checks what actually came out.** An allowlist can still let a private value through
inside an allowed file: a path in a comment, an address in a test, a MAC in an example. So every
export is scanned before it is committed, and every push is scanned again by a git hook. The
scan **fails closed**: if it finds something, or if it can't run properly, nothing is committed
or pushed.

The scanner has two parts:

1. **Generic patterns**, in [`scripts/scan-public.sh`](../scripts/scan-public.sh), public and
   reusable. They contain no private values, only the shapes of things that must not be
   published.
2. **A private deny-list** of exact strings that only make sense for this lab. It lives only in
   the private workspace and is never exported, so the list of private values isn't itself
   published.

## What is kept out, and why

| Kind | Why |
|---|---|
| Keys, tokens, passwords, Wi-Fi credentials, `.env` files, `secrets.h` | Secrets. |
| Home-folder paths, usernames in paths, drive labels and mount paths | They describe one machine and its owner. |
| Private and tailnet IP addresses, host names | Network layout. |
| MAC addresses, chip IDs, USB serial numbers | They identify real devices. |
| Discord IDs and webhooks, e-mail addresses | Accounts and people. |
| Firmware images, binaries, flash and NVS backups | Build output, and backups can hold credentials. |
| Raw sensor dumps, audio, video, logs | Raw samples are never published; logs describe a home. |
| Movement calibration and room layout | They describe a private space. |
| Images with metadata, and any image outside `docs/images/` or `julia/results/plots/` | Metadata can carry locations and devices. |

Commit messages and author fields are scanned too, and every commit must use a GitHub noreply
address.

Exceptions to the generic patterns live in [`scripts/scan-waivers.txt`](../scripts/scan-waivers.txt).
Each one names a rule, a file or folder, and an exact value: for example, section numbers in
the SP 800-90A comments, which look like addresses. The one broader waiver is for upstream
authors' e-mail addresses inside the vendored mlkem-native and mldsa-native sources. Keys,
tokens and the private deny-list can't be waived.

## How to check it yourself

```sh
scripts/test-scan.sh              # plants a fake example of every kind above and checks each is caught
scripts/scan-public.sh .          # scans this checkout: exit 0 clean, 1 findings, 2 couldn't run
git config core.hooksPath scripts/hooks   # scan everything you push, the same way
```

`test-scan.sh` makes up every value it plants and assembles them at run time, so the test file
itself scans clean.

## What this doesn't do

It isn't a guarantee. A pattern scan finds what it knows the shape of; the allowlist keeps the
rest of the private workspace out. The two together make an accidental leak much less likely,
and the scan runs every time instead of relying on someone remembering to look.
