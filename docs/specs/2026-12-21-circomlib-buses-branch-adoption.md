# Adopting circomlib's `circomlib_buses_bls12381` branch

**Status: adopted on `feat/bls12381`, not cleared for release.** The migration
lives on this branch, but it changes every BN254 R1CS hash, so it must not reach
`master` until a BN254 verifying-key rotation is planned and every zkey and
deployed verifier is regenerated.

The R1CS change is reviewed and recorded in `scripts/r1cs-baseline-bn254.txt`,
so `scripts/check-r1cs-identity.sh` compares against those hashes rather than
against master. That file is an approval, not a record of what master builds:
the gate still fails on any further drift, on a circuit added or removed without
review, and if the circomlib dependency moves away from the one the baseline was
approved for. Regenerate it with `scripts/record-r1cs-baseline.sh` only after
deciding a new R1CS change is intended.

## Why it was considered

`iden3/circomlib` branch `circomlib_buses_bls12381`, commit
`7bfbeba1d8b5699fbee04281ac952f3ecd2c6d85`, does upstream what phases 1 and 2 of
the BLS12-381 port did locally. `curves.circom` selects Baby Jubjub on bn128 and
Jubjub on bls12381, and widths come from `maxbits()` instead of a hardcoded 254.
Adopting it deletes about 26,000 lines of vendored circom from `circuits/`,
nearly all of it `poseidon_constants_bls12381.circom`.

## What is already identical, so is not a reason to adopt

Measured against the branch at `7bfbeba`:

| Value | Result |
| --- | --- |
| BLS12-381 Poseidon constants, ours vs upstream | identical, all 64 tables (C, S, M, P for t=2..17) |
| BN254 Poseidon constants, upstream vs circomlib 2.0.5 | identical |
| Jubjub `a`, `d`, suborder, base point | identical to our circom and to `go-iden3-crypto`'s `jubjub.go` |

Ours were generated from `mdehoog/poseidon` and upstream's from circomlibjs, and
they agree value for value. Adoption therefore changes no hash, no identity
state and no identifier. It buys maintenance and deduplication, not correctness
or security.

Compare the constants with the two files side by side; a flat positional diff is
misleading, because the two files declare the functions in a different order
(ours C, S, M, P; upstream C, M, P, S). Parse per function and per `t`.

## Why it is deferred: the BN254 R1CS changes

The branch is 122 commits ahead of circomlib master and 10 behind. Those commits
rewrite templates rather than only generalizing them. `CompConstant` went from
2.0.5's 127-part pairwise construction, signature `CompConstant(ct)`, to a
different per-bit construction with signature `CompConstant(n, ct)`. EdDSA and
the SMT state machine moved to buses.

Measured on bn128, a bare `Num2Bits_strict()`:

| circomlib | non-linear | linear | wires |
| --- | --- | --- | --- |
| 2.0.5 (published, installed) | 515 | 3 | 518 |
| master (`27beb98`) | 515 | 3 | 518 |
| `circomlib_buses_bls12381` | 507 | 1 | 508 |

Master matches 2.0.5, so the change comes from the branch. Every one of the 12
top-level circuits gets a different BN254 R1CS hash, and `stateTransitionV3`
drops from 46,074 non-linear constraints to 44,464. That invalidates every
deployed BN254 verifier and zkey, which is what `scripts/check-r1cs-identity.sh`
exists to prevent.

The branch's own commit message says bn128 circuits compile to the same R1CS as
before. That is consistent: "before" is the branch's own prior state, not the
published 2.0.5 this repo compiles against.

## Partial adoption does not work

Taking only Poseidon and the curve parameters, and keeping the local forks, was
tried on branch `feat/circomlib-poseidon-jubjub` and abandoned. Upstream's
`poseidon.circom` is self-contained, so that part is clean, but the forks reach
into circomlib's own internals, and all 16 circomlib files this repo compiles
against are changed in the branch. `compconstant.circom` no longer exists as a
file, and `CompConstant` collides by name with the rewritten one. Keeping R1CS
identity would mean vendoring more of 2.0.5, not less.

## What adoption will require, when the time comes

1. Pin the dependency as a tarball, not a git ref:
   `"circomlib": "https://github.com/iden3/circomlib/archive/<sha>.tar.gz"`.
   The `github:` and `git+https://` forms both normalize to `git+ssh://` in
   `package-lock.json`, which fails on CI runners with no SSH key, and npm skips
   the integrity check for git dependencies. The tarball form records an https
   URL and an integrity hash.
2. Migrate `EdDSAPoseidonVerifier` call sites to the `Point` bus interface.
3. Delete `circuits/lib/utils/bitify.circom` and map its callers:
   `fieldBits()` to `maxbits()`, `Num2BitsStrict()` to `Num2Bits_strict()`,
   `AliasCheckField()` to `AliasCheck()`, `CompConstantField(ct)` to
   `CompConstant(maxbits(), ct)`. `fieldIsSupported()` becomes redundant, because
   `CURVE_ID()` asserts on any prime that is not bn128 or bls12381.
4. Delete the two CI guards that forbid including circomlib's own copies and its
   254-bit helpers. Both assert the opposite of what adoption requires.
5. Record the new BN254 hashes with `scripts/record-r1cs-baseline.sh`, so the
   gate guards the reviewed change instead of comparing against master.
6. Regenerate every BN254 zkey and verifier, and redeploy.

## Reproducing the measurements

`scripts/compare-r1cs-toolchain.sh` prints a sha256 per top-level circuit for a
given prime. Run it on this branch and on the merge base, with each side's own
circomlib, and diff.
