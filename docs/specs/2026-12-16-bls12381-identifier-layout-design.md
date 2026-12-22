# BLS12-381 identifier layout — design

**Status:** accepted — implemented by docs/plans/2026-12-16-bls12381-identifier-layout.md
**Phase:** 3 (identity data on BLS12-381)
**Supersedes the open question left by:** [phase 2 design](2026-12-15-bls12381-poseidon-eddsa-design.md)

## Intent

Phase 1 made the circuits field-agnostic; phase 2 made Poseidon and EdDSA correct on
BLS12-381. Both circuits now produce verifying Groth16 proofs on BLS12-381 (evidence
below). One decision remained before BLS12-381 identities behave like BN254 ones: **how
the genesis part of an identifier is derived from a 255-bit state.** It is now made
and implemented (see Status).

This document stated the problem, the options, and a recommendation. The choice is
consensus-visible — it determines what identifier a given state yields — so it is
recorded here rather than settled in code.

## How it works today

An iden3 identifier is 31 bytes:

```
[  type  | genesis  | checksum ]
[2 bytes | 27 bytes | 2 bytes  ]
```

The genesis part is derived from the identity state, `state = Poseidon(claimsRoot,
revRoot, rootsRoot)`.

- **Off-circuit** (`go-iden3-core`, `NewIDFromIdenState`): the state is written into a
  32-byte little-endian container and the **top 27 bytes** are taken —
  `idenStateData[len-27:]`, i.e. `state >> 40`.
- **In-circuit** (`circuits/lib/utils/idUtils.circom`, `cutState`): state bits 40..253
  are copied into a 216-bit window; positions 214 and 215 are hard-wired to zero.

On BN254 these agree exactly. The field is 254 bits, so `state >> 40 < 2^214`, and the
214 live bits of the window cover every possible state with nothing to spare.

## Why it breaks on BLS12-381

BLS12-381's scalar field is wider:

```
r            = 52435875175126190479447740508185965837690552500527637822603658699938581184513
r / 2^254    = 1.8114
```

A state can therefore have bit 254 set. `state >> 40` then needs **215** bits, but the
circuit's window only has 214 live positions, so bit 254 would be dropped silently while
the Go code keeps it — the two derivations would disagree.

Phase 1 anticipated this and refused to guess. `cutState` carries an explicit guard:

```circom
// Phase 3 decides the identifier layout for a 255-bit field.
for (var i=windowStart+payloadBits; i<fieldBits(); i++) {
    stateBits[i] === 0;
}
```

On BLS12-381 that assert fires for any state with bit 254 set: **44.79%** of states.

**This applies to every state, not only genesis states.** `cutState` is invoked
unconditionally on the *current* state in `circuits/auth/authV3.circom:141`, and on
`oldUserState` in `circuits/lib/stateTransition.circom:44`. Any option that works by
avoiding such states must therefore hold for every state an identity ever reaches, not
just the one it is created with.

## Goals

- In-circuit and off-circuit derivation agree on BLS12-381, by construction.
- No state is unusable; no identity can be built into a position it cannot authenticate from.
- The BN254 constraint system stays byte-identical. This is the project's hard rule:
  deployed on-chain verifiers depend on it.
- One rule a reader can state in a sentence, not a pair of field-dependent special cases.

## Non-goals

- Changing the 31-byte identifier format, the checksum, or `ProfileID`.
- Making BLS12-381 identifiers equal to BN254 identifiers. They are derived from states in
  different fields and will differ regardless.
- Reworking `go-iden3-core`'s genesis derivation. Its layout rule is already correct for
  a wider field; only the field bound it is gated behind is not (see "Off-circuit" below).

## Anti-goals

- Silent truncation: two distinct states mapping to one genesis without that being stated
  and justified.
- A derivation whose correctness depends on how an identity was generated rather than on
  the format itself.

## Constraints

- genesis capacity is fixed by the format at 27 bytes = **216 bits**.
- BLS12-381 needs state bits 40..254 = **215 bits**. It fits, with one bit spare.
- `fieldBits()` (`circuits/lib/utils/bitify.circom`) already gives the field width at
  compile time, and `fieldIsSupported()` restricts the build to bn128 and bls12381.

## Approaches

### A. Size the window from the field — *recommended*

Derive the live width instead of hard-coding it:

```circom
var windowStart = 16+16+8;              // 40
var payloadBits = fieldBits() - windowStart;   // 214 on bn128, 215 on bls12381
assert(payloadBits <= 216);
component cut = Bits2Num(216);
for (var i=0; i<payloadBits; i++)   cut.in[i] <== stateBits[i+windowStart];
for (var i=payloadBits; i<216; i++) cut.in[i] <== 0;
```

The phase-1 zero guard is then removed: it exists only to catch the mismatch this closes.

This is not a new rule. It is the existing byte-level definition — *genesis is the top 27
bytes of the 32-byte state container* — expressed so that the circuit follows it on any
supported field. `go-iden3-core`'s derivation already matches it: its
`copy(idGenesisBytes[:], idenStateData[len-27:])` would carry bit 254 correctly, because
27 bytes hold 216 bits. Only the circuit under-provisions the window.

- No state is rejected; no grinding anywhere.
- BN254: `payloadBits` evaluates to 214, producing the identical constraint system.
- Costs one extra bit of witness in the BLS12-381 build.

**Off-circuit.** The derivation rule carries over unchanged, but the function is gated by a
BN254 field bound and will not run on a BLS12-381 state as it stands:
`NewIDFromIdenState` → `NewElemBytesFromInt` → `fieldIntToBytes`, which returns
`ErrDataOverflow` unless `utils.CheckBigIntInField(in)` holds — and that compares against
`go-iden3-crypto`'s `constants.Q`, BN254's modulus. A BLS12-381 state above `Q` is
therefore **rejected outright rather than mis-derived**, which is the safe failure, but it
does mean the host side cannot produce BLS12-381 identifiers until that bound is made
curve-aware.

This is not extra work peculiar to this decision. Every off-circuit field dependence in
`go-iden3-core` and `go-merkletree-sql` reaches the field only through
`go-iden3-crypto`'s `poseidon`, `utils` and `constants` packages, so a single replacement
of those three covers the identifier path along with everything else. Scoping that
belongs to the test-vector/tooling decision, not to this one.

### B. Require states below 2^254

Keep the current window and reject states with bit 254 set, regenerating until one fits.

Rejected. The cost is not the 44.79% rejection rate at creation (mean 1.81 attempts) but
that the constraint binds **every** state. A state is determined by the contents of the
three trees, so satisfying it at each update means padding the trees with dummy entries
until the hash happens to land — grinding on every claim issuance and revocation, with
semantics that leak into the data model. It also makes validity depend on generation
history rather than on the format.

This is what the phase-3 spike does, and it is sound *there*: a spike touches one state
per identity. It does not generalise.

### C. Take the low 216 bits of the state

Uniform and field-independent, and `ProfileID` already truncates this way. Rejected
because it changes the derivation on BN254 as well — different identifiers for existing
states, a consensus break — so it would have to be applied only to BLS12-381. That is a
second field-dependent rule, and one that contradicts the byte-level definition in
`go-iden3-core`, which would then also need forking.

### D. Keep 214 bits and drop bit 254 deliberately

The current circuit behaviour minus the assert. Rejected: because `r ≈ 1.81 × 2^254`,
states `S` and `S + 2^254` are both valid field elements for roughly 45% of `S`, so a
genesis would have two preimages. Finding the second is a Poseidon preimage problem and
so not practically exploitable, but it weakens the binding between identifier and state
for no benefit, and it is exactly the silent truncation phase 1 refused to accept.

## Recommendation

**Approach A.** It makes the circuit match a definition that already exists rather than
inventing one, requires no change outside `circuits/`, leaves BN254 untouched, and
removes the restriction entirely instead of managing it.

### Verification already performed

Approach A is implemented and covered by committed tests
(`test/utils/idUtils.test.ts`, `test/utils/idUtils_genesisRoundTrip.test.ts`). The first
two rows below are BN254 R1CS hashes that `./scripts/check-r1cs-identity.sh` still
reproduces. The last two are BLS12-381 measurements. The committed tests cover them only
indirectly, through the round-trip test, but the `authV3` row is reproducible end to end
with the committed generator (see below).

| Check | Result |
|---|---|
| `authV3` BN254 R1CS, before vs after | `25af0cfd40e8d20b` → `25af0cfd40e8d20b` — identical |
| `stateTransitionV3` BN254 R1CS, before vs after | `0affdda5c03e21e2` → `0affdda5c03e21e2` — identical |
| `credentialAtomicQueryV3OnChain` on BLS12-381, 255-bit state | Groth16 proof verifies for both committed parameterizations, from one vector |
| `authV3` on BLS12-381, 255-bit state | Groth16 proof verifies; `userID`, `challenge` and `gistRoot` match the input |

Before the change the same input fails the phase-1 assert in `cutState`.

### Independent evidence the rest of the stack is ready

A generator built on the phase-2 host modules reproduced the Go-generated reference
vectors **field for field** on BN254 — 21/21 for `authV3`
(`testvectorgen/auth/testdata/userID_genesis.json`) and 69/69 for
`credentialAtomicQueryV3OnChain`
(`testvectorgen/credentials/onchain/v3/testdata/sig/less_than_eq_operator.json`) — and
its BLS12-381 output then produced verifying Groth16 proofs for both circuits, with
public signals matching the inputs.

Both halves of that generator were committed as `test/host/genAuthV3Input.js` and
`test/host/genV3OnChainInput.js`, over shared primitives in `test/host/identity.js`.

**They have since been removed.** `testvectorgen` now generates BLS12-381 vectors
directly (`TESTVECTOR_CURVE=bls12381 go test ./...`), which makes a second,
JavaScript reimplementation of identifier and claim construction redundant: the
agreement these scripts demonstrated is now a property of one generator rather than of
two that had to be kept in step. The commands below are kept as a record of how the
match was established; `README.md` has the current path. To re-run them, recover the
scripts from the history of this branch.

```
node test/host/genAuthV3Input.js bn128 /tmp/gen.json
diff <(jq -S . /tmp/gen.json) <(jq -S '.inputs' testvectorgen/auth/testdata/userID_genesis.json)
mkdir -p build/bls12-381
(cd build/bls12-381 && ../../compile-circuit.sh ../../circuits/authV3.circom \
    ../../pot18_bls12381_final.ptau bls12381 && mv build/authV3 ./authV3 && rmdir build)
node test/host/genAuthV3Input.js bls12381 build/bls12-381/authV3/input.json
./generate.sh bls12-381/authV3
```

The `mv` is needed because `compile_and_ts` names its output directory after the circuit
basename, so a plain run would overwrite the BN254 `build/authV3`.

`test/host/genV3OnChainInput.js` runs the same way, for the one scenario it covers: the
`sig` proof type with a non-merklized claim. On BN254 its output matches
`testvectorgen/credentials/onchain/v3/testdata/sig/claimNonMerklized.json` across all 69
signals. That is a different fixture from the spike's, because the committed generator
covers a different scenario. On BLS12-381 one vector drives both committed
parameterizations of the circuit to verifying proofs with identical public signals.
README.md gives that sequence in full, including the guarded truncation that derives the
16-level input from the 40-level one.

The identifier layout is resolved.

## What is left to the builder

1. ~~Apply approach A to `cutState` in `circuits/lib/utils/idUtils.circom` and delete the
   phase-1 zero guard, whose comment points here.~~ Done.
2. ~~Add a test fixing the derivation on both curves: a state with bit 254 set must yield
   the genesis that the byte-level rule gives, and BN254 behaviour must be unchanged.~~
   Done (`test/utils/idUtils.test.ts`, `test/utils/idUtils_genesisRoundTrip.test.ts`).
3. ~~Run `./scripts/check-r1cs-identity.sh`; it must stay at `identical=11`.~~ Done:
   `identical=11 diverged/one-sided=0 skipped=1 of 12 targets`.
4. Settled for both circuits proven on BLS12-381: their generators are committed as
   `test/host/genAuthV3Input.js` and `test/host/genV3OnChainInput.js`, sharing
   `test/host/identity.js`, with `@iden3/js-iden3-core` added as a devDependency. Neither
   is the home of the curve-aware field bound described under "Off-circuit" — they work
   around that bound locally instead (see "Consumers" below), which leaves the upstream
   fix open. Every other circuit still needs its BLS12-381 inputs produced by hand.

## Consumers of the genesis derivation

Checked, so that approach A's blast radius is known rather than assumed. Both host
implementations were read directly; neither hard-codes a bit window.

| Implementation | Genesis derivation | Field bound |
|---|---|---|
| `go-iden3-core` v2.1.0 | `idenStateData[len-27:]` — top 27 bytes | `fieldIntToBytes` → `CheckBigIntInField` → `constants.Q` (BN254) |
| `@iden3/js-iden3-core` 1.8.1 | `idenStateData.bytes.slice(len - 27)` — top 27 bytes | `ElemBytes.fromInt` → `checkBigIntInField` → `Constants.Q` (BN254) |

Both express the rule as *bytes of the container*, not as a fixed number of bits, so the
derivation itself carries over to a 255-bit field untouched. The circuit is the only
place where the width is hard-coded, which is what approach A corrects.

Both are also gated by the same BN254 bound and will reject a BLS12-381 state above `Q`
with a data-overflow error. That is a clean failure rather than a wrong identifier.

That bound is still BN254-only in both libraries. The host generators emit BLS12-381
identifiers regardless. Both bypasses live in `test/host/identity.js`, each in a named
helper of its own: `setSlotUnchecked` writes the little-endian encoding straight into a
claim slot, for the slots that hold Jubjub coordinates, and `genesisIdFromState` stands in
for `Id.idGenesisFromIdenState` with its two remaining lines. Everything else — the
27-byte window, the checksum, the schema hash placement, the flags, the revocation nonce
encoding — is still `@iden3/js-iden3-core`'s. That is good enough for test vectors and is
not a substitute for the upstream change, which remains one change, mirrored in two
codebases, and in neither case a redesign.

`ProfileID` needs nothing. It takes the **low** 216 bits of `Poseidon(id, nonce)` —
`firstNBytes` in Go, `toLittleEndian(int, 27)` in JS, `TakeNBits(27*8)` in the circuit —
and 216 bits are always available regardless of field width. The three already agree on
both curves.

## Open question for the maintainers

None blocking. If a third implementation of genesis derivation exists outside these two,
it should be checked against the same two columns above and named here.
