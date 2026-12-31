# BLS12-381 identifier layout — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make the in-circuit genesis derivation follow the byte-level rule on any supported field, so a BLS12-381 state with bit 254 set yields the identifier the host stack derives from it, and no state is rejected.

**Architecture:** One template changes. `cutState` stops hard-coding a 214-bit payload and derives the width from `fieldBits()`, zero-filling the rest of the 216-bit genesis window; the phase-1 zero guard, which existed only to catch the mismatch this closes, is deleted. Nothing else moves: the 31-byte identifier format, `SplitID`, `NewID`, `GatherID`, `CalculateIdChecksum` and `ProfileID` are already 216-bit and stay untouched.

**Tech Stack:** circom 2.2.3, circom_tester, mocha 11 + ts-node, Node 26. Go 1.27 only to regenerate test fixtures.

**Spec:** `docs/specs/2026-12-16-bls12381-identifier-layout-design.md` (approach A)

## Global Constraints

- The BN254 R1CS must stay **byte-identical**. `scripts/check-r1cs-identity.sh` runs unmodified at the end of every task that touches a file under `circuits/`, and must print `identical=11` and `OK`.
- Never commit any `*.ptau` file. Commit only the files each task's final step names; never `git add -A` or `git add .`.
- Do not invent new identity structures (`CLAUDE.md`). The 31-byte layout, the checksum, and `ProfileID` do not change in this plan.
- Every `fieldBits()` dispatch site must `assert(fieldIsSupported());`. Bit width does not identify a field (vesta and pallas are 255-bit, grumpkin 254-bit), so a width check alone silently accepts the wrong curve.
- In tests, the expected genesis is always written as `state >> 40n` — the host's byte rule — never as a re-expression of the circuit's own window arithmetic. A test that mirrors the implementation proves nothing.
- Fixtures under `testvectorgen/**/testdata` are generated and git-ignored. Run `cd testvectorgen && go test ./...` before the suite (`README.md`, "Running the tests").
- The suite is green at the merge base: **389 passing / 22 pending / 0 failing**. The criterion is zero failures; the passing count rises as this plan adds tests.

## Review Focus

- **BLS12-381 state at the top of the field (`r-1`):** genesis is `(r-1) >> 40`, 215 bits, and must still fit the 216-bit window. — Task 1
- **BLS12-381 state of exactly `2^254`:** bit 254 set with every lower bit clear, the window position that was previously forced to zero. — Task 1
- **BN254 state at `p-1`:** the change must not move the derivation at the top of the old field. — Task 1
- **An unsupported prime narrower than the window (`goldilocks`, 64-bit):** `payloadBits` is 64 - 40 = 24, positive, so every index is in range and the body compiles cleanly; the zero-filled 24-bit payload would silently feed a `Bits2Num(216)` whose weights wrap modulo the 64-bit prime. The curve assert is the only thing stopping an unsupported prime from producing a wrong genesis. — Task 1
- **A 215-bit genesis packed into an identifier and split back out:** byte 26 of the genesis field now carries 7 live bits instead of 6, and `CalculateIdChecksum` sums that byte. — Task 2

## Out of Scope

Named here so no task drifts into them:

- The host-side BN254 field bound in `go-iden3-core` and `@iden3/js-iden3-core` (design doc, "Off-circuit" and "Consumers"). Until it is curve-aware no host tool can emit a BLS12-381 identifier; it belongs to the test-vector/tooling decision, which is still open.
- Committing the throwaway test-vector generator.
- An end-to-end BLS12-381 proof as a committed test. Compiling and running a 225k-constraint setup per CI run is not worth it; the end-to-end result is already recorded in the design doc's verification table.

## File Structure

- `circuits/lib/utils/idUtils.circom` — modified: `cutState` only.
- `test/circuits/idUtils_genesisRoundTrip.circom` — new: a `main` wrapper composing `cutState`, `NewID` and `SplitID`. Test-only; outside the R1CS gate's target directory.
- `test/utils/idUtils.test.ts` — modified: the two `cutState` cases.
- `test/utils/idUtils_genesisRoundTrip.test.ts` — new.
- `test/utils/unsupportedCurve.test.ts` — modified: one entry added to the sweep list.

---

## Task 1: Size the genesis window from the field

**Files:**
- Modify: `circuits/lib/utils/idUtils.circom:194-225` (`cutState`)
- Modify: `test/utils/idUtils.test.ts:11` (the `expectedCut` helper) and its two `cutState` cases
- Modify: `test/utils/unsupportedCurve.test.ts:13` (the `circuits` array)

**Interfaces:**
- Consumes: `fieldBits()`, `fieldIsSupported()`, `Num2BitsStrict()` from `circuits/lib/utils/bitify.circom`, all unchanged.
- Produces: `cutState()` with the same signature (`signal input in; signal output out;`) and a new contract — `out == in >> 40` on every supported field, with no state rejected. Task 2 relies on this.

- [ ] **Step 1: Write the failing tests**

In `test/utils/idUtils.test.ts`, replace the `expectedCut` helper and its comment with the byte rule:

```ts
// genesis is the top 27 bytes of the 32-byte little-endian state container,
// i.e. floor(state / 2^40) — the rule go-iden3-core and js-iden3-core both use.
const genesisOf = (s: bigint) => (s >> 40n).toString();
```

Update the existing "same 216-bit output on bn128 and bls12381" case to call `genesisOf` in place of `expectedCut` (the values do not change: for `s < 2^254`, `s >> 40 < 2^214`), and rename it to `cutState derives genesis as state >> 40 on both curves below 2^254`.

Replace the case `cutState rejects a state with bit 254 set on bls12381` with:

```ts
const R_BLS = 52435875175126190479447740508185965837690552500527637822603658699938581184513n;

it("cutState derives genesis as state >> 40 on bls12381 for a state with bit 254 set", async () => {
    for (const s of [1n << 254n, (1n << 254n) + 1n, (1n << 254n) + (1n << 253n), R_BLS - 1n]) {
        expect(s >> 40n >= 1n << 214n, `state ${s} must need more than 214 bits`).to.equal(true);
        expect(s >> 40n < 1n << 216n, `genesis of ${s} must fit the window`).to.equal(true);
        const w = await cutBls.calculateWitness({ in: s.toString() });
        await cutBls.checkConstraints(w);
        await cutBls.assertOut(w, { out: genesisOf(s) });
    }
});
```

Add the anti-circularity anchor — Go-generated data, not our own arithmetic:

```ts
it("cutState reproduces the genesis of a Go-generated identifier on bn128", async () => {
    const v = require("../../testvectorgen/auth/testdata/userID_genesis.json");
    const genesisFromId = (BigInt(v.inputs.genesisID) >> 16n) & ((1n << 216n) - 1n);
    const w = await cutBn.calculateWitness({ in: BigInt(v.inputs.state).toString() });
    await cutBn.checkConstraints(w);
    await cutBn.assertOut(w, { out: genesisFromId.toString() });
});
```

- [ ] **Step 2: Run the tests to verify the new case fails**

Run: `npx mocha --timeout 200000 -r ts-node/register test/utils/idUtils.test.ts`
Expected: the `bit 254 set` case FAILS with `Assert Failed` (the phase-1 guard firing); every other case passes, including the Go anchor.

- [ ] **Step 3: Apply approach A to `cutState`**

Replace the body of `cutState` in `circuits/lib/utils/idUtils.circom` with:

```circom
template cutState() {
	signal input in;
	signal output out;

	assert(fieldIsSupported());

	signal stateBits[fieldBits()] <== Num2BitsStrict()(in);

	// genesis is the top 27 bytes of the 32-byte little-endian state container:
	// floor(state / 2^40), in a 216-bit window. The payload is every state bit
	// from windowStart up — 214 on bn128, 215 on bls12381 — so the circuit
	// follows the same byte rule as go-iden3-core on either field.
	var windowStart = 16+16+8;
	var payloadBits = fieldBits() - windowStart;
	assert(payloadBits <= 216);

	component cut = Bits2Num(216);
	for (var i=0; i<payloadBits; i++) {
		cut.in[i] <== stateBits[i+windowStart];
	}
	for (var i=payloadBits; i<216; i++) {
		cut.in[i] <== 0;
	}
	out <== cut.out;
}
```

The phase-1 zero guard and its comment are deleted with it: they exist only to catch the mismatch this closes, and the comment points at the decision now made.

- [ ] **Step 4: Run the tests to verify they pass**

Run: `npx mocha --timeout 200000 -r ts-node/register test/utils/idUtils.test.ts`
Expected: PASS, all cases.

- [ ] **Step 5: Extend the unsupported-curve sweep**

Add `"idUtils_cutState.circom"` to the `circuits` array in `test/utils/unsupportedCurve.test.ts`.

Run: `npx mocha --timeout 200000 -r ts-node/register test/utils/unsupportedCurve.test.ts`
Expected: PASS, 21 cases (3 circuits × 5 unsupported + 3 × 2 supported). `goldilocks` must fail with `False assert reached` / `T3001`, not with a signal-index error.

- [ ] **Step 6: Run the BN254 R1CS identity gate**

Run: `./scripts/check-r1cs-identity.sh`
Expected: `identical=11 diverged/one-sided=0`, then `OK: BN254 R1CS identical to merge base for all compilable circuits`. If any circuit DIVERGED, stop: approach A is only admissible because it compiles to the same BN254 constraint system.

- [ ] **Step 7: Commit**

```bash
git add circuits/lib/utils/idUtils.circom test/utils/idUtils.test.ts test/utils/unsupportedCurve.test.ts
git commit -m "feat: derive the genesis window width from the field"
```

---

## Task 2: Identifier round-trip with a 215-bit genesis

Proves the 31-byte format carries what Task 1 now produces: a 215-bit genesis packs into an identifier and splits back out unchanged, and on BN254 the composed path reproduces a real `go-iden3-core` identifier, checksum included.

**Files:**
- Create: `test/circuits/idUtils_genesisRoundTrip.circom`
- Create: `test/utils/idUtils_genesisRoundTrip.test.ts`

**Interfaces:**
- Consumes: `cutState()` as Task 1 leaves it; `NewID()(typ, genesis) -> out` and `SplitID()(id) -> (typ, genesis, checksum)` from `circuits/lib/utils/idUtils.circom`, unchanged.
- Produces: nothing other tasks consume.

- [ ] **Step 1: Write the test circuit**

```circom
pragma circom 2.1.1;

include "../../circuits/lib/utils/idUtils.circom";

// state -> genesis -> identifier -> genesis, the path authV3 compares across
// (circuits/auth/authV3.circom:152) and stateTransition asserts on
// (circuits/lib/stateTransition.circom:50).
template GenesisRoundTrip() {
    signal input typ;
    signal input state;
    signal output id;
    signal output genesis;
    signal output typOut;

    signal cut <== cutState()(state);
    id <== NewID()(typ, cut);

    component split = SplitID();
    split.id <== id;
    genesis <== split.genesis;
    typOut <== split.typ;
    _ <== split.checksum;
}

component main = GenesisRoundTrip();
```

- [ ] **Step 2: Write the test**

`test/utils/idUtils_genesisRoundTrip.test.ts`, following the style of `test/utils/idUtils.test.ts` (same `require`/`import` header, `this.timeout(300000)`, both testers built in `before`).

```ts
it("reproduces a Go-generated genesis identifier on bn128", async () => {
    const v = require("../../testvectorgen/auth/testdata/userID_genesis.json");
    const id = BigInt(v.inputs.genesisID);
    const w = await bn.calculateWitness({ typ: (id & 0xffffn).toString(), state: BigInt(v.inputs.state).toString() });
    await bn.checkConstraints(w);
    await bn.assertOut(w, { id: id.toString(), genesis: ((id >> 16n) & ((1n << 216n) - 1n)).toString(), typOut: (id & 0xffffn).toString() });
});

it("carries a 215-bit genesis through NewID and SplitID on bls12381", async () => {
    const typ = 0x1201n;                       // the fixture's type bytes, not an invented value
    const state = (1n << 254n) + 0x0123456789abcdefn;
    const genesis = state >> 40n;
    expect(genesis >= 1n << 214n, "the genesis must need 215 bits").to.equal(true);
    const w = await bls.calculateWitness({ typ: typ.toString(), state: state.toString() });
    await bls.checkConstraints(w);
    await bls.assertOut(w, { genesis: genesis.toString(), typOut: typ.toString() });
});
```

`0x1201` is the low 16 bits of the fixture's `genesisID`, i.e. a real iden3 identifier type. If the regenerated fixture differs, use its value.

- [ ] **Step 3: Run the tests**

Run: `npx mocha --timeout 300000 -r ts-node/register test/utils/idUtils_genesisRoundTrip.test.ts`
Expected: PASS, both cases.

These run green from the start — the behaviour they pin arrives with Task 1, whose step 2 is the red phase. They are a characterization of the format, not a second red/green cycle; do not manufacture a failing state for them.

- [ ] **Step 4: Commit**

The R1CS gate is not re-run here: `test/circuits/` is outside `scripts/check-r1cs-identity.sh`'s target directory and nothing under `circuits/` changed.

```bash
git add test/circuits/idUtils_genesisRoundTrip.circom test/utils/idUtils_genesisRoundTrip.test.ts
git commit -m "test: pin the identifier round-trip for a 215-bit genesis"
```

---

## Task 3: Record the decision and correct the stale notes

**Files:**
- Modify: `docs/specs/2026-12-16-bls12381-identifier-layout-design.md:3` and its "Verification already performed" and "What is left to the builder" sections
- Modify: `README.md:74-76` (the "only `bn128` is supported end to end" note)
- Modify: `.github/workflows/main.yml:43-44` and `:49-51` (two comments asserting `npm run test` is red)

**Interfaces:** none.

- [ ] **Step 1: Mark the design accepted**

Set `**Status:**` to `accepted — implemented by docs/plans/2026-12-16-bls12381-identifier-layout.md`. In "Verification already performed", replace "implemented against this tree, measured, and reverted" with a pointer to the committed tests (`test/utils/idUtils.test.ts`, `test/utils/idUtils_genesisRoundTrip.test.ts`) and keep the two R1CS hashes. In "What is left to the builder", mark items 1-3 done and leave item 4 (the generator/tooling decision) open.

- [ ] **Step 2: Correct the README note**

The current note — other primes "compile and set up but fail during witness generation" — is no longer true. Replace it with what now holds: `bn128` is the production curve; `bls12381` compiles, sets up, generates witnesses and verifies Groth16 proofs for the circuits in this repo, but has no host-side tooling, because `go-iden3-core` and `@iden3/js-iden3-core` gate identifier derivation behind a BN254 field bound, so BLS12-381 inputs must be produced by hand; any other prime is rejected at compile time by `fieldIsSupported()`.

- [ ] **Step 3: Correct the two CI comments**

Both say the mocha step is red on a pre-existing ES-module breakage. It is not: the workflow generates the fixtures (`cd testvectorgen && go test ./...`) before `npm run test`, and that failure was a missing generated fixture, not a defect. Keep the `if: ${{ !cancelled() }}` guards — they are still wanted, so a mocha failure does not skip the gates — and rewrite the comments to say that instead. Do not change any `run:` line.

- [ ] **Step 4: Verify the whole suite**

```bash
cd testvectorgen && go test ./... && cd ..
npm test
```
Expected: 0 failing. The passing count is the merge base's 389 plus the cases Tasks 1 and 2 added.

- [ ] **Step 5: Commit**

```bash
git add docs/specs/2026-12-16-bls12381-identifier-layout-design.md README.md .github/workflows/main.yml
git commit -m "docs: record the identifier layout decision as implemented"
```
