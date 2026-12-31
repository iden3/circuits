# Phase 1: Field-Agnostic Circuits Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Remove every hardcoded 254-bit field assumption from the iden3 circuits so they compile and produce correct witnesses on both `bn128` and `bls12381`, without changing the BN254 constraint system.

**Architecture:** circomlib's `Num2Bits_strict`, `AliasCheck` and `CompConstant` hardcode 254 bits (BN254's scalar field width). BLS12-381's is 255. We add our own field-generic replacements under `circuits/lib/utils/bitify.circom`, deriving the width at compile time from `-1` (which evaluates to `p-1`), and repoint every call site at them. circomlib resolves its internal includes by relative path, so `-l` shadowing is impossible; the SMT verifier chain is therefore vendored, minimally, to pick up our bitify.

**Tech Stack:** circom 2.1.x, circomlib 2.0.x (vendored in part), snarkjs 0.8.0, mocha + ts-node, `circom_tester` (its `prime` option drives the dual-field tests).

**Spec:** [BLS12-381 compatibility: blockers report](https://claude.ai/artifact/UYckwGzUuyd9Q3h82x3HyV) — blockers 3 and 4, and the "The plan: harden, adopt, cut over" section, phase 1.

## Global Constraints

- **The BN254 R1CS must not change.** Every circuit under `circuits/` must compile at `--prime bn128` to an R1CS byte-identical to the one `master` produces. Any change invalidates every existing zkey, verification key and deployed verifier contract. This is the plan's hardest acceptance criterion and several tasks exist only to enforce it.
- Field width is derived at compile time, never configured or passed in. The helper is `fieldBits()`; verified to return 254 on `bn128` and 255 on `bls12381`.
- Do not modify anything under `node_modules/`. Vendored circomlib files are copied into `circuits/lib/` with their licence headers intact and a comment naming the upstream file and version they came from.
- `pragma circom 2.1.1;` in new circuit files, matching the repo.
- EdDSA and Poseidon are explicitly **out of scope**. `eddsaposeidon.circom` also calls `Num2Bits_strict`, and it is replaced wholesale in phase 2. Phase 1 therefore does **not** make the full `credentialAtomicQueryV3OnChain` circuit work on BLS12-381, and no task should claim it does.
- **Our templates must not reuse circomlib's names.** circom rejects a duplicated template name, and any compilation unit that reaches both our `bitify.circom` and circomlib's `aliascheck.circom`/`compconstant.circom` would pull in two definitions. Ours are `Num2BitsStrict()`, `AliasCheckField()` and `CompConstantField(ct)`.

## Review Focus

Five conditions the spec implies that no single task's happy path exercises. Each has a test pinned to the task that owns it.

1. **Odd field width.** 255 is odd, and `CompConstant` is built on bit *pairs*. The decomposition must pad to an even width or the last pair reads past the end. Task 2.
2. **`CompConstant`'s derived magic numbers.** Upstream's `127` pairs, `(1<<128)-1`, `Num2Bits(135)` and output index `127` are all tied to 254. All four must be re-derived from the width, and a wrong derivation fails silently rather than loudly. Task 2.
3. **Aliasing.** `AliasCheckField` is what stops two bit patterns representing one field element. A rewrite that accepts `p` or `p+1` as distinct from `0` is a soundness break, not a bug. The suffixed name also keeps it from colliding with circomlib's `AliasCheck` where both are reachable. Task 3.
4. **The `2^254` boundary.** On BLS12-381 a value can have bit 254 set. Every template that slices a decomposition must be tested at `2^254 - 1`, `2^254` and `p - 1`. Tasks 3, 6, 7.
5. **Witness-level equivalence, not just constraint count.** Two circuits can have identical constraint counts and different semantics. BN254 equivalence is checked by R1CS bytes, and behaviour by differential testing against the upstream templates. Tasks 1, 2, 8.

---

### Task 1: Field-width helper and `Num2BitsStrict`

**Files:**
- Create: `circuits/lib/utils/bitify.circom`
- Create: `test/circuits/bitify_num2bitsstrict.circom`
- Create: `test/utils/bitify.test.ts`

**Interfaces:**
- Produces: `function fieldBits() -> int` (compile-time; 254 on bn128, 255 on bls12381). `template Num2BitsStrict()` with `signal input in`, `signal output out[fieldBits()]`.
- Consumes: nothing.

- [ ] **Step 1: Write the failing tests**

In `test/utils/bitify.test.ts`, using `circom_tester`'s `prime` option:

```ts
// bn128
it("Num2BitsStrict decomposes 1 and p-1 on bn128")      // out == bits of input, length 254
it("Num2BitsStrict rejects nothing below p on bn128")   // 0, 1, 2^253, p-1 all produce a witness
// bls12381
it("Num2BitsStrict accepts 2^254 on bls12381")          // the exact value upstream rejects
it("Num2BitsStrict accepts p-1 on bls12381")
it("Num2BitsStrict output length is 255 on bls12381")
```

- [ ] **Step 2: Run them and verify they fail**

Run: `npx mocha --timeout 200000 -r ts-node/register test/utils/bitify.test.ts`
Expected: FAIL — `circuits/lib/utils/bitify.circom` does not exist.

- [ ] **Step 3: Implement `fieldBits()` and `Num2BitsStrict()` in `circuits/lib/utils/bitify.circom`**

`fieldBits()` computes the bit length of `-1` by right-shifting a `var` until zero; `-1` is `p-1` in the field, so this is the field width. `Num2BitsStrict()` is upstream's `Num2Bits_strict` with `254` replaced by `fieldBits()` throughout, and `AliasCheck` left as a `TODO` stub call until Task 3 — wire it to upstream's `AliasCheck` only on bn128 is **not** acceptable; leave the alias constraint out and mark it, so Task 3's test is the one that adds it.

- [ ] **Step 4: Run the tests and verify they pass**

Run: `npx mocha --timeout 200000 -r ts-node/register test/utils/bitify.test.ts`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add circuits/lib/utils/bitify.circom test/circuits/bitify_num2bitsstrict.circom test/utils/bitify.test.ts
git commit -m "feat(circuits): field-generic Num2BitsStrict"
```

---

### Task 2: Field-generic `CompConstant`

The delicate one. Upstream processes 254 bits as 127 pairs with four width-derived constants.

**Files:**
- Modify: `circuits/lib/utils/bitify.circom`
- Create: `test/circuits/bitify_compconstant.circom`
- Modify: `test/utils/bitify.test.ts`

**Interfaces:**
- Consumes: `fieldBits()` from Task 1.
- Produces: `template CompConstantField(ct)` with `signal input in[compBits()]`, `signal output out`, and `function compBits() -> int` returning `fieldBits()` rounded up to even.

- [ ] **Step 1: Write the failing differential test**

Against upstream `CompConstant` on bn128, over a fixed vector set: `0`, `1`, `ct-1`, `ct`, `ct+1`, `2^253`, `p-1`, for `ct = -1` and `ct = 2^200`.

```ts
it("CompConstant matches circomlib for every vector on bn128")
it("CompConstant(-1) accepts p-1 and rejects nothing below p on bls12381")
it("CompConstant(-1) output is 0 for 2^254 on bls12381")   // upstream's silent truncation bug
```

- [ ] **Step 2: Run them and verify they fail**

Run: `npx mocha --timeout 200000 -r ts-node/register test/utils/bitify.test.ts -g CompConstant`
Expected: FAIL — `CompConstantField` not defined in our bitify.

- [ ] **Step 3: Implement `compBits()` and `CompConstantField(ct)`**

Pad to an even width: `compBits() = fieldBits() + (fieldBits() % 2)`. With `pairs = compBits()/2`, derive what upstream hardcodes — initial `b` is `(1 << (pairs+1)) - 1`, the internal decomposition is `Num2Bits(pairs + 1 + nbits(pairs))`, and the result is its bit at index `pairs`. Keep the four `(cmsb, clsb)` cases and the `a`/`b`/`e` recurrence exactly as upstream. At `pairs = 127` these must reproduce `(1<<128)-1`, `135` and `127`; assert that in a compile-time `assert()` so a bad derivation fails loudly.

- [ ] **Step 4: Run the tests and verify they pass**

Run: `npx mocha --timeout 200000 -r ts-node/register test/utils/bitify.test.ts -g CompConstant`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add circuits/lib/utils/bitify.circom test/circuits/bitify_compconstant.circom test/utils/bitify.test.ts
git commit -m "feat(circuits): field-generic CompConstant"
```

---

### Task 3: `AliasCheckField`, and wiring it into `Num2BitsStrict`

**Files:**
- Modify: `circuits/lib/utils/bitify.circom`
- Modify: `test/utils/bitify.test.ts`

**Interfaces:**
- Consumes: `CompConstantField`, `compBits()` from Task 2.
- Produces: `template AliasCheckField()` with `signal input in[compBits()]`.

- [ ] **Step 1: Write the failing soundness tests**

```ts
it("AliasCheck rejects a bit pattern equal to p on bls12381")      // must fail to witness
it("AliasCheck rejects p+1 on bls12381")
it("AliasCheck accepts p-1 on bls12381")
it("Num2BitsStrict rejects an aliased decomposition on bn128")     // regression: the stub is gone
```

- [ ] **Step 2: Run them and verify they fail**

Run: `npx mocha --timeout 200000 -r ts-node/register test/utils/bitify.test.ts -g Alias`
Expected: FAIL — `AliasCheckField` not defined; the `Num2BitsStrict` case passes a witness it must reject.

- [ ] **Step 3: Implement `AliasCheckField()` and remove the Task 1 stub**

`AliasCheckField()` feeds `compBits()` bits into `CompConstantField(-1)` and constrains its output to 0. Then `Num2BitsStrict()` pads its `fieldBits()` bits to `compBits()` (the pad bit is a constant 0 signal, not a witness) and feeds them to `AliasCheckField`.

- [ ] **Step 4: Run the full bitify suite and verify it passes**

Run: `npx mocha --timeout 200000 -r ts-node/register test/utils/bitify.test.ts`
Expected: PASS, all tasks' tests

- [ ] **Step 5: Commit**

```bash
git add circuits/lib/utils/bitify.circom test/utils/bitify.test.ts
git commit -m "feat(circuits): field-generic AliasCheck"
```

---

### Task 4: Vendor the SMT verifier onto our bitify

`SMTVerifier` calls `Num2Bits_strict` twice and lives in `node_modules`, which we cannot patch, and circomlib's relative includes defeat `-l` shadowing.

**Files:**
- Create: `circuits/lib/smt/smtverifier.circom` (copied from `node_modules/circomlib/circuits/smt/smtverifier.circom`)
- Create: `test/utils/smtverifier.test.ts`
- Modify: `circuits/lib/utils/claimUtils.circom:5`, `circuits/lib/utils/treeUtils.circom:6`, `circuits/lib/stateTransition.circom:8`

**Interfaces:**
- Consumes: `Num2BitsStrict` from Task 3.
- Produces: `template SMTVerifier(nLevels)` — same signature as upstream, so no caller changes beyond the include path.

- [ ] **Step 1: Write the failing include-hygiene test**

```ts
it("no repo circuit includes circomlib smt/smtverifier.circom directly")  // grep assertion over circuits/
it("SMTVerifier verifies a known-good inclusion proof on bn128")          // reuse an existing fixture
```

- [ ] **Step 2: Run them and verify they fail**

Run: `npx mocha --timeout 200000 -r ts-node/register test/utils/smtverifier.test.ts`
Expected: FAIL — three files still include the circomlib path.

- [ ] **Step 3: Vendor and repoint**

Copy the file verbatim, keeping its GPL header, and add a provenance comment naming the upstream path and the circomlib version from `package.json`. Change only its `include "../bitify.circom"` to our `bitify.circom` and `Num2Bits_strict()` to `Num2BitsStrict()`. Its other includes keep pointing into `node_modules`. Repoint the three callers.

- [ ] **Step 4: Run the tests and verify they pass**

Run: `npx mocha --timeout 200000 -r ts-node/register test/utils/smtverifier.test.ts`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add circuits/lib/smt/ circuits/lib/utils/claimUtils.circom circuits/lib/utils/treeUtils.circom circuits/lib/stateTransition.circom test/utils/smtverifier.test.ts
git commit -m "refactor(circuits): vendor SMTVerifier onto field-generic bitify"
```

---

### Task 5: Migrate the claim accessors off fixed-254 loops

**Files:**
- Modify: `circuits/lib/utils/claimUtils.circom:93-113` (`getClaimHeader`), `:124-137` (`getClaimRevNonce`), `:319-334` (`getClaimExpiration`)
- Modify: `test/utils/claimUtils.test.ts` (create if absent)

**Interfaces:**
- Consumes: `Num2BitsStrict`, `fieldBits()`.
- Produces: no signature changes — these templates keep their current inputs and outputs.

- [ ] **Step 1: Write the failing tests**

```ts
it("getClaimHeader returns the same schema and flags on bn128 and bls12381")
it("getClaimRevNonce returns the same nonce on both primes")
it("getClaimExpiration returns the same expiration on both primes")
```

Each uses a claim whose `claim[0]`/`claim[4]` are identical across the two runs; the point is that the unused-bit loops no longer read a fixed 254.

- [ ] **Step 2: Run them and verify they fail**

Run: `npx mocha --timeout 200000 -r ts-node/register test/utils/claimUtils.test.ts`
Expected: FAIL on the bls12381 runs — the `for (var i=...; i<254; i++)` loops under-consume the decomposition, so circom reports unused signals.

- [ ] **Step 3: Replace the literal `254` with `fieldBits()` in all three templates**

Only the `_ <== bits.out[i]` discard loops and the `Num2Bits_strict()` calls change. The `Bits2Num(128)`, `Bits2Num(64)` slices and the bit offsets are claim-format constants and must **not** be touched.

- [ ] **Step 4: Run the tests and verify they pass**

Run: `npx mocha --timeout 200000 -r ts-node/register test/utils/claimUtils.test.ts`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add circuits/lib/utils/claimUtils.circom test/utils/claimUtils.test.ts
git commit -m "fix(circuits): derive claim accessor bit widths from the field"
```

---

### Task 6: Field-generic comparator

`LessThan254` splits into 252 low bits plus 2 high bits — correct on BN254, and it silently drops bit 254 on a wider field.

**Files:**
- Modify: `circuits/lib/query/comparators.circom:58-104`
- Modify: `test/comparators.test.ts`, `test/circuits/comparators.circom`

**Interfaces:**
- Consumes: `Num2BitsStrict`, `fieldBits()`.
- Produces: `template LessThanField()` and `template GreaterThanField()`, each `signal input in[2]`, `signal output out`. `LessThan254`/`GreaterThan254` remain as deprecated aliases so `query.circom:43,58` keep working until Task 7.

- [ ] **Step 1: Write the failing boundary tests**

```ts
// bn128 — must match today's LessThan254 exactly
it("LessThanField matches LessThan254 across the existing vectors on bn128")
// bls12381 — the cases the 252+2 split gets wrong
it("LessThanField(2^254 - 1, 2^254) is 1 on bls12381")
it("LessThanField(2^254, 2^254 - 1) is 0 on bls12381")
it("LessThanField(p-1, 0) is 0 on bls12381")
it("GreaterThanField(2^254, 2^253) is 1 on bls12381")
```

- [ ] **Step 2: Run them and verify they fail**

Run: `npx mocha --timeout 200000 -r ts-node/register test/comparators.test.ts`
Expected: FAIL — the bls12381 cases return the wrong bit, because bit 254 is outside the compared range.

- [ ] **Step 3: Implement `LessThanField()` and `GreaterThanField()`**

Keep upstream's shape — a high part and a low part — but derive the split from the field: low part is `fieldBits() - 2` bits, high part the remaining 2. `GreaterThanField` is `LessThanField` with its inputs swapped, as today.

- [ ] **Step 4: Run the tests and verify they pass**

Run: `npx mocha --timeout 200000 -r ts-node/register test/comparators.test.ts`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add circuits/lib/query/comparators.circom test/comparators.test.ts test/circuits/comparators.circom
git commit -m "fix(circuits): field-generic full-field comparators"
```

---

### Task 7: `cutState`, `TakeNBits`, and retiring the aliases

`cutState` hardcodes two zero high bits on the stated assumption that the field is 254 bits; it feeds genesis identifier derivation.

**Files:**
- Modify: `circuits/lib/utils/idUtils.circom:101-121` (`TakeNBits`), `:193-207` (`cutState`)
- Modify: `circuits/lib/query/query.circom:43,58`
- Modify: `circuits/lib/query/comparators.circom` (delete the deprecated aliases)
- Modify: `test/utils/idUtils.test.ts` (create if absent)

**Interfaces:**
- Consumes: `LessThanField`, `GreaterThanField` from Task 6; `Num2BitsStrict`, `fieldBits()`.
- Produces: no signature changes to `TakeNBits(n)` or `cutState()`.

- [ ] **Step 1: Write the failing tests**

```ts
it("cutState produces the same 216-bit output on bn128 and bls12381 for a state below 2^254")
it("cutState rejects a state with bit 254 set on bls12381")   // must assert, not truncate
it("TakeNBits(216) agrees across primes below 2^254")
it("query $lt and $gt use the field-generic comparator")       // grep assertion
```

- [ ] **Step 2: Run them and verify they fail**

Run: `npx mocha --timeout 200000 -r ts-node/register test/utils/idUtils.test.ts`
Expected: FAIL — `cutState` silently truncates instead of asserting.

- [ ] **Step 3: Implement**

`TakeNBits`: replace `assert(n <= 254)` and the discard loop bound with `fieldBits()`. `cutState`: derive the number of high zero bits from `fieldBits()` rather than hardcoding two, and constrain the bits above the 216-bit window to zero, so a state that does not fit fails loudly. Redesigning the identifier layout for a 255-bit field is **out of scope** — phase 3 owns that; this task only replaces silence with an assertion. Repoint `query.circom:43,58` at `LessThanField`/`GreaterThanField` and delete the aliases.

- [ ] **Step 4: Run the tests and verify they pass**

Run: `npx mocha --timeout 200000 -r ts-node/register test/utils/idUtils.test.ts`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add circuits/lib/utils/idUtils.circom circuits/lib/query/ test/utils/idUtils.test.ts
git commit -m "fix(circuits): make state and ID bit-slicing field-aware"
```

---

### Task 8: BN254 R1CS identity gate

The plan's acceptance criterion: none of Tasks 1-7 may have changed the BN254 constraint system.

**Files:**
- Create: `scripts/check-r1cs-identity.sh`
- Modify: `.github/workflows/` (the Tests workflow)

**Interfaces:**
- Consumes: every circuit under `circuits/`.
- Produces: a script exiting non-zero on any BN254 R1CS divergence from the merge base.

- [ ] **Step 1: Write the failing check**

`scripts/check-r1cs-identity.sh` compiles each top-level circuit at `--prime bn128` from both `HEAD` and the merge base with `master`, and compares the `.r1cs` files by SHA-256.

Invoke `circom --r1cs --prime bn128` directly; do **not** go through `compile-circuit.sh`. The gate needs the constraint system only, not a trusted setup, and that script itself differs between the merge base and HEAD, which would otherwise confound the comparison. Guard against a vacuous pass: the script must fail if it finds zero circuits to compare, and a deliberate one-constraint edit to any circuit must make it report a divergence.

- [ ] **Step 2: Run it and watch it report**

Run: `./scripts/check-r1cs-identity.sh`
Expected: it runs to completion and prints a per-circuit verdict. If any circuit diverges, **stop and fix that circuit** — a divergence here means a real semantic change, not a test to adjust.

- [ ] **Step 3: Wire it into CI**

Add it as a required step in the Tests workflow, after the mocha run.

- [ ] **Step 4: Verify the full suite and the gate both pass**

Run: `npm test && ./scripts/check-r1cs-identity.sh`
Expected: PASS, and every circuit reported identical.

- [ ] **Step 5: Commit**

```bash
git add scripts/check-r1cs-identity.sh .github/workflows/
git commit -m "ci: gate on BN254 R1CS identity"
```
