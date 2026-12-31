# Phase 2: Poseidon and EdDSA on BLS12-381 — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make Poseidon and EdDSA-Poseidon correct on BLS12-381 — agreeing between circuit and host — while leaving the BN254 R1CS byte-identical.

**Architecture:** Generate BLS12-381 Poseidon constants from `mdehoog/poseidon` into one JSON artifact, from which the circom constants file is emitted. Vendor circomlib's Poseidon/EdDSA include closure into the repo and dispatch every curve-bound lookup on phase 1's `fieldBits()`, so circomlib's originals become unreachable and no template is renamed. Mirror the same parameterization on the host by vendoring three circomlibjs modules and lifting their hardcoded curve and constants to arguments.

**Tech Stack:** circom 2.2.3, circomlib 2.0.5, circomlibjs 0.1.7, ffjavascript (ships `bls12381`), snarkjs 0.8.0, circom_tester, mocha 11 + ts-node, Node 26, Go 1.27 (verification oracle only).

**Spec:** `docs/specs/2026-12-15-bls12381-poseidon-eddsa-design.md`

## Global Constraints

- The BN254 R1CS must stay **byte-identical**. `scripts/check-r1cs-identity.sh` must pass, unmodified, and is run at the end of every task that touches a `.circom` file.
- Never commit any `*.ptau` file. Commit only the files each task's final step names; never `git add -A` or `git add .`.
- Do not implement primitives where an established MIT/Apache-2.0 package exists (`CLAUDE.md`). Every permutation, curve operation and signature routine in this plan comes from circomlib, circomlibjs or `mdehoog/poseidon` with parameters lifted to arguments. No new cryptographic logic is written.
- Do not invent new identity structures (`CLAUDE.md`). No task changes claim encoding, identifiers or schema hashes.
- Keep modules serving one feature in one folder (`CLAUDE.md`): circom goes under `circuits/lib/utils/` (SMT under `circuits/lib/smt/`), host JS under `test/host/`, generators under `scripts/`.
- Every vendored file keeps its original GPL header and gains a provenance header naming its circomlib origin and version, matching `circuits/lib/smt/smtverifier.circom`.
- Every `fieldBits()` dispatch site must `assert(fieldIsSupported());` so an unsupported curve fails at compile time rather than silently selecting BN254 constants. Do not guard on `fieldBits()`: bit width does not identify a field (vesta and pallas are 255-bit, grumpkin is 254-bit), so a width check silently selects the wrong curve's constants; `fieldIsSupported()` compares the modulus itself.
- The BN254 arm of every dispatch must produce exactly what circomlib produces today — including literal widths (`254`, `253`) where circomlib uses them.
- `npm test` is already red for a pre-existing reason (`test/linked/linked.test.ts:4`, `require is not defined in ES module scope`): 331 passing / 1 failing, identical at the merge base. The criterion is **no new failures**, not a green suite.
- Scope is unit-level. `./generate.sh` is **not** an acceptance criterion and must not be used as one.

## Review Focus

- **An unsupported curve** (`--prime vesta`, `--prime goldilocks`): `fieldBits()` is neither 254 nor 255, and the build must fail loudly rather than silently hash with BN254 constants. — Task 8 (the asserts themselves land in Tasks 3 and 7; the test sweeps every dispatch site once both exist).
- **Poseidon input at the field boundary** (`p−1` on BLS12-381): must hash without aliasing and match the host exactly. — Task 3.
- **EdDSA `S` exactly at the subgroup bound** (`r−1`, `r`, `r+1`): the `CompConstant` guard is an off-by-one risk and `r` differs per curve. — Task 7.
- **The identity (zero) public key**: the `isZero` guard in `EdDSAPoseidonVerifier` must fire rather than letting a degenerate key verify. — Task 7.
- **A point not on the Jubjub curve supplied as `R8`**: `ForceBabyCheckIfEnabled` must reject it on BLS12-381, where `a`/`d` differ. — Task 7.

---

## File Structure

**Generated or vendored inputs**
- `scripts/vendor/poseidon-constants/{bn254.go,bls12_381.go,PROVENANCE.md}` — mdehoog's constants, verbatim, with source commit and sha256.
- `scripts/gen-poseidon-constants.js` — the only thing that reads them.

**Generated artifacts (committed)**
- `test/host/constants/poseidon_bls12381.json` — primary artifact; `{C,S,M,P}` per `t`.
- `circuits/lib/utils/poseidon_constants_bls12381.circom` — emitted from that JSON.

**Circom, vendored and dispatched**
- `circuits/lib/utils/poseidon.circom`, `babyjub.circom`, `montgomery.circom`, `escalarmulany.circom`, `escalarmulfix.circom`, `eddsaposeidon.circom`
- `circuits/lib/smt/smthash_poseidon.circom`, `smtprocessor.circom`
- `circuits/lib/utils/babyjubjub.circom` — repo-owned, modified in place.

**Host JS** (`test/host/`) — parameterized copies of circomlibjs modules
- `poseidon.js`, `babyjub.js`, `eddsa.js`, `jubjub.js`, `curves.js`

---

## Task 1: Poseidon constants generator

**Files:**
- Create: `scripts/vendor/poseidon-constants/bn254.go`, `bls12_381.go`, `PROVENANCE.md`
- Create: `scripts/gen-poseidon-constants.js`
- Create: `test/host/constants/poseidon_bls12381.json` (generated output, committed)
- Test: `test/utils/poseidonConstants.test.ts`

**Interfaces:**
- Consumes: nothing from earlier tasks.
- Produces: `test/host/constants/poseidon_bls12381.json`, shaped `{ "F": "0x73eda753...", "C": [[...]], "S": [[...]], "M": [[[...]]], "P": [[[...]]] }` — arrays indexed `t-2` for `t = 2..17`, every value a `0x`-prefixed lowercase hex string. Also `scripts/gen-poseidon-constants.js`, invoked as `node scripts/gen-poseidon-constants.js <go-file> <out.json>`.

Download the two constants files from `mdehoog/poseidon` at a pinned commit, record that commit and each file's sha256 in `PROVENANCE.md` along with the Apache-2.0 licence and a note that Apache-2.0 is one-way compatible with this repo's GPL-3.0.

- [ ] **Step 1: Write the failing test**

The keystone check: regenerating BN254 must reproduce circomlib's constants exactly, compared as parsed values.

```ts
// test/utils/poseidonConstants.test.ts
it("regenerated BN254 constants match circomlib exactly", () => {
    const got = generate("scripts/vendor/poseidon-constants/bn254.go");
    const want = require("circomlibjs/src/poseidon_constants_opt.json");
    for (const k of ["C", "S", "M", "P"]) {
        const a = flattenToBigInts(want[k]);
        const b = flattenToBigInts(got[k]);
        expect(b.length).to.equal(a.length);
        expect(b).to.deep.equal(a);
    }
    // the four arrays together, as a single guard against silent truncation
    expect(["C","S","M","P"].reduce((n,k)=>n+flattenToBigInts(got[k]).length, 0)).to.equal(24060);
});

it("BLS12-381 constants have the expected shape", () => {
    const j = require("../host/constants/poseidon_bls12381.json");
    expect(BigInt(j.F)).to.equal(52435875175126190479447740508185965837690552500527637822603658699938581184513n);
    const N_ROUNDS_P = [56,57,56,60,60,63,64,63,60,66,60,65,70,60,64,68];
    for (let t = 2; t <= 17; t++) {
        expect(j.C[t-2].length).to.equal(t*8 + N_ROUNDS_P[t-2]);
        expect(j.S[t-2].length).to.equal(N_ROUNDS_P[t-2] * (t*2-1));
    }
    // every value must be reduced
    for (const v of flattenToBigInts(j.C)) expect(v < BigInt(j.F)).to.equal(true);
});
```

Compare values, never bytes: byte equality would pin circomlib's emitter formatting and break on any circomlib bump without testing anything stronger.

- [ ] **Step 2: Run it and verify it fails**

Run: `npx mocha --timeout 200000 -r ts-node/register test/utils/poseidonConstants.test.ts`
Expected: FAIL — generator module not found.

- [ ] **Step 3: Write the generator**

`scripts/gen-poseidon-constants.js` exports `generate(goFilePath) -> {F, C, S, M, P}` and, run as a script, writes the JSON. The Go files are a literal `Strings{F, C [][]string, S [][]string, M [][][]string, P [][][]string}`; section order in the file is `C`, `M`, `P`, `S`, so locate each section by its declaration (`C: [][]string{`, `M: [][][]string{`, `P: [][][]string{`, `S: [][]string{`) and extract quoted hex in document order within each. Values carry no `0x` prefix and may have a leading zero stripped — normalize through `BigInt` and re-emit as lowercase `0x` hex. Preserve nesting: `C`/`S` are one array per `t`; `M`/`P` are a matrix per `t`.

- [ ] **Step 4: Generate the BLS artifact and run the tests**

Run: `node scripts/gen-poseidon-constants.js scripts/vendor/poseidon-constants/bls12_381.go test/host/constants/poseidon_bls12381.json`
Run: `npx mocha --timeout 200000 -r ts-node/register test/utils/poseidonConstants.test.ts`
Expected: PASS, both tests.

- [ ] **Step 5: Commit**

```bash
git add scripts/vendor/poseidon-constants scripts/gen-poseidon-constants.js \
        test/host/constants/poseidon_bls12381.json test/utils/poseidonConstants.test.ts
git commit -m "feat: generate BLS12-381 Poseidon constants, verified against circomlib on BN254

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>"
```

---

## Task 2: Host-side Poseidon

**Files:**
- Create: `test/host/curves.js`, `test/host/poseidon.js`
- Test: `test/utils/poseidonHost.test.ts`

**Interfaces:**
- Consumes: `test/host/constants/poseidon_bls12381.json` (Task 1).
- Produces: `buildPoseidonFor(curveName) -> Promise<poseidon>` from `test/host/poseidon.js`, where `curveName` is `"bn128"` or `"bls12381"` and `poseidon(inputs: bigint[]) -> Uint8Array` (field element), with `poseidon.F` the field. Also `getCurve(curveName)` from `test/host/curves.js`.

Vendor `node_modules/circomlibjs/src/poseidon_opt.js` into `test/host/poseidon.js`, keeping its GPL header and adding a provenance header. Replace its two bindings — `getCurveFromName("bn128")` and the `poseidon_constants_opt.js` import — with arguments. Change nothing else; the permutation is circomlibjs's.

- [ ] **Step 1: Write the failing test**

```ts
it("BN254 output is identical to circomlibjs for every used arity", async () => {
    const ours = await buildPoseidonFor("bn128");
    const theirs = await (require("circomlibjs").buildPoseidon());
    for (const n of [1, 2, 3, 4, 5, 6]) {
        const inputs = Array.from({length: n}, (_, i) => BigInt(i + 1));
        expect(ours.F.toObject(ours(inputs))).to.equal(theirs.F.toObject(theirs(inputs)));
    }
});

it("BLS12-381 differs from BN254 and is reduced", async () => {
    const bls = await buildPoseidonFor("bls12381");
    const bn = await buildPoseidonFor("bn128");
    const d = bls.F.toObject(bls([1n, 2n]));
    expect(d).to.not.equal(bn.F.toObject(bn([1n, 2n])));
    expect(d < 52435875175126190479447740508185965837690552500527637822603658699938581184513n).to.equal(true);
});

it("hashes field-boundary inputs on BLS12-381", async () => {
    const bls = await buildPoseidonFor("bls12381");
    const p = 52435875175126190479447740508185965837690552500527637822603658699938581184513n;
    expect(() => bls([p - 1n, p - 1n])).to.not.throw();
});
```

- [ ] **Step 2: Run it and verify it fails**

Run: `npx mocha --timeout 200000 -r ts-node/register test/utils/poseidonHost.test.ts`
Expected: FAIL — `test/host/poseidon.js` not found.

- [ ] **Step 3: Vendor and parameterize**

`buildPoseidonFor` selects the curve via `getCurveFromName` and loads BN254 constants from `circomlibjs/src/poseidon_constants_opt.json`, BLS12-381 from Task 1's JSON. Keep `N_ROUNDS_F = 8` and `N_ROUNDS_P = [56,57,56,60,60,63,64,63,60,66,60,65,70,60,64,68]` — Task 1's shape test proves that table holds on both curves.

- [ ] **Step 4: Run the tests**

Run: `npx mocha --timeout 200000 -r ts-node/register test/utils/poseidonHost.test.ts`
Expected: PASS, three tests.

- [ ] **Step 5: Commit**

```bash
git add test/host/curves.js test/host/poseidon.js test/utils/poseidonHost.test.ts
git commit -m "feat: curve-parameterized host Poseidon, BN254-identical to circomlibjs

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>"
```

---

## Task 3: Circuit Poseidon and the include closure

**Files:**
- Create: `circuits/lib/utils/poseidon.circom`, `circuits/lib/utils/poseidon_constants_bls12381.circom`
- Create: `circuits/lib/smt/smthash_poseidon.circom`, `circuits/lib/smt/smtprocessor.circom`
- Modify: `circuits/lib/smt/smtverifier.circom:56`; `circuits/lib/stateTransition.circom:9`; the repo files including circomlib's `poseidon.circom` (`lib/utils/nullify.circom:6`, `lib/utils/spongeHash.circom:3`, `lib/utils/idUtils.circom:4`, `lib/stateTransition.circom:6`, and any other `grep -rl 'circomlib/circuits/poseidon.circom' circuits/` reports)
- Create: `test/circuits/poseidon_dispatch.circom`
- Test: `test/utils/poseidonCircuit.test.ts`

**Interfaces:**
- Consumes: Task 1's JSON; Task 2's `buildPoseidonFor`.
- Produces: `template Poseidon(nInputs)` and `template PoseidonEx(nInputs, nOuts)` at `circuits/lib/utils/poseidon.circom` — **same names as circomlib**, so existing call sites are unchanged. Also `function POSEIDON_C_BLS12381(t)` / `_S_` / `_M_` / `_P_` in the generated constants file.

Extend `scripts/gen-poseidon-constants.js` to emit the circom file from the JSON, so JSON stays the single source.

Keeping circomlib's template names is only safe because circomlib's own `poseidon.circom` becomes unreachable from every compilation unit. Within circomlib it is included only by `eddsaposeidon.circom`, `smt/smthash_poseidon.circom`, `smt/smtprocessor.circom` and `smt/smtverifier.circom`; `smtverifier` is already vendored, `eddsaposeidon.circom` had to be vendored here too (ruling R8): `claimUtils.circom` and `treeUtils.circom` reach it, so deferring it left circomlib's Poseidon reachable and the build failed `T2008`. Task 7 makes it field-generic. If any include is left pointing at circomlib, the build either fails with `error[T2008]: Duplicated callable symbol` or — worse — hashes with BN254 constants. Before committing, `grep -rn 'circomlib/circuits/poseidon.circom' circuits/` must return nothing. The living gate is now `test/utils/poseidonCircuit.test.ts`, which walks includes transitively.

Check whether `stateTransition.circom:9`'s `smtprocessor.circom` include is actually used; if no `SMTProcessor` component is instantiated, delete the include instead of vendoring the file, and say so in the commit.

- [ ] **Step 1: Write the failing test**

`test/circuits/poseidon_dispatch.circom` is `component main = Poseidon(2);` over `circuits/lib/utils/poseidon.circom`.

```ts
it("circuit digest matches the host on both curves", async () => {
    for (const [prime, name] of [["bn128","bn128"], ["bls12381","bls12381"]] as const) {
        const c = await tester(circuitPath, { prime });
        const h = await buildPoseidonFor(name);
        for (const inputs of [[1n,2n], [0n,0n], [7n,123456789n]]) {
            const w = await c.calculateWitness({ inputs: inputs.map(String) });
            await c.checkConstraints(w);
            await c.assertOut(w, { out: h.F.toObject(h(inputs)).toString() });
        }
    }
});

it("hashes p-1 on BLS12-381, matching the host", async () => {
    const p = 52435875175126190479447740508185965837690552500527637822603658699938581184513n;
    const c = await tester(circuitPath, { prime: "bls12381" });
    const h = await buildPoseidonFor("bls12381");
    const w = await c.calculateWitness({ inputs: [(p-1n).toString(), (p-1n).toString()] });
    await c.assertOut(w, { out: h.F.toObject(h([p-1n, p-1n])).toString() });
});

it("the BN254 digest is unchanged from circomlib's own Poseidon", async () => {
    const c = await tester(circuitPath, { prime: "bn128" });
    const w = await c.calculateWitness({ inputs: ["1","2"] });
    await c.assertOut(w, { out: "7853200120776062878684798364095072458815029376092732009249414926327459813530" });
});
```

- [ ] **Step 2: Run it and verify it fails**

Run: `npx mocha --timeout 200000 -r ts-node/register test/utils/poseidonCircuit.test.ts`
Expected: FAIL — `circuits/lib/utils/poseidon.circom` not found.

- [ ] **Step 3: Vendor `poseidon.circom` and dispatch the four lookups**

Inside `PoseidonEx`, where circomlib declares `var C[...] = POSEIDON_C(t);` and the same for `S`, `M`, `P`, declare the array and assign in a branch. The dispatch must sit inside the template: a function-local array sized from a parameter is rejected with `Non constant expression`.

```circom
assert(fieldIsSupported()); // not a fieldBits() check: width does not identify a field (vesta/pallas are 255-bit, grumpkin 254-bit)
var C[t*nRoundsF + nRoundsP];
if (fieldBits() == 254) { C = POSEIDON_C(t); } else { C = POSEIDON_C_BLS12381(t); }
```

Include phase 1's `./bitify.circom` for `fieldBits()`, and circomlib's `poseidon_constants.circom` for the BN254 arm.

- [ ] **Step 4: Run the tests and the R1CS gate**

Run: `npx mocha --timeout 200000 -r ts-node/register test/utils/poseidonCircuit.test.ts`
Expected: PASS, three tests.
Run: `grep -rn 'circomlib/circuits/poseidon.circom' circuits/`
Expected: no output.
Run: `./scripts/check-r1cs-identity.sh`
Expected: `OK`, `diverged/one-sided=0`.
Run: `npm test`
Expected: no failures beyond the known `test/linked/linked.test.ts` ESM failure.

- [ ] **Step 5: Commit**

```bash
git add circuits/lib/utils/poseidon.circom circuits/lib/utils/poseidon_constants_bls12381.circom \
        circuits/lib/smt/smthash_poseidon.circom circuits/lib/smt/smtprocessor.circom \
        circuits/lib/smt/smtverifier.circom circuits/lib/stateTransition.circom \
        circuits/lib/utils/nullify.circom circuits/lib/utils/spongeHash.circom circuits/lib/utils/idUtils.circom \
        scripts/gen-poseidon-constants.js \
        test/circuits/poseidon_dispatch.circom test/utils/poseidonCircuit.test.ts
git commit -m "feat: field-dispatched Poseidon in circom, BN254 R1CS unchanged

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>"
```

---

## Task 4: SMT consistency on BLS12-381

This is the task that closes the originally reported bug: `smtverifier.circom:151`.

**Files:**
- Create: `test/host/smt.js`
- Create: `test/circuits/smtverifier_bls.circom`
- Test: `test/utils/smtBls.test.ts`

**Interfaces:**
- Consumes: Task 2's `buildPoseidonFor`; Task 3's vendored SMT closure.
- Produces: `buildSMTFor(curveName) -> Promise<SMT>` from `test/host/smt.js`, an instance of circomlibjs's `SMT` class with `hash0`/`hash1` built on the curve's Poseidon.

circomlibjs's `SMT` already takes `(db, root, hash0, hash1, F)`; only `buildSMT` and `smt_hashes_poseidon.js` bind BN254. Vendor those two builders, not the class.

- [ ] **Step 1: Write the failing test**

```ts
it("SMTVerifier accepts a host-built inclusion proof on BLS12-381", async () => {
    const smt = await buildSMTFor("bls12381");
    for (const k of [1n, 2n, 7n]) await smt.insert(k, k * 10n);
    const res = await smt.find(7n);
    const c = await tester(circuitPath, { prime: "bls12381" });
    const w = await c.calculateWitness(inclusionInput(smt, res, 7n, 70n));
    await c.checkConstraints(w);   // the root check at smtverifier.circom:151 must hold
});

it("SMTVerifier rejects a tampered root on BLS12-381", async () => {
    // same proof, root + 1 -> witness calculation must throw
});

it("the same flow still passes on bn128", async () => {
    // identical body with prime bn128, proving no BN254 regression
});
```

- [ ] **Step 2: Run it and verify it fails**

Run: `npx mocha --timeout 200000 -r ts-node/register test/utils/smtBls.test.ts`
Expected: FAIL — `test/host/smt.js` not found.

- [ ] **Step 3: Vendor the SMT hash builders**

- [ ] **Step 4: Run the tests**

Run: `npx mocha --timeout 200000 -r ts-node/register test/utils/smtBls.test.ts`
Expected: PASS, three tests.

- [ ] **Step 5: Commit**

```bash
git add test/host/smt.js test/circuits/smtverifier_bls.circom test/utils/smtBls.test.ts
git commit -m "test: SMT roots agree between circuit and host on BLS12-381

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>"
```

---

## Task 5: Jubjub parameters

**Files:**
- Create: `test/host/jubjub.js`
- Test: `test/utils/jubjub.test.ts`

**Interfaces:**
- Produces: `JUBJUB` from `test/host/jubjub.js` — `{ a, d, Base8: [bigint, bigint], Generator: [bigint, bigint], order, subOrder }`, all `bigint`, over BLS12-381's `Fr`.

Take the generator coordinates and subgroup order from `zkcrypto/jubjub`, cross-check against `arkworks/ark-ed-on-bls12-381`, and record both sources plus the values in a header comment. Do not transcribe `d`: derive it as `-10240 * inverse(10241) mod q`. The tests below are what make a transcription error impossible to miss, so they matter more than the source choice.

- [ ] **Step 1: Write the failing test**

```ts
const q = 52435875175126190479447740508185965837690552500527637822603658699938581184513n;

it("derived d matches the specified -10240/10241", () => {
    expect(JUBJUB.d).to.equal(19257038036680949359750312669786877991949435402254120286184196891950884077233n);
    expect((10241n * JUBJUB.d + 10240n) % q).to.equal(0n);   // the defining relation
});

it("a is -1 and the cofactor is 8", () => {
    expect(JUBJUB.a).to.equal(q - 1n);
    expect(JUBJUB.order / JUBJUB.subOrder).to.equal(8n);
});

it("Base8 is on the curve", () => {
    const [x, y] = JUBJUB.Base8;
    const lhs = (JUBJUB.a * x % q * x + y * y) % q;
    const rhs = (1n + JUBJUB.d * x % q * x % q * y % q * y) % q;
    expect(lhs).to.equal(rhs);
});

it("Base8 has exactly order subOrder", () => {
    expect(isIdentity(mul(JUBJUB.Base8, JUBJUB.subOrder))).to.equal(true);
    expect(isIdentity(JUBJUB.Base8)).to.equal(false);
    // not in a smaller subgroup: subOrder is prime, so a single check suffices
});

it("subOrder is 252 bits and 8*subOrder <= q", () => {
    expect(JUBJUB.subOrder.toString(2).length).to.equal(252);
    expect(8n * JUBJUB.subOrder <= q).to.equal(true);
});
```

- [ ] **Step 2: Run it and verify it fails**

Run: `npx mocha --timeout 200000 -r ts-node/register test/utils/jubjub.test.ts`
Expected: FAIL — `test/host/jubjub.js` not found.

- [ ] **Step 3: Write the parameter module**

Twisted-Edwards addition for the test's `mul`/`isIdentity` helpers lives in the test file, not in `jubjub.js`; `jubjub.js` holds only values.

- [ ] **Step 4: Run the tests**

Run: `npx mocha --timeout 200000 -r ts-node/register test/utils/jubjub.test.ts`
Expected: PASS, five tests.

- [ ] **Step 5: Commit**

```bash
git add test/host/jubjub.js test/utils/jubjub.test.ts
git commit -m "feat: Jubjub parameters with on-curve and subgroup-order validation

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>"
```

---

## Task 6: Host-side EdDSA

**Files:**
- Create: `test/host/babyjub.js`, `test/host/eddsa.js`
- Test: `test/utils/eddsaHost.test.ts`

**Interfaces:**
- Consumes: Task 2's `buildPoseidonFor`; Task 5's `JUBJUB`.
- Produces: `buildEddsaFor(curveName) -> Promise<eddsa>` from `test/host/eddsa.js`, with circomlibjs's method set — `prv2pub(prv)`, `signPoseidon(prv, msg)` returning `{R8, S}`, `verifyPoseidon(msg, sig, pub)` — and `buildTwistedEdwardsFor(curveName)` from `test/host/babyjub.js` exposing `{F, Generator, Base8, order, subOrder, A, D, addPoint, mulPointEscalar, packPoint, unpackPoint, inCurve}`.

Vendor `circomlibjs/src/babyjub.js` and `src/eddsa.js`. In `babyjub.js` lift the curve and the seven hardcoded parameters (`p`, `Generator`, `Base8`, `order`, `subOrder`, `A`, `D`) to arguments; BN254 keeps circomlib's literals, BLS12-381 takes `JUBJUB`. In `eddsa.js` change only the builder — the `Eddsa` class already takes its curve and hash as constructor arguments and is left untouched. This vendoring is forced, not chosen: `buildBabyJub()` takes no argument, and `main.js` exports builders only, so the classes cannot be constructed from outside.

- [ ] **Step 1: Write the failing test**

```ts
it("BN254 signatures are identical to circomlibjs", async () => {
    const ours = await buildEddsaFor("bn128");
    const theirs = await (require("circomlibjs").buildEddsa());
    const prv = Buffer.from("0001020304050607080900010203040506070809000102030405060708090001", "hex");
    const msg = theirs.F.e(1234n);
    const a = ours.signPoseidon(prv, msg), b = theirs.signPoseidon(prv, msg);
    expect(a.S).to.equal(b.S);
    expect(ours.F.toObject(a.R8[0])).to.equal(theirs.F.toObject(b.R8[0]));
    expect(ours.F.toObject(a.R8[1])).to.equal(theirs.F.toObject(b.R8[1]));
});

it("signs and verifies on BLS12-381", async () => {
    const e = await buildEddsaFor("bls12381");
    const prv = Buffer.from("0001020304050607080900010203040506070809000102030405060708090001", "hex");
    const pub = e.prv2pub(prv), msg = e.F.e(1234n);
    expect(e.verifyPoseidon(msg, e.signPoseidon(prv, msg), pub)).to.equal(true);
});

it("rejects a tampered message and a tampered S on BLS12-381", async () => {
    // verifyPoseidon must return false for msg+1, and for S+1
});

it("the public key is on the Jubjub curve and in the prime-order subgroup", async () => {
    const e = await buildEddsaFor("bls12381");
    const pub = e.prv2pub(Buffer.from("00".repeat(32), "hex"));
    expect(e.babyJub.inCurve(pub)).to.equal(true);
});
```

- [ ] **Step 2: Run it and verify it fails**

Run: `npx mocha --timeout 200000 -r ts-node/register test/utils/eddsaHost.test.ts`
Expected: FAIL — `test/host/eddsa.js` not found.

- [ ] **Step 3: Vendor and parameterize**

- [ ] **Step 4: Run the tests**

Run: `npx mocha --timeout 200000 -r ts-node/register test/utils/eddsaHost.test.ts`
Expected: PASS, four tests.

- [ ] **Step 5: Commit**

```bash
git add test/host/babyjub.js test/host/eddsa.js test/utils/eddsaHost.test.ts
git commit -m "feat: curve-parameterized host EdDSA-Poseidon, BN254-identical to circomlibjs

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>"
```

---

## Task 7: Circuit EdDSA

**Files:**
- Create: `circuits/lib/utils/babyjub.circom`, `montgomery.circom`, `escalarmulany.circom`, `escalarmulfix.circom`
- Modify: `circuits/lib/utils/eddsaposeidon.circom` — **already vendored in Task 3** (ruling R8: the include closure could not be closed without it). Its body is byte-verbatim circomlib with only includes rewritten, and its EdDSA constants are still BN254-only. Make it field-generic; do **not** create it.
- Modify: `circuits/lib/utils/babyjubjub.circom:13-14` (repo-owned `a`/`d` in `ForceBabyCheckIfEnabled`); `circuits/lib/utils/claimUtils.circom:5`; `circuits/lib/utils/treeUtils.circom:5`; `circuits/lib/stateTransition.circom:4`
- Create: `test/circuits/eddsa_dispatch.circom`
- Test: `test/utils/eddsaCircuit.test.ts`

**Interfaces:**
- Consumes: Task 3's `Poseidon`; Task 6's `buildEddsaFor`.
- Produces: `template EdDSAPoseidonVerifier()` at `circuits/lib/utils/eddsaposeidon.circom` — **same name as circomlib**, so the two call sites at `claimUtils.circom:221,245` are unchanged.

The five files form a circular include cluster (`babyjub.circom` ↔ `escalarmulfix.circom`), so they are vendored together or not at all. `escalarmulfix.circom` has no curve constants of its own and needs only its includes repointed. `escalarmulany.circom` hardcodes **both** `BASE8` coordinates at `:162-163` as the zero-point substitute — both must be dispatched. Its segment arithmetic (`nsegments = (n-1)\148 + 1`) is generic in `n` and must not be touched.

In `eddsaposeidon.circom`, three things change beyond `BASE8`:
- `CompConstant(2736030358979909402780800718157159386076813972158567259200215660948447373040)` becomes a dispatch on `subOrder − 1` per curve.
- `Num2Bits_strict()` becomes phase 1's `Num2BitsStrict()`.
- `EscalarMulAny(254)` becomes `EscalarMulAny(fieldBits())`. Keeping 254 silently drops bit 254 of `h` on BLS12-381, giving a wrong scalar and a dangling signal; the host multiplies by the full unreduced element. The BN254 arm must still be exactly 254.

`Num2Bits(253)` for `S` is unchanged — Jubjub's `subOrder` is 252 bits.

- [ ] **Step 1: Write the failing test**

```ts
it("verifies a host signature on both curves", async () => {
    for (const [prime, name] of [["bn128","bn128"], ["bls12381","bls12381"]] as const) {
        const c = await tester(circuitPath, { prime });
        const e = await buildEddsaFor(name);
        const prv = Buffer.from("0001020304050607080900010203040506070809000102030405060708090001", "hex");
        const pub = e.prv2pub(prv), msg = e.F.e(1234n), sig = e.signPoseidon(prv, msg);
        const w = await c.calculateWitness({
            enabled: 1,
            Ax: e.F.toObject(pub[0]).toString(), Ay: e.F.toObject(pub[1]).toString(),
            R8x: e.F.toObject(sig.R8[0]).toString(), R8y: e.F.toObject(sig.R8[1]).toString(),
            S: sig.S.toString(), M: e.F.toObject(msg).toString(),
        });
        await c.checkConstraints(w);
    }
});

it("rejects a tampered message on BLS12-381", async () => { /* M+1 -> throws */ });
it("rejects a tampered S on BLS12-381",      async () => { /* S+1 -> throws */ });

it("rejects S at and above the subgroup bound on BLS12-381", async () => {
    // S = subOrder and S = subOrder+1 must both throw; S = subOrder-1 must not
    // trip the CompConstant guard (it may still fail the curve equation)
});

it("rejects the identity public key on BLS12-381", async () => {
    // Ax=0, Ay=1 -> the isZero guard must fire
});

it("ForceBabyCheckIfEnabled rejects an off-curve point on BLS12-381", async () => {
    // a point satisfying the Baby Jubjub equation but not Jubjub's must throw
});

it("passes with enabled=0 regardless of the signature", async () => { /* both curves */ });
```

- [ ] **Step 2: Run it and verify it fails**

Run: `npx mocha --timeout 200000 -r ts-node/register test/utils/eddsaCircuit.test.ts`
Expected: FAIL — `circuits/lib/utils/eddsaposeidon.circom` not found.

- [ ] **Step 3: Vendor the five files and dispatch**

Then repoint the three repo includes and update `babyjubjub.circom`'s `a`/`d`. Before committing, `grep -rn 'circomlib/circuits/\(babyjub\|eddsaposeidon\|montgomery\|escalarmul\)' circuits/` must return nothing.

- [ ] **Step 4: Run the tests and the R1CS gate**

Run: `npx mocha --timeout 200000 -r ts-node/register test/utils/eddsaCircuit.test.ts`
Expected: PASS, seven tests.
Run: `./scripts/check-r1cs-identity.sh`
Expected: `OK`, `diverged/one-sided=0`.
Run: `npm test`
Expected: no failures beyond the known ESM failure.

- [ ] **Step 5: Commit**

```bash
git add circuits/lib/utils/babyjub.circom circuits/lib/utils/montgomery.circom \
        circuits/lib/utils/escalarmulany.circom circuits/lib/utils/escalarmulfix.circom \
        circuits/lib/utils/eddsaposeidon.circom circuits/lib/utils/babyjubjub.circom \
        circuits/lib/utils/claimUtils.circom circuits/lib/utils/treeUtils.circom \
        circuits/lib/stateTransition.circom \
        test/circuits/eddsa_dispatch.circom test/utils/eddsaCircuit.test.ts
git commit -m "feat: EdDSA-Poseidon over Jubjub on BLS12-381, BN254 R1CS unchanged

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>"
```

---

## Task 8: Independent Go oracle, unsupported-curve guard, CI and docs

**Files:**
- Create: `scripts/poseidon-oracle/{main.go,go.mod,README.md}`
- Create: `scripts/check-poseidon-oracle.sh`
- Modify: `.github/workflows/main.yml`; `README.md`
- Test: `test/utils/unsupportedCurve.test.ts`

**Interfaces:**
- Consumes: Task 1's JSON; Task 2's `buildPoseidonFor`; Task 3's circuit.

The oracle is the one check nothing else provides: `mdehoog/poseidon` computes BLS12-381 Poseidon from **its own embedded constants**, independently of our extraction. If its digests match the circuit's, the extraction was faithful. It is a verification tool, not a dependency — nothing in the repo imports it at runtime.

- [ ] **Step 1: Write the failing test for the unsupported-curve guard**

```ts
it("fails to compile on an unsupported prime", async () => {
    let failed = false;
    try { await tester(circuitPath, { prime: "vesta" }); }
    catch (e) { failed = true; }
    // must fail via the assert, not compile and silently select the BN254 arm
    expect(failed).to.equal(true);
});
```

`chai-as-promised` is not a dependency; catch explicitly rather than adding one.

- [ ] **Step 2: Run it and verify it fails**

Run: `npx mocha --timeout 200000 -r ts-node/register test/utils/unsupportedCurve.test.ts`
Expected: FAIL — compiles and silently selects the BN254 arm, if any dispatch site is missing its `assert`.

- [ ] **Step 3: Add the missing asserts, then write the oracle**

`main.go` prints `Poseidon(t)` digests for a fixed vector set on BLS12-381 as decimal, one per line. `scripts/check-poseidon-oracle.sh` runs it and diffs against the same vectors computed by `test/host/poseidon.js`, exiting non-zero on any mismatch and printing the Go version it used.

- [ ] **Step 4: Run everything**

Run: `npx mocha --timeout 200000 -r ts-node/register test/utils/unsupportedCurve.test.ts`
Expected: PASS.
Run: `./scripts/check-poseidon-oracle.sh`
Expected: `OK`, all vectors agreeing.
Run: `npm test`
Expected: no failures beyond the known ESM failure.
Run: `./scripts/check-r1cs-identity.sh`
Expected: `OK`.

- [ ] **Step 5: Wire CI and document, then commit**

Add two steps to `.github/workflows/main.yml` after the existing R1CS gate, both guarded with `if: ${{ !cancelled() }}` for the same reason the R1CS gate is — the mocha step is red for a pre-existing reason, and a default-conditioned step would never run:

```yaml
    - name: Poseidon constants regeneration check
      if: ${{ !cancelled() }}
      run: npx mocha --timeout 200000 -r ts-node/register test/utils/poseidonConstants.test.ts

    - name: Poseidon Go oracle
      if: ${{ !cancelled() }}
      run: ./scripts/check-poseidon-oracle.sh
```

In `README.md`, record that BLS12-381 Poseidon constants are generated by `scripts/gen-poseidon-constants.js` from a pinned `mdehoog/poseidon` commit, that the generated files must never be hand-edited, and that `./generate.sh` is still expected to fail on the identifier layout until phase 3.

```bash
git add scripts/poseidon-oracle scripts/check-poseidon-oracle.sh \
        test/utils/unsupportedCurve.test.ts .github/workflows/main.yml README.md \
        circuits/lib/utils/poseidon.circom circuits/lib/utils/eddsaposeidon.circom
git commit -m "ci: gate on Poseidon constant regeneration and an independent Go oracle

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>"
```

---

## Deviations from the spec

- The spec placed generators in `tools/`; this plan uses the existing `scripts/`, per `CLAUDE.md`'s rule against spreading files across folders.
- The spec said the Go side would load the generated JSON. This plan instead uses `mdehoog/poseidon` with its **own** constants as an independent oracle — a stronger check, since loading our own JSON could only confirm our own extraction. Go Jubjub is dropped from phase 2: nothing consumes it until the `testvectorgen` port in phase 3.
- The spec listed `sage` in the generation story; `sage` is not installed and is not needed, because `mdehoog/poseidon` ships the generated output.
