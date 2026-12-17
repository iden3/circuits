const path = require("path");
const tester = require("circom_tester").wasm;

import { expect } from "chai";
import * as fs from "fs";
import { circomSource } from "../../scripts/gen-poseidon-constants";
import { buildPoseidonFor } from "../host/poseidon";
import { terminateCurves } from "../host/curves";

export {};

const P_BLS12381 = 52435875175126190479447740508185965837690552500527637822603658699938581184513n;

const circuitPath = path.join(__dirname, "..", "circuits", "poseidon_dispatch.circom");
const circuitPath6 = path.join(__dirname, "..", "circuits", "poseidon_dispatch6.circom");
const circuitsDir = path.join(__dirname, "..", "..", "circuits");
const circomlibDir = path.join(__dirname, "..", "..", "node_modules", "circomlib", "circuits");
const circomlibPoseidon = path.join(circomlibDir, "poseidon.circom");
// circuits/lib/utils vendors these under circomlib's own template names. A circuit
// that includes circomlib's copy instead compiles fine and silently uses BN254 /
// Baby Jubjub constants on BLS12-381.
const VENDORED_CLUSTER = [
    "poseidon.circom", "babyjub.circom", "montgomery.circom", "escalarmulany.circom",
    "escalarmulfix.circom", "eddsaposeidon.circom",
    path.join("smt", "smthash_poseidon.circom"), path.join("smt", "smtverifier.circom"),
].map((f) => path.join(circomlibDir, f));
// A cluster entry that names no file can never match; fail loudly instead.
for (const v of VENDORED_CLUSTER) {
    if (!fs.existsSync(v)) throw new Error(`vendored-cluster entry does not exist in circomlib: ${v}`);
}

function listCircom(dir: string): string[] {
    const out: string[] = [];
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
        const p = path.join(dir, e.name);
        if (e.isDirectory()) out.push(...listCircom(p));
        else if (e.name.endsWith(".circom")) out.push(p);
    }
    return out;
}

function includesOf(file: string): string[] {
    const src = fs.readFileSync(file, "utf8");
    const out: string[] = [];
    for (const m of src.matchAll(/^\s*include\s+"([^"]+)"/gm)) {
        out.push(path.resolve(path.dirname(file), m[1]));
    }
    return out;
}

// Every circomlib file a repo circuit includes, plus everything those reach.
function circomlibClosure(file: string, seen = new Set<string>()): Set<string> {
    for (const inc of includesOf(file)) {
        if (seen.has(inc) || !fs.existsSync(inc)) continue;
        if (!inc.includes(`${path.sep}node_modules${path.sep}circomlib${path.sep}`)) continue;
        seen.add(inc);
        circomlibClosure(inc, seen);
    }
    return seen;
}

describe("Poseidon circuit", function () {
    this.timeout(200000);

    after(async () => {
        await terminateCurves();
    });

    it("circuit digest matches the host on both curves", async () => {
        for (const prime of ["bn128", "bls12381"] as const) {
            const c = await tester(circuitPath, { prime });
            const h = await buildPoseidonFor(prime);
            for (const inputs of [[1n, 2n], [0n, 0n], [7n, 123456789n]]) {
                const w = await c.calculateWitness({ inputs: inputs.map(String) });
                await c.checkConstraints(w);
                await c.assertOut(w, { out: h.F.toObject(h(inputs)).toString() });
            }
        }
    });

    // Arity 2 reads C/S/M/P[t-2] at index 1; arity 6 at index 5. A table
    // emitted or indexed off by one would pass the first test and fail here.
    it("arity 6 matches the host on both curves", async () => {
        for (const prime of ["bn128", "bls12381"] as const) {
            const c = await tester(circuitPath6, { prime });
            const h = await buildPoseidonFor(prime);
            const inputs = [1n, 2n, 3n, 4n, 5n, 6n];
            const w = await c.calculateWitness({ inputs: inputs.map(String) });
            await c.checkConstraints(w);
            await c.assertOut(w, { out: h.F.toObject(h(inputs)).toString() });
        }
    });

    it("hashes p-1 on BLS12-381, matching the host", async () => {
        const c = await tester(circuitPath, { prime: "bls12381" });
        const h = await buildPoseidonFor("bls12381");
        const inputs = [P_BLS12381 - 1n, P_BLS12381 - 1n];
        const w = await c.calculateWitness({ inputs: inputs.map(String) });
        await c.checkConstraints(w);
        await c.assertOut(w, { out: h.F.toObject(h(inputs)).toString() });
    });

    it("the BN254 digest is unchanged from circomlib's own Poseidon", async () => {
        const c = await tester(circuitPath, { prime: "bn128" });
        const w = await c.calculateWitness({ inputs: ["1", "2"] });
        await c.assertOut(w, {
            out: "7853200120776062878684798364095072458815029376092732009249414926327459813530",
        });
    });

    it("the committed constants file is what the generator emits from the JSON", () => {
        // The JSON is the single source for both the host Poseidon and the
        // circuit; this fails if the .circom file was hand-edited or the JSON
        // changed without regenerating it.
        const json = require("../host/constants/poseidon_bls12381.json");
        const committed = fs.readFileSync(
            path.join(__dirname, "..", "..", "circuits", "lib", "utils", "poseidon_constants_bls12381.circom"),
            "utf8",
        );
        expect(committed).to.equal(circomSource(json, "_BLS12381"));
    });

    // The highest-risk failure mode of the BLS12-381 port: circomlib's Poseidon
    // carries BN254 constants, so reaching it from any compilation unit either
    // collides with this repo's Poseidon (error[T2008]) or silently hashes with
    // the wrong field. circomlib reaches it from eddsaposeidon.circom,
    // smt/smthash_poseidon.circom, smt/smtprocessor.circom and
    // smt/smtverifier.circom, so the check follows includes transitively rather
    // than matching the direct path.
    it("no repo circuit reaches circomlib's own poseidon.circom", () => {
        const offenders = listCircom(circuitsDir)
            .filter((f) => circomlibClosure(f).has(circomlibPoseidon))
            .map((f) => path.relative(circuitsDir, f));
        expect(offenders).to.deep.equal([]);
    });

    // Scoped to circuits/ on purpose: test/circuits/eddsaposeidon.circom includes
    // circomlib's eddsaposeidon to check the vendored one against upstream on BN254.
    it("no repo circuit transitively reaches any circomlib file the repo vendors", () => {
        const offenders: string[] = [];
        for (const f of listCircom(circuitsDir)) {
            const reached = circomlibClosure(f);
            for (const v of VENDORED_CLUSTER) {
                if (reached.has(v)) offenders.push(`${path.relative(circuitsDir, f)} reaches circomlib ${path.basename(v)}`);
            }
        }
        expect(offenders).to.deep.equal([]);
    });
});
