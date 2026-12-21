const path = require("path");
const tester = require("circom_tester").wasm;

import { expect } from "chai";
import { buildPoseidonFor } from "../host/poseidon";
import { terminateCurves } from "../host/curves";

export {};

const P_BLS12381 = 52435875175126190479447740508185965837690552500527637822603658699938581184513n;

const circuitPath = path.join(__dirname, "..", "circuits", "poseidon_dispatch.circom");
const circuitPath6 = path.join(__dirname, "..", "circuits", "poseidon_dispatch6.circom");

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
});
