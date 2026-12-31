import { expect } from "chai";

import { buildPoseidon } from "circomlibjs";
import { buildPoseidonFor } from "../host/poseidon";
import { terminateCurves } from "../host/curves";

const P_BLS12381 = 52435875175126190479447740508185965837690552500527637822603658699938581184513n;

describe("Host Poseidon", function () {
    after(async () => {
        await terminateCurves();
    });

    it("BN254 output is identical to circomlibjs for every used arity", async () => {
        const ours = await buildPoseidonFor("bn128");
        const theirs = await buildPoseidon();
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
        expect(d < P_BLS12381).to.equal(true);
    });

    it("hashes field-boundary inputs on BLS12-381", async () => {
        const bls = await buildPoseidonFor("bls12381");
        expect(() => bls([P_BLS12381 - 1n, P_BLS12381 - 1n])).to.not.throw();
    });
});
