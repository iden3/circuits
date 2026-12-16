const path = require("path");
const fs = require("fs");
const tester = require("circom_tester").wasm;
import { expect } from "chai";

export {};

const P_BN128 = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const MASK_216 = (1n << 216n) - 1n;

// genesis is the top 27 bytes of the 32-byte little-endian state container,
// i.e. floor(state / 2^40) — the rule go-iden3-core and js-iden3-core both use.
const genesisOf = (s: bigint) => (s >> 40n).toString();

const circuitsDir = path.join(__dirname, "..", "circuits");

describe("idUtils: cutState, TakeNBits, query comparators", function () {
    this.timeout(300000);

    let cutBn: any, cutBls: any, takeBn: any, takeBls: any;

    before(async () => {
        cutBn = await tester(path.join(circuitsDir, "idUtils_cutState.circom"), { prime: "bn128" });
        cutBls = await tester(path.join(circuitsDir, "idUtils_cutState.circom"), { prime: "bls12381" });
        takeBn = await tester(path.join(circuitsDir, "idUtils_TakeNBits216.circom"), { prime: "bn128" });
        takeBls = await tester(path.join(circuitsDir, "idUtils_TakeNBits216.circom"), { prime: "bls12381" });
    });

    const belowStates = [
        0n,
        1n,
        0x123456789abcdefn,
        (1n << 253n) + 12345n,
        P_BN128 - 1n,
    ];

    it("cutState derives genesis as state >> 40 on both curves below 2^254", async () => {
        for (const s of belowStates) {
            expect(s < (1n << 254n)).to.equal(true);
            const wn = await cutBn.calculateWitness({ in: s.toString() });
            await cutBn.checkConstraints(wn);
            await cutBn.assertOut(wn, { out: genesisOf(s) });
            const wb = await cutBls.calculateWitness({ in: s.toString() });
            await cutBls.checkConstraints(wb);
            await cutBls.assertOut(wb, { out: genesisOf(s) });
        }
    });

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

    it("cutState reproduces the genesis of a Go-generated identifier on bn128", async () => {
        const v = require("../../testvectorgen/auth/testdata/userID_genesis.json");
        const genesisFromId = (BigInt(v.inputs.genesisID) >> 16n) & ((1n << 216n) - 1n);
        const w = await cutBn.calculateWitness({ in: BigInt(v.inputs.state).toString() });
        await cutBn.checkConstraints(w);
        await cutBn.assertOut(w, { out: genesisFromId.toString() });
    });

    it("TakeNBits(216) agrees across primes below 2^254", async () => {
        for (const s of belowStates) {
            const expected = (s & MASK_216).toString();
            const wn = await takeBn.calculateWitness({ in: s.toString() });
            await takeBn.checkConstraints(wn);
            await takeBn.assertOut(wn, { out: expected });
            const wb = await takeBls.calculateWitness({ in: s.toString() });
            await takeBls.checkConstraints(wb);
            await takeBls.assertOut(wb, { out: expected });
        }
    });

    it("TakeNBits(216) accepts a state with bit 254 set on bls12381 (low bits only)", async () => {
        const s = (1n << 254n) + 777n;
        const w = await takeBls.calculateWitness({ in: s.toString() });
        await takeBls.checkConstraints(w);
        await takeBls.assertOut(w, { out: (s & MASK_216).toString() });
    });

    it("query $lt and $gt use the field-generic comparator", () => {
        const q = fs.readFileSync(path.join(__dirname, "..", "..", "circuits", "lib", "query", "query.circom"), "utf8");
        expect(q).to.match(/LessThanField\(\)/);
        expect(q).to.match(/GreaterThanField\(\)/);
        expect(q).to.not.match(/LessThan254|GreaterThan254/);
        const c = fs.readFileSync(path.join(__dirname, "..", "..", "circuits", "lib", "query", "comparators.circom"), "utf8");
        expect(c).to.not.match(/LessThan254|GreaterThan254/);
    });
});
