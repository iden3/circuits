const path = require("path");
const fs = require("fs");
const tester = require("circom_tester").wasm;
import { expect } from "chai";

export {};

const P_BN128 = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const MASK_216 = (1n << 216n) - 1n;

// cutState keeps state bits 40..253 in a 216-bit window (two zero top bits).
const expectedCut = (s: bigint) => ((s >> 40n) & ((1n << 214n) - 1n)).toString();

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

    it("cutState produces the same 216-bit output on bn128 and bls12381 for a state below 2^254", async () => {
        for (const s of belowStates) {
            expect(s < (1n << 254n)).to.equal(true);
            const wn = await cutBn.calculateWitness({ in: s.toString() });
            await cutBn.checkConstraints(wn);
            await cutBn.assertOut(wn, { out: expectedCut(s) });
            const wb = await cutBls.calculateWitness({ in: s.toString() });
            await cutBls.checkConstraints(wb);
            await cutBls.assertOut(wb, { out: expectedCut(s) });
        }
    });

    it("cutState rejects a state with bit 254 set on bls12381", async () => {
        for (const s of [1n << 254n, (1n << 254n) + 1n, (1n << 254n) + (1n << 253n)]) {
            let threw = false;
            try {
                await cutBls.calculateWitness({ in: s.toString() });
            } catch (e: any) {
                threw = true;
                expect(String(e.message || e)).to.match(/Assert Failed/);
            }
            expect(threw, `state ${s} should be rejected`).to.equal(true);
        }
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
