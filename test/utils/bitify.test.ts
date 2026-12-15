const path = require("path");
const tester = require("circom_tester").wasm;
import { expect } from "chai";

export {};

const P_BN128 = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const P_BLS12381 = 52435875175126190479447740508185965837690552500527637822603658699938581184513n;

function toBits(v: bigint, n: number): string[] {
    const bits: string[] = [];
    for (let i = 0; i < n; i++) {
        bits.push(((v >> BigInt(i)) & 1n).toString());
    }
    return bits;
}

const circuitPath = path.join(__dirname, "..", "circuits", "bitify_num2bitsstrict.circom");

describe("Num2BitsStrict", function () {
    this.timeout(200000);

    let bn128: any;
    let bls: any;

    before(async () => {
        bn128 = await tester(circuitPath, { prime: "bn128" });
        bls = await tester(circuitPath, { prime: "bls12381" });
    });

    it("Num2BitsStrict decomposes 1 and p-1 on bn128", async () => {
        for (const v of [1n, P_BN128 - 1n]) {
            const w = await bn128.calculateWitness({ in: v.toString() });
            await bn128.checkConstraints(w);
            await bn128.assertOut(w, { out: toBits(v, 254) });
        }
    });

    it("Num2BitsStrict rejects nothing below p on bn128", async () => {
        for (const v of [0n, 1n, 1n << 253n, P_BN128 - 1n]) {
            const w = await bn128.calculateWitness({ in: v.toString() });
            await bn128.checkConstraints(w);
        }
    });

    it("Num2BitsStrict accepts 2^254 on bls12381", async () => {
        const v = 1n << 254n;
        const w = await bls.calculateWitness({ in: v.toString() });
        await bls.checkConstraints(w);
        await bls.assertOut(w, { out: toBits(v, 255) });
    });

    it("Num2BitsStrict accepts p-1 on bls12381", async () => {
        const v = P_BLS12381 - 1n;
        const w = await bls.calculateWitness({ in: v.toString() });
        await bls.checkConstraints(w);
        await bls.assertOut(w, { out: toBits(v, 255) });
    });

    it("Num2BitsStrict output length is 255 on bls12381", async () => {
        const w = await bls.calculateWitness({ in: "5" });
        await bls.checkConstraints(w);
        const outs = Object.keys(bls.symbols).filter((k) => /^main\.out\[\d+\]$/.test(k));
        expect(outs.length).to.equal(255);
        const bn = Object.keys(bn128.symbols).filter((k) => /^main\.out\[\d+\]$/.test(k));
        expect(bn.length).to.equal(254);
    });
});
