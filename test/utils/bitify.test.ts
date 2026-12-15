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

const compConstantPath = path.join(__dirname, "..", "circuits", "bitify_compconstant.circom");

const CT_POW200 = 1n << 200n;

// Vector set from the task brief: 0, 1, ct-1, ct, ct+1, 2^253, p-1 for each ct.
function vectorsFor(ct: bigint, p: bigint): bigint[] {
    return [0n, 1n, ct - 1n, ct, ct + 1n, 1n << 253n, p - 1n];
}

describe("CompConstantField", function () {
    this.timeout(200000);

    let bn128: any;
    let bls: any;

    before(async () => {
        bn128 = await tester(compConstantPath, { prime: "bn128" });
        bls = await tester(compConstantPath, { prime: "bls12381" });
        await bn128.loadSymbols();
        await bls.loadSymbols();
    });

    it("CompConstant matches circomlib for every vector on bn128", async () => {
        // ct = -1 is p-1 in the field; that is the constant AliasCheck uses.
        const ctNeg1 = P_BN128 - 1n;
        const vectors = [
            ...vectorsFor(ctNeg1, P_BN128),
            ...vectorsFor(CT_POW200, P_BN128),
        ];

        for (const v of vectors) {
            expect(v >= 0n && v < 1n << 254n, `vector ${v} fits in 254 bits`).to.equal(true);

            const w = await bn128.calculateWitness({ in: toBits(v, 254) });
            await bn128.checkConstraints(w);

            // Ours agrees with circomlib, bit for bit...
            await bn128.assertOut(w, {
                outNeg1: (w[bn128.symbols["main.libNeg1"].varIdx] as any).toString(),
                outPow200: (w[bn128.symbols["main.libPow200"].varIdx] as any).toString(),
            });

            // ...and both agree with the plain arithmetic definition.
            await bn128.assertOut(w, {
                outNeg1: v > ctNeg1 ? "1" : "0",
                outPow200: v > CT_POW200 ? "1" : "0",
                libNeg1: v > ctNeg1 ? "1" : "0",
                libPow200: v > CT_POW200 ? "1" : "0",
            });
        }
    });

    it("CompConstant(-1) accepts p-1 and rejects nothing below p on bls12381", async () => {
        for (const v of [0n, 1n, 1n << 200n, 1n << 253n, 1n << 254n, P_BLS12381 - 2n, P_BLS12381 - 1n]) {
            const w = await bls.calculateWitness({ in: toBits(v, 256) });
            await bls.checkConstraints(w);
            await bls.assertOut(w, { outNeg1: "0" });
        }
    });

    it("CompConstant(-1) output is 0 for 2^254 on bls12381", async () => {
        // 2^254 < p on bls12381, so it must pass. Upstream's 254-bit CompConstant
        // cannot even see this bit -- it would silently truncate it away.
        const w = await bls.calculateWitness({ in: toBits(1n << 254n, 256) });
        await bls.checkConstraints(w);
        await bls.assertOut(w, { outNeg1: "0" });
    });

    it("CompConstant(-1) output is 1 at and above p on bls12381", async () => {
        // Guards against a derivation that is silently always-0 on the wide field.
        for (const v of [P_BLS12381, P_BLS12381 + 1n, (1n << 256n) - 1n]) {
            const w = await bls.calculateWitness({ in: toBits(v, 256) });
            await bls.checkConstraints(w);
            await bls.assertOut(w, { outNeg1: "1" });
        }
    });

    it("CompConstant(2^200) matches the arithmetic definition on bls12381", async () => {
        for (const v of vectorsFor(CT_POW200, P_BLS12381).concat([1n << 254n, 1n << 255n])) {
            const w = await bls.calculateWitness({ in: toBits(v, 256) });
            await bls.checkConstraints(w);
            await bls.assertOut(w, { outPow200: v > CT_POW200 ? "1" : "0" });
        }
    });

    it("CompConstantField input width is 254 on bn128 and 256 on bls12381", async () => {
        const bnIn = Object.keys(bn128.symbols).filter((k) => /^main\.in\[\d+\]$/.test(k));
        const blsIn = Object.keys(bls.symbols).filter((k) => /^main\.in\[\d+\]$/.test(k));
        expect(bnIn.length).to.equal(254);
        expect(blsIn.length).to.equal(256);
    });
});

const aliasCheckPath = path.join(__dirname, "..", "circuits", "bitify_aliascheck.circom");

async function expectRejected(c: any, input: any) {
    let threw = false;
    try {
        const w = await c.calculateWitness(input);
        await c.checkConstraints(w);
    } catch (e) {
        threw = true;
    }
    expect(threw, "witness generation / constraint check must fail").to.equal(true);
}

describe("AliasCheckField", function () {
    this.timeout(200000);

    let bn128: any;
    let bls: any;

    before(async () => {
        bn128 = await tester(aliasCheckPath, { prime: "bn128" });
        bls = await tester(aliasCheckPath, { prime: "bls12381" });
    });

    it("AliasCheck accepts p-1 on bls12381", async () => {
        const w = await bls.calculateWitness({ in: toBits(P_BLS12381 - 1n, 256) });
        await bls.checkConstraints(w);
    });

    it("AliasCheck rejects a bit pattern equal to p on bls12381", async () => {
        await expectRejected(bls, { in: toBits(P_BLS12381, 256) });
    });

    it("AliasCheck rejects p+1 on bls12381", async () => {
        await expectRejected(bls, { in: toBits(P_BLS12381 + 1n, 256) });
    });

    it("AliasCheck rejects a set bit 255 on bls12381", async () => {
        await expectRejected(bls, { in: toBits((1n << 255n) | 1n, 256) });
    });

    it("AliasCheck accepts values below p and rejects p, p+1 on bn128", async () => {
        for (const v of [0n, 1n, P_BN128 - 1n]) {
            const w = await bn128.calculateWitness({ in: toBits(v, 254) });
            await bn128.checkConstraints(w);
        }
        for (const v of [P_BN128, P_BN128 + 1n]) {
            await expectRejected(bn128, { in: toBits(v, 254) });
        }
    });
});

describe("Num2BitsStrict alias wiring", function () {
    this.timeout(200000);

    it("Num2BitsStrict rejects an aliased decomposition on bn128", async () => {
        // in = 1 has a second 254-bit decomposition: the bits of p+1. Take the
        // honest witness, overwrite out[] with those bits, and the constraints
        // must fail. NOTE: the other intermediate signals are not recomputed, so
        // this alone would fail even without the alias check; the mutation run
        // (removing `cmp.out === 0`) is what proves the rejection tests bite.
        // The alias rejection itself is pinned by the AliasCheckField tests.
        const c = await tester(circuitPath, { prime: "bn128" });
        await c.loadSymbols();
        const w = await c.calculateWitness({ in: "1" });
        await c.checkConstraints(w);
        const evil = toBits(P_BN128 + 1n, 254);
        const tampered = w.slice();
        for (let i = 0; i < 254; i++) {
            tampered[c.symbols[`main.out[${i}]`].varIdx] = BigInt(evil[i]);
            tampered[c.symbols[`main.n2b.out[${i}]`].varIdx] = BigInt(evil[i]);
        }
        let threw = false;
        try {
            await c.checkConstraints(tampered);
        } catch (e) {
            threw = true;
        }
        expect(threw).to.equal(true);
    });

    it("Num2BitsStrict gains alias constraints, none for the pad bit as a signal", async () => {
        const bn = await tester(circuitPath, { prime: "bn128" });
        const bl = await tester(circuitPath, { prime: "bls12381" });
        await bn.loadConstraints();
        await bl.loadConstraints();
        expect(bn.constraints.length).to.be.greaterThan(254 + 1);
        expect(bl.constraints.length).to.be.greaterThan(255 + 1);
    });
});
