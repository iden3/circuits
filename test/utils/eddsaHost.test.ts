import { expect } from "chai";
import * as eddsaHost from "../host/eddsa";
import * as curves from "../host/curves";
import * as jubjubHost from "../host/jubjub";

const { buildEddsaFor } = eddsaHost as any;
const { terminateCurves } = curves as any;
const JUBJUB = (jubjubHost as any).JUBJUB;

const prv = Buffer.from("0001020304050607080900010203040506070809000102030405060708090001", "hex");

describe("host EdDSA-Poseidon", function () {
    this.timeout(200000);
    after(async () => { await terminateCurves(); });

    it("BN254 signatures are identical to circomlibjs", async () => {
        const ours = await buildEddsaFor("bn128");
        const theirs = await (require("circomlibjs").buildEddsa());
        const msg = theirs.F.e(1234n);
        const a = ours.signPoseidon(prv, msg), b = theirs.signPoseidon(prv, msg);
        expect(a.S).to.equal(b.S);
        expect(ours.F.toObject(a.R8[0])).to.equal(theirs.F.toObject(b.R8[0]));
        expect(ours.F.toObject(a.R8[1])).to.equal(theirs.F.toObject(b.R8[1]));
        const pa = ours.prv2pub(prv), pb = theirs.prv2pub(prv);
        expect(ours.F.toObject(pa[0])).to.equal(theirs.F.toObject(pb[0]));
        expect(ours.F.toObject(pa[1])).to.equal(theirs.F.toObject(pb[1]));
    });

    it("signs and verifies on BLS12-381", async () => {
        const e = await buildEddsaFor("bls12381");
        const pub = e.prv2pub(prv), msg = e.F.e(1234n);
        expect(e.verifyPoseidon(msg, e.signPoseidon(prv, msg), pub)).to.equal(true);
    });

    it("rejects a tampered message and a tampered S on BLS12-381", async () => {
        const e = await buildEddsaFor("bls12381");
        const pub = e.prv2pub(prv), msg = e.F.e(1234n);
        const sig = e.signPoseidon(prv, msg);
        expect(e.verifyPoseidon(msg, sig, pub)).to.equal(true);
        expect(e.verifyPoseidon(e.F.e(1235n), sig, pub)).to.equal(false);
        expect(e.verifyPoseidon(msg, { R8: sig.R8, S: sig.S + 1n }, pub)).to.equal(false);
        // S at or above subOrder is rejected outright
        expect(e.verifyPoseidon(msg, { R8: sig.R8, S: sig.S + e.babyJub.subOrder }, pub)).to.equal(false);
        // a different key does not verify
        const other = e.prv2pub(Buffer.from("11".repeat(32), "hex"));
        expect(e.verifyPoseidon(msg, sig, other)).to.equal(false);
    });

    it("the public key is on the Jubjub curve and in the prime-order subgroup", async () => {
        const e = await buildEddsaFor("bls12381");
        const pub = e.prv2pub(Buffer.from("00".repeat(32), "hex"));
        expect(e.babyJub.inCurve(pub)).to.equal(true);
        expect(e.babyJub.inSubgroup(pub)).to.equal(true);
    });

    it("curve parameters match Task 5's Jubjub values", async () => {
        const e = await buildEddsaFor("bls12381");
        const J = e.babyJub;
        expect(e.F.toObject(J.A)).to.equal(JUBJUB.a);
        expect(e.F.toObject(J.D)).to.equal(JUBJUB.d);
        expect(J.order).to.equal(JUBJUB.order);
        expect(J.subOrder).to.equal(JUBJUB.subOrder);
        expect(J.inCurve(J.Base8)).to.equal(true);
        expect(J.inSubgroup(J.Base8)).to.equal(true);
    });

    it("packPoint/unpackPoint round-trips Jubjub points, including large y", async () => {
        const e = await buildEddsaFor("bls12381");
        const J = e.babyJub;
        const F = e.F;
        const points = [J.Base8];
        let P = J.Base8;
        for (let i = 0; i < 20; i++) { P = J.addPoint(P, J.Base8); points.push(P); }
        points.push(J.mulPointEscalar(J.Base8, JUBJUB.subOrder - 1n));
        for (const k of [3n, 12345678901234567890n, JUBJUB.subOrder - 2n]) points.push(J.mulPointEscalar(J.Base8, k));
        let sawHighY = false, sawNegX = false;
        for (const pt of points) {
            const packed = J.packPoint(pt);
            const back = J.unpackPoint(new Uint8Array(packed));
            expect(back, "unpack returned null").to.not.equal(null);
            expect(F.toObject(back[0])).to.equal(F.toObject(pt[0]));
            expect(F.toObject(back[1])).to.equal(F.toObject(pt[1]));
            if (F.toObject(pt[1]) >= 1n << 254n) sawHighY = true;
            if (packed[31] & 0x80) sawNegX = true;
        }
        // y >= 2^254 is only possible because q is 255 bits; confirm that case is exercised
        expect(sawHighY, "no point with y >= 2^254 in sample").to.equal(true);
        expect(sawNegX, "no point with sign bit set in sample").to.equal(true);
    });
});
