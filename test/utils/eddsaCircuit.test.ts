const path = require("path");
const tester = require("circom_tester").wasm;
const fs = require("fs");
const os = require("os");
const crypto = require("crypto");
const { execFileSync } = require("child_process");
import { expect } from "chai";
import * as eddsaHost from "../host/eddsa";
import * as curves from "../host/curves";
import * as jubjubHost from "../host/jubjub";

export {};

const { buildEddsaFor } = eddsaHost as any;
const { terminateCurves } = curves as any;
const JUBJUB = (jubjubHost as any).JUBJUB;

const circuitPath = path.join(__dirname, "..", "circuits", "eddsa_dispatch.circom");
const prv = Buffer.from("0001020304050607080900010203040506070809000102030405060708090001", "hex");

// A point on Baby Jubjub's equation (a=168700, d=168696) read over BLS12-381's
// scalar field, which is NOT on Jubjub (a=q-1, d=-10240/10241). Feeding it to
// ForceBabyCheckIfEnabled on bls12381 therefore separates the two dispatch arms:
// it is accepted if the circuit kept Baby Jubjub's constants and rejected once
// the constants are Jubjub's. Both claims are asserted below before it is used.
const BABY_ONLY_POINT = {
    x: 3n,
    y: 45931511066085427712749245314995251678272307580179972339259119401194975907098n,
};

// Baby Jubjub's subgroup order, the bound the bn128 arm must use. Jubjub's is
// 2.4x larger, so a bound left at this value on bls12381 would reject valid
// signatures; "accepts a signature with S above Baby Jubjub's bound" below is
// what catches that.
const BN254_SUBORDER = 2736030358979909402780800718157159386076813972158567259200215660948447373041n;

// Scalar fed to BabyPbk, below both curves' subgroup orders.
const PBK_SCALAR = 1234567890123456789n;

// Circuits are expensive to compile; one per prime is enough for the whole file.
const compiled = new Map<string, any>();
async function circuit(prime: string) {
    if (!compiled.has(prime)) compiled.set(prime, await tester(circuitPath, { prime }));
    return compiled.get(prime);
}

async function validInput(curve: string, msgValue = 1234n) {
    const e = await buildEddsaFor(curve);
    const pub = e.prv2pub(prv);
    const msg = e.F.e(msgValue);
    const sig = e.signPoseidon(prv, msg);
    const Ax = e.F.toObject(pub[0]).toString();
    const Ay = e.F.toObject(pub[1]).toString();
    return {
        e,
        input: {
            enabled: "1",
            Ax,
            Ay,
            R8x: e.F.toObject(sig.R8[0]).toString(),
            R8y: e.F.toObject(sig.R8[1]).toString(),
            S: sig.S.toString(),
            M: e.F.toObject(msg).toString(),
            // The curve-equation check gets the public key, a point on the
            // dispatched curve and (for bls12381) on no other.
            cx: Ax,
            cy: Ay,
            pbk: PBK_SCALAR.toString(),
        },
    };
}

async function expectRejected(prime: string, input: any, what: string) {
    const c = await circuit(prime);
    let err: Error | null = null;
    try {
        await c.calculateWitness(input);
    } catch (e) {
        err = e as Error;
    }
    expect(err, `expected witness generation to fail on ${prime}: ${what}`).to.not.equal(null);
}

describe("EdDSAPoseidonVerifier circuit field dispatch", function () {
    this.timeout(200000);

    after(async () => {
        await terminateCurves();
    });

    // The anchor that outlives the merge: check-r1cs-identity.sh compares against
    // the merge base, which stops containing circomlib's includes once this lands.
    // eddsaposeidon.circom deliberately still includes circomlib's own template.
    it("vendored EdDSAPoseidonVerifier R1CS is byte-identical to circomlib's at bn128", () => {
        const sha = (src: string, dir: string) => {
            execFileSync("circom", [src, "--r1cs", "--prime", "bn128", "-o", dir], { stdio: "pipe" });
            const f = fs.readdirSync(dir).find((n: string) => n.endsWith(".r1cs"));
            return crypto.createHash("sha256").update(fs.readFileSync(path.join(dir, f))).digest("hex");
        };
        const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "eddsa-r1cs-"));
        try {
            const a = path.join(tmp, "a");
            const b = path.join(tmp, "b");
            fs.mkdirSync(a);
            fs.mkdirSync(b);
            const vendored = sha(path.join(__dirname, "..", "circuits", "eddsaposeidon_vendored.circom"), a);
            const circomlib = sha(path.join(__dirname, "..", "circuits", "eddsaposeidon.circom"), b);
            expect(vendored).to.equal(circomlib);
        } finally {
            fs.rmSync(tmp, { recursive: true, force: true });
        }
    });

    it("verifies a host signature on both curves", async () => {
        for (const prime of ["bn128", "bls12381"]) {
            const { input } = await validInput(prime);
            const c = await circuit(prime);
            const w = await c.calculateWitness(input);
            await c.checkConstraints(w);
        }
    });

    it("BabyPbk derives the host's public key on both curves", async () => {
        for (const prime of ["bn128", "bls12381"]) {
            const { e, input } = await validInput(prime);
            const expected = e.babyJub.mulPointEscalar(e.babyJub.Base8, PBK_SCALAR);
            const c = await circuit(prime);
            const w = await c.calculateWitness(input);
            await c.checkConstraints(w);
            await c.assertOut(w, {
                pbkAx: e.F.toObject(expected[0]).toString(),
                pbkAy: e.F.toObject(expected[1]).toString(),
            });
        }
    });

    it("rejects a tampered message on BLS12-381", async () => {
        const { input } = await validInput("bls12381");
        const tampered = { ...input, M: (BigInt(input.M) + 1n).toString() };
        await expectRejected("bls12381", tampered, "M was incremented");
    });

    it("rejects a tampered S on BLS12-381", async () => {
        const { input } = await validInput("bls12381");
        const tampered = { ...input, S: (BigInt(input.S) + 1n).toString() };
        await expectRejected("bls12381", tampered, "S was incremented");
    });

    it("rejects S at and above the subgroup bound on BLS12-381", async () => {
        const { input } = await validInput("bls12381");
        expect(BigInt(input.S) < JUBJUB.subOrder).to.equal(true);
        // CompConstant(subOrder - 1) fires for every S >= subOrder.
        await expectRejected("bls12381", { ...input, S: JUBJUB.subOrder.toString() }, "S == subOrder");
        await expectRejected(
            "bls12381",
            { ...input, S: (JUBJUB.subOrder + 1n).toString() },
            "S == subOrder + 1",
        );
    });

    it("accepts a signature with S above Baby Jubjub's bound on BLS12-381", async () => {
        // Pins the bound from below. Signing message 1235 yields an S that lies
        // between Baby Jubjub's subOrder and Jubjub's, so a CompConstant still
        // carrying Baby Jubjub's constant would reject this valid signature.
        const { input } = await validInput("bls12381", 1235n);
        expect(BigInt(input.S) >= BN254_SUBORDER).to.equal(true);
        expect(BigInt(input.S) < JUBJUB.subOrder).to.equal(true);
        const c = await circuit("bls12381");
        const w = await c.calculateWitness(input);
        await c.checkConstraints(w);
    });

    it("rejects the identity public key on BLS12-381", async () => {
        const { input } = await validInput("bls12381");
        // 8*(0,1) is still (0,1), so the IsZero guard on dbl3.x must fire.
        await expectRejected("bls12381", { ...input, Ax: "0", Ay: "1" }, "A is the identity");
    });

    it("ForceBabyCheckIfEnabled rejects an off-curve point on BLS12-381", async () => {
        const q = 52435875175126190479447740508185965837690552500527637822603658699938581184513n;
        const { x, y } = BABY_ONLY_POINT;
        const x2 = (x * x) % q;
        const y2 = (y * y) % q;
        const onCurve = (a: bigint, d: bigint) =>
            (a * x2 + y2) % q === (1n + ((d * x2) % q) * y2) % q;
        expect(onCurve(168700n, 168696n), "point must satisfy Baby Jubjub's equation").to.equal(true);
        expect(onCurve(JUBJUB.a, JUBJUB.d), "point must not satisfy Jubjub's equation").to.equal(false);

        const { input } = await validInput("bls12381");
        await expectRejected(
            "bls12381",
            { ...input, cx: x.toString(), cy: y.toString() },
            "point is on Baby Jubjub but not on Jubjub",
        );
    });

    it("passes with enabled=0 regardless of the signature", async () => {
        for (const prime of ["bn128", "bls12381"]) {
            const { input } = await validInput(prime);
            const c = await circuit(prime);
            const w = await c.calculateWitness({
                ...input,
                enabled: "0",
                M: (BigInt(input.M) + 1n).toString(),
                S: (BigInt(input.S) + 1n).toString(),
            });
            await c.checkConstraints(w);
        }
    });
});
