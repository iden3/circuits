/*
    Vendored from node_modules/circomlibjs/src/babyjub.js (circomlibjs 0.1.7).
    Everything except the constructor and builder is verbatim. Changes:
      - ESM converted to CommonJS.
      - buildBabyJub() -> buildTwistedEdwardsFor(curveName): the hardcoded
        getCurveFromName("bn128") and the seven hardcoded parameters
        (p, Generator, Base8, order, subOrder, A, D) are now arguments. subOrder
        is still derived as order >> 3. BN254 keeps circomlib's literals;
        BLS12-381 takes Jubjub's parameters from ./jubjub.
    Vendoring is forced, not chosen: upstream buildBabyJub() takes no argument and
    circomlibjs's main.js exports builders only, so class BabyJub cannot be
    constructed from outside the package.
    Upstream (circomlibjs) is licensed GPL-3.0; this derived file keeps that license.

    Drift detector: test/utils/eddsaHost.test.ts asserts BN254 signatures are
    identical to circomlibjs's own buildEddsa().
*/
const { Scalar } = require("ffjavascript");
const { getCurve } = require("./curves");
const { JUBJUB } = require("./jubjub");

const BN254_BABYJUB = {
    p: Scalar.fromString("21888242871839275222246405745257275088548364400416034343698204186575808495617"),
    Generator: [
        "995203441582195749578291179787384436505546430278305826713579947235728471134",
        "5472060717959818805561601436314318772137091100104008585924551046643952123905",
    ],
    Base8: [
        "5299619240641551281634865583518297030282874472190772894086521144482721001553",
        "16950150798460657717958625567821834550301663161624707787222815936182638968203",
    ],
    order: Scalar.fromString("21888242871839275222246405745257275088614511777268538073601725287587578984328"),
    A: "168700",
    D: "168696",
};

async function buildTwistedEdwardsFor(curveName) {
    const curve = await getCurve(curveName);
    const F = curve.Fr;
    if (curveName === "bn128") return new BabyJub(F, BN254_BABYJUB);
    return new BabyJub(F, {
        p: F.p,
        Generator: JUBJUB.Generator,
        Base8: JUBJUB.Base8,
        order: JUBJUB.order,
        A: JUBJUB.a,
        D: JUBJUB.d,
    });
}

class BabyJub {
    constructor(F, params) {
        this.F = F;
        this.p = params.p;
        this.pm1d2 = Scalar.div(Scalar.sub(this.p, Scalar.e(1)),  Scalar.e(2));

        this.Generator = [F.e(params.Generator[0]), F.e(params.Generator[1])];
        this.Base8 = [F.e(params.Base8[0]), F.e(params.Base8[1])];
        this.order = params.order;
        this.subOrder = Scalar.shiftRight(this.order, 3);
        this.A = F.e(params.A);
        this.D = F.e(params.D);
    }


    addPoint(a,b) {
        const F = this.F;

        const res = [];

        /* does the equivalent of:
        res[0] = bigInt((a[0]*b[1] + b[0]*a[1]) *  bigInt(bigInt("1") + d*a[0]*b[0]*a[1]*b[1]).inverse(q)).affine(q);
        res[1] = bigInt((a[1]*b[1] - cta*a[0]*b[0]) * bigInt(bigInt("1") - d*a[0]*b[0]*a[1]*b[1]).inverse(q)).affine(q);
        */

        const beta = F.mul(a[0],b[1]);
        const gamma = F.mul(a[1],b[0]);
        const delta = F.mul(
            F.sub(a[1], F.mul(this.A, a[0])),
            F.add(b[0], b[1])
        );
        const tau = F.mul(beta, gamma);
        const dtau = F.mul(this.D, tau);

        res[0] = F.div(
            F.add(beta, gamma),
            F.add(F.one, dtau)
        );

        res[1] = F.div(
            F.add(delta, F.sub(F.mul(this.A,beta), gamma)),
            F.sub(F.one, dtau)
        );

        return res;
    }

    mulPointEscalar(base, e) {
        const F = this.F;
        let res = [F.e("0"),F.e("1")];
        let rem = e;
        let exp = base;

        while (! Scalar.isZero(rem)) {
            if (Scalar.isOdd(rem)) {
                res = this.addPoint(res, exp);
            }
            exp = this.addPoint(exp, exp);
            rem = Scalar.shiftRight(rem, 1);
        }

        return res;
    }

    inSubgroup(P) {
        const F = this.F;
        if (!this.inCurve(P)) return false;
        const res= this.mulPointEscalar(P, this.subOrder);
        return (F.isZero(res[0]) && F.eq(res[1], F.one));
    }

    inCurve(P) {
        const F = this.F;
        const x2 = F.square(P[0]);
        const y2 = F.square(P[1]);

        if (!F.eq(
            F.add(F.mul(this.A, x2), y2),
            F.add(F.one, F.mul(F.mul(x2, y2), this.D)))) return false;

        return true;
    }

    packPoint(P) {
        const F = this.F;
        const buff = new Uint8Array(32);
        F.toRprLE(buff, 0, P[1]);
        const n = F.toObject(P[0]);
        if (Scalar.gt(n, this.pm1d2)) {
            buff[31] = buff[31] | 0x80;
        }
        return buff;
    }

    unpackPoint(buff) {
        const F = this.F;
        let sign = false;
        const P = new Array(2);
        if (buff[31] & 0x80) {
            sign = true;
            buff[31] = buff[31] & 0x7F;
        }
        P[1] = F.fromRprLE(buff, 0);
        if (Scalar.gt(F.toObject(P[1]), this.p)) return null;

        const y2 = F.square(P[1]);

        const x2 = F.div(
            F.sub(F.one, y2),
            F.sub(this.A, F.mul(this.D, y2))
        );

        const x2h = F.exp(x2, F.half);
        if (! F.eq(F.one, x2h)) return null;

        let x = F.sqrt(x2);

        if (x == null) return null;

        if (sign) x = F.neg(x);

        P[0] = x;

        return P;
    }
}

module.exports = { buildTwistedEdwardsFor };
