import { expect } from "chai";
import * as jubjubHost from "../host/jubjub";

type Point = [bigint, bigint];
// The host module is plain JS; give its bigint values their real types.
const JUBJUB = (jubjubHost as any).JUBJUB as {
    a: bigint; d: bigint; Base8: Point; Generator: Point; order: bigint; subOrder: bigint;
};

const q = 52435875175126190479447740508185965837690552500527637822603658699938581184513n;

const mod = (a: bigint): bigint => ((a % q) + q) % q;

function inv(a: bigint): bigint {
    let result = 1n;
    let base = mod(a);
    let e = q - 2n;
    while (e > 0n) {
        if (e & 1n) result = (result * base) % q;
        base = (base * base) % q;
        e >>= 1n;
    }
    return result;
}

// Twisted-Edwards addition for a*x^2 + y^2 = 1 + d*x^2*y^2 (complete for a=-1 and non-square d)
function addPoint([x1, y1]: Point, [x2, y2]: Point): Point {
    const t = mod(JUBJUB.d * x1 * x2 % q * y1 % q * y2);
    return [
        mod((x1 * y2 + y1 * x2) * inv(1n + t)),
        mod((y1 * y2 - JUBJUB.a * x1 * x2) * inv(1n - t)),
    ];
}

function mul(p: Point, k: bigint): Point {
    let r: Point = [0n, 1n];
    while (k > 0n) {
        if (k & 1n) r = addPoint(r, p);
        p = addPoint(p, p);
        k >>= 1n;
    }
    return r;
}

const isIdentity = ([x, y]: Point): boolean => x === 0n && y === 1n;

describe("Jubjub parameters", () => {
    it("derived d matches the specified -10240/10241", () => {
        expect(JUBJUB.d).to.equal(19257038036680949359750312669786877991949435402254120286184196891950884077233n);
        expect((10241n * JUBJUB.d + 10240n) % q).to.equal(0n);   // the defining relation
    });

    it("a is -1 and the cofactor is 8", () => {
        expect(JUBJUB.a).to.equal(q - 1n);
        expect(JUBJUB.order / JUBJUB.subOrder).to.equal(8n);
        expect(JUBJUB.order % JUBJUB.subOrder).to.equal(0n);
    });

    it("Base8 is on the curve", () => {
        const [x, y] = JUBJUB.Base8;
        const lhs = (JUBJUB.a * x % q * x + y * y) % q;
        const rhs = (1n + JUBJUB.d * x % q * x % q * y % q * y) % q;
        expect(lhs).to.equal(rhs);
    });

    it("Base8 has exactly order subOrder", () => {
        expect(isIdentity(mul(JUBJUB.Base8, JUBJUB.subOrder))).to.equal(true);
        expect(isIdentity(JUBJUB.Base8)).to.equal(false);
        // not in a smaller subgroup: subOrder is prime, so a single check suffices
    });

    it("subOrder is 252 bits and 8*subOrder <= q", () => {
        expect(JUBJUB.subOrder.toString(2).length).to.equal(252);
        expect(8n * JUBJUB.subOrder <= q).to.equal(true);
    });

    it("Generator is on the curve and Base8 = 8 * Generator", () => {
        const [x, y] = JUBJUB.Generator;
        expect(mod(JUBJUB.a * x * x + y * y)).to.equal(mod(1n + JUBJUB.d * x * x % q * y * y));
        expect(isIdentity(mul(JUBJUB.Generator, JUBJUB.subOrder))).to.equal(false);
        expect(mul(JUBJUB.Generator, 8n)).to.deep.equal(JUBJUB.Base8);
    });

    it("arkworks' independent subgroup generator lies in the same subgroup", () => {
        const ark: Point = [
            8076246640662884909881801758704306714034609987455869804520522091855516602923n,
            13262374693698910701929044844600465831413122818447359594527400194675274060458n,
        ];
        expect(isIdentity(ark)).to.equal(false);
        expect(isIdentity(mul(ark, JUBJUB.subOrder))).to.equal(true);
    });
});
