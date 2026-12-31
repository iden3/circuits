const path = require("path");
const tester = require("circom_tester").wasm;

export {};

const HIGH = (1n << 254n) + 7n; // legitimate bls12381 field element >= 2^254
const dir = path.join(__dirname, "..", "circuits", "utils");

function claimWith(idx: number, v: bigint): string[] {
    const c = ["0", "0", "0", "0", "0", "0", "0", "0"];
    c[idx] = v.toString();
    return c;
}

const accessors = [
    { name: "getClaimHeader", file: "claimUtils_getClaimHeader.circom", idx: 0 },
    { name: "getClaimRevNonce", file: "claimUtils_getClaimRevNonce.circom", idx: 4 },
    { name: "getClaimExpiration", file: "utils_getClaimExpiration.circom", idx: 4 },
];

describe("claim accessors across primes", function () {
    this.timeout(200000);

    for (const a of accessors) {
        describe(a.name, function () {
            let bn128: any;
            let bls: any;
            before(async () => {
                bn128 = await tester(path.join(dir, a.file), { prime: "bn128" });
                bls = await tester(path.join(dir, a.file), { prime: "bls12381" });
            });

            // Proves the fix: Num2Bits_strict hardcodes 254 bits and rejects these.
            it(`${a.name} accepts a bls12381 input >= 2^254`, async () => {
                const w = await bls.calculateWitness({ claim: claimWith(a.idx, HIGH) }, true);
                await bls.checkConstraints(w);
            });

            // Regression guard only: passes before and after the change.
            it(`${a.name} regression guard: same outputs on bn128 and bls12381 below 2^254`, async () => {
                const v = (7n << 130n) + (5n << 64n) + 3n;
                const inputs = { claim: claimWith(a.idx, v) };
                const M64 = (1n << 64n) - 1n;
                const exp: any =
                    a.name === "getClaimHeader" ? { schema: (v & ((1n << 128n) - 1n)).toString() }
                    : a.name === "getClaimRevNonce" ? { revNonce: (v & M64).toString() }
                    : { expiration: ((v >> 64n) & M64).toString() };
                for (const c of [bn128, bls]) {
                    const w = await c.calculateWitness(inputs, true);
                    await c.assertOut(w, exp);
                }
            });
        });
    }
});
