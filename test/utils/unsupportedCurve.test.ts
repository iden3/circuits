const path = require("path");
const tester = require("circom_tester").wasm;

import { expect } from "chai";

export {};

// The dispatch sites select curve constants on maxbits(). Bit width does not
// identify a field (vesta and pallas are 255 bits, grumpkin 254), so the guard
// compares the prime itself. Every prime circom supports other than the two
// target curves must be rejected by our assert (T3001), not by anything else.
const dir = path.join(__dirname, "..", "circuits");
const circuits = [
    "poseidon_dispatch.circom",
    "eddsa_dispatch.circom",
    // cutState derives the genesis window from the field, so it must reject any
    // field whose width it was not designed for rather than cut a different window.
    "idUtils_cutState.circom",
];
const unsupported = ["vesta", "pallas", "grumpkin", "goldilocks", "secq256r1"];

async function compileError(circuit: string, prime: string): Promise<string | undefined> {
    try {
        await tester(path.join(dir, circuit), { prime });
    } catch (e: any) {
        return String(e && (e.message || e));
    }
    return undefined;
}

describe("Unsupported curve guard", function () {
    this.timeout(200000);

    for (const circuit of circuits) {
        for (const prime of unsupported) {
            it(`${circuit} rejects ${prime} via the assert`, async () => {
                const message = await compileError(circuit, prime);
                expect(message, "compilation must fail").to.not.equal(undefined);
                expect(message).to.match(/False assert reached|T3001/);
            });
        }
        for (const prime of ["bn128", "bls12381"]) {
            it(`${circuit} still compiles on ${prime}`, async () => {
                expect(await compileError(circuit, prime)).to.equal(undefined);
            });
        }
    }
});
