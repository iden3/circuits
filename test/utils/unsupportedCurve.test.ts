const path = require("path");
const tester = require("circom_tester").wasm;

import { expect } from "chai";

export {};

// Goldilocks is a prime circom accepts whose field is 64 bits wide. The dispatch
// sites select curve constants on fieldBits(), so a field that is neither 254 nor
// 255 bits must stop compilation instead of silently falling into the BN254 arm.
// Note: the guard is by bit width only, so other 255-bit primes (pallas, vesta)
// are NOT rejected and select the BLS12-381 arm; that is a known limitation.
const dir = path.join(__dirname, "..", "circuits");

describe("Unsupported curve guard", function () {
    this.timeout(200000);

    for (const name of ["poseidon_dispatch.circom", "eddsa_dispatch.circom"]) {
        it(`${name} fails on an unsupported prime (goldilocks), via the assert`, async () => {
            let message: string | undefined;
            try {
                await tester(path.join(dir, name), { prime: "goldilocks" });
            } catch (e: any) {
                message = String(e && (e.message || e));
            }
            expect(message, "compilation must fail").to.not.equal(undefined);
            // Fail for our assert, not for an unknown prime name or a missing file.
            expect(message).to.match(/assert/i);
            expect(message).to.not.match(/invalid value|unknown prime|No such file/i);
        });
    }
});
