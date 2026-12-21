const path = require("path");
const tester = require("circom_tester").wasm;
import { expect } from "chai";
import { buildSMTFor } from "../host/smt";
import { terminateCurves } from "../host/curves";

export {};

const circuitPath = path.join(__dirname, "..", "circuits", "smtverifier_circomlib.circom");
const N_LEVELS = 10;

function inclusionInput(smt: any, res: any, key: bigint, value: bigint) {
    const F = smt.F;
    const siblings = res.siblings.map((s: any) => F.toObject(s).toString());
    while (siblings.length < N_LEVELS) siblings.push("0");
    return {
        enabled: "1",
        fnc: "0",
        root: F.toObject(smt.root).toString(),
        siblings,
        oldKey: "0",
        oldValue: "0",
        isOld0: "0",
        key: key.toString(),
        value: value.toString(),
    };
}

async function buildProof(curve: string) {
    const smt = await buildSMTFor(curve);
    for (const k of [1n, 2n, 7n]) await smt.insert(k, k * 10n);
    const res = await smt.find(7n);
    expect(res.found).to.equal(true);
    return { smt, input: inclusionInput(smt, res, 7n, 70n) };
}

describe("SMTVerifier host/circuit consistency", function () {
    this.timeout(200000);

    after(async () => {
        await terminateCurves();
    });

    for (const curve of ["bls12381", "bn128"]) {
        it(`accepts a host-built inclusion proof on ${curve}`, async () => {
            const { input } = await buildProof(curve);
            const c = await tester(circuitPath, { prime: curve });
            const w = await c.calculateWitness(input);
            await c.checkConstraints(w);
        });

        it(`rejects a tampered root on ${curve}`, async () => {
            const { input } = await buildProof(curve);
            const c = await tester(circuitPath, { prime: curve });
            const tampered = { ...input, root: (BigInt(input.root) + 1n).toString() };
            let failed = false;
            try {
                await c.calculateWitness(tampered);
            } catch (e) {
                failed = true;
            }
            expect(failed, "tampered root must fail witness calculation").to.equal(true);
            // the untampered proof from the same tree still verifies
            const w = await c.calculateWitness(input);
            await c.checkConstraints(w);
        });
    }
});
