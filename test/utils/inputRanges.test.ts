import {describe} from "mocha";
import {expect} from "chai";

const path = require("path");
const wasm_tester = require("circom_tester").wasm;

const primes: { [name: string]: bigint } = {
    bn128: 21888242871839275222246405745257275088548364400416034343698204186575808495617n,
    bls12381: 52435875175126190479447740508185965837690552500527637822603658699938581184513n,
};

const zeros = (n: number) => new Array(n).fill("0");

// Every case uses inputs which are valid apart from the value under test. The *NoAux
// cases switch the surrounding check off, so only the range of the flag matters.
Object.entries(primes).forEach(([prime, p]) => {
    const cases = [
        {
            name: "checkClaimNotRevoked noAux",
            circuit: "utils/utils_checkClaimNotRevoked.circom",
            input: (v: string) => ({
                enabled: "0", claim: zeros(8), claimNonRevMTP: zeros(8), treeRoot: "0",
                noAux: v, auxHi: "0", auxHv: "0",
            }),
            valid: ["0", "1"],
            invalid: ["2", (p - 1n).toString()],
        },
        {
            name: "checkAuthV4 gistMtpNoAux",
            circuit: "utils/utils_checkAuthV4.circom",
            input: (v: string) => ({enabled: "0", gistMtpNoAux: v}),
            valid: ["0", "1"],
            invalid: ["2", (p - 1n).toString()],
        },
        {
            name: "ProcessQueryWithModifiers claimPathMtpNoAux",
            circuit: "query/processQueryTest.circom",
            input: (v: string) => ({
                enabled: "0", claimPathMtp: zeros(8), claimPathMtpNoAux: v,
                claimPathMtpAuxHi: "0", claimPathMtpAuxHv: "0", claimPathKey: "0",
                claimPathValue: "0", slotIndex: "0", operator: "0", value: zeros(4),
                valueArraySize: "0", issuerClaim: zeros(8), merklized: "0", merklizedRoot: "0",
            }),
            valid: ["0", "1"],
            invalid: ["2", (p - 1n).toString()],
        },
        {
            name: "ArraySizeValidator valueArraySize",
            circuit: "utils/utils_arraySizeValidatorTest.circom",
            input: (v: string) => ({valueArraySize: v, operator: "4"}),
            valid: ["0", "1", "64", "65", "255"],
            invalid: ["256", (p - 1n).toString()],
        },
        {
            name: "InWithDynamicArraySize valueArraySize",
            circuit: "query/inWithDynamicArraySizeTest.circom",
            input: (v: string) => ({in: "1", value: ["1", "2", "3", "4"], valueArraySize: v}),
            valid: ["0", "1", "4", "511"],
            invalid: ["512", (p - 1n).toString()],
        },
    ];

    describe(`Input ranges (${prime}):`, function () {
        this.timeout(300000);

        cases.forEach(({name, circuit: file, input, valid, invalid}) => {
            describe(name, () => {
                let circuit;

                before(async () => {
                    circuit = await wasm_tester(path.join(__dirname, "../circuits", file), {prime});
                });

                valid.forEach((v) => it(`accepts ${v}`, async () => {
                    const w = await circuit.calculateWitness(input(v), true);
                    await circuit.checkConstraints(w);
                }));

                invalid.forEach((v) => it(`rejects ${v === (p - 1n).toString() ? "p - 1" : v}`, async () => {
                    let error;
                    try {
                        await circuit.calculateWitness(input(v), true);
                    } catch (e) {
                        error = e;
                    }
                    expect(error, "witness should not exist").to.be.an("error");
                    expect(error.message).to.contain("Assert Failed");
                }));
            });
        });
    });
});
