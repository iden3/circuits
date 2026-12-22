const path = require("path");
const tester = require("circom_tester").wasm;
const { newMemEmptyTrie } = require("circomlibjs");
import { expect } from "chai";

export {};

const harness = path.join(__dirname, "..", "circuits", "smtverifier_circomlib.circom");
const N_LEVELS = 10;

describe("SMTVerifier", function () {
    this.timeout(200000);

    it("verifies a circomlibjs inclusion proof at bn128 and rejects a wrong value", async () => {
        const tree = await newMemEmptyTrie();
        const F = tree.F;
        await tree.insert(8, 88);
        await tree.insert(9, 99);
        await tree.insert(17, 1717);
        const res = await tree.find(9);
        expect(res.found).to.equal(true);

        const siblings = res.siblings.map((s: any) => F.toObject(s).toString());
        while (siblings.length < N_LEVELS) siblings.push("0");
        expect(res.siblings.length).to.be.lessThan(N_LEVELS + 1);

        const input = {
            enabled: "1",
            fnc: "0",
            root: F.toObject(tree.root).toString(),
            siblings,
            oldKey: "0",
            oldValue: "0",
            isOld0: "0",
            key: "9",
            value: "99",
        };

        const circuit = await tester(harness, { prime: "bn128" });
        const w = await circuit.calculateWitness(input);
        await circuit.checkConstraints(w);

        let failed = false;
        try {
            await circuit.calculateWitness({ ...input, value: "100" });
        } catch (e) {
            failed = true;
        }
        expect(failed, "wrong value must not satisfy the inclusion proof").to.equal(true);
    });
});
