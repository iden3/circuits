const path = require("path");
const tester = require("circom_tester").wasm;
const F1Field = require("ffjavascript").F1Field;
const Scalar = require("ffjavascript").Scalar;
exports.p = Scalar.fromString("21888242871839275222246405745257275088548364400416034343698204186575808495617");
const Fr = new F1Field(exports.p);

const wasm_tester = require("circom_tester").wasm;
const c_tester = require("circom_tester").c;

export {};

describe("comparator test", function () {
    this.timeout(200000);

    it("LessThan254", async () => {
        const circuit = await tester(
                    path.join(__dirname, "circuits", "comparators.circom")
        );

        var witness = await circuit.calculateWitness({
            in: ["21888242871839275222246405745257275088548364400416034343698204186575808495616", "2"]
        });
        await circuit.checkConstraints(witness);
        await circuit.assertOut(witness, {out: "0"});

        witness = await circuit.calculateWitness({
            in: ["2", "21888242871839275222246405745257275088548364400416034343698204186575808495616"]
        });
        await circuit.checkConstraints(witness);
        await circuit.assertOut(witness, {out: "1"});

        witness = await circuit.calculateWitness({
            in: ["21888242871839275222246405745257275088548364400416034343698204186575808495616", "21888242871839275222246405745257275088548364400416034343698204186575808495616"]
        });
        await circuit.checkConstraints(witness);
        await circuit.assertOut(witness, {out: "0"});

        witness = await circuit.calculateWitness({
            in: ["21888242871839275222246405745257275088548364400416034343698204186575808495615", "21888242871839275222246405745257275088548364400416034343698204186575808495616"]
        });
        await circuit.checkConstraints(witness);
        await circuit.assertOut(witness, {out: "1"});

        witness = await circuit.calculateWitness({
            in: ["14700167578956157622133035206181082051684666022005149731571763594754596536320", "14813245791101974219226366246228628836697624991405189344891546391637324201984"]
        });
        await circuit.checkConstraints(witness);
        await circuit.assertOut(witness, {out: "1"});

        witness = await circuit.calculateWitness({
            in: ["21711016745476759975494879586462490265997937461626177968668583242035516932096", "14474011174884484428309352972086249796923471088432928821837627361816848891904"]
        });
        await circuit.checkConstraints(witness);
        await circuit.assertOut(witness, {out: "0"});

        // high part greater, low part equal
        witness = await circuit.calculateWitness({
            in: ["14474011174884484428309352972086249796923471088432928821837627361816848891904", "7237005597552222214336166409043255556094097046830393569371528361322278289408"]
        });
        await circuit.checkConstraints(witness);
        await circuit.assertOut(witness, {out: "0"});

        // high part less, low part less
        witness = await circuit.calculateWitness({
            in: ["7237005584072248880760846511709748012584281710011821358101242120770473164800", "14474011168144497761521693023419496025168563420023642716202484241540946329600"]
        });
        await circuit.checkConstraints(witness);
        await circuit.assertOut(witness, {out: "1"});
        // high part less, low part equal
        witness = await circuit.calculateWitness({
            in: ["7237005584072248880760846511709748012584281710011821358101242120770473164800", "14474011161404511094734033074752742253413655751614356610567341121265043767296"]
        });
        await circuit.checkConstraints(witness);
        await circuit.assertOut(witness, {out: "1"});
        // high part less, low part greater
        witness = await circuit.calculateWitness({
            in: ["7237005590812235547548506460376501784339189378421107463736385241046375727104", "14474011161404511094734033074752742253413655751614356610567341121265043767296"]
        });
        await circuit.checkConstraints(witness);
        await circuit.assertOut(witness, {out: "1"});

        // high part equal, low part less
        witness = await circuit.calculateWitness({
            in: ["14474011161404511094734033074752742253413655751614356610567341121265043767296", "14474011168144497761521693023419496025168563420023642716202484241540946329600"]
        });
        await circuit.checkConstraints(witness);
        await circuit.assertOut(witness, {out: "1"});
        // high part equal, low part equal
        witness = await circuit.calculateWitness({
            in: ["14474011161404511094734033074752742253413655751614356610567341121265043767296", "14474011161404511094734033074752742253413655751614356610567341121265043767296"]
        });
        await circuit.checkConstraints(witness);
        await circuit.assertOut(witness, {out: "0"});
        // high part equal, low part greater
        witness = await circuit.calculateWitness({
            in: ["14474011168144497761521693023419496025168563420023642716202484241540946329600", "14474011161404511094734033074752742253413655751614356610567341121265043767296"]
        });
        await circuit.checkConstraints(witness);
        await circuit.assertOut(witness, {out: "0"});

        // high part greater, low part less
        witness = await circuit.calculateWitness({
            in: ["14474011161404511094734033074752742253413655751614356610567341121265043767296", "7237005590812235547548506460376501784339189378421107463736385241046375727104"]
        });
        await circuit.checkConstraints(witness);
        await circuit.assertOut(witness, {out: "0"});
        // high part greater, low part equal
        witness = await circuit.calculateWitness({
            in: ["14474011161404511094734033074752742253413655751614356610567341121265043767296", "7237005584072248880760846511709748012584281710011821358101242120770473164800"]
        });
        await circuit.checkConstraints(witness);
        await circuit.assertOut(witness, {out: "0"});
        // high part greater, low part greater
        witness = await circuit.calculateWitness({
            in: ["14474011168144497761521693023419496025168563420023642716202484241540946329600", "7237005584072248880760846511709748012584281710011821358101242120770473164800"]
        });
        await circuit.checkConstraints(witness);
        await circuit.assertOut(witness, {out: "0"});
    });

    it("GreaterThan254", async () => {
        const circuit = await tester(
                    path.join(__dirname, "circuits", "comparators_greater_than.circom")
        );

        var witness = await circuit.calculateWitness({
            in: ["21888242871839275222246405745257275088548364400416034343698204186575808495616", "2"]
        });
        await circuit.checkConstraints(witness);
        await circuit.assertOut(witness, {out: "1"});

        witness = await circuit.calculateWitness({
            in: ["2", "21888242871839275222246405745257275088548364400416034343698204186575808495616"]
        });
        await circuit.checkConstraints(witness);
        await circuit.assertOut(witness, {out: "0"});

        witness = await circuit.calculateWitness({
            in: ["21888242871839275222246405745257275088548364400416034343698204186575808495616", "21888242871839275222246405745257275088548364400416034343698204186575808495616"]
        });
        await circuit.checkConstraints(witness);
        await circuit.assertOut(witness, {out: "0"});

        witness = await circuit.calculateWitness({
            in: ["21888242871839275222246405745257275088548364400416034343698204186575808495615", "21888242871839275222246405745257275088548364400416034343698204186575808495616"]
        });
        await circuit.checkConstraints(witness);
        await circuit.assertOut(witness, {out: "0"});

        witness = await circuit.calculateWitness({
            in: ["14700167578956157622133035206181082051684666022005149731571763594754596536320", "14813245791101974219226366246228628836697624991405189344891546391637324201984"]
        });
        await circuit.checkConstraints(witness);
        await circuit.assertOut(witness, {out: "0"});

        witness = await circuit.calculateWitness({
            in: ["21711016745476759975494879586462490265997937461626177968668583242035516932096", "14474011174884484428309352972086249796923471088432928821837627361816848891904"]
        });
        await circuit.checkConstraints(witness);
        await circuit.assertOut(witness, {out: "1"});

        // high part greater, low part equal
        witness = await circuit.calculateWitness({
            in: ["14474011174884484428309352972086249796923471088432928821837627361816848891904", "7237005597552222214336166409043255556094097046830393569371528361322278289408"]
        });
        await circuit.checkConstraints(witness);
        await circuit.assertOut(witness, {out: "1"});

        // high part less, low part less
        witness = await circuit.calculateWitness({
            in: ["7237005584072248880760846511709748012584281710011821358101242120770473164800", "14474011168144497761521693023419496025168563420023642716202484241540946329600"]
        });
        await circuit.checkConstraints(witness);
        await circuit.assertOut(witness, {out: "0"});
        // high part less, low part equal
        witness = await circuit.calculateWitness({
            in: ["7237005584072248880760846511709748012584281710011821358101242120770473164800", "14474011161404511094734033074752742253413655751614356610567341121265043767296"]
        });
        await circuit.checkConstraints(witness);
        await circuit.assertOut(witness, {out: "0"});
        // high part less, low part greater
        witness = await circuit.calculateWitness({
            in: ["7237005590812235547548506460376501784339189378421107463736385241046375727104", "14474011161404511094734033074752742253413655751614356610567341121265043767296"]
        });
        await circuit.checkConstraints(witness);
        await circuit.assertOut(witness, {out: "0"});

        // high part equal, low part less
        witness = await circuit.calculateWitness({
            in: ["14474011161404511094734033074752742253413655751614356610567341121265043767296", "14474011168144497761521693023419496025168563420023642716202484241540946329600"]
        });
        await circuit.checkConstraints(witness);
        await circuit.assertOut(witness, {out: "0"});
        // high part equal, low part equal
        witness = await circuit.calculateWitness({
            in: ["14474011161404511094734033074752742253413655751614356610567341121265043767296", "14474011161404511094734033074752742253413655751614356610567341121265043767296"]
        });
        await circuit.checkConstraints(witness);
        await circuit.assertOut(witness, {out: "0"});
        // high part equal, low part greater
        witness = await circuit.calculateWitness({
            in: ["14474011168144497761521693023419496025168563420023642716202484241540946329600", "14474011161404511094734033074752742253413655751614356610567341121265043767296"]
        });
        await circuit.checkConstraints(witness);
        await circuit.assertOut(witness, {out: "1"});

        // high part greater, low part less
        witness = await circuit.calculateWitness({
            in: ["14474011161404511094734033074752742253413655751614356610567341121265043767296", "7237005590812235547548506460376501784339189378421107463736385241046375727104"]
        });
        await circuit.checkConstraints(witness);
        await circuit.assertOut(witness, {out: "1"});
        // high part greater, low part equal
        witness = await circuit.calculateWitness({
            in: ["14474011161404511094734033074752742253413655751614356610567341121265043767296", "7237005584072248880760846511709748012584281710011821358101242120770473164800"]
        });
        await circuit.checkConstraints(witness);
        await circuit.assertOut(witness, {out: "1"});
        // high part greater, low part greater
        witness = await circuit.calculateWitness({
            in: ["14474011168144497761521693023419496025168563420023642716202484241540946329600", "7237005584072248880760846511709748012584281710011821358101242120770473164800"]
        });
        await circuit.checkConstraints(witness);
        await circuit.assertOut(witness, {out: "1"});
    });

});

const test_vectors = {
    "10 < 0": {
        "in": ["10", "0"],
        "expected": 0
    },
    "10 < 10": {
        "in": ["10", "10"],
        "expected": 0
    },
    "10 < 11": {
        "in": ["10", "11"],
        "expected": 1
    },
    "10 < -1": {
        "in": ["10", "-1"],
        "expected": 1
    },
    "10 < -max(uint32)": {
        "in": ["10", "-4294967295"],
        "expected": 1
    },
    "10 < -(max(uint32)-10)": {
        "in": ["10", "-4294967285"],
        "expected": 1
    },
    "10 < -(max(uint32)-20)": {
        "in": ["10", "-4294967275"],
        "expected": 1
    },
    "10 < -(max(uint32)+1)": {
        "in": ["10", "-4294967296"],
        "expected": 1
    },
    "10 < p/2": {
        "in": ["10", "10944121435919637611123202872628637544274182200208017171849102093287904247808"],
        "expected": 1
    },
    "10 < p/2+1": {
        "in": ["10", "10944121435919637611123202872628637544274182200208017171849102093287904247809"],
        "expected": 1
    },
    "10 < p-1 (eq to -1)": {
        "in": ["10", "21888242871839275222246405745257275088548364400416034343698204186575808495616"],
        "expected": 1
    },
    "10 < x, x > (p-1)/2, x < p-1": {
        "in": ["10", "14651237294507013008273219182214280847718990358813499091232105186081237893131"],
        "expected": 1
    },

};


describe("WASM: Less than", function ()  {
    let circuit;
    this.timeout(100000);

    before(async function() {
        circuit = await wasm_tester(path.join(__dirname, "./circuits/", "lessthan.circom"));
    });

    for (const test_name in test_vectors) {
        it(test_name, async() => {
            let w = await circuit.calculateWitness({ "in": test_vectors[test_name].in }, true);
            const expOut = {out: test_vectors[test_name].expected}

            await circuit.assertOut(w, expOut);
            await circuit.checkConstraints(w);
        });
    }
});

describe.skip("C: Less than", function ()  {
    let circuit;
    this.timeout(100000);

    before(async function() {
        circuit = await c_tester(path.join(__dirname, "./circuits/", "lessthan.circom"))
    });

    for (const test_name in test_vectors) {
        it(test_name, async() => {
            let w = await circuit.calculateWitness({ "in": test_vectors[test_name].in }, true);
            const expOut = {out: test_vectors[test_name].expected}

            await circuit.assertOut(w, expOut);
            await circuit.checkConstraints(w);
        });
    }
});

// Input pairs of the existing LessThan254 test, kept verbatim so the bn128
// equivalence check covers exactly today's vectors.
const existingPairs: [string, string][] = [
    ["21888242871839275222246405745257275088548364400416034343698204186575808495616", "2"],
    ["2", "21888242871839275222246405745257275088548364400416034343698204186575808495616"],
    ["21888242871839275222246405745257275088548364400416034343698204186575808495616", "21888242871839275222246405745257275088548364400416034343698204186575808495616"],
    ["21888242871839275222246405745257275088548364400416034343698204186575808495615", "21888242871839275222246405745257275088548364400416034343698204186575808495616"],
    ["14700167578956157622133035206181082051684666022005149731571763594754596536320", "14813245791101974219226366246228628836697624991405189344891546391637324201984"],
    ["21711016745476759975494879586462490265997937461626177968668583242035516932096", "14474011174884484428309352972086249796923471088432928821837627361816848891904"],
    ["14474011174884484428309352972086249796923471088432928821837627361816848891904", "7237005597552222214336166409043255556094097046830393569371528361322278289408"],
    ["7237005584072248880760846511709748012584281710011821358101242120770473164800", "14474011168144497761521693023419496025168563420023642716202484241540946329600"],
    ["7237005584072248880760846511709748012584281710011821358101242120770473164800", "14474011161404511094734033074752742253413655751614356610567341121265043767296"],
    ["7237005590812235547548506460376501784339189378421107463736385241046375727104", "14474011161404511094734033074752742253413655751614356610567341121265043767296"],
    ["14474011161404511094734033074752742253413655751614356610567341121265043767296", "14474011168144497761521693023419496025168563420023642716202484241540946329600"],
    ["14474011161404511094734033074752742253413655751614356610567341121265043767296", "14474011161404511094734033074752742253413655751614356610567341121265043767296"],
    ["14474011168144497761521693023419496025168563420023642716202484241540946329600", "14474011161404511094734033074752742253413655751614356610567341121265043767296"],
    ["14474011161404511094734033074752742253413655751614356610567341121265043767296", "7237005590812235547548506460376501784339189378421107463736385241046375727104"],
    ["14474011161404511094734033074752742253413655751614356610567341121265043767296", "7237005584072248880760846511709748012584281710011821358101242120770473164800"],
    ["14474011168144497761521693023419496025168563420023642716202484241540946329600", "7237005584072248880760846511709748012584281710011821358101242120770473164800"],
];

const P_BLS = 52435875175126190479447740508185965837690552500527637822603658699938581184513n;

describe("LessThanField / GreaterThanField", function () {
    this.timeout(200000);

    let ltBn: any, gtBn: any, ltBls: any, gtBls: any, legacyLt: any, legacyGt: any;

    before(async () => {
        const dir = path.join(__dirname, "circuits");
        ltBn = await tester(path.join(dir, "comparators_field.circom"), { prime: "bn128" });
        gtBn = await tester(path.join(dir, "comparators_greater_field.circom"), { prime: "bn128" });
        ltBls = await tester(path.join(dir, "comparators_field.circom"), { prime: "bls12381" });
        gtBls = await tester(path.join(dir, "comparators_greater_field.circom"), { prime: "bls12381" });
        legacyLt = await tester(path.join(dir, "comparators.circom"), { prime: "bn128" });
        legacyGt = await tester(path.join(dir, "comparators_greater_than.circom"), { prime: "bn128" });
    });

    async function run(c: any, a: bigint | string, b: bigint | string, expected: number) {
        const w = await c.calculateWitness({ in: [a.toString(), b.toString()] });
        await c.checkConstraints(w);
        await c.assertOut(w, { out: expected.toString() });
    }

    it("LessThanField matches LessThan254 across the existing vectors on bn128", async () => {
        for (const [a, b] of existingPairs) {
            const wl = await legacyLt.calculateWitness({ in: [a, b] });
            const wf = await ltBn.calculateWitness({ in: [a, b] });
            const expected = BigInt(a) < BigInt(b) ? 1 : 0;
            await legacyLt.assertOut(wl, { out: expected.toString() });
            await ltBn.checkConstraints(wf);
            await ltBn.assertOut(wf, { out: expected.toString() });
        }
    });

    it("GreaterThanField matches the expected > across the existing vectors on bn128", async () => {
        for (const [a, b] of existingPairs) {
            const w = await gtBn.calculateWitness({ in: [a, b] });
            await gtBn.checkConstraints(w);
            await gtBn.assertOut(w, { out: (BigInt(a) > BigInt(b) ? 1 : 0).toString() });
        }
    });

    it("GreaterThanField is strict: equal inputs give 0 on bn128", async () => {
        await run(gtBn, 5n, 5n, 0);
        await run(gtBn, 21888242871839275222246405745257275088548364400416034343698204186575808495616n, 21888242871839275222246405745257275088548364400416034343698204186575808495616n, 0);
    });

    it("GreaterThanField is strict: (5, 5) and (p-1, p-1) give 0 on bls12381", async () => {
        await run(gtBls, 5n, 5n, 0);
        await run(gtBls, P_BLS - 1n, P_BLS - 1n, 0);
        await run(gtBls, 1n << 254n, 1n << 254n, 0);
    });

    it("GreaterThan254 alias still matches on bn128 (existing vectors)", async () => {
        for (const [a, b] of existingPairs) {
            const w = await legacyGt.calculateWitness({ in: [a, b] });
            await legacyGt.assertOut(w, { out: (BigInt(a) > BigInt(b) ? 1 : 0).toString() });
        }
    });

    it("LessThanField(2^254 - 1, 2^254) is 1 on bls12381", async () => {
        await run(ltBls, (1n << 254n) - 1n, 1n << 254n, 1);
    });

    it("LessThanField(2^254, 2^254 - 1) is 0 on bls12381", async () => {
        await run(ltBls, 1n << 254n, (1n << 254n) - 1n, 0);
    });

    it("LessThanField(p-1, 0) is 0 on bls12381", async () => {
        await run(ltBls, P_BLS - 1n, 0n, 0);
    });

    it("LessThanField(0, p-1) is 1 on bls12381", async () => {
        await run(ltBls, 0n, P_BLS - 1n, 1);
    });

    it("LessThanField(p-2, p-1) is 1 and (p-1, p-1) is 0 on bls12381", async () => {
        await run(ltBls, P_BLS - 2n, P_BLS - 1n, 1);
        await run(ltBls, P_BLS - 1n, P_BLS - 1n, 0);
    });

    it("LessThanField handles bit-254-only differences on bls12381", async () => {
        // equal low 252 bits and equal bit 253, differ only in bit 254
        await run(ltBls, 5n, (1n << 254n) + 5n, 1);
        await run(ltBls, (1n << 254n) + 5n, 5n, 0);
        await run(ltBls, (1n << 254n) + 5n, (1n << 254n) + 5n, 0);
    });

    it("GreaterThanField(2^254, 2^253) is 1 on bls12381", async () => {
        await run(gtBls, 1n << 254n, 1n << 253n, 1);
    });

    it("GreaterThanField(p-1, 2^254) is 1 and (2^254, p-1) is 0 on bls12381", async () => {
        await run(gtBls, P_BLS - 1n, 1n << 254n, 1);
        await run(gtBls, 1n << 254n, P_BLS - 1n, 0);
    });
});
