const path = require("path");
const fs = require("fs");
const os = require("os");
const crypto = require("crypto");
const { execFileSync } = require("child_process");
const tester = require("circom_tester").wasm;
const { newMemEmptyTrie } = require("circomlibjs");
import { expect } from "chai";

export {};

const repoRoot = path.join(__dirname, "..", "..");
const circuitsDir = path.join(repoRoot, "circuits");
const vendoredHarness = path.join(__dirname, "..", "circuits", "smtverifier_vendored.circom");
const circomlibHarness = path.join(__dirname, "..", "circuits", "smtverifier_circomlib.circom");
const N_LEVELS = 10;

function listCircom(dir: string): string[] {
    const out: string[] = [];
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
        const p = path.join(dir, e.name);
        if (e.isDirectory()) out.push(...listCircom(p));
        else if (e.name.endsWith(".circom")) out.push(p);
    }
    return out;
}

function r1csSha(src: string, outDir: string): string {
    execFileSync("circom", [src, "--r1cs", "--prime", "bn128", "-o", outDir], { stdio: "pipe" });
    const f = fs.readdirSync(outDir).find((n: string) => n.endsWith(".r1cs"));
    return crypto.createHash("sha256").update(fs.readFileSync(path.join(outDir, f))).digest("hex");
}

describe("SMTVerifier", function () {
    this.timeout(200000);

    it("no repo circuit includes circomlib smt/smtverifier.circom directly", () => {
        const offenders = listCircom(circuitsDir).filter((f) =>
            /^\s*include\s+"[^"]*node_modules\/circomlib\/circuits\/smt\/smtverifier\.circom"/m.test(
                fs.readFileSync(f, "utf8")
            )
        );
        expect(offenders).to.deep.equal([]);
    });

    it("vendored SMTVerifier R1CS is byte-identical to circomlib's at bn128", () => {
        const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "smtv-"));
        try {
            const a = path.join(tmp, "a");
            const b = path.join(tmp, "b");
            fs.mkdirSync(a);
            fs.mkdirSync(b);
            const shaVendored = r1csSha(vendoredHarness, a);
            const shaCircomlib = r1csSha(circomlibHarness, b);
            expect(shaVendored).to.equal(shaCircomlib);
        } finally {
            fs.rmSync(tmp, { recursive: true, force: true });
        }
    });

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

        const circuit = await tester(vendoredHarness, { prime: "bn128" });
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
