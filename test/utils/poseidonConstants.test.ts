import { expect } from "chai";
import * as fs from "fs";
import path from "path";
import { generate } from "../../scripts/gen-poseidon-constants";

function flattenToBigInts(x: any): bigint[] {
  if (Array.isArray(x)) return x.flatMap(flattenToBigInts);
  return [BigInt(x)];
}

function expectNesting(j: any) {
  for (const k of ["C", "S", "M", "P"]) expect(j[k].length).to.equal(16);
  for (let t = 2; t <= 17; t++) {
    const i = t - 2;
    expect(j.C[i].every((v: any) => typeof v === "string")).to.equal(true);
    expect(j.S[i].every((v: any) => typeof v === "string")).to.equal(true);
    for (const k of ["M", "P"]) {
      expect(j[k][i].length).to.equal(t);
      for (const row of j[k][i]) {
        expect(row.length).to.equal(t);
        expect(row.every((v: any) => typeof v === "string")).to.equal(true);
      }
    }
  }
}

describe("Poseidon constants generator", () => {
  it("regenerated BN254 constants match circomlib exactly", () => {
    const got = generate(path.join(__dirname, "..", "..", "scripts", "vendor", "poseidon-constants", "bn254.go"));
    const want = JSON.parse(
      fs.readFileSync(
        path.join(
          path.dirname(require.resolve("circomlibjs")),
          "..",
          "src",
          "poseidon_constants_opt.json",
        ),
        "utf8",
      ),
    );
    expectNesting(got);
    for (const k of ["C", "S", "M", "P"]) {
      expect(got[k].length).to.equal(want[k].length);
      got[k].forEach((e: any, i: number) => {
        expect(e.length).to.equal(want[k][i].length);
        if (k === "M" || k === "P")
          e.forEach((r: any, x: number) =>
            expect(r.length).to.equal(want[k][i][x].length),
          );
      });
      const a = flattenToBigInts(want[k]);
      const b = flattenToBigInts(got[k]);
      expect(b.length).to.equal(a.length);
      expect(b).to.deep.equal(a);
    }
    // the four arrays together, as a single guard against silent truncation
    expect(
      ["C", "S", "M", "P"].reduce(
        (n, k) => n + flattenToBigInts(got[k]).length,
        0,
      ),
    ).to.equal(24060);
  });

  it("regenerating from the vendored BLS12-381 Go source reproduces the committed JSON", () => {
    const got = generate(
      path.join(__dirname, "..", "..", "scripts", "vendor", "poseidon-constants", "bls12_381.go"),
    );
    expect(got).to.deep.equal(require("../host/constants/poseidon_bls12381.json"));
  });

  it("BLS12-381 constants have the expected shape", () => {
    const j = require("../host/constants/poseidon_bls12381.json");
    expect(BigInt(j.F)).to.equal(
      52435875175126190479447740508185965837690552500527637822603658699938581184513n,
    );
    expectNesting(j);
    const N_ROUNDS_P = [
      56, 57, 56, 60, 60, 63, 64, 63, 60, 66, 60, 65, 70, 60, 64, 68,
    ];
    for (let t = 2; t <= 17; t++) {
      expect(j.C[t - 2].length).to.equal(t * 8 + N_ROUNDS_P[t - 2]);
      expect(j.S[t - 2].length).to.equal(N_ROUNDS_P[t - 2] * (t * 2 - 1));
    }
    // every value must be reduced
    for (const v of flattenToBigInts(j.C))
      expect(v < BigInt(j.F)).to.equal(true);
  });
});

// circomlib's poseidon_constants_bls12381.circom, parsed per function and per t.
// Function order differs from the JSON (circomlib C,M,P,S), so nothing here
// relies on position in the file.
function parseCircomConstants(file: string): Record<string, Record<number, bigint[]>> {
  const src = fs.readFileSync(file, "utf8");
  const out: Record<string, Record<number, bigint[]>> = {};
  for (const m of src.matchAll(/function POSEIDON_([CMPS])_BLS12381\(t\) \{([\s\S]*?)\n\}/g)) {
    const perT: Record<number, bigint[]> = {};
    for (const branch of m[2].matchAll(/t\s*==\s*(\d+)\)\s*\{([\s\S]*?)\n    \}/g)) {
      perT[Number(branch[1])] = [...branch[2].matchAll(/0x[0-9a-fA-F]+/g)].map((h) => BigInt(h[0]));
    }
    out[m[1]] = perT;
  }
  return out;
}

describe("circomlib BLS12-381 Poseidon constants", () => {
  const circomFile = path.join(
    __dirname, "..", "..", "node_modules", "circomlib", "circuits", "poseidon_constants_bls12381.circom",
  );
  const json = require("../host/constants/poseidon_bls12381.json");

  it("circomlib's circom constants agree with the host JSON for every function and t", () => {
    const parsed = parseCircomConstants(circomFile);
    for (const k of ["C", "S", "M", "P"]) {
      expect(Object.keys(parsed[k] ?? {}).length, `function ${k} parsed for 16 values of t`).to.equal(16);
      for (let t = 2; t <= 17; t++) {
        const want = flattenToBigInts(json[k][t - 2]);
        expect(want.length).to.be.greaterThan(0);
        expect(parsed[k][t], `${k}[t=${t}] equals the JSON`).to.deep.equal(want);
      }
    }
  });
});
