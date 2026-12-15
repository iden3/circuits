import { expect } from "chai";
import * as fs from "fs";
import path from "path";
import { generate } from "../../scripts/gen-poseidon-constants";

function flattenToBigInts(x: any): bigint[] {
  if (Array.isArray(x)) return x.flatMap(flattenToBigInts);
  return [BigInt(x)];
}

describe("Poseidon constants generator", () => {
  it("regenerated BN254 constants match circomlib exactly", () => {
    const got = generate("scripts/vendor/poseidon-constants/bn254.go");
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
    for (const k of ["C", "S", "M", "P"]) {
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

  it("BLS12-381 constants have the expected shape", () => {
    const j = require("../host/constants/poseidon_bls12381.json");
    expect(BigInt(j.F)).to.equal(
      52435875175126190479447740508185965837690552500527637822603658699938581184513n,
    );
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
