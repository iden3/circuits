// Prints the repo's host Poseidon digests (test/host/poseidon.js, which uses
// the extracted constants) for the same vectors as main.go, one decimal per line.
// Usage: node host-digests.js [bls12381|bn254]
const { buildPoseidonFor } = require("../../test/host/poseidon");
const { getCurve, terminateCurves } = require("../../test/host/curves");

const CURVES = { bls12381: "bls12381", bn254: "bn128" };

// Must stay identical to vectors() in main.go.
function vectors(p) {
    const out = [];
    for (let n = 1; n <= 16; n++) {
        out.push(Array.from({ length: n }, (_, i) => BigInt(i + 1)));
        out.push(Array(n).fill(0n));
        out.push(Array(n).fill(p - 1n));
    }
    return out;
}

(async () => {
    const name = CURVES[process.argv[2] || "bls12381"];
    if (!name) throw new Error("unknown curve " + process.argv[2]);
    const poseidon = await buildPoseidonFor(name);
    const curve = await getCurve(name);
    const p = BigInt(curve.Fr.p);
    for (const v of vectors(p)) {
        console.log(poseidon.F.toObject(poseidon(v)).toString());
    }
    await terminateCurves();
})().catch((e) => { console.error(e); process.exit(1); });
