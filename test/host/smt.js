/*
    Vendored from node_modules/circomlibjs/src/smt.js (buildSMT / newMemEmptyTrie)
    and src/smt_hashes_poseidon.js (circomlibjs 0.1.7). Only the builders are
    vendored; the SMT and SMTMemDB classes are used from circomlibjs unchanged,
    since SMT's constructor already takes (db, root, hash0, hash1, F).
    Changes:
      - ESM converted to CommonJS.
      - getHashes() / newMemEmptyTrie() hardcoded BN254 (getCurveFromName("bn128")
        and circomlibjs's poseidon); buildSMTFor(curveName) injects the Poseidon
        and field of the requested curve from ./poseidon.
    Upstream (circomlibjs) is licensed GPL-3.0; this derived file keeps that license.

    Drift detector: test/utils/smtBls.test.ts checks host-built roots against the
    circuit on both bls12381 and bn128.
*/
const { SMT, SMTMemDb } = require("circomlibjs");
const { buildPoseidonFor } = require("./poseidon");

async function getHashesFor(curveName) {
    const poseidon = await buildPoseidonFor(curveName);
    const F = poseidon.F;
    return {
        hash0: (left, right) => poseidon([left, right]),
        hash1: (key, value) => poseidon([key, value, F.one]),
        F,
    };
}

async function buildSMTFor(curveName) {
    const { hash0, hash1, F } = await getHashesFor(curveName);
    const db = new SMTMemDb(F);
    const root = await db.getRoot();
    return new SMT(db, root, hash0, hash1, F);
}

module.exports = { buildSMTFor };
