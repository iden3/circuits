/*
    Host-side input.json generator for the authV3 circuit, on bn128 and bls12381.

        node test/host/genAuthV3Input.js <bn128|bls12381> <outPath>

    Why it exists: it is the independent second implementation. testvectorgen
    (Go) now emits BLS12-381 vectors too, so the two are cross-checked against
    each other field for field. This file is the transcription of
    testvectorgen/auth/authV3_test.go `generateAuthTestData` (genesis case) on
    top of the identity primitives in ./identity.js, which also explains the two
    BN254-bound bypasses. On bn128 its output must be identical to .inputs of
    testvectorgen/auth/testdata/userID_genesis.json; that file is the oracle.
*/
const fs = require("fs");
const {
    IDENTITY_TREE_LEVELS,
    GIST_LEVELS,
    buildHost,
    newIdentity,
    hiHv,
    rootOf,
    identityState,
    identityGenesisId,
    prove,
} = require("./identity");
const { buildSMTFor } = require("./smt");
const { terminateCurves } = require("./curves");

const USER_PK = "28156abe7fe2fd433dc9df969286b96666489bac508612d0e16593e944c4f69e";
const CHALLENGE = 12345n;
const PROFILE_NONCE = 0n;

// Pure function of the identity: the 21 authV3 input signals.
async function authV3Input(h, id) {
    const { F, poseidon, eddsa, curve } = h;
    const claimsRoot = rootOf(id.clt);
    const revRoot = rootOf(id.ret);
    const rootsRoot = rootOf(id.rot);
    const state = identityState(h, id);
    const genesisID = identityGenesisId(h, id);

    const [authHi] = hiHv(h, id.authClaim);
    const authInc = await prove(id.clt, authHi, IDENTITY_TREE_LEVELS);
    if (!authInc.found) throw new Error("auth claim not found in the claims tree");
    const revNonce = BigInt(id.authClaim.getRevocationNonce());
    const authNonRev = await prove(id.ret, revNonce, IDENTITY_TREE_LEVELS);
    if (authNonRev.found) throw new Error("auth claim is revoked");

    const gist = await buildSMTFor(curve);
    await gist.insert(1n, 1n);
    const gistKey = F.toObject(poseidon([genesisID]));
    const gistProof = await prove(gist, gistKey, GIST_LEVELS);

    const sig = eddsa.signPoseidon(id.pk, F.e(CHALLENGE));
    const str = (x) => x.toString();

    return {
        genesisID: str(genesisID),
        profileNonce: str(PROFILE_NONCE),
        state: str(state),
        claimsTreeRoot: str(claimsRoot),
        revTreeRoot: str(revRoot),
        rootsTreeRoot: str(rootsRoot),
        authClaim: id.authClaim.rawSlotsAsInts().map(str),
        authClaimIncMtp: authInc.mtp,
        authClaimNonRevMtp: authNonRev.mtp,
        authClaimNonRevMtpNoAux: authNonRev.noAux,
        authClaimNonRevMtpAuxHi: authNonRev.hi,
        authClaimNonRevMtpAuxHv: authNonRev.hv,
        challenge: str(CHALLENGE),
        challengeSignatureR8x: str(F.toObject(sig.R8[0])),
        challengeSignatureR8y: str(F.toObject(sig.R8[1])),
        challengeSignatureS: str(sig.S),
        gistRoot: str(rootOf(gist)),
        gistMtp: gistProof.mtp,
        gistMtpAuxHi: gistProof.hi,
        gistMtpAuxHv: gistProof.hv,
        gistMtpNoAux: gistProof.noAux,
    };
}

async function genAuthV3Input(curve) {
    const h = await buildHost(curve);
    const id = await newIdentity(h, USER_PK);
    return authV3Input(h, id);
}

module.exports = { genAuthV3Input };

if (require.main === module) {
    const [curve, outPath] = process.argv.slice(2);
    if (!["bn128", "bls12381"].includes(curve) || !outPath) {
        console.error("usage: node test/host/genAuthV3Input.js <bn128|bls12381> <outPath>");
        process.exit(2);
    }
    genAuthV3Input(curve)
        .then((input) => fs.writeFileSync(outPath, JSON.stringify(input, null, 2) + "\n"))
        .then(terminateCurves)
        .catch((e) => {
            console.error(e);
            process.exit(1);
        });
}
