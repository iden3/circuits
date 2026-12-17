/*
    Host-side input.json generator for the credentialAtomicQueryV3OnChain
    circuit, on bn128 and bls12381.

        node test/host/genV3OnChainInput.js <bn128|bls12381> <outPath>

    Transcription of testvectorgen/credentials/onchain/v3/v3_test.go
    `generateTestDataWithOperatorAndRevCheck` for exactly one scenario: `sig`
    proof, non-merklized claim, BJJ auth enabled, no revocation (the vector
    Test_ClaimNonMerklized writes to testdata/sig/claimNonMerklized.json). On
    bn128 its output must be identical to .inputs of that file; it is the oracle.

    A non-merklized claim needs no JSON-LD merklization, so claimPathMtp is all
    zeros and claimPathKey/claimPathValue/merklized are "0". The mtp proof type,
    profile ids, revoked claims and the Ethereum-based identity are out of scope.
    Identity, tree and BN254-bypass helpers live in ./identity.js.
*/
const fs = require("fs");
const { Claim, ClaimOptions, Id, SchemaHash } = require("@iden3/js-iden3-core");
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
const ISSUER_PK = "28156abe7fe2fd433dc9df969286b96666489bac508612d0e16593e944c4f69d";
const TIMESTAMP = "1642074362";
const REQUEST_ID = 41n;
const CHALLENGE = 12345n;
const VERIFIER_ID = "21929109382993718606847853573861987353620810345503358891473103689157378049";
const SCHEMA_HASH_HEX = "ce6bb12c96bfd1544c02c289c6b4b987";
const OPERATOR = 1; // EQ
const SLOT_INDEX = 2;
const VALUE = ["10"];
const VALUE_LEN = 64;
const CLAIM_PATH_LEVELS = 32;
// utils.DefaultUserClaim: time.Unix(1669884010, 0), Thu Dec 01 2022 08:40:10 GMT+0000.
const EXPIRATION = new Date(1669884010 * 1000);

const str = (x) => x.toString();
const zeros = (n) => new Array(n).fill("0");
const pad = (arr, n) => arr.concat(zeros(n - arr.length));

// utils.DefaultUserClaim(subject): slot A = 10, revocation nonce 1.
function defaultUserClaim(subjectId) {
    return Claim.newClaim(
        SchemaHash.newSchemaHashFromHex(SCHEMA_HASH_HEX),
        ClaimOptions.withIndexId(subjectId),
        ClaimOptions.withIndexDataInts(10n, null),
        ClaimOptions.withExpirationDate(EXPIRATION),
        ClaimOptions.withRevocationNonce(1n)
    );
}

// Pure function of the two identities: the 69 V3OnChain input signals.
async function v3OnChainInput(h, user, issuer) {
    const { F, poseidon, eddsa, curve } = h;

    const userGenesisId = identityGenesisId(h, user);
    const issuerGenesisId = identityGenesisId(h, issuer);
    const subjectId = Id.fromBigInt(userGenesisId);
    const claim = defaultUserClaim(subjectId);

    // IssuerTest.SignClaim: signs poseidon([hi, hv]).
    const [claimHi, claimHv] = hiHv(h, claim);
    const claimSig = eddsa.signPoseidon(issuer.pk, poseidon([claimHi, claimHv]));

    // Go assigns the issuer's auth-claim REVOCATION proof to both
    // issuerAuthClaimMtp and issuerAuthClaimNonRevMtp; transcribed as is.
    const issuerAuthRev = await prove(
        issuer.ret,
        BigInt(issuer.authClaim.getRevocationNonce()),
        IDENTITY_TREE_LEVELS
    );
    const issuerClaimNonRev = await prove(
        issuer.ret,
        BigInt(claim.getRevocationNonce()),
        IDENTITY_TREE_LEVELS
    );

    // user side (BJJ auth enabled)
    const [authHi] = hiHv(h, user.authClaim);
    const authInc = await prove(user.clt, authHi, IDENTITY_TREE_LEVELS);
    const authNonRev = await prove(
        user.ret,
        BigInt(user.authClaim.getRevocationNonce()),
        IDENTITY_TREE_LEVELS
    );
    const userSig = eddsa.signPoseidon(user.pk, F.e(CHALLENGE));

    const gist = await buildSMTFor(curve);
    await gist.insert(1n, 1n);
    const gistProof = await prove(
        gist,
        F.toObject(poseidon([userGenesisId])),
        GIST_LEVELS
    );

    const issuerClaimsRoot = str(rootOf(issuer.clt));
    const issuerRevRoot = str(rootOf(issuer.ret));
    const issuerRootsRoot = str(rootOf(issuer.rot));
    const issuerState = str(identityState(h, issuer));

    return {
        requestID: str(REQUEST_ID),
        userGenesisID: str(userGenesisId),
        profileNonce: "0",
        claimSubjectProfileNonce: "0",
        authClaim: user.authClaim.rawSlotsAsInts().map(str),
        authClaimIncMtp: authInc.mtp,
        authClaimNonRevMtp: authNonRev.mtp,
        authClaimNonRevMtpAuxHi: authNonRev.hi,
        authClaimNonRevMtpAuxHv: authNonRev.hv,
        authClaimNonRevMtpNoAux: authNonRev.noAux,
        challenge: str(CHALLENGE),
        challengeSignatureR8x: str(F.toObject(userSig.R8[0])),
        challengeSignatureR8y: str(F.toObject(userSig.R8[1])),
        challengeSignatureS: str(userSig.S),
        userClaimsTreeRoot: str(rootOf(user.clt)),
        userRevTreeRoot: str(rootOf(user.ret)),
        userRootsTreeRoot: str(rootOf(user.rot)),
        userState: str(identityState(h, user)),
        gistRoot: str(rootOf(gist)),
        gistMtp: gistProof.mtp,
        gistMtpAuxHi: gistProof.hi,
        gistMtpAuxHv: gistProof.hv,
        gistMtpNoAux: gistProof.noAux,
        issuerID: str(issuerGenesisId),
        issuerClaim: claim.rawSlotsAsInts().map(str),
        issuerClaimMtp: zeros(IDENTITY_TREE_LEVELS),
        issuerClaimClaimsTreeRoot: "0",
        issuerClaimRevTreeRoot: "0",
        issuerClaimRootsTreeRoot: "0",
        issuerClaimIdenState: "0",
        isRevocationChecked: 1,
        issuerClaimNonRevClaimsTreeRoot: issuerClaimsRoot,
        issuerClaimNonRevRevTreeRoot: issuerRevRoot,
        issuerClaimNonRevRootsTreeRoot: issuerRootsRoot,
        issuerClaimNonRevState: issuerState,
        issuerClaimNonRevMtp: issuerClaimNonRev.mtp,
        issuerClaimNonRevMtpAuxHi: issuerClaimNonRev.hi,
        issuerClaimNonRevMtpAuxHv: issuerClaimNonRev.hv,
        issuerClaimNonRevMtpNoAux: issuerClaimNonRev.noAux,
        claimSchema: str(SchemaHash.newSchemaHashFromHex(SCHEMA_HASH_HEX).bigInt()),
        claimPathMtp: zeros(CLAIM_PATH_LEVELS),
        claimPathMtpNoAux: "0",
        claimPathMtpAuxHi: "0",
        claimPathMtpAuxHv: "0",
        claimPathKey: "0",
        claimPathValue: "0",
        operator: OPERATOR,
        slotIndex: SLOT_INDEX,
        timestamp: TIMESTAMP,
        value: pad(VALUE, VALUE_LEN),
        valueArraySize: VALUE.length,
        issuerClaimSignatureR8x: str(F.toObject(claimSig.R8[0])),
        issuerClaimSignatureR8y: str(F.toObject(claimSig.R8[1])),
        issuerClaimSignatureS: str(claimSig.S),
        issuerAuthClaim: issuer.authClaim.rawSlotsAsInts().map(str),
        issuerAuthClaimMtp: issuerAuthRev.mtp,
        issuerAuthClaimNonRevMtp: issuerAuthRev.mtp,
        issuerAuthClaimNonRevMtpAuxHi: issuerAuthRev.hi,
        issuerAuthClaimNonRevMtpAuxHv: issuerAuthRev.hv,
        issuerAuthClaimNonRevMtpNoAux: issuerAuthRev.noAux,
        issuerAuthClaimsTreeRoot: issuerClaimsRoot,
        issuerAuthRevTreeRoot: issuerRevRoot,
        issuerAuthRootsTreeRoot: issuerRootsRoot,
        issuerAuthState: issuerState,
        linkNonce: "0",
        proofType: "1",
        verifierID: VERIFIER_ID,
        nullifierSessionID: "0",
        isBJJAuthEnabled: 1,
    };
}

async function genV3OnChainInput(curve) {
    const h = await buildHost(curve);
    const user = await newIdentity(h, USER_PK);
    const issuer = await newIdentity(h, ISSUER_PK);
    return v3OnChainInput(h, user, issuer);
}

module.exports = { genV3OnChainInput };

if (require.main === module) {
    const [curve, outPath] = process.argv.slice(2);
    if (!["bn128", "bls12381"].includes(curve) || !outPath) {
        console.error("usage: node test/host/genV3OnChainInput.js <bn128|bls12381> <outPath>");
        process.exit(2);
    }
    genV3OnChainInput(curve)
        .then((input) => fs.writeFileSync(outPath, JSON.stringify(input, null, 2) + "\n"))
        .then(terminateCurves)
        .catch((e) => {
            console.error(e);
            process.exit(1);
        });
}
