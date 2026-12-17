/*
    Host-side input.json generator for the authV3 circuit, on bn128 and bls12381.

        node test/host/genAuthV3Input.js <bn128|bls12381> <outPath>

    Why it exists: testvectorgen (Go) cannot produce BLS12-381 vectors, because
    go-iden3-crypto's Poseidon is BN254-only. This file is the transcription of
    testvectorgen/auth/authV3_test.go `generateAuthTestData` (genesis case) and
    testvectorgen/utils/identity.go on top of the curve-parameterised host
    primitives in this folder (poseidon, eddsa, smt). On bn128 its output must be
    identical to .inputs of testvectorgen/auth/testdata/userID_genesis.json; that
    file is the oracle.

    Claim and identifier layout come from @iden3/js-iden3-core, a devDependency.
    The library hard-codes the BN254 field order in checkBigIntInField, so on
    bls12381 it rejects Jubjub coordinates and states that are valid field
    elements. Exactly two bypasses exist, each in its own helper below
    (setSlotUnchecked, genesisIdFromState), and they exist only because of that
    BN254-specific bound. Everything else (schema hash placement, flags,
    version, revocation nonce encoding, the 27-byte genesis window, the
    checksum) is the library's.

    claim.hiHv() is not used either: it hashes with @iden3/js-crypto's BN254
    Poseidon, so hi/hv are computed here with the curve's own Poseidon.
*/
const fs = require("fs");
const {
    BytesHelper,
    Claim,
    ClaimOptions,
    DidMethod,
    Blockchain,
    NetworkId,
    Id,
    SchemaHash,
    buildDIDType,
} = require("@iden3/js-iden3-core");
const { buildPoseidonFor } = require("./poseidon");
const { buildEddsaFor } = require("./eddsa");
const { buildSMTFor } = require("./smt");
const { terminateCurves } = require("./curves");

const USER_PK = "28156abe7fe2fd433dc9df969286b96666489bac508612d0e16593e944c4f69e";
const CHALLENGE = 12345n;
const PROFILE_NONCE = 0n;
const IDENTITY_TREE_LEVELS = 40;
const GIST_LEVELS = 64;
const MASK_64 = (1n << 64n) - 1n;

// Bypass 1 (BN254 bound): the library's setters reject slot values >= the BN254
// order. Assign the raw 32-byte little-endian encoding to the slot directly.
function setSlotUnchecked(claim, slot, value) {
    claim.index[slot].bytes = BytesHelper.intToBytes(value);
}

// Bypass 2 (BN254 bound): Id.idGenesisFromIdenState throws on a state >= the BN254
// order. This is its two remaining lines: the genesis is the top 27 bytes of the
// 32-byte little-endian state (floor(state / 2^40)); the Id constructor adds the
// type and the checksum.
function genesisIdFromState(typ, state) {
    return new Id(typ, BytesHelper.intToBytes(state).slice(5));
}

// Mirrors utils.IdentityTest: three sparse merkle trees, the auth claim in the
// claims tree, the key pair and its public coordinates.
async function newIdentity(h, privKeyHex) {
    const { F, poseidon, eddsa } = h;
    const pk = Buffer.from(privKeyHex, "hex");
    const [Ax, Ay] = eddsa.prv2pub(pk).map((c) => F.toObject(c));

    // revNonce = poseidon([Ax]).Uint64()
    const revNonce = F.toObject(poseidon([Ax])) & MASK_64;
    const authClaim = Claim.newClaim(
        SchemaHash.authSchemaHash,
        ClaimOptions.withRevocationNonce(revNonce)
    );
    setSlotUnchecked(authClaim, 2, Ax);
    setSlotUnchecked(authClaim, 3, Ay);

    const clt = await buildSMTFor(h.curve);
    const ret = await buildSMTFor(h.curve);
    const rot = await buildSMTFor(h.curve);

    const [hi, hv] = hiHv(h, authClaim);
    await clt.insert(hi, hv);

    return { pk, Ax, Ay, authClaim, clt, ret, rot };
}

// claim.hiHv() with the curve's Poseidon.
function hiHv({ F, poseidon }, claim) {
    const slots = claim.rawSlotsAsInts();
    return [
        F.toObject(poseidon(slots.slice(0, 4))),
        F.toObject(poseidon(slots.slice(4, 8))),
    ];
}

const rootOf = (tree) => tree.F.toObject(tree.root);

// Circuit siblings for `key`, padded with "0" to `levels`, plus the node-aux
// triple of utils.getNodeAuxValue.
async function prove(tree, key, levels) {
    const F = tree.F;
    const res = await tree.find(key);
    const mtp = res.siblings.map((s) => F.toObject(s).toString());
    while (mtp.length < levels) mtp.push("0");

    let aux = { hi: "0", hv: "0", noAux: "0" };
    if (!res.found) {
        if (res.isOld0) {
            aux = { hi: "0", hv: "0", noAux: "1" };
        } else {
            aux = {
                hi: F.toObject(res.notFoundKey).toString(),
                hv: F.toObject(res.notFoundValue).toString(),
                noAux: "0",
            };
        }
    }
    return { mtp, found: res.found, ...aux };
}

// Pure function of the identity: the 21 authV3 input signals.
async function authV3Input(h, id) {
    const { F, poseidon, eddsa, curve } = h;
    const claimsRoot = rootOf(id.clt);
    const revRoot = rootOf(id.ret);
    const rootsRoot = rootOf(id.rot);
    const state = F.toObject(poseidon([claimsRoot, revRoot, rootsRoot]));

    const didType = buildDIDType(DidMethod.Iden3, Blockchain.Polygon, NetworkId.Mumbai);
    const genesisID = genesisIdFromState(didType, state).bigInt();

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
    const poseidon = await buildPoseidonFor(curve);
    const eddsa = await buildEddsaFor(curve);
    const h = { curve, F: poseidon.F, poseidon, eddsa };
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
