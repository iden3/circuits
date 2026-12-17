/*
    Identity primitives shared by the host-side input generators
    (genAuthV3Input.js, genV3OnChainInput.js), on bn128 and bls12381.

    They transcribe testvectorgen/utils/identity.go (IdentityTest, NewIdentity,
    ClaimMTP, ClaimRevMTP, getNodeAuxValue) on top of the curve-parameterised
    host primitives in this folder (poseidon, eddsa, smt).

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

// The curve's host primitives, bundled: { curve, F, poseidon, eddsa }.
async function buildHost(curve) {
    const poseidon = await buildPoseidonFor(curve);
    const eddsa = await buildEddsaFor(curve);
    return { curve, F: poseidon.F, poseidon, eddsa };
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

// core.IdenState: poseidon(claimsRoot, revRoot, rootsRoot).
function identityState(h, id) {
    return h.F.toObject(
        h.poseidon([rootOf(id.clt), rootOf(id.ret), rootOf(id.rot)])
    );
}

// utils.IDFromState: the iden3 / Polygon / Mumbai genesis id of the identity's
// current state, as a bigint.
function identityGenesisId(h, id) {
    const didType = buildDIDType(DidMethod.Iden3, Blockchain.Polygon, NetworkId.Mumbai);
    return genesisIdFromState(didType, identityState(h, id)).bigInt();
}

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

module.exports = {
    IDENTITY_TREE_LEVELS,
    GIST_LEVELS,
    setSlotUnchecked,
    genesisIdFromState,
    buildHost,
    newIdentity,
    hiHv,
    rootOf,
    identityState,
    identityGenesisId,
    prove,
};
