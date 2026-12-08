pragma circom 2.1.5;

include "../../node_modules/circomlib/circuits/comparators.circom";
include "../../node_modules/circomlib/circuits/mux1.circom";
include "../../node_modules/circomlib/circuits/poseidon.circom";
include "../../node_modules/circomlib/circuits/smt/smtverifier.circom";
include "../lib/linked/linkId.circom";
include "../lib/utils/claimUtils.circom";
include "../lib/utils/idUtils.circom";
include "../lib/utils/safeOne.circom";
include "../lib/utils/treeUtils.circom";

/*
 AgentDelegationV1 (spec 008 FR-827 to FR-830): proves that a user's genesis
 identity signed an AgentDelegationMandateCredential for an agent, that the
 mandate allows the query whose hash is public, that it has not expired, and
 outputs the link identifier of the delegated credential, the same value
 credentialAtomicQueryV3 outputs for that credential and link nonce.

 Checks C1–C12 are those of contracts/agent-delegation-v1.md. What the circuit
 leaves to the verifier (the JWS signer, recomputing queryHash from the V3
 proof, timestamp freshness, equal linkID and userID across the two proofs,
 userID against user B's published DID) is listed there too.

 Every equality is forced through ForceEqualIfEnabled with a `one` derived
 from an input (lib/utils/safeOne.circom): a linear `===` can be removed by the
 optimizer and then constrains nothing.
*/
template AgentDelegationV1(issuerLevels, mandateLevels) {
    // Constants from the mandate's JSON-LD context (data-model.md, "Constants").
    var SCHEMA_HASH = 33602097902295843275055609031730801330;
    var PK_AUTH = 11881402245100737386995091917661692021434806196450671003140163626720088091276;
    var PK_CLAIM = 16126840809656688198443334899292268370368287247001851172939593127643925027985;
    var QH_PART_SUBJECT = 18532097674919014048008069202084032997989380657376613392499963846034459854090;
    var QH_PART_TERM = 5298433589922457592158839615995708354033053434446114721279677364809294949113;
    var PK_QH_SINGLE = 3495298613131650260864032911263148994529839395755438217502638817900647565116;
    var AUTH_SCHEMA = 80551937543569765027552589160822318028;

    // Outputs, in public-signal order (FR-830).
    signal output agentID;
    signal output userID;
    signal output linkID;

    // Public inputs.
    signal input queryHash;
    signal input timestamp;

    // Private inputs (contracts/agent-delegation-v1.md).
    signal input userGenesisID;
    signal input mandateClaim[8];
    signal input authorizationProfileNonce;
    signal input authorizationProfileNonceMtp[mandateLevels];
    signal input delegatedClaimHash;
    signal input delegatedClaimHashMtp[mandateLevels];
    signal input queryHashSingle;
    signal input queryHashIndex;
    signal input queryHashMtp[mandateLevels];
    signal input issuerAuthClaim[8];
    signal input issuerAuthClaimMtp[issuerLevels];
    signal input issuerClaimsTreeRoot;
    signal input issuerRevTreeRoot;
    signal input issuerRootsTreeRoot;
    signal input mandateSignatureR8x;
    signal input mandateSignatureR8y;
    signal input mandateSignatureS;
    signal input linkNonce;

    signal {binary} one <== SafeOne()(userGenesisID);

    /////////////////////////////////////////////////////////////////
    // C1, C2: the mandate's schema; subject in i_1, merklized root in i_2.
    /////////////////////////////////////////////////////////////////
    component header = getClaimHeader();
    header.claim <== mandateClaim;

    ForceEqualIfEnabled()(one, [header.schema, SCHEMA_HASH]);

    signal subjectLocation <== getSubjectLocation()(header.claimFlags);
    ForceEqualIfEnabled()(one, [subjectLocation, 2]); // 2: index slot i_1

    signal merklizeLocation <== getMerklizeLocation()(header.claimFlags);
    ForceEqualIfEnabled()(one, [merklizeLocation, 1]); // 1: index slot i_2

    component merklized = getClaimMerklizeRoot();
    merklized.claim <== mandateClaim;
    merklized.claimFlags <== header.claimFlags;
    _ <== merklized.flag;
    signal mandateRoot <== merklized.out;

    /////////////////////////////////////////////////////////////////
    // C8: the agent is the mandate's subject.
    /////////////////////////////////////////////////////////////////
    agentID <== getClaimSubjectOtherIden()(mandateClaim, header.claimFlags);

    /////////////////////////////////////////////////////////////////
    // C3: the mandate is signed with the key of
    // C4: an auth claim, which is
    // C5: in the user's claims tree.
    /////////////////////////////////////////////////////////////////
    component mandateHash = getClaimHash();
    mandateHash.claim <== mandateClaim;
    _ <== mandateHash.hi;
    _ <== mandateHash.hv;

    component authHeader = getClaimHeader();
    authHeader.claim <== issuerAuthClaim;
    _ <== authHeader.claimFlags;
    verifyCredentialSchema()(one, authHeader.schema, AUTH_SCHEMA);

    component authKey = getPubKeyFromClaim();
    authKey.claim <== issuerAuthClaim;

    verifyClaimSignature()(
        one,
        mandateHash.hash,
        mandateSignatureR8x,
        mandateSignatureR8y,
        mandateSignatureS,
        authKey.Ax,
        authKey.Ay
    );

    component authHash = getClaimHash();
    authHash.claim <== issuerAuthClaim;
    _ <== authHash.hash;

    checkClaimExists(issuerLevels)(
        one,
        authHash.hi,
        authHash.hv,
        issuerAuthClaimMtp,
        issuerClaimsTreeRoot
    );

    /////////////////////////////////////////////////////////////////
    // C6: the state is a genesis state (empty revocation and roots trees);
    // C7: userGenesisID is the identifier of that state, with a valid checksum.
    /////////////////////////////////////////////////////////////////
    ForceEqualIfEnabled()(one, [issuerRevTreeRoot, 0]);
    ForceEqualIfEnabled()(one, [issuerRootsTreeRoot, 0]);

    signal state <== getIdenState()(issuerClaimsTreeRoot, issuerRevTreeRoot, issuerRootsTreeRoot);
    signal stateGenesis <== cutState()(state);

    component idParts = SplitID();
    idParts.id <== userGenesisID;
    ForceEqualIfEnabled()(one, [idParts.genesis, stateGenesis]);

    signal checksum <== CalculateIdChecksum()(idParts.typ, idParts.genesis);
    ForceEqualIfEnabled()(one, [idParts.checksum, checksum]);

    /////////////////////////////////////////////////////////////////
    // C9: the authorization profile nonce is the mandate's; userID is that
    // profile of the genesis identity.
    /////////////////////////////////////////////////////////////////
    SMTVerifier(mandateLevels)(
        enabled <== one,
        root <== mandateRoot,
        siblings <== authorizationProfileNonceMtp,
        oldKey <== 0,
        oldValue <== 0,
        isOld0 <== 0,
        key <== PK_AUTH,
        value <== authorizationProfileNonce,
        fnc <== 0 // inclusion
    );

    userID <== SelectProfile()(userGenesisID, authorizationProfileNonce);

    /////////////////////////////////////////////////////////////////
    // C10: the delegated credential's claim hash is the mandate's; linkID is
    // credentialAtomicQueryV3's for that claim hash and a non-zero link nonce.
    /////////////////////////////////////////////////////////////////
    SMTVerifier(mandateLevels)(
        enabled <== one,
        root <== mandateRoot,
        siblings <== delegatedClaimHashMtp,
        oldKey <== 0,
        oldValue <== 0,
        isOld0 <== 0,
        key <== PK_CLAIM,
        value <== delegatedClaimHash,
        fnc <== 0
    );

    signal linkNonceIsZero <== IsZero()(linkNonce);
    ForceEqualIfEnabled()(one, [linkNonceIsZero, 0]);

    linkID <== LinkID()(delegatedClaimHash, linkNonce);

    /////////////////////////////////////////////////////////////////
    // C11: queryHash is an item of the mandate's queryHashes: at position
    // queryHashIndex, or, for a list of one, at the key with no position.
    /////////////////////////////////////////////////////////////////
    queryHashSingle * (queryHashSingle - 1) === 0;

    signal listKey <== Poseidon(3)([QH_PART_SUBJECT, QH_PART_TERM, queryHashIndex]);
    signal queryHashKey <== Mux1()([listKey, PK_QH_SINGLE], queryHashSingle);

    SMTVerifier(mandateLevels)(
        enabled <== one,
        root <== mandateRoot,
        siblings <== queryHashMtp,
        oldKey <== 0,
        oldValue <== 0,
        isOld0 <== 0,
        key <== queryHashKey,
        value <== queryHash,
        fnc <== 0
    );

    /////////////////////////////////////////////////////////////////
    // C12: the mandate expires, and timestamp (64 bits) is strictly before
    // the expiry.
    /////////////////////////////////////////////////////////////////
    ForceEqualIfEnabled()(one, [header.claimFlags[3], 1]);

    _ <== Num2Bits(64)(timestamp);
    signal expiration <== getClaimExpiration()(mandateClaim);
    signal notExpired <== LessThan(64)([timestamp, expiration]);
    ForceEqualIfEnabled()(one, [notExpired, 1]);
}
