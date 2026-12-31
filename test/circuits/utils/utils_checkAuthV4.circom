pragma circom 2.1.1;

include "../../../circuits/auth/authV4.circom";

template checkAuthV4Test(idOwnershipLevels, onChainLevels) {
    signal input enabled;
    signal input gistMtpNoAux;

    signal zerosId[idOwnershipLevels];
    for (var i = 0; i < idOwnershipLevels; i++) { zerosId[i] <== 0; }
    signal zerosGist[onChainLevels];
    for (var i = 0; i < onChainLevels; i++) { zerosGist[i] <== 0; }
    signal zerosClaim[8];
    for (var i = 0; i < 8; i++) { zerosClaim[i] <== 0; }

    checkAuthV4(idOwnershipLevels, onChainLevels)(
        AddBinaryTag()(enabled),
        0, // genesisID
        0, // state
        0, // claimsTreeRoot
        0, // revTreeRoot
        0, // rootsTreeRoot
        zerosClaim, // authClaim
        zerosId, // authClaimIncMtp
        zerosId, // authClaimNonRevMtp
        0, // authClaimNonRevMtpNoAux
        0, // authClaimNonRevMtpAuxHi
        0, // authClaimNonRevMtpAuxHv
        0, // challenge
        0, // challengeSignatureR8x
        0, // challengeSignatureR8y
        0, // challengeSignatureS
        0, // gistRoot
        zerosGist, // gistMtp
        0, // gistMtpAuxHi
        0, // gistMtpAuxHv
        gistMtpNoAux
    );
}

component main = checkAuthV4Test(8, 8);
