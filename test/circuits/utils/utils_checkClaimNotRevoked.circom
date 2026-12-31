pragma circom 2.1.1;

include "../../../circuits/lib/utils/treeUtils.circom";

template checkClaimNotRevokedTest(levels) {
    signal input enabled;
    signal input claim[8];
    signal input claimNonRevMTP[levels];
    signal input treeRoot;
    signal input noAux;
    signal input auxHi;
    signal input auxHv;

    checkClaimNotRevoked(levels)(
        AddBinaryTag()(enabled),
        claim,
        claimNonRevMTP,
        treeRoot,
        noAux,
        auxHi,
        auxHv
    );
}

component main = checkClaimNotRevokedTest(8);
