pragma circom 2.1.5;

include "../../node_modules/circomlib/circuits/smt/smtverifier.circom";
include "../../circuits/lib/utils/tags-managing.circom";

// The main component cannot carry tagged inputs, so the binary flags enter
// untagged and are constrained binary before reaching circomlib's SMTVerifier.
template SMTVerifierHarness(nLevels) {
    signal input enabled;
    signal input root;
    signal input siblings[nLevels];
    signal input oldKey;
    signal input oldValue;
    signal input isOld0;
    signal input key;
    signal input value;
    signal input fnc;

    SMTVerifier(nLevels)(
        AddBinaryTag()(enabled), root, siblings, oldKey, oldValue,
        AddBinaryTag()(isOld0), key, value, AddBinaryTag()(fnc)
    );
}

component main = SMTVerifierHarness(10);
