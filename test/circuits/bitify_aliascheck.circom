pragma circom 2.1.1;

include "../../node_modules/circomlib/circuits/aliascheck.circom";

// The main component cannot carry tagged inputs, so the bits enter untagged and
// are constrained binary here before being tagged for AliasCheck.
template AliasCheckHarness() {
    signal input in[maxbits()];
    signal {binary} bits[maxbits()];

    for (var i = 0; i < maxbits(); i++) {
        in[i] * (in[i] - 1) === 0;
        bits[i] <-- in[i];
    }

    AliasCheck()(bits);
}

component main = AliasCheckHarness();
