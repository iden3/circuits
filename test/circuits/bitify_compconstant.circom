pragma circom 2.1.1;

include "../../node_modules/circomlib/circuits/bitify.circom";
include "../../node_modules/circomlib/circuits/comparators.circom";

// Harness over circomlib's per-bit CompConstant at the field width maxbits()
// (254 on bn128, 255 on bls12381), for two constants.
template CompConstantHarness() {
    signal input in[maxbits()];
    signal {binary} bits[maxbits()];

    signal output outNeg1;
    signal output outPow200;

    component cmpNeg1 = CompConstant(maxbits(), -1);
    component cmpPow200 = CompConstant(maxbits(), 2 ** 200);

    for (var i = 0; i < maxbits(); i++) {
        in[i] * (in[i] - 1) === 0;
        bits[i] <-- in[i];
        cmpNeg1.in[i] <== bits[i];
        cmpPow200.in[i] <== bits[i];
    }

    outNeg1 <== cmpNeg1.out;
    outPow200 <== cmpPow200.out;
}

component main = CompConstantHarness();
