pragma circom 2.1.1;

include "../../circuits/lib/utils/bitify.circom";

// Differential harness: our field-generic CompConstantField side by side with
// circomlib's 254-bit CompConstant, for two constants.
//
// On bn128 compBits() == 254, so both see exactly the same bits and every
// output pair must agree -- that is the differential test.
// On bls12381 compBits() == 256; circomlib's template only has room for the
// low 254 bits, so lib* is meaningless there and the bls tests ignore it.
template CompConstantHarness() {
    signal input in[compBits()];

    signal output outNeg1;
    signal output outPow200;
    signal output libNeg1;
    signal output libPow200;

    component ourNeg1 = CompConstantField(-1);
    component ourPow200 = CompConstantField(2 ** 200);

    component libCmpNeg1 = CompConstant(-1);
    component libCmpPow200 = CompConstant(2 ** 200);

    for (var i = 0; i < compBits(); i++) {
        ourNeg1.in[i] <== in[i];
        ourPow200.in[i] <== in[i];
    }

    for (var i = 0; i < 254; i++) {
        libCmpNeg1.in[i] <== in[i];
        libCmpPow200.in[i] <== in[i];
    }

    outNeg1 <== ourNeg1.out;
    outPow200 <== ourPow200.out;
    libNeg1 <== libCmpNeg1.out;
    libPow200 <== libCmpPow200.out;
}

component main = CompConstantHarness();
