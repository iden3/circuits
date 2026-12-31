pragma circom 2.1.5;

include "../../node_modules/circomlib/circuits/eddsaposeidon.circom";
include "../../circuits/lib/utils/tags-managing.circom";

// circomlib's EdDSAPoseidonVerifier takes the public key and R8 as Point buses
// and a binary-tagged enable. A main component cannot carry tags, so the flat
// inputs are tagged and grouped here.
template EdDSAPoseidonTest() {
    signal input enabled;
    signal input Ax;
    signal input Ay;

    signal input S;
    signal input R8x;
    signal input R8y;

    signal input M;

    signal {binary} en <== AddBinaryTag()(enabled);

    Point {babyedwards} A;
    A.x <== Ax;
    A.y <== Ay;

    Point {babyedwards} R8;
    R8.x <== R8x;
    R8.y <== R8y;

    EdDSAPoseidonVerifier()(en, A, S, R8, M);
}

component main = EdDSAPoseidonTest();
