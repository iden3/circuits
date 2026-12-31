pragma circom 2.1.5;

include "../../node_modules/circomlib/circuits/eddsaposeidon.circom";
include "../../node_modules/circomlib/circuits/curves.circom";
include "../../circuits/lib/utils/babyjubjub.circom";
include "../../circuits/lib/utils/tags-managing.circom";

// Exercises the field-dispatched EdDSA pieces in one witness: the verifier, the
// standalone curve-equation check, and BabyPbk (whose BASE8 is dispatched too
// but which no production circuit here instantiates). The checked point
// (cx, cy) is a separate input from the public key so an off-curve point can be
// rejected while the signature around it stays valid.
template EdDSADispatchTest() {
    signal input enabled;
    signal input Ax;
    signal input Ay;
    signal input S;
    signal input R8x;
    signal input R8y;
    signal input M;
    signal input cx;
    signal input cy;
    signal input pbk;
    signal output pbkAx;
    signal output pbkAy;

    // BabyPbk requires a scalar tagged with the range it is known to lie in.
    signal {minvalue, maxvalue} pbkScalar;
    pbkScalar.minvalue = 1;
    pbkScalar.maxvalue = BABYJUB_SUBORDER() - 1;
    pbkScalar <== pbk;

    Point {babyedwards} pub <== BabyPbk()(pbkScalar);
    pbkAx <== pub.x;
    pbkAy <== pub.y;

    signal {binary} en <== AddBinaryTag()(enabled);

    ForceBabyCheckIfEnabled()(en, cx, cy);

    Point {babyedwards} A;
    A.x <== Ax;
    A.y <== Ay;
    Point {babyedwards} R8;
    R8.x <== R8x;
    R8.y <== R8y;

    EdDSAPoseidonVerifier()(en, A, S, R8, M);
}

component main = EdDSADispatchTest();
