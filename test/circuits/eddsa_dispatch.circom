pragma circom 2.1.5;

include "../../circuits/lib/utils/eddsaposeidon.circom";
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

    (pbkAx, pbkAy) <== BabyPbk()(pbk);

    signal {binary} en <== AddBinaryTag()(enabled);

    ForceBabyCheckIfEnabled()(en, cx, cy);

    EdDSAPoseidonVerifier()(
        enabled <== en,
        Ax <== Ax,
        Ay <== Ay,
        S <== S,
        R8x <== R8x,
        R8y <== R8y,
        M <== M
    );
}

component main = EdDSADispatchTest();
