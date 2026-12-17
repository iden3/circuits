pragma circom 2.1.1;

include "../../circuits/lib/utils/eddsaposeidon.circom";

// Twin of eddsaposeidon.circom, which includes circomlib's own copy. The two must
// compile to byte-identical R1CS on bn128 (see test/utils/eddsaCircuit.test.ts).
template EdDSAPoseidonTest() {
    signal input enabled;
    signal input Ax;
    signal input Ay;

    signal input S;
    signal input R8x;
    signal input R8y;

    signal input M;

    EdDSAPoseidonVerifier()(
        enabled,
        Ax,
        Ay,
        S,
        R8x,
        R8y,
        M
    );
}

component main = EdDSAPoseidonTest();
