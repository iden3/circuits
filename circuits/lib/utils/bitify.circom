pragma circom 2.1.1;

include "../../../node_modules/circomlib/circuits/bitify.circom";

// Bit length of the scalar field prime: 254 on bn128, 255 on bls12381.
// -1 evaluates to p-1 in the field; shifting right until zero counts its bits.
function fieldBits() {
    var x = -1;
    var n = 0;
    while (x != 0) {
        x = x >> 1;
        n++;
    }
    return n;
}

// Field-generic Num2Bits_strict: decomposes in into fieldBits() bits.
// TODO(Task 3): the alias check (out < p) is deliberately NOT applied here.
// Task 3 implements AliasCheckField and wires it in, with its regression test.
// Until then this template is not sound against p-aliasing.
template Num2BitsStrict() {
    signal input in;
    signal output out[fieldBits()];

    component n2b = Num2Bits(fieldBits());
    in ==> n2b.in;

    for (var i = 0; i < fieldBits(); i++) {
        n2b.out[i] ==> out[i];
    }
}
