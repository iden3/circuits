pragma circom 2.1.5;

include "../../../node_modules/circomlib/circuits/comparators.circom";
include "./bitify.circom";

template ForceBabyCheckIfEnabled() {
    signal input {binary} enabled;
    signal input x;
    signal input y;

    signal x2;
    signal y2;

    // Field dispatch: Baby Jubjub on bn128, Jubjub on bls12381. fieldBits()
    // comes from ./bitify.circom; the branch must sit inside a template.
    assert(fieldBits() == 254 || fieldBits() == 255);
    var a;
    var d;
    if (fieldBits() == 254) {
        a = 168700;
        d = 168696;
    } else {
        a = 52435875175126190479447740508185965837690552500527637822603658699938581184512;
        d = 19257038036680949359750312669786877991949435402254120286184196891950884077233;
    }

    x2 <== x*x;
    y2 <== y*y;

    ForceEqualIfEnabled()(enabled, [a*x2 + y2, 1 + d*x2*y2]);
}