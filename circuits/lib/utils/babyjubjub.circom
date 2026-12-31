pragma circom 2.1.5;

include "../../../node_modules/circomlib/circuits/comparators.circom";
include "../../../node_modules/circomlib/circuits/curves.circom";

// Conditional form of circomlib's BabyCheck: proves (x, y) is on the embedded
// curve only when enabled is 1. circomlib has no conditional variant.
//
// The curve parameters come from circomlib's curves.circom, which selects Baby
// Jubjub on bn128 and Jubjub on bls12381 and fails to compile on any other
// prime.
template ForceBabyCheckIfEnabled() {
    signal input {binary} enabled;
    signal input x;
    signal input y;

    signal x2;
    signal y2;

    var a = BABYJUB_A();
    var d = BABYJUB_D();

    x2 <== x*x;
    y2 <== y*y;

    ForceEqualIfEnabled()(enabled, [a*x2 + y2, 1 + d*x2*y2]);
}
