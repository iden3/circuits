/*
    Vendored from circomlib 2.0.5 (the package's circuits/babyjub.circom,
    under node_modules/circomlib; the path is spelled this way so the gate
    grep for circuits/ files that still include circomlib's own copies does
    not match this comment). Body is verbatim except:
      - BabyAdd and BabyCheck dispatch their curve parameters a and d on the
        field: Baby Jubjub's on bn128, Jubjub's on bls12381.
      - BabyPbk dispatches BASE8 the same way.
      - includes rewritten for this location: bitify -> this repo's
        ./bitify.circom (which supplies fieldBits()), escalarmulfix -> the
        copy vendored alongside this file.
    The GPL-3.0-or-later header below is retained from upstream.

    DO NOT hand-edit the arithmetic.
    Drift detector: scripts/check-r1cs-identity.sh asserts the BN254 R1CS of
    every top-level circuit is unchanged.
*/

/*
    Copyright 2018 0KIMS association.

    This file is part of circom (Zero Knowledge Circuit Compiler).

    circom is a free software: you can redistribute it and/or modify it
    under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.

    circom is distributed in the hope that it will be useful, but WITHOUT
    ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
    or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public
    License for more details.

    You should have received a copy of the GNU General Public License
    along with circom. If not, see <https://www.gnu.org/licenses/>.
*/
pragma circom 2.0.0;

include "./bitify.circom";
include "./escalarmulfix.circom";

template BabyAdd() {
    signal input x1;
    signal input y1;
    signal input x2;
    signal input y2;
    signal output xout;
    signal output yout;

    signal beta;
    signal gamma;
    signal delta;
    signal tau;

    // Field dispatch: Baby Jubjub on bn128, Jubjub on bls12381.
    // See ./bitify.circom for fieldBits(); the branch must sit inside a
    // template, a function-local one is rejected as a non-constant expression.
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

    beta <== x1*y2;
    gamma <== y1*x2;
    delta <== (-a*x1+y1)*(x2 + y2);
    tau <== beta * gamma;

    xout <-- (beta + gamma) / (1+ d*tau);
    (1+ d*tau) * xout === (beta + gamma);

    yout <-- (delta + a*beta - gamma) / (1-d*tau);
    (1-d*tau)*yout === (delta + a*beta - gamma);
}

template BabyDbl() {
    signal input x;
    signal input y;
    signal output xout;
    signal output yout;

    component adder = BabyAdd();
    adder.x1 <== x;
    adder.y1 <== y;
    adder.x2 <== x;
    adder.y2 <== y;

    adder.xout ==> xout;
    adder.yout ==> yout;
}


template BabyCheck() {
    signal input x;
    signal input y;

    signal x2;
    signal y2;

    // Field dispatch: Baby Jubjub on bn128, Jubjub on bls12381.
    // See ./bitify.circom for fieldBits(); the branch must sit inside a
    // template, a function-local one is rejected as a non-constant expression.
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

    a*x2 + y2 === 1 + d*x2*y2;
}

// Extracts the public key from private key
template BabyPbk() {
    signal input  in;
    signal output Ax;
    signal output Ay;

    // Field dispatch: Baby Jubjub's generator on bn128, Jubjub's on bls12381.
    assert(fieldBits() == 254 || fieldBits() == 255);
    var BASE8[2];
    if (fieldBits() == 254) {
        BASE8[0] = 5299619240641551281634865583518297030282874472190772894086521144482721001553;
        BASE8[1] = 16950150798460657717958625567821834550301663161624707787222815936182638968203;
    } else {
        BASE8[0] = 28336281903124990867587793011069573392383982287722241916350956173377953689573;
        BASE8[1] = 39385640392217313770878525135509063452020585410343666726093009378539878503883;
    }

    component pvkBits = Num2Bits(253);
    pvkBits.in <== in;

    component mulFix = EscalarMulFix(253, BASE8);

    var i;
    for (i=0; i<253; i++) {
        mulFix.e[i] <== pvkBits.out[i];
    }
    Ax  <== mulFix.out[0];
    Ay  <== mulFix.out[1];
}
