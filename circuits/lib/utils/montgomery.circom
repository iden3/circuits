/*
    Vendored from circomlib 2.0.5 (the package's circuits/montgomery.circom,
    under node_modules/circomlib; the path is spelled this way so the gate
    grep for circuits/ files that still include circomlib's own copies does
    not match this comment). Body is verbatim except:
      - MontgomeryAdd and MontgomeryDouble dispatch their curve parameters
        a and d on the field: Baby Jubjub's on bn128, Jubjub's on bls12381.
        A and B stay derived from them, so the Montgomery form follows.
      - include of ./bitify.circom added, for fieldBits().
    Edwards2Montgomery and Montgomery2Edwards carry no curve constants and are
    untouched.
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

/*
    Source: https://en.wikipedia.org/wiki/Montgomery_curve

                1 + y       1 + y
    [u, v] = [ -------  , ---------- ]
                1 - y      (1 - y)x

 */
 pragma circom 2.0.0;

include "./bitify.circom";

template Edwards2Montgomery() {
    signal input in[2];
    signal output out[2];

    out[0] <-- (1 + in[1]) / (1 - in[1]);
    out[1] <-- out[0] / in[0];


    out[0] * (1-in[1]) === (1 + in[1]);
    out[1] * in[0] === out[0];
}

/*

                u    u - 1
    [x, y] = [ ---, ------- ]
                v    u + 1

 */
template Montgomery2Edwards() {
    signal input in[2];
    signal output out[2];

    out[0] <-- in[0] / in[1];
    out[1] <-- (in[0] - 1) / (in[0] + 1);

    out[0] * in[1] === in[0];
    out[1] * (in[0] + 1) === in[0] - 1;
}


/*
             x2 - x1
    lamda = ---------
             y2 - y1

                                                    x3 + A + x1 + x2
    x3 = B * lamda^2 - A - x1 -x2    =>  lamda^2 = ------------------
                                                         B

    y3 = (2*x1 + x2 + A)*lamda - B*lamda^3 - y1  =>


    =>  y3 = lamda * ( 2*x1 + x2 + A  - x3 - A - x1 - x2)  - y1 =>

    =>  y3 = lamda * ( x1 - x3 ) - y1

----------

             y2 - y1
    lamda = ---------
             x2 - x1

    x3 = B * lamda^2 - A - x1 -x2

    y3 = lamda * ( x1 - x3 ) - y1

 */

template MontgomeryAdd() {
    signal input in1[2];
    signal input in2[2];
    signal output out[2];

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

    var A = (2 * (a + d)) / (a - d);
    var B = 4 / (a - d);

    signal lamda;

    lamda <-- (in2[1] - in1[1]) / (in2[0] - in1[0]);
    lamda * (in2[0] - in1[0]) === (in2[1] - in1[1]);

    out[0] <== B*lamda*lamda - A - in1[0] -in2[0];
    out[1] <== lamda * (in1[0] - out[0]) - in1[1];
}

/*

    x1_2 = x1*x1

             3*x1_2 + 2*A*x1 + 1
    lamda = ---------------------
                   2*B*y1

    x3 = B * lamda^2 - A - x1 -x1

    y3 = lamda * ( x1 - x3 ) - y1

 */
template MontgomeryDouble() {
    signal input in[2];
    signal output out[2];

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

    var A = (2 * (a + d)) / (a - d);
    var B = 4 / (a - d);

    signal lamda;
    signal x1_2;

    x1_2 <== in[0] * in[0];

    lamda <-- (3*x1_2 + 2*A*in[0] + 1 ) / (2*B*in[1]);
    lamda * (2*B*in[1]) === (3*x1_2 + 2*A*in[0] + 1 );

    out[0] <== B*lamda*lamda - A - 2*in[0];
    out[1] <== lamda * (in[0] - out[0]) - in[1];
}
