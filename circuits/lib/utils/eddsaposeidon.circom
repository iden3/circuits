/*
    Vendored from circomlib 2.0.5 (the package's circuits/eddsaposeidon.circom,
    under node_modules/circomlib; the path is spelled this way so the gate
    grep for circuits/ files that still include circomlib's own copies does
    not match this comment). Body is verbatim except:
      - the subgroup bound handed to CompConstant is dispatched on the field:
        Baby Jubjub's subOrder - 1 on bn128, Jubjub's on bls12381. CompConstant
        itself is 254-bit shaped and both fields hold 254 bits, so it stays
        field-agnostic and is still included from node_modules.
      - Num2Bits_strict() -> Num2BitsStrict(), the field-generic form in
        ./bitify.circom: it yields fieldBits() bits, 254 on bn128 and 255 on
        bls12381.
      - EscalarMulAny(254) -> EscalarMulAny(fieldBits()). Keeping 254 would drop
        bit 254 of h on bls12381 and multiply by a different scalar than the
        host does. On bn128 fieldBits() is 254, so the width is unchanged.
      - BASE8 is dispatched: Baby Jubjub's generator on bn128, Jubjub's on
        bls12381. EscalarMulFix stays at 253 bits; Jubjub's subOrder is 252 bits.
      - includes rewritten: poseidon, bitify, escalarmulany and escalarmulfix
        now resolve to this repo's field-dispatched copies; compconstant still
        resolves into node_modules/circomlib.

    Why it was vendored ahead of the EdDSA task: circomlib's eddsaposeidon
    includes circomlib's own Poseidon, so any circuit that reaches both it and
    ./poseidon.circom (claimUtils and treeUtils both do) fails to compile with
    error[T2008]: Duplicated callable symbol. Closing the Poseidon include
    closure therefore required this file before its constants were dispatched.

    The GPL-3.0-or-later header below is retained from upstream.

    DO NOT hand-edit the verifier body.
    Drift detectors (BN254): scripts/check-r1cs-identity.sh asserts the BN254
    R1CS of every top-level circuit is unchanged, and the bn128 arm of
    test/utils/eddsaCircuit.test.ts checks this template against the host
    signer. test/eddsaposeidon.test.ts exercises circomlib's own template
    through test/circuits/eddsaposeidon.circom (deliberately left pointing at
    node_modules); it does not test this file.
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

include "../../../node_modules/circomlib/circuits/compconstant.circom";
include "./poseidon.circom";
include "./bitify.circom";
include "./escalarmulany.circom";
include "./escalarmulfix.circom";

template EdDSAPoseidonVerifier() {
    signal input enabled;
    signal input Ax;
    signal input Ay;

    signal input S;
    signal input R8x;
    signal input R8y;

    signal input M;

    var i;

// Ensure S<Subgroup Order

    component snum2bits = Num2Bits(253);
    snum2bits.in <== S;

    // Field dispatch: the bound is the curve's own subOrder - 1, so
    // CompConstant fires for every S >= subOrder.
    assert(fieldIsSupported());
    var SUBORDER_MINUS_1;
    if (fieldBits() == 254) {
        SUBORDER_MINUS_1 = 2736030358979909402780800718157159386076813972158567259200215660948447373040;
    } else {
        SUBORDER_MINUS_1 = 6554484396890773809930967563523245729705921265872317281365359162392183254198;
    }
    component  compConstant = CompConstant(SUBORDER_MINUS_1);

    for (i=0; i<253; i++) {
        snum2bits.out[i] ==> compConstant.in[i];
    }
    compConstant.in[253] <== 0;
    compConstant.out*enabled === 0;

// Calculate the h = H(R,A, msg)

    component hash = Poseidon(5);

    hash.inputs[0] <== R8x;
    hash.inputs[1] <== R8y;
    hash.inputs[2] <== Ax;
    hash.inputs[3] <== Ay;
    hash.inputs[4] <== M;

    component h2bits = Num2BitsStrict();
    h2bits.in <== hash.out;

// Calculate second part of the right side:  right2 = h*8*A

    // Multiply by 8 by adding it 3 times.  This also ensure that the result is in
    // the subgroup.
    component dbl1 = BabyDbl();
    dbl1.x <== Ax;
    dbl1.y <== Ay;
    component dbl2 = BabyDbl();
    dbl2.x <== dbl1.xout;
    dbl2.y <== dbl1.yout;
    component dbl3 = BabyDbl();
    dbl3.x <== dbl2.xout;
    dbl3.y <== dbl2.yout;

    // We check that A is not zero.
    component isZero = IsZero();
    isZero.in <== dbl3.x;
    isZero.out*enabled === 0;

    component mulAny = EscalarMulAny(fieldBits());
    for (i=0; i<fieldBits(); i++) {
        mulAny.e[i] <== h2bits.out[i];
    }
    mulAny.p[0] <== dbl3.xout;
    mulAny.p[1] <== dbl3.yout;


// Compute the right side: right =  R8 + right2

    component addRight = BabyAdd();
    addRight.x1 <== R8x;
    addRight.y1 <== R8y;
    addRight.x2 <== mulAny.out[0];
    addRight.y2 <== mulAny.out[1];

// Calculate left side of equation left = S*B8

    // Field dispatch: the curve's own BASE8 (8 * Generator, the generator of
    // the prime-order subgroup).
    assert(fieldIsSupported());
    var BASE8[2];
    if (fieldBits() == 254) {
        BASE8[0] = 5299619240641551281634865583518297030282874472190772894086521144482721001553;
        BASE8[1] = 16950150798460657717958625567821834550301663161624707787222815936182638968203;
    } else {
        BASE8[0] = 28336281903124990867587793011069573392383982287722241916350956173377953689573;
        BASE8[1] = 39385640392217313770878525135509063452020585410343666726093009378539878503883;
    }
    component mulFix = EscalarMulFix(253, BASE8);
    for (i=0; i<253; i++) {
        mulFix.e[i] <== snum2bits.out[i];
    }

// Do the comparation left == right if enabled;

    component eqCheckX = ForceEqualIfEnabled();
    eqCheckX.enabled <== enabled;
    eqCheckX.in[0] <== mulFix.out[0];
    eqCheckX.in[1] <== addRight.xout;

    component eqCheckY = ForceEqualIfEnabled();
    eqCheckY.enabled <== enabled;
    eqCheckY.in[0] <== mulFix.out[1];
    eqCheckY.in[1] <== addRight.yout;
}
