pragma circom 2.1.1;

include "../../../node_modules/circomlib/circuits/bitify.circom";
// nbits(); also reached transitively via bitify -> comparators, included
// explicitly so the dependency is visible.
include "../../../node_modules/circomlib/circuits/binsum.circom";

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

// 1 iff the scalar field is bn128 or bls12381. Bit width does not identify a
// field (vesta and pallas are 255 bits, grumpkin is 254), so this compares p-1
// itself. Dispatch sites guard with assert(fieldIsSupported()) and then select
// on fieldBits(), which is sound because only those two fields get past it.
function fieldIsSupported() {
    var pm1 = -1;
    var bn254 = 21888242871839275222246405745257275088548364400416034343698204186575808495616;
    var bls12381 = 52435875175126190479447740508185965837690552500527637822603658699938581184512;
    return pm1 == bn254 || pm1 == bls12381;
}

// Field-generic Num2Bits_strict: decomposes in into fieldBits() bits and
// proves the decomposition is canonical (value < p), so in and in+p cannot
// both decompose.
template Num2BitsStrict() {
    signal input in;
    signal output out[fieldBits()];

    component n2b = Num2Bits(fieldBits());
    component alias = AliasCheckField();
    in ==> n2b.in;

    for (var i = 0; i < fieldBits(); i++) {
        n2b.out[i] ==> out[i];
        n2b.out[i] ==> alias.in[i];
    }

    // CompConstantField walks compBits() bits; on bls12381 that is one more
    // than fieldBits(). The pad bits are a LIVE comparison input (p-1 has bit
    // 254 set and bit 255 clear), so each is fixed to the constant 0 by a real
    // constraint, never left as a free signal. Empty loop on bn128.
    for (var i = fieldBits(); i < compBits(); i++) {
        alias.in[i] <== 0;
    }
}

// Width CompConstantField works over: fieldBits() rounded up to an even number,
// because the comparison walks the input two bits at a time.
// 254 on bn128 (already even), 256 on bls12381 (255 is odd).
// On bls12381 the top bit is always 0 for a field element, since p < 2^255.
function compBits() {
    return fieldBits() + (fieldBits() % 2);
}

// The constants circomlib's CompConstant hardcodes for a 254-bit field,
// re-derived from the width. All three are also the out bit index's source:
// the answer is bit compPairs(width) of the accumulated sum.
//
// compPairs: the comparison walks two bits at a time. Upstream: 127 for 254.
function compPairs(width) {
    return width \ 2;
}

// compInitB: at pair i the recurrence has a = 2^i and b = 2^(pairs+1) - 2^i,
// so b must start at 2^(pairs+1) - 1. Upstream: (1 << 128) - 1 for pairs = 127.
function compInitB(pairs) {
    return (2 ** (pairs + 1)) - 1;
}

// compSumBits: each pair contributes at most 2^(pairs+1), so the accumulated
// sum is below pairs * 2^(pairs+1) < 2^(pairs + 1 + nbits(pairs)). The answer
// is bit `pairs` of that sum. Upstream: Num2Bits(135) for pairs = 127.
function compSumBits(pairs) {
    return pairs + 1 + nbits(pairs);
}

// Field-generic circomlib CompConstant: returns 1 if in (in binary) > ct.
//
// Upstream processes exactly 254 bits as 127 pairs; here the width comes from
// the prime. A wrong derivation would still compile and still prove, it would
// just compare the wrong thing, so the derived values are pinned below against
// the constants upstream hardcodes.
template CompConstantField(ct) {
    var pairs = compPairs(compBits());

    // Compile-time guard. Fed the 254-bit width, the very formulas used below
    // must reproduce circomlib's four hardcoded values exactly. A derivation
    // that drifts still compiles and still proves -- it just compares the wrong
    // thing -- so it has to fail loudly here instead.
    assert(compPairs(254) == 127);                            // 127 pairs
    assert(compInitB(compPairs(254)) == (1 << 128) - 1);      // initial b
    assert(compSumBits(compPairs(254)) == 135);               // Num2Bits(135)
    // The fourth value, upstream's out bit index 127, gets no assert of its
    // own: the index IS `pairs`, so any assert on it would restate the first
    // guard. It is pinned by the differential vectors in
    // test/utils/bitify.test.ts, not here. Three guards, four values.
    // ...and the padded width must really split into whole pairs.
    assert(pairs * 2 == compBits());

    signal input in[compBits()];
    signal output out;

    signal parts[pairs];
    signal sout;

    var clsb;
    var cmsb;
    var slsb;
    var smsb;

    var sum = 0;

    var b = compInitB(pairs);
    var a = 1;
    var e = 1;
    var i;

    for (i = 0; i < pairs; i++) {
        clsb = (ct >> (i*2)) & 1;
        cmsb = (ct >> (i*2+1)) & 1;
        slsb = in[i*2];
        smsb = in[i*2+1];

        if ((cmsb==0)&&(clsb==0)) {
            parts[i] <== -b*smsb*slsb + b*smsb + b*slsb;
        } else if ((cmsb==0)&&(clsb==1)) {
            parts[i] <== a*smsb*slsb - a*slsb + b*smsb - a*smsb + a;
        } else if ((cmsb==1)&&(clsb==0)) {
            parts[i] <== b*smsb*slsb - a*smsb + a;
        } else {
            parts[i] <== -a*smsb*slsb + a;
        }

        sum = sum + parts[i];

        b = b -e;
        a = a +e;
        e = e*2;
    }

    sout <== sum;

    component num2bits = Num2Bits(compSumBits(pairs));

    num2bits.in <== sout;

    out <== num2bits.out[pairs];
}

// Soundness check that in[] (little-endian bits) encodes a value < p, i.e.
// <= p-1. CompConstantField(-1) compares against p-1 of the field being
// compiled (a different constant per prime, by design) and returns 1 if
// in > p-1; that output is constrained to 0.
template AliasCheckField() {
    signal input in[compBits()];

    component cmp = CompConstantField(-1);
    for (var i = 0; i < compBits(); i++) {
        in[i] ==> cmp.in[i];
    }

    cmp.out === 0;
}
