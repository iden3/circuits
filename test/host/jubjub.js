// Jubjub: twisted Edwards curve over BLS12-381's scalar field Fr, the analogue of
// Baby Jubjub (which lives over BN254's Fr and so does not exist on BLS12-381).
// Holds parameter values only; point arithmetic comes from circomlibjs / the tests.
//
// Curve equation (circomlib convention): a*x^2 + y^2 = 1 + d*x^2*y^2
//   NOTE: the zkcrypto/jubjub docs write `+d`, ark-ed-on-bls12-381 prose writes `-d`
//   for the same d; the form above is the one satisfied by the points below.
//
// Sources (both cross-checked; values re-validated in test/utils/jubjub.test.ts):
//  - zkcrypto/jubjub, src/lib.rs (https://github.com/zkcrypto/jubjub)
//      FULL_GENERATOR / AffinePoint::generator() = (u, v) with
//        u = 0x62edcbb8bf3787c88b0f03ddd60a8187caf55d1b29bf81afe4b3d35df1a7adfe
//        v = 11
//      (canonical limbs passed to Fq::from_raw, i.e. NOT Montgomery form);
//      SubgroupPoint::generator() = FULL_GENERATOR.clear_cofactor() = 8 * Generator.
//      src/fr.rs MODULUS: r = 0x0e7db4ea6533afa906673b0101343b00a6682093ccc81082d0970e5ed6f72cb7
//        = 6554484396890773809930967563523245729705921265872317281365359162392183254199
//  - arkworks-rs/algebra, curves/ed_on_bls12_381/src/curves/mod.rs
//      (https://github.com/arkworks-rs/algebra) COEFF_A = -1, COEFF_D identical to the
//      derived d below, cofactor 8, GENERATOR_X/GENERATOR_Y (a different prime-order
//      subgroup generator, checked in the tests to have order r).
//  - d = -(10240/10241) mod q, derived here (Zcash issue #2230).
const q = 52435875175126190479447740508185965837690552500527637822603658699938581184513n;

function inv(a) {
    let result = 1n;
    let base = ((a % q) + q) % q;
    let e = q - 2n;
    while (e > 0n) {
        if (e & 1n) result = (result * base) % q;
        base = (base * base) % q;
        e >>= 1n;
    }
    return result;
}

const subOrder = 6554484396890773809930967563523245729705921265872317281365359162392183254199n;

const JUBJUB = {
    a: q - 1n,
    d: (((-10240n * inv(10241n)) % q) + q) % q,
    Generator: [
        0x62edcbb8bf3787c88b0f03ddd60a8187caf55d1b29bf81afe4b3d35df1a7adfen,
        11n,
    ],
    // 8 * Generator = zkcrypto SubgroupPoint::generator(); generates the order-subOrder subgroup
    Base8: [
        28336281903124990867587793011069573392383982287722241916350956173377953689573n,
        39385640392217313770878525135509063452020585410343666726093009378539878503883n,
    ],
    order: 8n * subOrder,
    subOrder,
};

module.exports = { JUBJUB };
