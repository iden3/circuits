pragma circom 2.1.1;

include "../../node_modules/circomlib/circuits/poseidon.circom";

// Arity 6 is the widest Poseidon this repo instantiates (see spongeHash.circom);
// together with the arity-2 harness it pins both ends of the per-t constant table.
component main = Poseidon(6);
