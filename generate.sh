#!/bin/sh

set -e

generate_proof() {
  CIRCUIT="$(pwd)/build/$1"

  snarkjs groth16 fullprove $CIRCUIT/input.json $CIRCUIT/circuit.wasm $CIRCUIT/circuit_final.zkey $CIRCUIT/proof.json $CIRCUIT/public.json

  snarkjs groth16 verify $CIRCUIT/verification_key.json $CIRCUIT/public.json $CIRCUIT/proof.json
}

generate_proof $1
