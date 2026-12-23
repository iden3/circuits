#!/bin/sh
#
# Collect the deployment artifacts of every compiled circuit found in a build
# directory.
#
# For each build/<circuit>/ that holds verification_key.json, circuit.wasm and
# circuit_final.zkey, it writes:
#
#   build/deployment/<circuit>/verification_key.json
#   build/deployment/<circuit>/circuit.wasm
#   build/deployment/<circuit>/circuit_final.zkey
#
# and, when the circuit also has a verifier.sol:
#
#   build/deployment/Groth16Verifier<Circuit>.sol
#
# where <Circuit> is the circuit directory name with its first letter in upper
# case and every character that is not valid in a Solidity identifier replaced
# by `_` (so authV4-8-32 becomes AuthV4_8_32). The Solidity contract inside is
# renamed from Groth16Verifier to that same name, so file and contract match.
# The per-circuit artifact directories keep their build names verbatim.

set -eu

usage() {
    echo "Usage:   $0 [BUILD_DIR] [DEPLOYMENT_DIR]" >&2
    echo "BUILD_DIR defaults to ./build, DEPLOYMENT_DIR to BUILD_DIR/deployment." >&2
    echo "Example: $0" >&2
    echo "Example: $0 build build/deployment" >&2
}

if [ "$#" -gt 2 ]; then
    usage
    exit 1
fi

case "${1:-}" in
    -h|--help) usage; exit 0 ;;
esac

BUILD_DIR="${1:-build}"
DEPLOYMENT_DIR="${2:-$BUILD_DIR/deployment}"

if [ ! -d "$BUILD_DIR" ]; then
    echo "$0: build directory '$BUILD_DIR' does not exist" >&2
    exit 1
fi

# Circuit name with the first letter upper-cased: authV4-8-32 -> AuthV4-8-32.
capitalize() {
    _first="$(printf '%s' "$1" | cut -c1 | tr '[:lower:]' '[:upper:]')"
    _rest="$(printf '%s' "$1" | cut -c2-)"
    printf '%s%s' "$_first" "$_rest"
}

mkdir -p "$DEPLOYMENT_DIR"

found=0
skipped=0

for dir in "$BUILD_DIR"/*/; do
    [ -d "$dir" ] || continue

    circuit="$(basename "$dir")"

    # Never treat the output directory as a circuit, as it lives in BUILD_DIR.
    [ "${dir%/}" != "${DEPLOYMENT_DIR%/}" ] || continue

    missing=""
    for artifact in verification_key.json circuit.wasm circuit_final.zkey; do
        [ -f "$dir$artifact" ] || missing="$missing $artifact"
    done

    if [ -n "$missing" ]; then
        echo "skip  $circuit (not a compiled circuit, missing:$missing)"
        skipped=$((skipped + 1))
        continue
    fi

    found=$((found + 1))

    target="$DEPLOYMENT_DIR/$circuit"
    mkdir -p "$target"
    for artifact in verification_key.json circuit.wasm circuit_final.zkey; do
        cp -f "$dir$artifact" "$target/$artifact"
    done
    echo "copy  $circuit -> $target/"

    if [ ! -f "${dir}verifier.sol" ]; then
        echo "warn  $circuit has no verifier.sol, no Solidity verifier emitted" >&2
        continue
    fi

    # `-` is not valid in a Solidity identifier, so it (and anything else
    # outside [A-Za-z0-9_]) becomes `_` in both the contract and the file name.
    name="Groth16Verifier$(capitalize "$circuit" | tr -c 'A-Za-z0-9_' '_')"
    sol="$DEPLOYMENT_DIR/$name.sol"

    if ! grep -q '^contract Groth16Verifier[[:space:]]*{' "${dir}verifier.sol"; then
        echo "$0: ${dir}verifier.sol has no 'contract Groth16Verifier {' declaration" >&2
        exit 1
    fi

    sed "s/^contract Groth16Verifier[[:space:]]*{/contract $name {/" \
        "${dir}verifier.sol" > "$sol"
    echo "copy  $circuit -> $sol (contract $name)"
done

echo
echo "$found circuit(s) collected into $DEPLOYMENT_DIR, $skipped directory(ies) skipped."
