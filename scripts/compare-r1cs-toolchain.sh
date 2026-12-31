#!/usr/bin/env bash
# Print "<sha256>  <circuit>" for every top-level circuit, compiled from the
# current working tree at a given prime.
#
# Unlike scripts/check-r1cs-identity.sh, which holds node_modules FIXED and so
# cannot see an R1CS change caused by a dependency swap, this script compiles
# whatever circomlib the tree resolves to right now. Run it once per toolchain
# and diff the two outputs to decide whether a circomlib change is safe for
# deployed verifiers.
#
#   ./scripts/compare-r1cs-toolchain.sh /tmp/before bn128
#   # swap node_modules/circomlib, then:
#   ./scripts/compare-r1cs-toolchain.sh /tmp/after  bn128
#   diff /tmp/before.txt /tmp/after.txt
set -uo pipefail
OUT="${1:?usage: $0 <outdir> [prime]}"
PRIME="${2:-bn128}"
ROOT="$(git rev-parse --show-toplevel)"
mkdir -p "$OUT"; cd "$ROOT"
grep -rl '^[[:space:]]*component[[:space:]]\+main' circuits --include='*.circom' | sort | while read -r f; do
  n="${f#circuits/}"; n="${n%.circom}"; b="$(basename "$n")"
  d="$OUT/$n"; mkdir -p "$d"
  if circom "$f" --r1cs --prime "$PRIME" -o "$d" >"$d/compile.log" 2>&1; then
    echo "$(sha256sum "$d/$b.r1cs" | cut -d' ' -f1)  $n"
  else
    echo "COMPILE_FAIL                                                      $n"
  fi
done
