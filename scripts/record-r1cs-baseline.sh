#!/usr/bin/env bash
# Record the current BN254 R1CS hashes as the approved baseline for
# scripts/check-r1cs-identity.sh.
#
# Run this ONLY after deciding that an R1CS change is intended and reviewed.
# Every hash it writes is a promise that the circuits it names may be deployed
# only with freshly generated zkeys and verifying keys; recording a change you
# did not mean to make hides exactly what the gate exists to catch.
set -euo pipefail

ROOT="$(git rev-parse --show-toplevel)"
CIRCUITS_DIR="${R1CS_CIRCUITS_DIR:-circuits}"
OUT="${1:-$ROOT/scripts/r1cs-baseline-bn254.txt}"
cd "$ROOT"

LIB="$(python3 -c 'import json;print(json.load(open("package.json")).get("dependencies",{}).get("circomlib",""))')"
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT

{
  echo "# BN254 R1CS baseline for scripts/check-r1cs-identity.sh."
  echo "#"
  echo "# These hashes are an APPROVED, reviewed departure from master, not a"
  echo "# record of what master builds. Any circuit whose R1CS drifts from the"
  echo "# value here fails the gate. Deploying these circuits requires freshly"
  echo "# generated zkeys and verifying keys; the existing ones do not match."
  echo "#"
  echo "# Regenerate with scripts/record-r1cs-baseline.sh after reviewing the change."
  echo "# COMPILE_FAIL records a circuit that does not compile, so that a newly"
  echo "# broken or newly fixed circuit is still surfaced."
  echo "#"
  echo "# circomlib: $LIB"
  echo "# circom: $(circom --version 2>&1 | head -n 1)"
  echo "# recorded: $(date -u +%Y-%m-%d)"
  echo
  find "$ROOT/$CIRCUITS_DIR" -name '*.circom' | sort | while IFS= read -r f; do
    grep -q '^[[:space:]]*component[[:space:]]\+main' "$f" || continue
    c="${f#"$ROOT/$CIRCUITS_DIR/"}"; n="${c%.circom}"; b="$(basename "$n")"
    d="$WORK/$n"; mkdir -p "$d"
    if circom "$CIRCUITS_DIR/$c" --r1cs --prime bn128 -o "$d" >"$d/log" 2>&1; then
      printf '%s  %s\n' "$(sha256sum "$d/$b.r1cs" | cut -d' ' -f1)" "$n"
    else
      printf '%s  %s\n' "COMPILE_FAIL" "$n"
    fi
  done
} > "$OUT"

echo "Wrote $OUT:" >&2
grep -c '^[0-9a-f]' "$OUT" | sed 's/^/  hashes recorded: /' >&2
grep -c '^COMPILE_FAIL' "$OUT" | sed 's/^/  compile failures recorded: /' >&2
