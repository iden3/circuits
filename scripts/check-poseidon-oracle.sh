#!/usr/bin/env bash
# Gate: the repo's Poseidon (host side, built from the extracted constants in
# test/host/constants/) must agree digest-for-digest with mdehoog/poseidon, which
# computes from ITS OWN embedded constants. Agreement proves the extraction was
# faithful. The Go program never reads this repo's JSON; do not change that.
# Needs Go and node_modules. Exits non-zero on any mismatch.
set -euo pipefail

ROOT="$(git rev-parse --show-toplevel)"
ORACLE="$ROOT/scripts/poseidon-oracle"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

echo "Go: $(go version)"
cd "$ORACLE"
fail=0
for curve in bls12381 bn254; do
  go run . "$curve" > "$TMP/$curve.go.txt"
  node host-digests.js "$curve" > "$TMP/$curve.js.txt"
  n=$(wc -l < "$TMP/$curve.go.txt")
  [ "$n" -gt 0 ] || { echo "FATAL: oracle produced no digests for $curve" >&2; exit 2; }
  if diff "$TMP/$curve.go.txt" "$TMP/$curve.js.txt" > "$TMP/$curve.diff"; then
    echo "$curve: $n/$n digests agree"
  else
    echo "$curve: MISMATCH (< oracle, > repo)"; cat "$TMP/$curve.diff"; fail=1
  fi
done
[ "$fail" -eq 0 ] || { echo "FAIL"; exit 1; }
echo "OK"
