#!/usr/bin/env bash
# Gate: the BN254 constraint system of every top-level circuit must be
# byte-identical to the merge base with master. Deployed on-chain verifiers
# depend on it; any R1CS change invalidates existing zkeys and verifying keys.
#
# Verdicts per circuit:
#   IDENTICAL  compiled on both sides, same sha256
#   DIVERGED   compiled on both sides, different sha256        -> FAIL
#   ONE-SIDED  compiles on only one side                       -> FAIL
#   SKIPPED    fails to compile on both sides (pre-existing)   -> reported
# Zero IDENTICAL circuits is a FAIL (a gate that compares nothing proves nothing).
#
# Needs full git history (actions/checkout fetch-depth: 0) and `circom` on PATH.
# HEAD side is the current working tree; base side is a throwaway worktree.
set -euo pipefail

ROOT="$(git rev-parse --show-toplevel)"
CIRCUITS_DIR="${R1CS_CIRCUITS_DIR:-circuits}"   # relative to ROOT; override only to test the gate
BASE_REF="${R1CS_BASE_REF:-}"

cd "$ROOT"

if [ -z "$BASE_REF" ]; then
  for cand in master origin/master; do
    if git rev-parse --verify --quiet "$cand^{commit}" >/dev/null; then BASE_REF="$cand"; break; fi
  done
fi
[ -n "$BASE_REF" ] || { echo "FATAL: neither master nor origin/master exists" >&2; exit 2; }
BASE="$(git merge-base "$BASE_REF" HEAD)" || {
  echo "FATAL: no merge base with $BASE_REF (shallow clone? use fetch-depth: 0)" >&2; exit 2; }
echo "Comparing working tree (HEAD $(git rev-parse --short HEAD)) against merge base ${BASE:0:7} with $BASE_REF"

WORK="$(mktemp -d)"
cleanup() { git worktree remove --force "$WORK/base" >/dev/null 2>&1 || true; git worktree prune; rm -rf "$WORK"; }
trap cleanup EXIT

git worktree add --detach "$WORK/base" "$BASE" >/dev/null 2>&1
# a worktree has no node_modules; circomlib includes resolve through it
ln -s "$ROOT/node_modules" "$WORK/base/node_modules"

# every circuit carrying `component main` is a target
mapfile -t TARGETS < <(
  for f in "$ROOT/$CIRCUITS_DIR"/*.circom; do
    [ -e "$f" ] && grep -q '^[[:space:]]*component[[:space:]]\+main' "$f" && basename "$f"
  done | sort
)

compile() { # <tree> <circuit file> <outdir>; returns circom's status
  mkdir -p "$3"
  ( cd "$1" && circom "$CIRCUITS_DIR/$2" --r1cs --prime bn128 -o "$3" ) >"$3/$2.log" 2>&1
}

identical=0; failed=0; skipped=0
for c in "${TARGETS[@]}"; do
  n="${c%.circom}"
  h_ok=0; b_ok=0
  compile "$ROOT" "$c" "$WORK/head" && h_ok=1
  compile "$WORK/base" "$c" "$WORK/basebuild" && b_ok=1
  if [ $h_ok = 0 ] && [ $b_ok = 0 ]; then
    echo "SKIPPED    $n  (fails to compile on both sides: pre-existing breakage)"
    skipped=$((skipped+1))
  elif [ $h_ok != $b_ok ]; then
    side=HEAD; [ $h_ok = 1 ] && side=base
    echo "ONE-SIDED  $n  (does not compile on $side)"
    tail -n 5 "$WORK/$([ $side = HEAD ] && echo head || echo basebuild)/$c.log" | sed 's/\x1b\[[0-9;]*m//g; s/^/             /'
    failed=$((failed+1))
  else
    hs="$(sha256sum "$WORK/head/$n.r1cs" | cut -d' ' -f1)"
    bs="$(sha256sum "$WORK/basebuild/$n.r1cs" | cut -d' ' -f1)"
    if [ "$hs" = "$bs" ]; then
      echo "IDENTICAL  $n  ${hs:0:16}"
      identical=$((identical+1))
    else
      echo "DIVERGED   $n  base=${bs:0:16} head=${hs:0:16}"
      failed=$((failed+1))
    fi
  fi
done

echo "---- identical=$identical diverged/one-sided=$failed skipped=$skipped of ${#TARGETS[@]} targets"
if [ "$identical" -eq 0 ]; then
  echo "FAIL: zero circuits were successfully compared; the gate would be vacuous" >&2
  exit 1
fi
if [ "$failed" -ne 0 ]; then
  echo "FAIL: BN254 R1CS changed (or breakage appeared/was repaired) relative to the merge base" >&2
  exit 1
fi
echo "OK: BN254 R1CS identical to merge base for all compilable circuits"
