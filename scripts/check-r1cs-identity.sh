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
# Zero IDENTICAL circuits is a FAIL (a gate that compares nothing proves nothing),
# and so is fewer than MIN_IDENTICAL (a floor against partial vacuity).
#
# SCOPE (what this gate does and does not prove): it proves that no SOURCE change
# in this branch alters the BN254 R1CS, holding the toolchain fixed. Both sides
# share the same node_modules (circomlib) and the same `circom` binary, so a
# circomlib bump or a compiler upgrade changes both sides identically and is
# INVISIBLE here, even though it would invalidate deployed zkeys. Mitigation: the
# compiler version is printed, and a package-lock.json change vs the merge base
# warns (and FAILS if it touches circomlib).
#
# Needs full git history (actions/checkout fetch-depth: 0) and `circom` on PATH.
# HEAD side is the current working tree; base side is a throwaway worktree.
set -euo pipefail

ROOT="$(git rev-parse --show-toplevel)"
CIRCUITS_DIR="${R1CS_CIRCUITS_DIR:-circuits}"   # relative to ROOT; override only to test the gate
BASE_REF="${R1CS_BASE_REF:-}"                 # override only to test the gate
# Floor on IDENTICAL circuits. Current target set: 12 targets, 11 identical, 1 skipped.
# RAISE THIS when production circuits are added, or the floor rots into a no-op.
MIN_IDENTICAL=11

cd "$ROOT"

if [ -z "$BASE_REF" ]; then
  for cand in master origin/master; do
    if git rev-parse --verify --quiet "$cand^{commit}" >/dev/null; then BASE_REF="$cand"; break; fi
  done
fi
[ -n "$BASE_REF" ] || { echo "FATAL: neither master nor origin/master exists" >&2; exit 2; }
BASE="$(git merge-base "$BASE_REF" HEAD)" || {
  echo "FATAL: no merge base with $BASE_REF (shallow clone? use fetch-depth: 0)" >&2; exit 2; }
echo "Comparing working tree (HEAD $(git rev-parse --short HEAD)) against merge base ${BASE:0:7} with $BASE_REF; circom: $(circom --version 2>&1 | head -n 1)"

deps_fail=0
if ! git diff --quiet "$BASE" HEAD -- package-lock.json; then
  echo "################################################################" >&2
  echo "WARNING: package-lock.json changed versus the merge base." >&2
  echo "This gate holds node_modules FIXED (shared by both sides), so it" >&2
  echo "CANNOT see an R1CS change induced by a dependency version change." >&2
  echo "################################################################" >&2
  circomlib_entry() { git show "$1:package-lock.json" 2>/dev/null | grep -A4 '"node_modules/circomlib"' || true; }
  if [ "$(circomlib_entry "$BASE")" != "$(circomlib_entry HEAD)" ]; then
    echo "FAIL: the lockfile diff touches circomlib, whose templates are compiled into" >&2
    echo "these circuits. Verify R1CS identity against the base lockfile by hand." >&2
    deps_fail=1
  fi
fi

WORK="$(mktemp -d)"
cleanup() { git worktree remove --force "$WORK/base" >/dev/null 2>&1 || true; git worktree prune; rm -rf "$WORK"; }
trap cleanup EXIT

git worktree add --detach "$WORK/base" "$BASE" >/dev/null
# a worktree has no node_modules; circomlib includes resolve through it
ln -s "$ROOT/node_modules" "$WORK/base/node_modules"

# every circuit carrying `component main` is a target
# (recursive; paths kept relative to $CIRCUITS_DIR; no mapfile, bash 3.2 compatible)
TARGETS=()
while IFS= read -r t; do
  TARGETS+=("$t")
done < <(
  find "$ROOT/$CIRCUITS_DIR" -name '*.circom' | sort | while IFS= read -r f; do
    grep -q '^[[:space:]]*component[[:space:]]\+main' "$f" && echo "${f#"$ROOT/$CIRCUITS_DIR/"}"
  done
)

compile() { # <tree> <circuit file> <outdir>; returns circom's status
  mkdir -p "$3"
  ( cd "$1" && circom "$CIRCUITS_DIR/$2" --r1cs --prime bn128 -o "$3" ) >"$3/compile.log" 2>&1
}

identical=0; failed=0; skipped=0
for c in "${TARGETS[@]}"; do
  n="${c%.circom}"; b="$(basename "$n")"   # n may carry a subdirectory
  h_ok=0; b_ok=0
  compile "$ROOT" "$c" "$WORK/head/$n" && h_ok=1
  compile "$WORK/base" "$c" "$WORK/basebuild/$n" && b_ok=1
  if [ $h_ok = 0 ] && [ $b_ok = 0 ]; then
    echo "SKIPPED    $n  (fails to compile on both sides: pre-existing breakage)"
    skipped=$((skipped+1))
  elif [ $h_ok != $b_ok ]; then
    side=HEAD; [ $h_ok = 1 ] && side=base
    echo "ONE-SIDED  $n  (does not compile on $side)"
    tail -n 5 "$WORK/$([ $side = HEAD ] && echo head || echo basebuild)/$n/compile.log" | sed 's/\x1b\[[0-9;]*m//g; s/^/             /'
    failed=$((failed+1))
  else
    hs="$(sha256sum "$WORK/head/$n/$b.r1cs" | cut -d' ' -f1)"
    bs="$(sha256sum "$WORK/basebuild/$n/$b.r1cs" | cut -d' ' -f1)"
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
if [ "$identical" -lt "$MIN_IDENTICAL" ]; then
  echo "FAIL: only $identical circuits compared identical; expected at least $MIN_IDENTICAL" >&2
  exit 1
fi
if [ "$deps_fail" -ne 0 ]; then
  echo "FAIL: circomlib changed in package-lock.json; this gate cannot vouch for the R1CS" >&2
  exit 1
fi
if [ "$failed" -ne 0 ]; then
  echo "FAIL: BN254 R1CS changed (or breakage appeared/was repaired) relative to the merge base" >&2
  exit 1
fi
echo "OK: BN254 R1CS identical to merge base for all compilable circuits"
