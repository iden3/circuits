#!/usr/bin/env bash
# Gate: the BN254 constraint system of every top-level circuit must match a
# known-good reference. Deployed on-chain verifiers depend on it; any R1CS
# change invalidates existing zkeys and verifying keys.
#
# TWO MODES, chosen by whether scripts/r1cs-baseline-bn254.txt exists:
#
#   baseline mode  Compare each circuit against the hash recorded in that file.
#                  Used on a branch whose R1CS change is intentional and already
#                  reviewed: the recorded hashes ARE the approved change, so any
#                  further drift still fails. The file records the circomlib it
#                  was approved against; if the dependency moves, the baseline is
#                  stale and the gate fails rather than vouching for it.
#
#   merge-base     Compare against the merge base with master, compiling each
#                  side against its OWN circomlib so a dependency-induced change
#                  is caught rather than hidden. This is the mode for ordinary
#                  branches, which must not change the R1CS at all.
#
# Verdicts per circuit:
#   IDENTICAL  matches the reference                           -> ok
#   DIVERGED   compiled, different sha256                      -> FAIL
#   ONE-SIDED  compiles here but not there, or the reverse     -> FAIL
#   SKIPPED    fails to compile on both sides (pre-existing)   -> reported
# Zero IDENTICAL circuits is a FAIL (a gate that compares nothing proves nothing),
# and so is fewer than MIN_IDENTICAL (a floor against partial vacuity).
#
# SCOPE: this proves no change alters the BN254 R1CS, whether from circuit source
# or from circomlib. The `circom` binary is shared in merge-base mode, so a
# compiler upgrade is invisible there; its version is printed. In baseline mode a
# compiler upgrade that changed the R1CS WOULD be caught, because the recorded
# hashes are absolute.
#
# Needs `circom` on PATH, and in merge-base mode full git history
# (actions/checkout fetch-depth: 0).
set -euo pipefail

ROOT="$(git rev-parse --show-toplevel)"
CIRCUITS_DIR="${R1CS_CIRCUITS_DIR:-circuits}"   # relative to ROOT; override only to test the gate
BASE_REF="${R1CS_BASE_REF:-}"                   # override only to test the gate
BASELINE="${R1CS_BASELINE:-$ROOT/scripts/r1cs-baseline-bn254.txt}"
# Floor on IDENTICAL circuits. Current target set: 12 targets, 11 identical, 1 skipped.
# RAISE THIS when production circuits are added, or the floor rots into a no-op.
MIN_IDENTICAL=11

cd "$ROOT"

# The circomlib this tree asks for.
dep_spec() { # <ref|-> ; "-" means the working tree
  if [ "$1" = "-" ]; then cat package.json; else git show "$1:package.json"; fi \
    | python3 -c 'import json,sys; print(json.load(sys.stdin).get("dependencies",{}).get("circomlib",""))'
}
CIRCOMLIB_HEAD="$(dep_spec -)"

WORK="$(mktemp -d)"
cleanup() { git worktree remove --force "$WORK/base" >/dev/null 2>&1 || true; git worktree prune; rm -rf "$WORK"; }
trap cleanup EXIT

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

MODE=baseline
[ -f "$BASELINE" ] || MODE=mergebase

if [ "$MODE" = baseline ]; then
  echo "Comparing working tree (HEAD $(git rev-parse --short HEAD)) against ${BASELINE#"$ROOT/"}; circom: $(circom --version 2>&1 | head -n 1)"
  # The baseline vouches for one circomlib. If the dependency moved, the recorded
  # hashes were approved for a different library and must be re-reviewed.
  BASELINE_LIB="$(sed -n 's/^# circomlib: //p' "$BASELINE" | head -n 1)"
  if [ "$BASELINE_LIB" != "$CIRCOMLIB_HEAD" ]; then
    echo "FAIL: baseline was recorded for circomlib '$BASELINE_LIB' but this tree asks for '$CIRCOMLIB_HEAD'" >&2
    echo "      Re-review the R1CS change and regenerate with scripts/record-r1cs-baseline.sh" >&2
    exit 1
  fi
  echo "Baseline approved for circomlib '$BASELINE_LIB'."
else
  if [ -z "$BASE_REF" ]; then
    for cand in master origin/master; do
      if git rev-parse --verify --quiet "$cand^{commit}" >/dev/null; then BASE_REF="$cand"; break; fi
    done
  fi
  [ -n "$BASE_REF" ] || { echo "FATAL: neither master nor origin/master exists" >&2; exit 2; }
  BASE="$(git merge-base "$BASE_REF" HEAD)" || {
    echo "FATAL: no merge base with $BASE_REF (shallow clone? use fetch-depth: 0)" >&2; exit 2; }
  echo "Comparing working tree (HEAD $(git rev-parse --short HEAD)) against merge base ${BASE:0:7} with $BASE_REF; circom: $(circom --version 2>&1 | head -n 1)"

  CIRCOMLIB_BASE="$(dep_spec "$BASE")"
  if [ "$CIRCOMLIB_BASE" != "$CIRCOMLIB_HEAD" ]; then
    echo "circomlib differs: base '$CIRCOMLIB_BASE' vs head '$CIRCOMLIB_HEAD'; each side uses its own."
  fi

  git worktree add --detach "$WORK/base" "$BASE" >/dev/null
  # a worktree has no node_modules; circomlib includes resolve through it
  if [ "$CIRCOMLIB_BASE" = "$CIRCOMLIB_HEAD" ]; then
    ln -s "$ROOT/node_modules" "$WORK/base/node_modules"
  else
    # install the base's circomlib, then mirror the rest of node_modules
    mkdir -p "$WORK/baselib" "$WORK/base/node_modules"
    ( cd "$WORK/baselib" && npm init -y >/dev/null 2>&1 \
      && npm install --no-audit --no-fund --silent "circomlib@$CIRCOMLIB_BASE" ) >/dev/null
    [ -d "$WORK/baselib/node_modules/circomlib" ] || {
      echo "FATAL: could not install the base circomlib '$CIRCOMLIB_BASE'" >&2; exit 2; }
    for e in "$ROOT"/node_modules/*; do
      ln -sfn "$e" "$WORK/base/node_modules/$(basename "$e")"
    done
    ln -sfn "$WORK/baselib/node_modules/circomlib" "$WORK/base/node_modules/circomlib"
  fi
fi

baseline_entry() { # <circuit name> -> recorded sha256 or COMPILE_FAIL or empty
  awk -v want="$1" '!/^[[:space:]]*#/ && NF >= 2 && $2 == want { print $1; exit }' "$BASELINE"
}

identical=0; failed=0; skipped=0
for c in "${TARGETS[@]}"; do
  n="${c%.circom}"; b="$(basename "$n")"   # n may carry a subdirectory
  h_ok=0; b_ok=0
  compile "$ROOT" "$c" "$WORK/head/$n" && h_ok=1
  [ $h_ok = 1 ] && hs="$(sha256sum "$WORK/head/$n/$b.r1cs" | cut -d' ' -f1)" || hs=COMPILE_FAIL

  if [ "$MODE" = baseline ]; then
    bs="$(baseline_entry "$n")"
    if [ -z "$bs" ]; then
      echo "ONE-SIDED  $n  (not in the baseline; a new circuit needs its hash recorded and reviewed)"
      failed=$((failed+1)); continue
    fi
    b_ok=1; [ "$bs" = COMPILE_FAIL ] && b_ok=0
  else
    compile "$WORK/base" "$c" "$WORK/basebuild/$n" && b_ok=1
    [ $b_ok = 1 ] && bs="$(sha256sum "$WORK/basebuild/$n/$b.r1cs" | cut -d' ' -f1)" || bs=COMPILE_FAIL
  fi

  if [ $h_ok = 0 ] && [ $b_ok = 0 ]; then
    echo "SKIPPED    $n  (fails to compile on both sides: pre-existing breakage)"
    skipped=$((skipped+1))
  elif [ $h_ok != $b_ok ]; then
    side=HEAD; [ $h_ok = 1 ] && side=reference
    echo "ONE-SIDED  $n  (does not compile on $side)"
    [ $h_ok = 0 ] && tail -n 5 "$WORK/head/$n/compile.log" | sed 's/\x1b\[[0-9;]*m//g; s/^/             /'
    failed=$((failed+1))
  elif [ "$hs" = "$bs" ]; then
    echo "IDENTICAL  $n  ${hs:0:16}"
    identical=$((identical+1))
  else
    echo "DIVERGED   $n  reference=${bs:0:16} head=${hs:0:16}"
    failed=$((failed+1))
  fi
done

# A baseline entry naming a circuit that no longer exists is a silent loss of
# coverage: the gate would keep passing while the circuit went away unreviewed.
if [ "$MODE" = baseline ]; then
  while IFS= read -r name; do
    [ -n "$name" ] || continue
    found=0
    for c in "${TARGETS[@]}"; do [ "${c%.circom}" = "$name" ] && { found=1; break; }; done
    if [ $found = 0 ]; then
      echo "ONE-SIDED  $name  (in the baseline but no longer a circuit here)"
      failed=$((failed+1))
    fi
  done < <(awk '!/^[[:space:]]*#/ && NF >= 2 { print $2 }' "$BASELINE")
fi

echo "---- identical=$identical diverged/one-sided=$failed skipped=$skipped of ${#TARGETS[@]} targets"
# Vacuity means nothing was compared at all. A run where every comparison came
# back DIVERGED compared plenty; it is a divergence failure, not a vacuous one.
if [ $((identical + failed)) -eq 0 ]; then
  echo "FAIL: zero circuits were successfully compared; the gate would be vacuous" >&2
  exit 1
fi
if [ "$failed" -ne 0 ]; then
  if [ "$MODE" = baseline ]; then
    echo "FAIL: BN254 R1CS differs from the recorded baseline" >&2
    echo "      If the change is intended, review it and re-record with scripts/record-r1cs-baseline.sh" >&2
  else
    echo "FAIL: BN254 R1CS changed (or breakage appeared/was repaired) relative to the merge base" >&2
  fi
  exit 1
fi
if [ "$identical" -lt "$MIN_IDENTICAL" ]; then
  echo "FAIL: only $identical circuits compared identical; expected at least $MIN_IDENTICAL" >&2
  exit 1
fi
if [ "$MODE" = baseline ]; then
  echo "OK: BN254 R1CS matches the recorded baseline for all compilable circuits"
else
  echo "OK: BN254 R1CS identical to merge base for all compilable circuits"
fi
