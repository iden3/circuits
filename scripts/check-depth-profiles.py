#!/usr/bin/env python3
"""Check that a depth-profile vector set equals the default set with the
sibling-array tails shortened.

Usage: scripts/check-depth-profiles.py <testvectorgen-dir> <curve-dir> <profile>...
e.g.   scripts/check-depth-profiles.py testvectorgen testdata-bls12381 authV3-8-32

For every fixture under */<curve-dir>/<profile>/ it finds the default fixture
at the same relative path and asserts: every scalar field is equal, expOut is
deeply equal, and an array that is shorter than its default counterpart is its
prefix with only "0" entries cut from the tail. An array that is longer than
the default, or of equal length but different, is a failure.
"""
import json, os, sys

def walk(a, b, path, st, errs, in_exp):
    if isinstance(a, dict) and isinstance(b, dict):
        if a.keys() != b.keys():
            errs.append(f"{path}: key sets differ")
            return
        for k in a:
            walk(a[k], b[k], f"{path}.{k}", st, errs, in_exp or k == "expOut")
    elif isinstance(a, list) and isinstance(b, list):
        if in_exp:
            st["exp"] += 1
            if a != b:
                errs.append(f"{path}: expOut array differs")
            return
        if a and all(isinstance(x, list) for x in a):
            if len(a) != len(b):
                errs.append(f"{path}: nested array length differs")
                return
            for i, (x, y) in enumerate(zip(a, b)):
                walk(x, y, f"{path}[{i}]", st, errs, in_exp)
            return
        if len(b) > len(a):
            errs.append(f"{path}: profile array longer ({len(b)}) than default ({len(a)})")
        elif a[:len(b)] != b or any(x != "0" for x in a[len(b):]):
            errs.append(f"{path}: not default truncated of zero tail")
        elif len(a) != len(b) and all(isinstance(x, str) for x in a):
            st["arrays_short"] += 1
            st["lens"].setdefault(path.split(".")[-1].split("[")[0], set()).add(len(b))
        else:
            st["arrays_equal"] += 1
            st["lens"].setdefault(path.split(".")[-1].split("[")[0], set()).add(len(b))
    else:
        st["scalars"] += 1
        if a != b:
            errs.append(f"{path}: {a!r} != {b!r}")

def main():
    root, curve, *profiles = sys.argv[1:]
    bad = 0
    for prof in profiles:
        st = {"files": 0, "scalars": 0, "exp": 0, "arrays_short": 0, "arrays_equal": 0, "lens": {}}
        errs = []
        for dp, dn, fn in os.walk(root):
            if not dp.endswith(f"/{curve}/{prof}") and f"/{curve}/{prof}/" not in dp + "/":
                continue
            base = dp.split(f"/{curve}/{prof}")[0] + f"/{curve}"
            for f in fn:
                if not f.endswith(".json"):
                    continue
                pp = os.path.join(dp, f)
                rel = os.path.relpath(pp, os.path.join(base, prof))
                dp_ = os.path.join(base, rel)
                if not os.path.exists(dp_):
                    errs.append(f"{rel}: no default fixture")
                    continue
                st["files"] += 1
                walk(json.load(open(dp_)), json.load(open(pp)), rel, st, errs, False)
        print(f"{prof}: files={st['files']} scalars={st['scalars']} expOut_arrays={st['exp']} "
              f"shortened_arrays={st['arrays_short']} equal_arrays={st['arrays_equal']} errors={len(errs)}")
        for k, v in sorted(st["lens"].items()):
            print(f"   {k}: lengths {sorted(v)}")
        for e in errs[:30]:
            print("   FAIL", e)
        bad += len(errs)
    sys.exit(1 if bad else 0)

main()
