# Poseidon oracle

Verification tool, not a dependency: nothing in the repo imports it, and it has its own
`go.mod`, separate from the repo's Go modules.

`main.go` prints Poseidon digests (decimal, one per line) computed by
[mdehoog/poseidon](https://github.com/mdehoog/poseidon), pinned in `go.mod` to commit
`ba6c393a580244523ff5738c05a522b9d464c64a`, using the constants embedded in that package.
It never reads this repo's extracted JSON, which is what makes agreement meaningful.

`host-digests.js` prints the same vectors from `test/host/poseidon.js`.
`../check-poseidon-oracle.sh` diffs the two for BLS12-381 and BN254 and fails on any mismatch.

    ./scripts/check-poseidon-oracle.sh
