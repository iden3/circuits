// Independent oracle: prints Poseidon digests computed by mdehoog/poseidon from
// ITS OWN embedded constants. It never reads this repo's extracted JSON.
// Verification tool only; nothing in the repo imports it.
//
// Usage: go run . [bls12381|bn254]   (default bls12381)
// Output: one decimal digest per line, vectors in the order defined by vectors().
package main

import (
	"fmt"
	"math/big"
	"os"

	bls "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	bn "github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/mdehoog/poseidon/poseidon"
)

// vectors must stay identical to vectors() in scripts/poseidon-oracle/host-digests.js:
// for each input count n = 1..16: [1..n], n zeros, n copies of p-1.
func vectors(p *big.Int) [][]*big.Int {
	pm1 := new(big.Int).Sub(p, big.NewInt(1))
	var out [][]*big.Int
	for n := 1; n <= 16; n++ {
		seq, zeros, max := make([]*big.Int, n), make([]*big.Int, n), make([]*big.Int, n)
		for i := 0; i < n; i++ {
			seq[i] = big.NewInt(int64(i + 1))
			zeros[i] = big.NewInt(0)
			max[i] = new(big.Int).Set(pm1)
		}
		out = append(out, seq, zeros, max)
	}
	return out
}

func run[E poseidon.Element[E]](p *big.Int) {
	for _, in := range vectors(p) {
		h, err := poseidon.Hash[E](in)
		if err != nil {
			fmt.Fprintln(os.Stderr, "poseidon:", err)
			os.Exit(1)
		}
		fmt.Println(h.String())
	}
}

func main() {
	curve := "bls12381"
	if len(os.Args) > 1 {
		curve = os.Args[1]
	}
	switch curve {
	case "bls12381":
		run[*bls.Element](bls.Modulus())
	case "bn254":
		run[*bn.Element](bn.Modulus())
	default:
		fmt.Fprintln(os.Stderr, "unknown curve", curve)
		os.Exit(2)
	}
}
