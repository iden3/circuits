package utils

import (
	"encoding/hex"
	"fmt"
	"log"
	"math/big"
	"os"
	"strings"
	"testing"

	core "github.com/iden3/go-iden3-core/v2"
	"github.com/iden3/go-iden3-crypto/v2/babyjub"
	"github.com/iden3/go-iden3-crypto/v2/bls12381"
	"github.com/iden3/go-iden3-crypto/v2/poseidon"
	mtbls "github.com/iden3/go-merkletree-sql/bls12381/v2"
	"github.com/iden3/go-merkletree-sql/v2"
)

// curveEnv selects the curve the generators emit vectors for.
const curveEnv = "TESTVECTOR_CURVE"

// Signature is an EdDSA-Poseidon signature over the curve's Jubjub variant.
type Signature struct {
	R8X, R8Y, S *big.Int
}

// Curve is the scalar field that vectors are generated in. It gathers what
// differs between BN254 and BLS12-381 so that a generator holds one handle
// instead of choosing a package per call. Core and Tree mirror the Curve
// values the dependency modules already define.
//
// PubXY and Sign are func fields because babyjub and bls12381 declare distinct
// key types of the same shape, and two closures are smaller than an interface
// plus an adapter type for each. They panic on a malformed key or an
// out-of-field message, as the generators have no way to continue.
type Curve struct {
	Name  string
	Core  core.Curve
	Tree  *merkletree.Curve
	Hash  func([]*big.Int) (*big.Int, error)
	PubXY func(privHex string) (x, y *big.Int)
	Sign  func(privHex string, msg *big.Int) Signature
}

var (
	BN254 = Curve{
		Name: "bn254",
		Core: core.BN254,
		Tree: merkletree.BN254,
		Hash: poseidon.Hash,
		PubXY: func(privHex string) (x, y *big.Int) {
			pk := babyjubKey(privHex).Public()
			return pk.X, pk.Y
		},
		Sign: func(privHex string, msg *big.Int) Signature {
			sig, err := babyjubKey(privHex).SignPoseidon(msg)
			if err != nil {
				panic(err)
			}
			return Signature{R8X: sig.R8.X, R8Y: sig.R8.Y, S: sig.S}
		},
	}

	BLS12381 = Curve{
		Name: "bls12381",
		Core: core.BLS12381,
		Tree: mtbls.Curve,
		Hash: bls12381.Hash,
		PubXY: func(privHex string) (x, y *big.Int) {
			pk := jubjubKey(privHex).Public()
			return pk.X, pk.Y
		},
		Sign: func(privHex string, msg *big.Int) Signature {
			sig, err := jubjubKey(privHex).SignPoseidon(msg)
			if err != nil {
				panic(err)
			}
			return Signature{R8X: sig.R8.X, R8Y: sig.R8.Y, S: sig.S}
		},
	}

	curves = []Curve{BN254, BLS12381}
)

func babyjubKey(privHex string) *babyjub.PrivateKey {
	var k babyjub.PrivateKey
	if _, err := hex.Decode(k[:], []byte(privHex)); err != nil {
		panic(err)
	}
	return &k
}

func jubjubKey(privHex string) *bls12381.PrivateKey {
	var k bls12381.PrivateKey
	if _, err := hex.Decode(k[:], []byte(privHex)); err != nil {
		panic(err)
	}
	return &k
}

// curveByName returns the curve called name. The error names every accepted
// value, so a typo in the environment is not mistaken for a default.
func curveByName(name string) (Curve, error) {
	names := make([]string, len(curves))
	for i, c := range curves {
		if c.Name == name {
			return c, nil
		}
		names[i] = c.Name
	}
	return Curve{}, fmt.Errorf("unknown curve %q, accepted values: %s", name, strings.Join(names, ", "))
}

// selected is read once. The environment is fixed for the life of a test
// binary, and every generator and SaveTestVector must agree on it.
var selected = func() Curve {
	name := os.Getenv(curveEnv)
	if name == "" {
		return BN254
	}
	c, err := curveByName(name)
	if err != nil {
		log.Fatalf("%s: %v", curveEnv, err)
	}
	return c
}()

// Selected returns the curve chosen by TESTVECTOR_CURVE, BN254 when unset.
func Selected() Curve {
	return selected
}

// RequireBN254 skips t unless BN254 is the selected curve, and returns it.
// Generators that build merklized claims call it first. go-schema-processor
// has no BLS12-381 branch and merklizes with the BN254 Poseidon, so a vector
// built from it would carry BN254 roots into a BLS12-381 circuit. A generator
// that mixes merklized and plain scenarios is skipped whole until it is ported.
func RequireBN254(t testing.TB) Curve {
	t.Helper()
	if selected.Name != BN254.Name {
		t.Skipf("not generated on %s: needs merklized claims, and go-schema-processor "+
			"merklizes with the BN254 Poseidon and has no BLS12-381 branch", selected.Name)
	}
	return BN254
}

// testdataDir is where the curve's vectors go. BN254 keeps the directory the
// circuits' test suite already reads.
func (c Curve) testdataDir() string {
	if c.Name == BN254.Name {
		return "testdata"
	}
	return "testdata-" + c.Name
}
