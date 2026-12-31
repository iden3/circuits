package utils

import (
	"encoding/hex"
	"fmt"
	"log"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strings"

	core "github.com/iden3/go-iden3-core/v2"
	"github.com/iden3/go-iden3-crypto/v2/babyjub"
	"github.com/iden3/go-iden3-crypto/v2/bls12381"
	"github.com/iden3/go-iden3-crypto/v2/poseidon"
	mtbls "github.com/iden3/go-merkletree-sql/bls12381/v2"
	"github.com/iden3/go-merkletree-sql/v2"
	"github.com/iden3/go-schema-processor/v2/merklize"
)

// curveEnv selects the curve the generators emit vectors for.
const curveEnv = "TESTVECTOR_CURVE"

// profileEnv selects the depth profile the generators emit vectors for.
const profileEnv = "TESTVECTOR_PROFILE"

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
	// Merklize is the field a claim's JSON-LD document is merklized in. It
	// carries merklize's hasher, sponge, prime and merkle tree together, so a
	// path key and the tree that stores it cannot end up in different fields.
	Merklize *merklize.Curve
}

var (
	BN254 = Curve{
		Name:     "bn254",
		Core:     core.BN254,
		Tree:     merkletree.BN254,
		Hash:     poseidon.Hash,
		Merklize: merklize.BN254,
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
		Name:     "bls12381",
		Core:     core.BLS12381,
		Tree:     mtbls.Curve,
		Hash:     bls12381.Hash,
		Merklize: merklize.BLS12381,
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

// merklize keeps its hasher in a package global, and merklize.NewPath reads it
// rather than taking options. Setting it once, beside the one-time curve
// selection, is what makes every path key in the process land in the selected
// curve's field. The tree travels with the curve, so WithCurve covers both.
func init() {
	merklize.SetHasher(selected.Merklize)
}

// selectedProfileName is read once, like selected. The empty name is the
// default profile. An unknown name is fatal and lists the accepted values, so a
// typo is not mistaken for the default.
var selectedProfileName = func() string {
	name := os.Getenv(profileEnv)
	if _, ok := depthProfiles[name]; !ok {
		names := make([]string, 0, len(depthProfiles))
		for n := range depthProfiles {
			if n != "" {
				names = append(names, n)
			}
		}
		sort.Strings(names)
		log.Fatalf("%s: unknown profile %q, accepted values: %s", profileEnv, name, strings.Join(names, ", "))
	}
	return name
}()

var selectedProfile = depthProfiles[selectedProfileName]

// Hash is Poseidon in the selected curve's field. Generators must use it
// rather than calling a curve's package directly: feeding a BLS12-381 field
// element to the BN254 Poseidon fails with "inputs values not inside Finite
// Field", and a value small enough to pass would hash to the wrong digest.
func Hash(in []*big.Int) (*big.Int, error) {
	return selected.Hash(in)
}

// Selected returns the curve chosen by TESTVECTOR_CURVE, BN254 when unset.
func Selected() Curve {
	return selected
}

// testdataDir is where the curve's vectors go. BN254 keeps the directory the
// circuits' test suite already reads. A non-default depth profile goes in a
// subdirectory named after it, so the default path gains no element.
func (c Curve) testdataDir(profile string) string {
	dir := "testdata"
	if c.Name != BN254.Name {
		dir = "testdata-" + c.Name
	}
	if profile != "" {
		dir = filepath.Join(dir, profile)
	}
	return dir
}
