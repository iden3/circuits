package utils

import (
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"
)

func Test_CurveByName(t *testing.T) {
	for _, c := range []Curve{BN254, BLS12381} {
		got, err := curveByName(c.Name)
		require.NoError(t, err)
		require.Equal(t, c.Name, got.Name)
	}

	_, err := curveByName("bn128")
	require.ErrorContains(t, err, `"bn128"`)
	require.ErrorContains(t, err, "bn254, bls12381")
}

func Test_TestdataDir(t *testing.T) {
	require.Equal(t, "testdata", BN254.testdataDir(""))
	require.Equal(t, "testdata-bls12381", BLS12381.testdataDir(""))
	require.Equal(t, "testdata/authV3-8-32", BN254.testdataDir("authV3-8-32"))
	require.Equal(t, "testdata-bls12381/v3-16-16-64", BLS12381.testdataDir("v3-16-16-64"))
}

func Test_DepthProfiles(t *testing.T) {
	require.Equal(t, depthProfile{40, 64, 32}, depthProfiles[""])
	for name := range depthProfiles {
		require.NotContains(t, name, "/")
	}
}

// The same key must give a public key and a signature on each curve's own
// Jubjub, not a BN254 one under another name.
func Test_KeysDifferPerCurve(t *testing.T) {
	const pk = "28156abe7fe2fd433dc9df969286b96666489bac508612d0e16593e944c4f69e"
	msg := big.NewInt(12345)

	xBN, yBN := BN254.PubXY(pk)
	xBLS, yBLS := BLS12381.PubXY(pk)
	require.NotEqual(t, xBN, xBLS)
	require.NotEqual(t, yBN, yBLS)

	require.NotEqual(t, BN254.Sign(pk, msg).S, BLS12381.Sign(pk, msg).S)
}
