package utils

import (
	json2 "encoding/json"
	"math/big"
	"testing"

	core "github.com/iden3/go-iden3-core/v2"
	"github.com/stretchr/testify/require"
)

const userPK = "28156abe7fe2fd433dc9df969286b96666489bac508612d0e16593e944c4f69e"

func Test_IdentityData(t *testing.T) {
	for _, curve := range []Curve{BN254, BLS12381} {
		t.Run(curve.Name, func(t *testing.T) { identityData(t, curve) })
	}
}

func identityData(t *testing.T, curve Curve) {
	id := NewIdentity(t, curve, userPK)

	// The ID is the genesis ID of the state, on the identity's own curve.
	isGenesis, err := curve.Core.CheckGenesisStateID(id.ID.BigInt(), id.State(t))
	require.NoError(t, err)
	require.True(t, isGenesis)

	// The auth claim's inclusion proof verifies in the identity's own field.
	proof, _ := id.ClaimMTPRaw(t, id.AuthClaim)
	hi, hv, err := curve.Core.HiHv(id.AuthClaim)
	require.NoError(t, err)
	require.True(t, curve.Tree.VerifyProof(id.Clt.Root(), proof, hi, hv))

	r := struct {
		IssuerID                 *big.Int    `json:"issuerID"`
		IssuerAuthClaim          *core.Claim `json:"issuerAuthClaim"`
		IssuerAuthClaimMtp       []string    `json:"issuerAuthClaimMtp"`
		IssuerAuthClaimsTreeRoot *big.Int    `json:"issuerAuthClaimsTreeRoot"`
		IssuerAuthRevTreeRoot    *big.Int    `json:"issuerAuthRevTreeRoot"`
		IssuerAuthRootsTreeRoot  *big.Int    `json:"issuerAuthRootsTreeRoot"`
		IssuerAuthState          *big.Int    `json:"issuerAuthState"`
	}{
		IssuerID:                 id.ID.BigInt(),
		IssuerAuthClaim:          id.AuthClaim,
		IssuerAuthClaimMtp:       id.AuthMTPStrign(t),
		IssuerAuthClaimsTreeRoot: id.Clt.Root().BigInt(),
		IssuerAuthRevTreeRoot:    id.Ret.Root().BigInt(),
		IssuerAuthRootsTreeRoot:  id.Rot.Root().BigInt(),
		IssuerAuthState:          id.State(t),
	}

	json, err := json2.Marshal(r)
	t.Log(string(json))

	t.Log("ID:", id.ID.String())
	t.Log("ID int:", id.ID.BigInt().String())
	did, err := core.ParseDIDFromID(id.ID)
	require.NoError(t, err)

	t.Log("DID:", did.String())
}
