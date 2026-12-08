package delegation

import (
	"math/big"
	"testing"

	core "github.com/iden3/go-iden3-core/v2"
	"github.com/iden3/go-merkletree-sql/v2"
	"github.com/stretchr/testify/require"
)

// TestJSSDKMandate: FR-803, FR-804, FR-829 C1–C7, C9–C12 — a mandate issued by
// js-sdk 1.47.0 IdentityWallet.issueCredential (the wallet's library) has the
// layout AgentDelegationV1 checks, and the Go merklizer the prover uses
// rebuilds the merklized root js-sdk signed. The mandate uses values above
// 2^53 and p/2 and query hashes whose JSON, string and numeric orders differ.
func TestJSSDKMandate(t *testing.T) {
	m, err := LoadIssuedMandate(JSSDKMandatePath)
	require.NoError(t, err)

	// C2: merklized root in i_2, and the Go root equals the signed one.
	pos, err := m.Claim.GetMerklizedPosition()
	require.NoError(t, err)
	require.Equal(t, core.MerklizedRootPositionIndex, pos)
	root, err := m.Claim.GetMerklizedRoot()
	require.NoError(t, err)
	require.Equal(t, root.String(), m.Merklizer.Root().BigInt().String(), "Go merklizer rebuilds js-sdk's root")

	// C1: schema hash.
	sh := m.Claim.GetSchemaHash()
	require.Equal(t, MandateSchemaHash, sh.BigInt().String())

	// C2, C8: subject in the index, the agent.
	idPos, err := m.Claim.GetIDPosition()
	require.NoError(t, err)
	require.Equal(t, core.IDPositionIndex, idPos)
	subject, err := m.Claim.GetID()
	require.NoError(t, err)
	require.Equal(t, m.Agent, subject)

	// C12: expirable, with the requested expiry.
	exp, ok := m.Claim.GetExpirationDate()
	require.True(t, ok)
	require.Equal(t, int64(1796860800), exp.Unix())

	// C3–C7: the genesis auth key signed the claim hash.
	authSchema := m.AuthClaim.GetSchemaHash()
	require.Equal(t, AuthClaimSchemaHash, authSchema.BigInt().String())
	hi, hv, err := m.AuthClaim.HiHv()
	require.NoError(t, err)
	require.True(t, merkletree.VerifyProof(m.ClaimsRoot, m.AuthClaimMTP, hi, hv), "auth claim in claims tree")
	require.Equal(t, "0", m.RevRoot.BigInt().String())
	require.Equal(t, "0", m.RootsRoot.BigInt().String())
	stateH, err := merkletree.HashElems(m.ClaimsRoot.BigInt(), big.NewInt(0), big.NewInt(0))
	require.NoError(t, err)
	state := stateH.BigInt()
	require.Equal(t, m.State.BigInt().String(), state.String())
	genesis, err := core.NewIDFromIdenState(m.Issuer.Type(), state)
	require.NoError(t, err)
	require.Equal(t, m.Issuer, *genesis, "issuer is the genesis identity of the signing state")
	pk := PubKeyFromAuthClaim(m.AuthClaim)
	msg, err := ClaimHash(m.Claim)
	require.NoError(t, err)
	require.True(t, pk.VerifyPoseidon(msg, m.Signature), "BJJ signature over Poseidon(hi, hv)")

	// C9, C10, C11: the opened values are the numbers in the document.
	ok2, v, _ := openAt(t, m.Merklizer, CredentialSubjectIRI, AuthorizationProfileNonceIRI)
	require.True(t, ok2)
	require.Equal(t, "1152921504606846979", v.String())
	ok2, v, _ = openAt(t, m.Merklizer, CredentialSubjectIRI, DelegatedCredentialIRI, CoreClaimHashIRI)
	require.True(t, ok2)
	require.Equal(t, "21888242871839275222246405745257275088548364400416034343698204186575808483272", v.String())
	got := map[string]bool{}
	for i := 0; i < 3; i++ {
		ok2, v, _ = openAt(t, m.Merklizer, CredentialSubjectIRI, QueryHashesIRI, i)
		require.True(t, ok2)
		got[v.String()] = true
	}
	require.Equal(t, map[string]bool{"111": true, "300": true,
		"20000000000000000000000000000000000000000000000000000000000000000000000000000": true}, got)
}
