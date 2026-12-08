package delegation

import (
	"bytes"
	"context"
	"fmt"
	"math/big"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/iden3/go-iden3-crypto/constants"
	"github.com/iden3/go-iden3-crypto/poseidon"
	"github.com/iden3/go-schema-processor/v2/merklize"
	"github.com/iden3/go-schema-processor/v2/utils"
	"github.com/stretchr/testify/require"
)

// sampleMandate returns a mandate document with the given query hashes and a
// scope of five fields, as decimal strings (contracts/AgentDelegationMandateCredential-v1.json).
func sampleMandate(authNonce, claimHash string, hashes []string) string {
	return `{
  "@context": ["` + W3CCredentialsURL + `", "` + Iden3ProofsURL + `", "` + MandateContextURL + `"],
  "id": "urn:uuid:5b1e9f0c-6a2d-4c8e-b7f3-0e9d2a41c6b5",
  "type": ["VerifiableCredential", "` + MandateTypeName + `"],
  "issuer": "did:iden3:polygon:amoy:x6x5sor7zpyT5mmpg4fADaE6vcsfi87Q2Rjf3fHaG",
  "issuanceDate": "2026-12-03T00:05:00Z",
  "expirationDate": "2026-12-10T00:05:00Z",
  "credentialSchema": {"id": "` + MandateSchemaURL + `", "type": "JsonSchema2023"},
  "credentialSubject": {
    "id": "did:iden3:polygon:amoy:x6x5sor7zpyGLBvNbYnUhxVAmQXEunKYCDHKRmB5w",
    "type": "` + MandateTypeName + `",
    "authorizationProfileNonce": "` + authNonce + `",
    "subjectProfileNonce": "0",
    "delegatedCredential": {
      "credentialContext": "` + KYCv4ContextURL + `",
      "credentialType": "KYCAgeCredential",
      "coreClaimHash": "` + claimHash + `"
    },
    "scope": [
      {"field": "birthday", "operators": ["$eq", "$in", "$nin", "$lt", "$gt"]},
      {"field": "documentType", "operators": ["$eq"]},
      {"field": "c", "operators": ["$sd"]},
      {"field": "d", "operators": ["$between"]},
      {"field": "e", "operators": ["$exists"]}
    ],
    "queryHashes": ["` + strings.Join(hashes, `", "`) + `"]
  }
}`
}

func merklizeDoc(t testing.TB, doc string) *merklize.Merklizer {
	t.Helper()
	mz, err := merklize.MerklizeJSONLD(context.Background(), strings.NewReader(doc),
		merklize.WithDocumentLoader(OfflineLoader{}))
	require.NoError(t, err)
	return mz
}

func pathKey(t testing.TB, parts ...interface{}) *big.Int {
	t.Helper()
	p, err := merklize.NewPath(parts...)
	require.NoError(t, err)
	k, err := p.MtEntry()
	require.NoError(t, err)
	return k
}

// openAt returns whether a leaf exists at key, its value, and its depth.
func openAt(t testing.TB, mz *merklize.Merklizer, parts ...interface{}) (bool, *big.Int, int) {
	t.Helper()
	p, err := merklize.NewPath(parts...)
	require.NoError(t, err)
	proof, v, err := mz.Proof(context.Background(), p)
	require.NoError(t, err)
	if !proof.Existence {
		return false, nil, len(proof.AllSiblings())
	}
	val, err := v.MtEntry()
	require.NoError(t, err)
	return true, val, len(proof.AllSiblings())
}

// fieldMinusOne is p-1, the largest field element.
var fieldMinusOne = new(big.Int).Sub(constants.Q, big.NewInt(1))

// TestConstants: FR-803, FR-829 C1/C9/C10/C11 — the schema hash and the path
// keys compiled into AgentDelegationV1 are those the context gives.
func TestConstants(t *testing.T) {
	ctxBytes := ContextBytes()

	typeID, err := merklize.TypeIDFromContext(ctxBytes, MandateTypeName)
	require.NoError(t, err)
	require.Equal(t, MandateTypeID, typeID)
	sh := utils.CreateSchemaHash([]byte(typeID))
	require.Equal(t, MandateSchemaHash, sh.BigInt().String(), "MANDATE_SCHEMA_HASH")

	require.Equal(t, AuthorizationProfileNoncePathKey, pathKey(t, CredentialSubjectIRI, AuthorizationProfileNonceIRI).String(), "AUTHORIZATION_PROFILE_NONCE_PATH_KEY")
	require.Equal(t, CoreClaimHashPathKey, pathKey(t, CredentialSubjectIRI, DelegatedCredentialIRI, CoreClaimHashIRI).String(), "CORE_CLAIM_HASH_PATH_KEY")

	a, err := poseidon.HashBytes([]byte(CredentialSubjectIRI))
	require.NoError(t, err)
	b, err := poseidon.HashBytes([]byte(QueryHashesIRI))
	require.NoError(t, err)
	require.Equal(t, CredentialSubjectIRIHash, a.String(), "CREDENTIAL_SUBJECT_IRI_HASH")
	require.Equal(t, QueryHashesIRIHash, b.String(), "QUERY_HASHES_IRI_HASH")
	require.Equal(t, SingleQueryHashPathKey, pathKey(t, CredentialSubjectIRI, QueryHashesIRI).String(), "SINGLE_QUERY_HASH_PATH_KEY")
	for i := 0; i < 4; i++ {
		require.Equal(t, QueryHashKey(i), pathKey(t, CredentialSubjectIRI, QueryHashesIRI, i))
	}

	// The context resolves the document paths to the same keys.
	mz := merklizeDoc(t, sampleMandate("3735928559", "123", []string{"111", "222"}))
	for docPath, want := range map[string]string{
		"credentialSubject.authorizationProfileNonce":         AuthorizationProfileNoncePathKey,
		"credentialSubject.delegatedCredential.coreClaimHash": CoreClaimHashPathKey,
	} {
		p, err := mz.ResolveDocPath(docPath)
		require.NoError(t, err, docPath)
		k, err := p.MtEntry()
		require.NoError(t, err)
		require.Equal(t, want, k.String(), docPath)
		typ, err := mz.JSONLDType(p)
		require.NoError(t, err)
		require.Equal(t, "http://www.w3.org/2001/XMLSchema#nonNegativeInteger", typ, docPath)
	}
}

// TestNonNegativeIntegerRange: FR-829 C9/C10/C11 — values up to p-1 merklize
// to the number itself, so the circuit compares the opened leaf with the field
// element directly.
func TestNonNegativeIntegerRange(t *testing.T) {
	big1 := fieldMinusOne.String()
	big2 := new(big.Int).Rsh(constants.Q, 1).String() // about p/2
	mz := merklizeDoc(t, sampleMandate(big2, big1, []string{big1, "7"}))

	ok, v, _ := openAt(t, mz, CredentialSubjectIRI, AuthorizationProfileNonceIRI)
	require.True(t, ok)
	require.Equal(t, big2, v.String())
	ok, v, _ = openAt(t, mz, CredentialSubjectIRI, DelegatedCredentialIRI, CoreClaimHashIRI)
	require.True(t, ok)
	require.Equal(t, big1, v.String())
}

// TestQueryHashKeys: FR-829 C11, FR-806 — each item of queryHashes sits at
// SINGLE_QUERY_HASH_PATH_KEY (one item) or Poseidon(CREDENTIAL_SUBJECT_IRI_HASH, QUERY_HASHES_IRI_HASH, i), and
// nothing sits at the other keys. Positions follow the canonical order of the
// values, not the JSON order.
func TestQueryHashKeys(t *testing.T) {
	big1 := fieldMinusOne.String()
	cases := [][]string{
		{"999"},
		{big1, "111"},
		{"300", "111", "20000000000000000000000000000000000000000000000000000000000000000000000000000"},
		{"111", "300", "20000000000000000000000000000000000000000000000000000000000000000000000000000"},
	}
	for _, hashes := range cases {
		t.Run(fmt.Sprintf("%d items", len(hashes)), func(t *testing.T) {
			mz := merklizeDoc(t, sampleMandate("1", "2", hashes))
			want := map[string]bool{}
			for _, h := range hashes {
				want[h] = true
			}
			ok, v, _ := openAt(t, mz, CredentialSubjectIRI, QueryHashesIRI)
			if len(hashes) == 1 {
				require.True(t, ok)
				require.Equal(t, hashes[0], v.String())
				ok, _, _ = openAt(t, mz, CredentialSubjectIRI, QueryHashesIRI, 0)
				require.False(t, ok)
				return
			}
			require.False(t, ok, "no item without a position in a list of several")
			got := map[string]bool{}
			for i := 0; i < len(hashes); i++ {
				ok, v, _ := openAt(t, mz, CredentialSubjectIRI, QueryHashesIRI, i)
				require.True(t, ok, "position %d", i)
				got[v.String()] = true
			}
			require.Equal(t, want, got)
			ok, _, _ = openAt(t, mz, CredentialSubjectIRI, QueryHashesIRI, len(hashes))
			require.False(t, ok, "nothing after the last position")
		})
	}
}

// TestLeafDepth: FR-806, FR-829 — with 1 to 256 query hashes, every leaf the
// circuit opens is within its 32 levels. Path keys depend only on the paths,
// so the depth depends only on the list size and the scope's shape.
func TestLeafDepth(t *testing.T) {
	if testing.Short() {
		t.Skip("256 merklizations")
	}
	seed := new(big.Int).SetBytes([]byte("agent-delegation-v1 depth"))
	var hashes []string
	h := new(big.Int).Set(seed)
	for i := 0; i < 256; i++ {
		h.Mul(h, big.NewInt(6364136223846793005)).Add(h, big.NewInt(1442695040888963407)).Mod(h, constants.Q)
		hashes = append(hashes, h.String())
	}
	max := 0
	for n := 1; n <= 256; n++ {
		mz := merklizeDoc(t, sampleMandate("3735928559", "123", hashes[:n]))
		check := func(parts ...interface{}) {
			ok, _, d := openAt(t, mz, parts...)
			require.True(t, ok, "n=%d %v", n, parts)
			require.LessOrEqual(t, d, MandateLevels, "n=%d %v", n, parts)
			if d > max {
				max = d
			}
		}
		check(CredentialSubjectIRI, AuthorizationProfileNonceIRI)
		check(CredentialSubjectIRI, DelegatedCredentialIRI, CoreClaimHashIRI)
		if n == 1 {
			check(CredentialSubjectIRI, QueryHashesIRI)
		}
		for i := 0; i < n && n > 1; i++ {
			check(CredentialSubjectIRI, QueryHashesIRI, i)
		}
	}
	t.Logf("deepest opened leaf over list sizes 1..256: %d (limit %d)", max, MandateLevels)
}

// TestCircuitConstants: the circuit file holds the same constants.
func TestCircuitConstants(t *testing.T) {
	src, err := os.ReadFile("../../circuits/delegation/agentDelegationV1.circom")
	require.NoError(t, err)
	for name, want := range map[string]string{
		"MANDATE_SCHEMA_HASH": MandateSchemaHash, "AUTHORIZATION_PROFILE_NONCE_PATH_KEY": AuthorizationProfileNoncePathKey, "CORE_CLAIM_HASH_PATH_KEY": CoreClaimHashPathKey,
		"CREDENTIAL_SUBJECT_IRI_HASH": CredentialSubjectIRIHash, "QUERY_HASHES_IRI_HASH": QueryHashesIRIHash,
		"SINGLE_QUERY_HASH_PATH_KEY": SingleQueryHashPathKey, "AUTH_CLAIM_SCHEMA_HASH": AuthClaimSchemaHash,
	} {
		re := regexp.MustCompile(`var\s+` + name + `\s*=\s*([0-9]+)\s*;`)
		m := re.FindSubmatch(src)
		require.NotNil(t, m, "var %s not found in the circuit", name)
		require.Equal(t, want, string(bytes.TrimSpace(m[1])), name)
	}
}
