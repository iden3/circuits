package delegation

import (
	"context"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	core "github.com/iden3/go-iden3-core/v2"
	"github.com/iden3/go-iden3-crypto/babyjub"
	"github.com/iden3/go-iden3-crypto/constants"
	"github.com/iden3/go-iden3-crypto/poseidon"
	"github.com/iden3/go-merkletree-sql/v2"
	"github.com/iden3/go-schema-processor/v2/merklize"

	"test/utils"
)

// Keys of identities generated for the tests (constitution Principle X).
const (
	UserKeyHex  = "6a1e0c27f3d1a92b3f0e8b7d5c4a39281706f5e4d3c2b1a09f8e7d6c5b4a3921"
	AgentKeyHex = "1b2c3d4e5f60718293a4b5c6d7e8f90112233445566778899aabbccddeeff001"
	OtherKeyHex = "2a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f70819"
)

// Fixed times (2026-12-03T00:05:00Z issuance, seven days of validity) and the
// proofs' timestamp, the next day.
const (
	IssuanceUnix   = int64(1796256300)
	ExpirationUnix = int64(1796861100)
	TimestampUnix  = int64(1796342400)
)

// DefaultLinkNonce is a fixed non-zero link nonce (vectors are reproducible).
var DefaultLinkNonce = Big("1234567890123456789012345678901234567")

// FieldMinusOne is p-1, the largest field element.
var FieldMinusOne = new(big.Int).Sub(constants.Q, big.NewInt(1))

// MandateParams are the inputs of BuildMandate.
type MandateParams struct {
	User               *utils.IdentityTest
	AgentID            core.ID
	AuthNonce          *big.Int
	SubjectNonce       *big.Int
	DelegatedContext   string
	DelegatedType      string
	DelegatedClaimHash *big.Int
	QueryHashes        []*big.Int
	ExpirationUnix     int64
	RevNonce           uint64
}

// Mandate is a signed AgentDelegationMandateCredential with everything the
// circuit inputs need.
type Mandate struct {
	Params    MandateParams
	Document  string
	Merklizer *merklize.Merklizer
	Claim     *core.Claim
	Signature *babyjub.Signature
	// Signer is the identity whose genesis state holds the signing auth claim.
	Signer *utils.IdentityTest
}

// TestQueryHashes returns n reproducible query-hash-like values.
func TestQueryHashes(n int) []*big.Int {
	out := make([]*big.Int, n)
	for i := 0; i < n; i++ {
		h, err := poseidon.Hash([]*big.Int{big.NewInt(8), big.NewInt(int64(i))})
		if err != nil {
			panic(err)
		}
		out[i] = h
	}
	return out
}

// DefaultParams returns a valid mandate's parameters for the given user and
// agent, with n query hashes.
func DefaultParams(user *utils.IdentityTest, agentID core.ID, n int) MandateParams {
	return MandateParams{
		User:               user,
		AgentID:            agentID,
		AuthNonce:          big.NewInt(3735928559),
		SubjectNonce:       big.NewInt(0),
		DelegatedContext:   KYCv4ContextURL,
		DelegatedType:      "KYCAgeCredential",
		DelegatedClaimHash: Big("7799123987465431273648172634871263481762348716234871623487162348716234"),
		QueryHashes:        TestQueryHashes(n),
		ExpirationUnix:     ExpirationUnix,
		RevNonce:           4242,
	}
}

func didString(t testing.TB, id core.ID) string {
	t.Helper()
	d, err := core.ParseDIDFromID(id)
	if err != nil {
		t.Fatalf("DID from ID: %v", err)
	}
	return d.String()
}

// MandateDocument renders the mandate credential (contracts/
// AgentDelegationMandateCredential-v1.json): numbers as decimal strings.
func MandateDocument(t testing.TB, p MandateParams) string {
	t.Helper()
	hashes := make([]string, len(p.QueryHashes))
	for i, h := range p.QueryHashes {
		hashes[i] = h.String()
	}
	doc := map[string]any{
		"@context":       []string{W3CCredentialsURL, Iden3ProofsURL, MandateContextURL},
		"id":             "urn:uuid:5b1e9f0c-6a2d-4c8e-b7f3-0e9d2a41c6b5",
		"type":           []string{"VerifiableCredential", MandateTypeName},
		"issuer":         didString(t, p.User.ID),
		"issuanceDate":   time.Unix(IssuanceUnix, 0).UTC().Format(time.RFC3339),
		"expirationDate": time.Unix(p.ExpirationUnix, 0).UTC().Format(time.RFC3339),
		"credentialSchema": map[string]string{
			"id": MandateSchemaURL, "type": "JsonSchema2023",
		},
		"credentialSubject": map[string]any{
			"id":                        didString(t, p.AgentID),
			"type":                      MandateTypeName,
			"authorizationProfileNonce": p.AuthNonce.String(),
			"subjectProfileNonce":       p.SubjectNonce.String(),
			"delegatedCredential": map[string]string{
				"credentialContext": p.DelegatedContext,
				"credentialType":    p.DelegatedType,
				"coreClaimHash":     p.DelegatedClaimHash.String(),
			},
			"scope": []map[string]any{
				{"field": "birthday", "operators": []string{"$eq", "$lt"}},
			},
			"queryHashes": hashes,
		},
	}
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal mandate: %v", err)
	}
	return string(b)
}

// BuildMandate merklizes the mandate, builds its core claim (data-model.md,
// "Core claim layout") and signs it with the user's genesis auth key.
func BuildMandate(t testing.TB, p MandateParams) *Mandate {
	t.Helper()
	doc := MandateDocument(t, p)
	mz, err := merklize.MerklizeJSONLD(context.Background(), strings.NewReader(doc),
		merklize.WithDocumentLoader(OfflineLoader{}))
	if err != nil {
		t.Fatalf("merklize mandate: %v", err)
	}
	claim, err := core.NewClaim(core.NewSchemaHashFromInt(Big(MandateSchemaHash)),
		core.WithIndexID(p.AgentID),
		core.WithIndexMerklizedRoot(mz.Root().BigInt()),
		core.WithExpirationDate(time.Unix(p.ExpirationUnix, 0)),
		core.WithRevocationNonce(p.RevNonce))
	if err != nil {
		t.Fatalf("mandate claim: %v", err)
	}
	m := &Mandate{Params: p, Document: doc, Merklizer: mz, Claim: claim, Signer: p.User}
	m.Signature = p.User.SignClaim(t, claim)
	return m
}

// ReplaceClaim swaps the mandate's core claim for one built from raw slots and
// re-signs it with the user's key, so that only the changed slots differ.
func (m *Mandate) ReplaceClaim(t testing.TB, raw [8]*big.Int) {
	t.Helper()
	c, err := core.NewClaimFromBigInts(raw)
	if err != nil {
		t.Fatalf("claim from slots: %v", err)
	}
	m.Claim = c
	m.Signature = m.Signer.SignClaim(t, c)
}

// RawClaim returns a copy of the mandate claim's eight slots.
func (m *Mandate) RawClaim() [8]*big.Int {
	var raw [8]*big.Int
	for i, v := range m.Claim.RawSlotsAsInts() {
		raw[i] = new(big.Int).Set(v)
	}
	return raw
}

// Claim header flag bits, as bit offsets in slot i_0 (claim flags start at bit
// 128; circuits/lib/utils/claimUtils.circom).
const (
	flagsOffset          = 128
	subjectLocationShift = flagsOffset + 0 // 3 bits: 2 = index, 3 = value
	expirationFlagBit    = flagsOffset + 3
	merklizeLocationBit  = flagsOffset + 5 // 3 bits: 1 = index, 2 = value
)

// SetBits writes an n-bit field into x at offset.
func SetBits(x *big.Int, offset, n uint, v uint64) *big.Int {
	out := new(big.Int).Set(x)
	for i := uint(0); i < n; i++ {
		out.SetBit(out, int(offset+i), uint((v>>i)&1))
	}
	return out
}

// Inputs are AgentDelegationV1's inputs (contracts/agent-delegation-v1.md).
type Inputs struct {
	QueryHash                    string   `json:"queryHash"`
	Timestamp                    string   `json:"timestamp"`
	UserGenesisID                string   `json:"userGenesisID"`
	MandateClaim                 []string `json:"mandateClaim"`
	AuthorizationProfileNonce    string   `json:"authorizationProfileNonce"`
	AuthorizationProfileNonceMtp []string `json:"authorizationProfileNonceMtp"`
	DelegatedClaimHash           string   `json:"delegatedClaimHash"`
	DelegatedClaimHashMtp        []string `json:"delegatedClaimHashMtp"`
	QueryHashSingle              string   `json:"queryHashSingle"`
	QueryHashIndex               string   `json:"queryHashIndex"`
	QueryHashMtp                 []string `json:"queryHashMtp"`
	IssuerAuthClaim              []string `json:"issuerAuthClaim"`
	IssuerAuthClaimMtp           []string `json:"issuerAuthClaimMtp"`
	IssuerClaimsTreeRoot         string   `json:"issuerClaimsTreeRoot"`
	IssuerRevTreeRoot            string   `json:"issuerRevTreeRoot"`
	IssuerRootsTreeRoot          string   `json:"issuerRootsTreeRoot"`
	MandateSignatureR8x          string   `json:"mandateSignatureR8x"`
	MandateSignatureR8y          string   `json:"mandateSignatureR8y"`
	MandateSignatureS            string   `json:"mandateSignatureS"`
	LinkNonce                    string   `json:"linkNonce"`
}

// Outputs are the circuit's outputs, in public-signal order.
type Outputs struct {
	AgentID string `json:"agentID"`
	UserID  string `json:"userID"`
	LinkID  string `json:"linkID"`
}

// TestData is one vector file: {desc, inputs, expOut}.
type TestData struct {
	Desc string  `json:"desc"`
	In   Inputs  `json:"inputs"`
	Out  Outputs `json:"expOut"`
}

func strs(v []*big.Int) []string {
	out := make([]string, len(v))
	for i, x := range v {
		out[i] = x.String()
	}
	return out
}

func claimStrs(c *core.Claim) []string { return strs(c.RawSlotsAsInts()) }

// Opening is a leaf of the mandate's merklized tree and its proof.
type Opening struct {
	Value    *big.Int
	Siblings []string
}

// Open proves the leaf at the given path of the mandate's merklized tree.
func (m *Mandate) Open(t testing.TB, parts ...interface{}) Opening {
	t.Helper()
	return openLeaf(t, m.Merklizer, parts...)
}

// openLeaf proves the leaf at a path of a merklized document.
func openLeaf(t testing.TB, mz *merklize.Merklizer, parts ...interface{}) Opening {
	t.Helper()
	p, err := merklize.NewPath(parts...)
	if err != nil {
		t.Fatalf("path: %v", err)
	}
	proof, v, err := mz.Proof(context.Background(), p)
	if err != nil {
		t.Fatalf("merklized proof: %v", err)
	}
	if !proof.Existence {
		t.Fatalf("no leaf at %v", parts)
	}
	val, err := v.MtEntry()
	if err != nil {
		t.Fatalf("leaf value: %v", err)
	}
	return Opening{Value: val, Siblings: utils.PrepareSiblingsStr(proof.AllSiblings(), MandateLevels)}
}

// QueryHashPosition finds where the merklizer put a query hash: single when
// the list has one item, else its position.
func (m *Mandate) QueryHashPosition(t testing.TB, h *big.Int) (single bool, index int) {
	t.Helper()
	if len(m.Params.QueryHashes) == 1 {
		return true, 0
	}
	for i := 0; i < len(m.Params.QueryHashes); i++ {
		if m.Open(t, CredentialSubjectIRI, QueryHashesIRI, i).Value.Cmp(h) == 0 {
			return false, i
		}
	}
	t.Fatalf("query hash %s not in the mandate", h)
	return false, 0
}

// OpenQueryHash proves item h of queryHashes.
func (m *Mandate) OpenQueryHash(t testing.TB, h *big.Int) (single bool, index int, o Opening) {
	t.Helper()
	single, index = m.QueryHashPosition(t, h)
	if single {
		return true, 0, m.Open(t, CredentialSubjectIRI, QueryHashesIRI)
	}
	return false, index, m.Open(t, CredentialSubjectIRI, QueryHashesIRI, index)
}

// Inputs assembles the circuit inputs for proving query hash h at the given
// timestamp with the given link nonce.
func (m *Mandate) Inputs(t testing.TB, h, linkNonce *big.Int, timestamp int64) Inputs {
	t.Helper()
	auth := m.Open(t, CredentialSubjectIRI, AuthorizationProfileNonceIRI)
	claimHash := m.Open(t, CredentialSubjectIRI, DelegatedCredentialIRI, CoreClaimHashIRI)
	single, index, qh := m.OpenQueryHash(t, h)
	authMTP, _ := m.Signer.ClaimMTPRaw(t, m.Signer.AuthClaim)
	singleStr := "0"
	if single {
		singleStr = "1"
	}
	return Inputs{
		QueryHash:                    h.String(),
		Timestamp:                    fmt.Sprint(timestamp),
		UserGenesisID:                m.Signer.ID.BigInt().String(),
		MandateClaim:                 claimStrs(m.Claim),
		AuthorizationProfileNonce:    auth.Value.String(),
		AuthorizationProfileNonceMtp: auth.Siblings,
		DelegatedClaimHash:           claimHash.Value.String(),
		DelegatedClaimHashMtp:        claimHash.Siblings,
		QueryHashSingle:              singleStr,
		QueryHashIndex:               fmt.Sprint(index),
		QueryHashMtp:                 qh.Siblings,
		IssuerAuthClaim:              claimStrs(m.Signer.AuthClaim),
		IssuerAuthClaimMtp:           utils.PrepareSiblingsStr(authMTP.AllSiblings(), IssuerLevels),
		IssuerClaimsTreeRoot:         m.Signer.Clt.Root().BigInt().String(),
		IssuerRevTreeRoot:            m.Signer.Ret.Root().BigInt().String(),
		IssuerRootsTreeRoot:          m.Signer.Rot.Root().BigInt().String(),
		MandateSignatureR8x:          m.Signature.R8.X.String(),
		MandateSignatureR8y:          m.Signature.R8.Y.String(),
		MandateSignatureS:            m.Signature.S.String(),
		LinkNonce:                    linkNonce.String(),
	}
}

// ExpectedOutputs computes what the circuit outputs for these inputs, assuming
// the inputs pass: agentID is the claim's i_1, userID the profile of
// userGenesisID with the authorization nonce, linkID Poseidon(claimHash,
// linkNonce), or 0 for a zero nonce. For a failure vector this is what a
// circuit without the failing check would output.
func ExpectedOutputs(t testing.TB, in Inputs) Outputs {
	t.Helper()
	genesis := Big(in.UserGenesisID)
	nonce := Big(in.AuthorizationProfileNonce)
	userID := genesis
	if nonce.Sign() != 0 {
		id, err := core.IDFromInt(genesis)
		if err != nil {
			t.Fatalf("genesis ID: %v", err)
		}
		p, err := core.ProfileID(id, nonce)
		if err != nil {
			t.Fatalf("profile ID: %v", err)
		}
		userID = p.BigInt()
	}
	linkID := big.NewInt(0)
	if ln := Big(in.LinkNonce); ln.Sign() != 0 {
		var err error
		linkID, err = poseidon.Hash([]*big.Int{Big(in.DelegatedClaimHash), ln})
		if err != nil {
			t.Fatalf("link ID: %v", err)
		}
	}
	return Outputs{AgentID: in.MandateClaim[1], UserID: userID.String(), LinkID: linkID.String()}
}

// MTPStrings pads a proof's siblings to the given levels.
func MTPStrings(p *merkletree.Proof, levels int) []string {
	return utils.PrepareSiblingsStr(p.AllSiblings(), levels)
}
