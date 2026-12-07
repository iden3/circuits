package delegation

import (
	"context"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
	"testing"

	core "github.com/iden3/go-iden3-core/v2"
	"github.com/iden3/go-iden3-crypto/poseidon"
	"github.com/iden3/go-merkletree-sql/v2"
	"github.com/iden3/go-schema-processor/v2/merklize"
	schemautils "github.com/iden3/go-schema-processor/v2/utils"
	"github.com/stretchr/testify/require"

	tu "test/utils"
)

// Linked pairs for test/delegation/linkedPair.test.ts (spec 008 FR-832,
// FR-833; US3 scenarios 1 and 6; task T030). Each pair is a
// credentialAtomicQueryV3 input set (signature proof) and an AgentDelegationV1
// input set made with the same link nonce and timestamp; file format in
// contracts/agent-delegation-v1.md, "Linked pairs".

const (
	IssuerKeyHex        = "5a1e0b6c3f2d4e8a9b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a"
	SubjectProfileNonce = 999
	Birthday            = 19960424
	// V3's verifierID is non-zero in the proof; the mandate's query hash uses
	// verifierID = nullifierSessionID = 0 (FR-833).
	V3VerifierID = "21929109382993718606847853573861987353620810345503358891473103689157378049"
	V3RequestID  = "23"
	BirthdayIRI  = "https://github.com/iden3/claim-schema-vocab/blob/main/credentials/kyc.md#birthday"
	KYCAgeTypeID = KYCv4ContextURL + "#KYCAgeCredential"
)

// V3Inputs is credentialAtomicQueryV3's input set, copied from
// credentials/v3/v3_test.go (test files cannot be imported).
type V3Inputs struct {
	RequestID                       string           `json:"requestID"`
	UserGenesisID                   string           `json:"userGenesisID"`
	ProfileNonce                    string           `json:"profileNonce"`
	ClaimSubjectProfileNonce        string           `json:"claimSubjectProfileNonce"`
	IssuerID                        string           `json:"issuerID"`
	IssuerClaim                     *core.Claim      `json:"issuerClaim"`
	IssuerClaimMtp                  []string         `json:"issuerClaimMtp"`
	IssuerClaimClaimsTreeRoot       *merkletree.Hash `json:"issuerClaimClaimsTreeRoot"`
	IssuerClaimRevTreeRoot          *merkletree.Hash `json:"issuerClaimRevTreeRoot"`
	IssuerClaimRootsTreeRoot        *merkletree.Hash `json:"issuerClaimRootsTreeRoot"`
	IssuerClaimIdenState            string           `json:"issuerClaimIdenState"`
	IsRevocationChecked             int              `json:"isRevocationChecked"`
	IssuerClaimNonRevClaimsTreeRoot *merkletree.Hash `json:"issuerClaimNonRevClaimsTreeRoot"`
	IssuerClaimNonRevRevTreeRoot    *merkletree.Hash `json:"issuerClaimNonRevRevTreeRoot"`
	IssuerClaimNonRevRootsTreeRoot  *merkletree.Hash `json:"issuerClaimNonRevRootsTreeRoot"`
	IssuerClaimNonRevState          string           `json:"issuerClaimNonRevState"`
	IssuerClaimNonRevMtp            []string         `json:"issuerClaimNonRevMtp"`
	IssuerClaimNonRevMtpAuxHi       string           `json:"issuerClaimNonRevMtpAuxHi"`
	IssuerClaimNonRevMtpAuxHv       string           `json:"issuerClaimNonRevMtpAuxHv"`
	IssuerClaimNonRevMtpNoAux       string           `json:"issuerClaimNonRevMtpNoAux"`
	ClaimSchema                     string           `json:"claimSchema"`
	ClaimPathMtp                    []string         `json:"claimPathMtp"`
	ClaimPathMtpNoAux               string           `json:"claimPathMtpNoAux"`
	ClaimPathMtpAuxHi               string           `json:"claimPathMtpAuxHi"`
	ClaimPathMtpAuxHv               string           `json:"claimPathMtpAuxHv"`
	ClaimPathKey                    string           `json:"claimPathKey"`
	ClaimPathValue                  string           `json:"claimPathValue"`
	Operator                        int              `json:"operator"`
	SlotIndex                       int              `json:"slotIndex"`
	Timestamp                       string           `json:"timestamp"`
	Value                           []string         `json:"value"`
	ValueArraySize                  int              `json:"valueArraySize"`
	IssuerClaimSignatureR8X         string           `json:"issuerClaimSignatureR8x"`
	IssuerClaimSignatureR8Y         string           `json:"issuerClaimSignatureR8y"`
	IssuerClaimSignatureS           string           `json:"issuerClaimSignatureS"`
	IssuerAuthClaim                 *core.Claim      `json:"issuerAuthClaim"`
	IssuerAuthClaimMtp              []string         `json:"issuerAuthClaimMtp"`
	IssuerAuthClaimNonRevMtp        []string         `json:"issuerAuthClaimNonRevMtp"`
	IssuerAuthClaimNonRevMtpAuxHi   string           `json:"issuerAuthClaimNonRevMtpAuxHi"`
	IssuerAuthClaimNonRevMtpAuxHv   string           `json:"issuerAuthClaimNonRevMtpAuxHv"`
	IssuerAuthClaimNonRevMtpNoAux   string           `json:"issuerAuthClaimNonRevMtpNoAux"`
	IssuerAuthClaimsTreeRoot        string           `json:"issuerAuthClaimsTreeRoot"`
	IssuerAuthRevTreeRoot           string           `json:"issuerAuthRevTreeRoot"`
	IssuerAuthRootsTreeRoot         string           `json:"issuerAuthRootsTreeRoot"`
	IssuerAuthState                 string           `json:"issuerAuthState"`
	ProofType                       string           `json:"proofType"`
	LinkNonce                       string           `json:"linkNonce"`
	VerifierID                      string           `json:"verifierID"`
	NullifierSessionID              string           `json:"nullifierSessionID"`
}

type PairInputs struct {
	V3         V3Inputs `json:"v3"`
	Delegation Inputs   `json:"delegation"`
}

type PairData struct {
	Desc      string     `json:"desc"`
	V3Circuit string     `json:"v3Circuit"`
	Linked    bool       `json:"linked"`
	In        PairInputs `json:"inputs"`
	Out       Outputs    `json:"expOut"`
}

type v3Variant struct {
	circuit                   string
	issuerLevels, claimLevels int
}

var (
	v3Main     = v3Variant{"credentialAtomicQueryV3", 40, 32}
	v3Compact  = v3Variant{"credentialAtomicQueryV3-16-16-64", 16, 16}
	v3MaxValue = 64
)

// Delegated is a merklized KYCAgeCredential issued to a profile of the user
// and signed by the issuer, as the agent's user holds it.
type Delegated struct {
	Issuer    *tu.IdentityTest
	Subject   core.ID
	Merklizer *merklize.Merklizer
	Claim     *core.Claim
	Schema    *big.Int
}

func issueDelegated(t *testing.T, user *tu.IdentityTest, birthday int64, revNonce uint64) Delegated {
	t.Helper()
	subject, err := core.ProfileID(user.ID, big.NewInt(SubjectProfileNonce))
	require.NoError(t, err)
	subjectDID, err := core.ParseDIDFromID(subject)
	require.NoError(t, err)
	issuer := tu.NewIdentity(t, IssuerKeyHex)
	issuerDID, err := core.ParseDIDFromID(issuer.ID)
	require.NoError(t, err)

	doc := fmt.Sprintf(`{
  "@context": [%q, %q],
  "id": "urn:uuid:5b0f3c1e-8a2d-4f6b-9c7e-1d2a3b4c5d6e",
  "type": ["VerifiableCredential", "KYCAgeCredential"],
  "issuer": %q,
  "issuanceDate": "2026-12-01T00:00:00Z",
  "credentialSubject": {
    "id": %q,
    "type": "KYCAgeCredential",
    "birthday": %d,
    "documentType": 2
  }
}`, W3CCredentialsURL, KYCv4ContextURL, issuerDID.String(), subjectDID.String(), birthday)
	mz, err := merklize.MerklizeJSONLD(context.Background(), strings.NewReader(doc),
		merklize.WithDocumentLoader(OfflineLoader{}))
	require.NoError(t, err)

	schemaHash := schemautils.CreateSchemaHash([]byte(KYCAgeTypeID))
	claim, err := core.NewClaim(schemaHash,
		core.WithIndexID(subject),
		core.WithIndexMerklizedRoot(mz.Root().BigInt()),
		core.WithRevocationNonce(revNonce))
	require.NoError(t, err)
	return Delegated{Issuer: issuer, Subject: subject, Merklizer: mz, Claim: claim, Schema: schemaHash.BigInt()}
}

type v3Query struct {
	name     string
	operator int
	values   []int64
}

// Queries on birthday (19960424), one per V3 operator, each true for it.
var v3Queries = []v3Query{
	{"noop", tu.NOOP, nil},
	{"eq", tu.EQ, []int64{Birthday}},
	{"lt", tu.LT, []int64{20000101}},
	{"gt", tu.GT, []int64{19900101}},
	{"in", tu.IN, []int64{1, Birthday, 3}},
	{"nin", tu.NIN, []int64{1, 2, 3}},
	{"ne", tu.NE, []int64{1}},
	{"lte", tu.LTE, []int64{Birthday}},
	{"gte", tu.GTE, []int64{Birthday}},
	{"between", tu.BETWEEN, []int64{19900101, 20000101}},
	{"nonbetween", tu.NOT_BETWEEN, []int64{1, 19000101}},
	{"exists", tu.EXISTS, []int64{1}},
	{"sd", tu.SD, nil},
}

func pad(xs []string, n int) []string { return tu.PrepareStrArray(xs, n) }

// v3Inputs builds credentialAtomicQueryV3 inputs (signature proof) for query q
// on the delegated credential.
func v3Inputs(t *testing.T, user *tu.IdentityTest, d Delegated, q v3Query, v v3Variant,
	authNonce, linkNonce *big.Int) V3Inputs {
	t.Helper()
	path, err := merklize.NewPath(CredentialSubjectIRI, BirthdayIRI)
	require.NoError(t, err)
	proof, value, err := d.Merklizer.Proof(context.Background(), path)
	require.NoError(t, err)
	require.True(t, proof.Existence)
	claimValue, err := value.MtEntry()
	require.NoError(t, err)
	pathKey, err := path.MtEntry()
	require.NoError(t, err)
	pathMtp, pathAux := tu.PrepareProof(proof, v.claimLevels)

	values := make([]string, len(q.values))
	for i, x := range q.values {
		values[i] = fmt.Sprint(x)
	}

	sig := d.Issuer.SignClaim(t, d.Claim)
	authInc, _ := d.Issuer.ClaimMTPRaw(t, d.Issuer.AuthClaim)
	authNonRev, _ := d.Issuer.ClaimRevMTPRaw(t, d.Issuer.AuthClaim)
	authNonRevMtp, authNonRevAux := tu.PrepareProof(authNonRev, v.issuerLevels)
	claimNonRev, _ := d.Issuer.ClaimRevMTPRaw(t, d.Claim)
	claimNonRevMtp, claimNonRevAux := tu.PrepareProof(claimNonRev, v.issuerLevels)

	return V3Inputs{
		RequestID:                       V3RequestID,
		UserGenesisID:                   user.ID.BigInt().String(),
		ProfileNonce:                    authNonce.String(),
		ClaimSubjectProfileNonce:        fmt.Sprint(SubjectProfileNonce),
		IssuerID:                        d.Issuer.ID.BigInt().String(),
		IssuerClaim:                     d.Claim,
		IssuerClaimMtp:                  pad(nil, v.issuerLevels),
		IssuerClaimClaimsTreeRoot:       &merkletree.HashZero,
		IssuerClaimRevTreeRoot:          &merkletree.HashZero,
		IssuerClaimRootsTreeRoot:        &merkletree.HashZero,
		IssuerClaimIdenState:            "0",
		IsRevocationChecked:             1,
		IssuerClaimNonRevClaimsTreeRoot: d.Issuer.Clt.Root(),
		IssuerClaimNonRevRevTreeRoot:    d.Issuer.Ret.Root(),
		IssuerClaimNonRevRootsTreeRoot:  d.Issuer.Rot.Root(),
		IssuerClaimNonRevState:          d.Issuer.State(t).String(),
		IssuerClaimNonRevMtp:            claimNonRevMtp,
		IssuerClaimNonRevMtpAuxHi:       claimNonRevAux.Key,
		IssuerClaimNonRevMtpAuxHv:       claimNonRevAux.Value,
		IssuerClaimNonRevMtpNoAux:       claimNonRevAux.NoAux,
		ClaimSchema:                     d.Schema.String(),
		ClaimPathMtp:                    pathMtp,
		ClaimPathMtpNoAux:               pathAux.NoAux,
		ClaimPathMtpAuxHi:               pathAux.Key,
		ClaimPathMtpAuxHv:               pathAux.Value,
		ClaimPathKey:                    pathKey.String(),
		ClaimPathValue:                  claimValue.String(),
		Operator:                        q.operator,
		SlotIndex:                       0,
		Timestamp:                       fmt.Sprint(TimestampUnix),
		Value:                           pad(values, v3MaxValue),
		ValueArraySize:                  len(values),
		IssuerClaimSignatureR8X:         sig.R8.X.String(),
		IssuerClaimSignatureR8Y:         sig.R8.Y.String(),
		IssuerClaimSignatureS:           sig.S.String(),
		IssuerAuthClaim:                 d.Issuer.AuthClaim,
		IssuerAuthClaimMtp:              MTPStrings(authInc, v.issuerLevels),
		IssuerAuthClaimNonRevMtp:        authNonRevMtp,
		IssuerAuthClaimNonRevMtpAuxHi:   authNonRevAux.Key,
		IssuerAuthClaimNonRevMtpAuxHv:   authNonRevAux.Value,
		IssuerAuthClaimNonRevMtpNoAux:   authNonRevAux.NoAux,
		IssuerAuthClaimsTreeRoot:        d.Issuer.Clt.Root().BigInt().String(),
		IssuerAuthRevTreeRoot:           d.Issuer.Ret.Root().BigInt().String(),
		IssuerAuthRootsTreeRoot:         d.Issuer.Rot.Root().BigInt().String(),
		IssuerAuthState:                 d.Issuer.State(t).String(),
		ProofType:                       "1",
		LinkNonce:                       linkNonce.String(),
		VerifierID:                      V3VerifierID,
		NullifierSessionID:              "0",
	}
}

// V3QueryHash is circuits/lib/utils/queryHash.circom over V3's public inputs
// with verifierID = nullifierSessionID = 0 (FR-833) and merklized = 1.
func V3QueryHash(t *testing.T, in V3Inputs) *big.Int {
	t.Helper()
	values := make([]*big.Int, len(in.Value))
	for i, s := range in.Value {
		values[i] = Big(s)
	}
	valueHash, err := poseidon.SpongeHashX(values, 6)
	require.NoError(t, err)
	first, err := poseidon.Hash([]*big.Int{
		Big(in.ClaimSchema), big.NewInt(int64(in.SlotIndex)), big.NewInt(int64(in.Operator)),
		Big(in.ClaimPathKey), big.NewInt(1), valueHash,
	})
	require.NoError(t, err)
	h, err := poseidon.Hash([]*big.Int{
		first, big.NewInt(int64(in.ValueArraySize)), big.NewInt(int64(in.IsRevocationChecked)),
		big.NewInt(0), big.NewInt(0), big.NewInt(0),
	})
	require.NoError(t, err)
	return h
}

func savePair(t *testing.T, name, desc string, v v3Variant, linked bool, v3 V3Inputs, del Inputs) {
	t.Helper()
	b, err := json.MarshalIndent(PairData{
		Desc: desc, V3Circuit: v.circuit, Linked: linked,
		In:  PairInputs{V3: v3, Delegation: del},
		Out: ExpectedOutputs(t, del),
	}, "", "  ")
	require.NoError(t, err)
	tu.SaveTestVector(t, "linked/"+name, string(b))
}

// pair builds both input sets for query q: the mandate names claimHash and
// holds the query's hash between two others; delegation uses delLinkNonce.
func pair(t *testing.T, f fixture, d Delegated, q v3Query, v v3Variant,
	claimHash, delLinkNonce *big.Int) (V3Inputs, Inputs) {
	t.Helper()
	p := DefaultParams(f.user, f.agent, 3)
	p.SubjectNonce = big.NewInt(SubjectProfileNonce)
	v3 := v3Inputs(t, f.user, d, q, v, p.AuthNonce, DefaultLinkNonce)
	h := V3QueryHash(t, v3)
	p.QueryHashes = []*big.Int{TestQueryHashes(1)[0], h, big.NewInt(7)}
	p.DelegatedClaimHash = claimHash
	m := BuildMandate(t, p)
	return v3, m.Inputs(t, h, delLinkNonce, TimestampUnix)
}

func TestLinkedPairs(t *testing.T) {
	f := newFixture(t)
	d := issueDelegated(t, f.user, Birthday, 31337)
	claimHash, err := ClaimHash(d.Claim)
	require.NoError(t, err)

	for _, q := range v3Queries {
		v3, del := pair(t, f, d, q, v3Main, claimHash, DefaultLinkNonce)
		savePair(t, q.name, "FR-832 scenario 1: "+q.name+" on birthday", v3Main, true, v3, del)
	}

	v3, del := pair(t, f, d, v3Queries[1], v3Compact, claimHash, DefaultLinkNonce)
	savePair(t, "eq_16_16_64", "FR-832 scenario 1: eq with credentialAtomicQueryV3-16-16-64", v3Compact, true, v3, del)

	other := issueDelegated(t, f.user, 19800101, 31338)
	otherHash, err := ClaimHash(other.Claim)
	require.NoError(t, err)
	v3, del = pair(t, f, d, v3Queries[1], v3Main, otherHash, DefaultLinkNonce)
	savePair(t, "negative_other_credential", "FR-832 scenario 6: the mandate names another credential's claim hash", v3Main, false, v3, del)

	v3, del = pair(t, f, d, v3Queries[1], v3Main, claimHash, new(big.Int).Add(DefaultLinkNonce, big.NewInt(1)))
	savePair(t, "negative_other_link_nonce", "FR-832 scenario 6: AgentDelegationV1 uses another link nonce than V3", v3Main, false, v3, del)
}
