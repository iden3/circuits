package delegation

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"testing"

	core "github.com/iden3/go-iden3-core/v2"
	"github.com/iden3/go-iden3-core/v2/w3c"
	"github.com/iden3/go-iden3-crypto/babyjub"
	"github.com/iden3/go-merkletree-sql/v2"
	"github.com/iden3/go-schema-processor/v2/merklize"
)

// JSSDKMandatePath is the mandate issued by js-sdk 1.47.0 (spec 008 tasks T015).
const JSSDKMandatePath = "testdata-fixed/jssdk_mandate.json"

// IssuedMandate is a mandate credential as the wallet issues it, with its
// BJJSignature2021 proof decoded.
type IssuedMandate struct {
	Credential    map[string]any
	Issuer, Agent core.ID
	Claim         *core.Claim
	Merklizer     *merklize.Merklizer
	AuthClaim     *core.Claim
	AuthClaimMTP  *merkletree.Proof
	ClaimsRoot    *merkletree.Hash
	RevRoot       *merkletree.Hash
	RootsRoot     *merkletree.Hash
	State         *merkletree.Hash
	Signature     *babyjub.Signature
}

type bjjProof struct {
	Type       string `json:"type"`
	CoreClaim  string `json:"coreClaim"`
	Signature  string `json:"signature"`
	IssuerData struct {
		ID    string `json:"id"`
		State struct {
			ClaimsTreeRoot     string `json:"claimsTreeRoot"`
			RevocationTreeRoot string `json:"revocationTreeRoot"`
			RootOfRoots        string `json:"rootOfRoots"`
			Value              string `json:"value"`
		} `json:"state"`
		AuthCoreClaim string            `json:"authCoreClaim"`
		MTP           *merkletree.Proof `json:"mtp"`
	} `json:"issuerData"`
}

func idFromDID(s string) (core.ID, error) {
	d, err := w3c.ParseDID(s)
	if err != nil {
		return core.ID{}, err
	}
	return core.IDFromDID(*d)
}

// LoadIssuedMandate reads a {issuer, agent, credential} file written by the
// js-sdk issuance script, and merklizes the credential without its proof, as
// js-sdk did before signing.
func LoadIssuedMandate(path string) (*IssuedMandate, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f struct {
		Issuer     string          `json:"issuer"`
		Agent      string          `json:"agent"`
		Credential json.RawMessage `json:"credential"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, err
	}
	m := &IssuedMandate{}
	if m.Issuer, err = idFromDID(f.Issuer); err != nil {
		return nil, err
	}
	if m.Agent, err = idFromDID(f.Agent); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(f.Credential, &m.Credential); err != nil {
		return nil, err
	}
	var proofs []bjjProof
	pb, _ := json.Marshal(m.Credential["proof"])
	if err := json.Unmarshal(pb, &proofs); err != nil || len(proofs) != 1 || proofs[0].Type != "BJJSignature2021" {
		return nil, fmt.Errorf("expected one BJJSignature2021 proof: %v", err)
	}
	p := proofs[0]
	m.Claim = &core.Claim{}
	if err := m.Claim.FromHex(p.CoreClaim); err != nil {
		return nil, fmt.Errorf("core claim: %w", err)
	}
	m.AuthClaim = &core.Claim{}
	if err := m.AuthClaim.FromHex(p.IssuerData.AuthCoreClaim); err != nil {
		return nil, fmt.Errorf("auth claim: %w", err)
	}
	m.AuthClaimMTP = p.IssuerData.MTP
	for dst, src := range map[**merkletree.Hash]string{
		&m.ClaimsRoot: p.IssuerData.State.ClaimsTreeRoot, &m.RevRoot: p.IssuerData.State.RevocationTreeRoot,
		&m.RootsRoot: p.IssuerData.State.RootOfRoots, &m.State: p.IssuerData.State.Value,
	} {
		if *dst, err = merkletree.NewHashFromHex(src); err != nil {
			return nil, err
		}
	}
	sigBytes, err := hex.DecodeString(p.Signature)
	if err != nil || len(sigBytes) != 64 {
		return nil, fmt.Errorf("signature: %v", err)
	}
	var sb [64]byte
	copy(sb[:], sigBytes)
	if m.Signature, err = new(babyjub.Signature).Decompress(sb); err != nil {
		return nil, err
	}

	unsigned := map[string]any{}
	for k, v := range m.Credential {
		if k != "proof" {
			unsigned[k] = v
		}
	}
	doc, _ := json.Marshal(unsigned)
	m.Merklizer, err = merklize.MerklizeJSONLD(context.Background(), bytes.NewReader(doc),
		merklize.WithDocumentLoader(OfflineLoader{}))
	if err != nil {
		return nil, err
	}
	return m, nil
}

// ClaimHash is Poseidon(hi, hv) of a core claim: what BJJSignature2021 signs
// and what credentialAtomicQueryV3 links with.
func ClaimHash(c *core.Claim) (*big.Int, error) {
	hi, hv, err := c.HiHv()
	if err != nil {
		return nil, err
	}
	h, err := merkletree.HashElems(hi, hv)
	if err != nil {
		return nil, err
	}
	return h.BigInt(), nil
}

// PubKeyFromAuthClaim reads the BabyJubJub key of an auth claim (i_2, i_3).
func PubKeyFromAuthClaim(c *core.Claim) *babyjub.PublicKey {
	idx := c.RawSlotsAsInts()
	return &babyjub.PublicKey{X: idx[2], Y: idx[3]}
}

// Inputs assembles the circuit inputs for proving query hash h of the issued
// mandate (FR-803: the wallet's own issuance must prove).
func (m *IssuedMandate) Inputs(t testing.TB, h, linkNonce *big.Int, timestamp int64) Inputs {
	t.Helper()
	auth := openLeaf(t, m.Merklizer, CredentialSubjectIRI, AuthorizationProfileNonceIRI)
	claimHash := openLeaf(t, m.Merklizer, CredentialSubjectIRI, DelegatedCredentialIRI, CoreClaimHashIRI)
	list, _ := m.Credential["credentialSubject"].(map[string]any)["queryHashes"].([]any)
	var qh Opening
	single, index := "0", -1
	if len(list) == 1 {
		single, index = "1", 0
		qh = openLeaf(t, m.Merklizer, CredentialSubjectIRI, QueryHashesIRI)
	} else {
		for i := range list {
			o := openLeaf(t, m.Merklizer, CredentialSubjectIRI, QueryHashesIRI, i)
			if o.Value.Cmp(h) == 0 {
				index, qh = i, o
				break
			}
		}
	}
	if index < 0 {
		t.Fatalf("query hash %s not in the issued mandate", h)
	}
	return Inputs{
		QueryHash:                    h.String(),
		Timestamp:                    fmt.Sprint(timestamp),
		UserGenesisID:                m.Issuer.BigInt().String(),
		MandateClaim:                 claimStrs(m.Claim),
		AuthorizationProfileNonce:    auth.Value.String(),
		AuthorizationProfileNonceMtp: auth.Siblings,
		DelegatedClaimHash:           claimHash.Value.String(),
		DelegatedClaimHashMtp:        claimHash.Siblings,
		QueryHashSingle:              single,
		QueryHashIndex:               fmt.Sprint(index),
		QueryHashMtp:                 qh.Siblings,
		IssuerAuthClaim:              claimStrs(m.AuthClaim),
		IssuerAuthClaimMtp:           MTPStrings(m.AuthClaimMTP, IssuerLevels),
		IssuerClaimsTreeRoot:         m.ClaimsRoot.BigInt().String(),
		IssuerRevTreeRoot:            m.RevRoot.BigInt().String(),
		IssuerRootsTreeRoot:          m.RootsRoot.BigInt().String(),
		MandateSignatureR8x:          m.Signature.R8.X.String(),
		MandateSignatureR8y:          m.Signature.R8.Y.String(),
		MandateSignatureS:            m.Signature.S.String(),
		LinkNonce:                    linkNonce.String(),
	}
}
