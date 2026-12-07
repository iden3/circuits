// Package delegation generates test vectors for the AgentDelegationV1 circuit
// (spec 008, User Story 3).
package delegation

import (
	"bytes"
	"embed"
	"fmt"

	"github.com/piprate/json-gold/ld"
)

// Context URLs served by the offline document loader.
const (
	W3CCredentialsURL = "https://www.w3.org/2018/credentials/v1"
	Iden3ProofsURL    = "https://schema.iden3.io/core/jsonld/iden3proofs.jsonld"
	MandateContextURL = "https://schema.iden3.io/schemas/json-ld/agent-delegation-mandate-v1.jsonld"
	MandateSchemaURL  = "https://schema.iden3.io/schemas/json/AgentDelegationMandateCredential-v1.json"
	KYCv4ContextURL   = "https://raw.githubusercontent.com/iden3/claim-schema-vocab/main/schemas/json-ld/kyc-v4.jsonld"
)

//go:embed contexts/*.jsonld
var contextFiles embed.FS

var contextByURL = map[string]string{
	W3CCredentialsURL: "contexts/credentials-v1.jsonld",
	Iden3ProofsURL:    "contexts/iden3proofs.jsonld",
	MandateContextURL: "contexts/agent-delegation-mandate-v1.jsonld",
	KYCv4ContextURL:   "contexts/kyc-v4.jsonld",
}

// OfflineLoader serves the contexts above from files embedded in the package
// and refuses every other URL, so that vector generation needs no network
// (constitution Principle VI).
type OfflineLoader struct{}

// LoadDocument implements ld.DocumentLoader.
func (OfflineLoader) LoadDocument(u string) (*ld.RemoteDocument, error) {
	name, ok := contextByURL[u]
	if !ok {
		return nil, fmt.Errorf("offline loader: no local copy of %s", u)
	}
	b, err := contextFiles.ReadFile(name)
	if err != nil {
		return nil, err
	}
	doc, err := ld.DocumentFromReader(bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	return &ld.RemoteDocument{DocumentURL: u, Document: doc}, nil
}

// ContextBytes returns the embedded mandate context.
func ContextBytes() []byte {
	b, err := contextFiles.ReadFile(contextByURL[MandateContextURL])
	if err != nil {
		panic(err)
	}
	return b
}
