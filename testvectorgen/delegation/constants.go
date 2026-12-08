package delegation

import (
	"math/big"

	"github.com/iden3/go-iden3-crypto/poseidon"
)

// Circuit parameters of AgentDelegationV1(issuerLevels, mandateLevels).
const (
	IssuerLevels  = 8
	MandateLevels = 32
)

// IRIs of the fields the circuit opens (contracts/agent-delegation-mandate-v1.jsonld).
const (
	MandateTypeName = "AgentDelegationMandateCredential"
	MandateTypeID   = "urn:uuid:a63a5e93-3125-4829-8496-f77bd4b90359"

	CredentialSubjectIRI = "https://www.w3.org/2018/credentials#credentialSubject"
	vocab                = "https://schema.iden3.io/credentials/agent-delegation-mandate.md#"

	AuthorizationProfileNonceIRI = vocab + "authorizationProfileNonce"
	DelegatedCredentialIRI       = vocab + "delegatedCredential"
	CoreClaimHashIRI             = vocab + "coreClaimHash"
	QueryHashesIRI               = vocab + "queryHashes"
)

// Constants compiled into the circuit (spec 008 data-model.md, "Constants").
// TestConstants recomputes them from the context; TestCircuitConstants checks
// the circuit file holds the same values.
const (
	MandateSchemaHash                = "33602097902295843275055609031730801330"
	AuthorizationProfileNoncePathKey = "11881402245100737386995091917661692021434806196450671003140163626720088091276"
	CoreClaimHashPathKey             = "16126840809656688198443334899292268370368287247001851172939593127643925027985"
	CredentialSubjectIRIHash         = "18532097674919014048008069202084032997989380657376613392499963846034459854090"
	QueryHashesIRIHash               = "5298433589922457592158839615995708354033053434446114721279677364809294949113"
	SingleQueryHashPathKey           = "3495298613131650260864032911263148994529839395755438217502638817900647565116"
	AuthClaimSchemaHash              = "80551937543569765027552589160822318028"
)

// Big returns a decimal constant as *big.Int.
func Big(dec string) *big.Int {
	v, ok := new(big.Int).SetString(dec, 10)
	if !ok {
		panic("bad decimal constant " + dec)
	}
	return v
}

// QueryHashKey returns the merklization path key of item i of queryHashes
// when the list has more than one item: Poseidon(CREDENTIAL_SUBJECT_IRI_HASH, QUERY_HASHES_IRI_HASH, i).
func QueryHashKey(i int) *big.Int {
	k, err := poseidon.Hash([]*big.Int{Big(CredentialSubjectIRIHash), Big(QueryHashesIRIHash), big.NewInt(int64(i))})
	if err != nil {
		panic(err)
	}
	return k
}
