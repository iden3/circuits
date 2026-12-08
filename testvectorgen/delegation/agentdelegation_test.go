package delegation

import (
	"context"
	"encoding/json"
	"fmt"
	"math/big"
	"testing"

	core "github.com/iden3/go-iden3-core/v2"
	"github.com/iden3/go-iden3-crypto/constants"
	"github.com/iden3/go-schema-processor/v2/utils"
	"github.com/stretchr/testify/require"

	tu "test/utils"
)

// Vectors for test/delegation/agentDelegationV1.test.ts (spec 008 FR-827 to
// FR-830, tasks T012–T015). Each failure vector changes one thing in a valid
// one; its expOut is what a circuit without the failing check would output
// (contracts/agent-delegation-v1.md, "How failure vectors are built").

func save(t *testing.T, name, desc string, in Inputs, out Outputs) {
	t.Helper()
	b, err := json.MarshalIndent(TestData{Desc: desc, In: in, Out: out}, "", "  ")
	require.NoError(t, err)
	tu.SaveTestVector(t, name, string(b))
}

func saveExpected(t *testing.T, name, desc string, in Inputs) {
	t.Helper()
	save(t, name, desc, in, ExpectedOutputs(t, in))
}

type fixture struct {
	user, other *tu.IdentityTest
	agent       core.ID
}

func newFixture(t *testing.T) fixture {
	return fixture{
		user:  tu.NewIdentity(t, UserKeyHex),
		other: tu.NewIdentity(t, OtherKeyHex),
		agent: tu.NewIdentity(t, AgentKeyHex).ID,
	}
}

// base3 is the valid mandate most failure vectors start from: three query
// hashes, proving the second.
func (f fixture) base3(t *testing.T) (*Mandate, *big.Int) {
	m := BuildMandate(t, DefaultParams(f.user, f.agent, 3))
	return m, m.Params.QueryHashes[1]
}

func (f fixture) inputs3(t *testing.T) (*Mandate, Inputs) {
	m, h := f.base3(t)
	return m, m.Inputs(t, h, DefaultLinkNonce, TimestampUnix)
}

func TestValidVectors(t *testing.T) {
	f := newFixture(t)

	m1 := BuildMandate(t, DefaultParams(f.user, f.agent, 1))
	saveExpected(t, "valid_single_hash", "FR-829 valid: a mandate with one query hash (no position)",
		m1.Inputs(t, m1.Params.QueryHashes[0], DefaultLinkNonce, TimestampUnix))

	m256 := BuildMandate(t, DefaultParams(f.user, f.agent, 256))
	first := m256.Open(t, CredentialSubjectIRI, QueryHashesIRI, 0).Value
	last := m256.Open(t, CredentialSubjectIRI, QueryHashesIRI, 255).Value
	saveExpected(t, "valid_list_first", "FR-829 C11 valid: 256 query hashes, the item at position 0",
		m256.Inputs(t, first, DefaultLinkNonce, TimestampUnix))
	saveExpected(t, "valid_list_last", "FR-829 C11 valid: 256 query hashes, the item at position 255",
		m256.Inputs(t, last, DefaultLinkNonce, TimestampUnix))

	p := DefaultParams(f.user, f.agent, 3)
	p.AuthNonce = big.NewInt(0)
	m := BuildMandate(t, p)
	saveExpected(t, "valid_profile_nonce_zero", "FR-829 C9 valid: authorization profile nonce 0, so userID is the genesis ID",
		m.Inputs(t, p.QueryHashes[0], DefaultLinkNonce, TimestampUnix))

	p = DefaultParams(f.user, f.agent, 3)
	p.AuthNonce = FieldMinusOne
	p.DelegatedClaimHash = FieldMinusOne
	p.QueryHashes = []*big.Int{FieldMinusOne, big.NewInt(5), big.NewInt(6)}
	m = BuildMandate(t, p)
	saveExpected(t, "valid_max_field_values", "FR-829 C9–C11 valid: nonce, claim hash and query hash equal p-1",
		m.Inputs(t, FieldMinusOne, DefaultLinkNonce, TimestampUnix))
}

// TestJSSDKVector: T015 — the mandate js-sdk 1.47.0 issued proves.
func TestJSSDKVector(t *testing.T) {
	im, err := LoadIssuedMandate(JSSDKMandatePath)
	require.NoError(t, err)
	in := im.Inputs(t, big.NewInt(300), DefaultLinkNonce, TimestampUnix)
	saveExpected(t, "valid_jssdk_issued", "FR-803 FR-804 FR-829 valid: the mandate js-sdk 1.47.0 issueCredential issued", in)
}

func TestFailureVectorsC1toC7(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()

	// C1: another schema hash, same tree, re-signed.
	m, h := f.base3(t)
	raw := m.RawClaim()
	other := utils.CreateSchemaHash([]byte("urn:uuid:00000000-0000-4000-8000-000000000001")).BigInt()
	raw[0] = new(big.Int).Or(new(big.Int).Lsh(new(big.Int).Rsh(raw[0], 128), 128), other)
	m.ReplaceClaim(t, raw)
	saveExpected(t, "other_schema", "FR-829 C1 other_schema: the mandate claim carries another schema hash",
		m.Inputs(t, h, DefaultLinkNonce, TimestampUnix))

	// C2: merklized root flagged in v_2 (i_2 still holds it).
	m, h = f.base3(t)
	raw = m.RawClaim()
	raw[0] = SetBits(raw[0], merklizeLocationBit, 3, 2)
	raw[6] = new(big.Int).Set(raw[2])
	m.ReplaceClaim(t, raw)
	saveExpected(t, "root_in_value", "FR-829 C2 root_in_value: the merklize flag says value slot",
		m.Inputs(t, h, DefaultLinkNonce, TimestampUnix))

	// C2: subject flagged in v_1 (i_1 still holds it).
	m, h = f.base3(t)
	raw = m.RawClaim()
	raw[0] = SetBits(raw[0], subjectLocationShift, 3, 3)
	raw[5] = new(big.Int).Set(raw[1])
	m.ReplaceClaim(t, raw)
	saveExpected(t, "subject_in_value", "FR-829 C2 subject_in_value: the subject flag says value slot",
		m.Inputs(t, h, DefaultLinkNonce, TimestampUnix))

	// C3: signature changed.
	m, in := f.inputs3(t)
	in.MandateSignatureS = new(big.Int).Add(m.Signature.S, big.NewInt(1)).String()
	saveExpected(t, "bad_signature", "FR-829 C3 bad_signature: S changed", in)

	// C3: signed by a key that is not in the auth claim.
	m, in = f.inputs3(t)
	msg, err := ClaimHash(m.Claim)
	require.NoError(t, err)
	sig := f.other.PK.SignPoseidon(msg)
	in.MandateSignatureR8x, in.MandateSignatureR8y, in.MandateSignatureS = sig.R8.X.String(), sig.R8.Y.String(), sig.S.String()
	saveExpected(t, "other_key", "FR-829 C3 other_key: signed by a key that is not the auth claim's", in)

	// C4: the key comes from a non-auth claim in the genesis claims tree.
	id := tu.NewIdentity(t, UserKeyHex)
	_, x, y := tu.ExtractPubXY(OtherKeyHex)
	fake, err := core.NewClaim(core.NewSchemaHashFromInt(other), core.WithIndexDataInts(x, y), core.WithRevocationNonce(7))
	require.NoError(t, err)
	id.AddClaim(t, fake)
	gid, err := tu.IDFromState(id.State(t))
	require.NoError(t, err)
	id.ID = *gid
	m = BuildMandate(t, DefaultParams(id, f.agent, 3))
	in = m.Inputs(t, m.Params.QueryHashes[1], DefaultLinkNonce, TimestampUnix)
	msg, err = ClaimHash(m.Claim)
	require.NoError(t, err)
	sig = f.other.PK.SignPoseidon(msg)
	fakeMTP, _ := id.ClaimMTPRaw(t, fake)
	in.IssuerAuthClaim = claimStrs(fake)
	in.IssuerAuthClaimMtp = MTPStrings(fakeMTP, IssuerLevels)
	in.MandateSignatureR8x, in.MandateSignatureR8y, in.MandateSignatureS = sig.R8.X.String(), sig.R8.Y.String(), sig.S.String()
	saveExpected(t, "non_auth_claim", "FR-829 C4 non_auth_claim: the key is taken from a claim of another schema in the genesis tree", in)

	// C5: an auth claim that is not in the claims tree.
	m, in = f.inputs3(t)
	msg, err = ClaimHash(m.Claim)
	require.NoError(t, err)
	sig = f.other.PK.SignPoseidon(msg)
	in.IssuerAuthClaim = claimStrs(f.other.AuthClaim)
	in.MandateSignatureR8x, in.MandateSignatureR8y, in.MandateSignatureS = sig.R8.X.String(), sig.R8.Y.String(), sig.S.String()
	saveExpected(t, "auth_claim_not_in_tree", "FR-829 C5 auth_claim_not_in_tree: another auth claim, with the user's tree", in)

	// C6: a state whose revocation (or roots) tree is not empty; the ID is
	// derived from that state, so only the zero-root constraint rejects it.
	for _, c := range []struct{ name, desc string }{
		{"non_genesis_state", "FR-829 C6 non_genesis_state: the revocation tree is not empty"},
		{"non_empty_roots_tree", "FR-829 C6 non_empty_roots_tree: the roots tree is not empty"},
	} {
		id := tu.NewIdentity(t, UserKeyHex)
		if c.name == "non_genesis_state" {
			require.NoError(t, id.Ret.Add(ctx, big.NewInt(99), big.NewInt(0)))
		} else {
			require.NoError(t, id.Rot.Add(ctx, id.Clt.Root().BigInt(), big.NewInt(0)))
		}
		gid, err := tu.IDFromState(id.State(t))
		require.NoError(t, err)
		id.ID = *gid
		m := BuildMandate(t, DefaultParams(id, f.agent, 3))
		saveExpected(t, c.name, c.desc, m.Inputs(t, m.Params.QueryHashes[1], DefaultLinkNonce, TimestampUnix))
	}

	// C7: another identity's genesis ID.
	_, in = f.inputs3(t)
	in.UserGenesisID = f.other.ID.BigInt().String()
	saveExpected(t, "other_genesis_id", "FR-829 C7 other_genesis_id: userGenesisID is not the one the signing state gives", in)

	// C7: the right genesis bytes with a wrong checksum; nonce 0 so userID is
	// the identifier itself.
	p := DefaultParams(f.user, f.agent, 3)
	p.AuthNonce = big.NewInt(0)
	m = BuildMandate(t, p)
	in = m.Inputs(t, p.QueryHashes[1], DefaultLinkNonce, TimestampUnix)
	bad := f.user.ID
	bad[30] ^= 0x01
	require.False(t, core.CheckChecksum(bad))
	in.UserGenesisID = bad.BigInt().String()
	saveExpected(t, "bad_id_checksum", "FR-829 C7 bad_id_checksum: userGenesisID with a wrong checksum", in)
}

func TestFailureVectorsC8toC12(t *testing.T) {
	f := newFixture(t)

	// C8: expected agent differs from the mandate's subject (witness computes).
	_, in := f.inputs3(t)
	out := ExpectedOutputs(t, in)
	out.AgentID = f.other.ID.BigInt().String()
	save(t, "agent_output_mismatch", "FR-829 C8 agent_output_mismatch: the expected agent is not the mandate's subject", in, out)

	// C9: the authorization nonce opened at the wrong path, or tampered.
	m, in := f.inputs3(t)
	ch := m.Open(t, CredentialSubjectIRI, DelegatedCredentialIRI, CoreClaimHashIRI)
	in.AuthorizationProfileNonce, in.AuthorizationProfileNonceMtp = ch.Value.String(), ch.Siblings
	saveExpected(t, "auth_nonce_wrong_path", "FR-829 C9 auth_nonce_wrong_path: the claim hash leaf given as the nonce", in)

	_, in = f.inputs3(t)
	in.AuthorizationProfileNonce = new(big.Int).Add(Big(in.AuthorizationProfileNonce), big.NewInt(1)).String()
	saveExpected(t, "auth_nonce_tampered", "FR-829 C9 auth_nonce_tampered: nonce changed, proof unchanged", in)

	// C10: the claim hash opened at the wrong path, tampered; zero link nonce.
	m, in = f.inputs3(t)
	an := m.Open(t, CredentialSubjectIRI, AuthorizationProfileNonceIRI)
	in.DelegatedClaimHash, in.DelegatedClaimHashMtp = an.Value.String(), an.Siblings
	saveExpected(t, "claim_hash_wrong_path", "FR-829 C10 claim_hash_wrong_path: the nonce leaf given as the claim hash", in)

	_, in = f.inputs3(t)
	in.DelegatedClaimHash = new(big.Int).Add(Big(in.DelegatedClaimHash), big.NewInt(1)).String()
	saveExpected(t, "claim_hash_tampered", "FR-829 C10 claim_hash_tampered: claim hash changed, proof unchanged", in)

	_, in = f.inputs3(t)
	in.LinkNonce = "0"
	saveExpected(t, "zero_link_nonce", "FR-829 C10 zero_link_nonce: link nonce 0 (linkID would be 0)", in)

	// C11: query hash not in the list; wrong path; position flag misuse.
	_, in = f.inputs3(t)
	in.QueryHash = TestQueryHashes(10)[9].String()
	saveExpected(t, "query_hash_absent", "FR-829 C11 query_hash_absent: a hash that is not one of the mandate's", in)

	m, in = f.inputs3(t)
	an = m.Open(t, CredentialSubjectIRI, AuthorizationProfileNonceIRI)
	in.QueryHash, in.QueryHashMtp = an.Value.String(), an.Siblings
	saveExpected(t, "query_hash_wrong_path", "FR-829 C11 query_hash_wrong_path: the nonce leaf given as the query hash", in)

	_, in = f.inputs3(t)
	in.QueryHashSingle = "1"
	saveExpected(t, "single_flag_on_list", "FR-829 C11 single_flag_on_list: single-item flag for a list of three", in)

	m1 := BuildMandate(t, DefaultParams(f.user, f.agent, 1))
	in = m1.Inputs(t, m1.Params.QueryHashes[0], DefaultLinkNonce, TimestampUnix)
	in.QueryHashSingle, in.QueryHashIndex = "0", "0"
	saveExpected(t, "index_on_single", "FR-829 C11 index_on_single: position 0 for a list of one (no position)", in)

	// Flag s with Mux1(K, SINGLE_QUERY_HASH_PATH_KEY, s) = AUTHORIZATION_PROFILE_NONCE_PATH_KEY: the nonce leaf opens as a
	// query hash unless s is forced binary.
	m, in = f.inputs3(t)
	an = m.Open(t, CredentialSubjectIRI, AuthorizationProfileNonceIRI)
	k := QueryHashKey(0)
	q := constants.Q
	num := new(big.Int).Mod(new(big.Int).Sub(Big(AuthorizationProfileNoncePathKey), k), q)
	den := new(big.Int).Mod(new(big.Int).Sub(Big(SingleQueryHashPathKey), k), q)
	s := new(big.Int).Mod(new(big.Int).Mul(num, new(big.Int).ModInverse(den, q)), q)
	in.QueryHashSingle, in.QueryHashIndex = s.String(), "0"
	in.QueryHash, in.QueryHashMtp = an.Value.String(), an.Siblings
	saveExpected(t, "non_boolean_single_flag", "FR-829 C11 non_boolean_single_flag: a flag that steers the key to the nonce leaf", in)

	// C12: expiry.
	_, in = f.inputs3(t)
	in.Timestamp = fmt.Sprint(ExpirationUnix + 1)
	saveExpected(t, "expired", "FR-829 C12 expired: timestamp after the expiry", in)

	_, in = f.inputs3(t)
	in.Timestamp = fmt.Sprint(ExpirationUnix)
	saveExpected(t, "expires_at_timestamp", "FR-829 C12 expires_at_timestamp: timestamp equal to the expiry", in)

	m, h := f.base3(t)
	raw := m.RawClaim()
	raw[0] = SetBits(raw[0], expirationFlagBit, 1, 0)
	m.ReplaceClaim(t, raw)
	saveExpected(t, "not_expirable", "FR-829 C12 not_expirable: expiration flag cleared, a future expiry still in v_0",
		m.Inputs(t, h, DefaultLinkNonce, TimestampUnix))

	_, in = f.inputs3(t)
	in.Timestamp = FieldMinusOne.String()
	saveExpected(t, "timestamp_over_64_bits", "FR-829 C12 timestamp_over_64_bits: timestamp p-1", in)
}
