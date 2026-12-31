package utils

import (
	"context"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	core "github.com/iden3/go-iden3-core/v2"
	"github.com/iden3/go-merkletree-sql/v2"
	"github.com/iden3/go-merkletree-sql/v2/db/memory"
)

type IdentityTest struct {
	Curve     Curve
	ID        core.ID
	Clt       *merkletree.MerkleTree
	Ret       *merkletree.MerkleTree
	Rot       *merkletree.MerkleTree
	AuthClaim *core.Claim
	// PrivKHex is the key that signs for the identity. A test that rotates the
	// auth claim sets it to the new claim's key.
	PrivKHex string
}

func (it *IdentityTest) Sign(challenge *big.Int) Signature {
	return it.Curve.Sign(it.PrivKHex, challenge)
}

func (it *IdentityTest) State(t testing.TB) *big.Int {
	state, err := it.Curve.Core.IdenState(it.Clt.Root().BigInt(), it.Ret.Root().BigInt(), it.Rot.Root().BigInt())
	if err != nil {
		t.Fatalf("Error calculating state: %v", err)
	}
	return state
}

func (it *IdentityTest) AuthMTPStrign(t testing.TB) []string {
	p, _ := it.ClaimMTPRaw(t, it.AuthClaim)
	return PrepareSiblingsStr(p.AllSiblings(), IdentityTreeLevels)
}

func (it *IdentityTest) SignClaim(t testing.TB, claim *core.Claim) Signature {
	hashIndex, hashValue, err := it.Curve.Core.HiHv(claim)
	if err != nil {
		t.Fatalf("can't get hash index/value from claim %v", err)
	}

	commonHash, err := it.Curve.Hash([]*big.Int{hashIndex, hashValue})
	if err != nil {
		t.Fatalf("can't hash index and value")
	}

	return it.Sign(commonHash)
}

func (it *IdentityTest) ClaimMTPRaw(t testing.TB, claim *core.Claim) (*merkletree.Proof, *big.Int) {
	// add auth claim to claimsMT
	hi, _, err := it.Curve.Core.HiHv(claim)
	if err != nil {
		t.Fatalf("can't get claim hash index %v", err)
	}

	proof, value, err := it.Clt.GenerateProof(context.Background(), hi, nil)
	if err != nil {
		t.Fatalf("can't generate proof %v", err)
	}
	return proof, value
}

func (it *IdentityTest) ClaimMTP(t testing.TB, claim *core.Claim) (sibling []string, nodeAux NodeAuxValue) {
	// add auth claim to claimsMT
	hi, _, err := it.Curve.Core.HiHv(claim)
	if err != nil {
		t.Fatalf("can't get claim index hash %v", err)
	}

	proof, _, err := it.Clt.GenerateProof(context.Background(), hi, nil)
	if err != nil {
		t.Fatalf("can't generate proof %v", err)
	}

	return PrepareProof(proof, IdentityTreeLevels)
}

func (it *IdentityTest) ClaimRevMTPRaw(t testing.TB, claim *core.Claim) (*merkletree.Proof, *big.Int) {
	// add auth claim to claimsMT
	revNonce := claim.GetRevocationNonce()

	proof, value, err := it.Ret.GenerateProof(context.Background(), new(big.Int).SetUint64(revNonce), nil)
	if err != nil {
		t.Fatalf("can't generate proof %v", err)
	}
	return proof, value
}

func (it *IdentityTest) ClaimRevMTP(t testing.TB, claim *core.Claim) (sibling []string, nodeAux NodeAuxValue) {
	// add auth claim to claimsMT
	revNonce := claim.GetRevocationNonce()

	proof, _, err := it.Ret.GenerateProof(context.Background(), new(big.Int).SetUint64(revNonce), nil)
	if err != nil {
		t.Fatalf("can't generate proof %v", err)
	}

	return PrepareProof(proof, IdentityTreeLevels)

}

func (it *IdentityTest) IDHash(t testing.TB) *big.Int {
	idHash, err := it.Curve.Hash([]*big.Int{it.ID.BigInt()})
	if err != nil {
		t.Fatalf("can't hash id %v", err)
	}
	return idHash
}

func (it *IdentityTest) AddClaim(t *testing.T, claim *core.Claim) {
	// add auth claim to claimsMT
	hi, hv, err := it.Curve.Core.HiHv(claim)
	if err != nil {
		t.Fatalf("Error calculating hi and hv: %v", err)
	}

	err = it.Clt.Add(context.Background(), hi, hv)
	if err != nil {
		t.Fatalf("Error adding claim to claimsMT: %v", err)
	}
}

func NewIdentity(t testing.TB, curve Curve, privKHex string) *IdentityTest {

	it := IdentityTest{Curve: curve}
	var err error

	// init claims tree

	it.Clt, err = curve.Tree.NewMerkleTree(context.Background(), memory.NewMemoryStorage(), IdentityTreeLevels)
	if err != nil {
		t.Fatalf("Error creating Claims merkle tree: %v", err)
	}
	it.Ret, err = curve.Tree.NewMerkleTree(context.Background(), memory.NewMemoryStorage(), IdentityTreeLevels)
	if err != nil {
		t.Fatalf("Error creating Revocation merkle tree: %v", err)
	}
	it.Rot, err = curve.Tree.NewMerkleTree(context.Background(), memory.NewMemoryStorage(), IdentityTreeLevels)
	if err != nil {
		t.Fatalf("Error creating Roots merkle tree: %v", err)
	}

	authClaim := NewAuthClaim(t, curve, privKHex)

	it.AuthClaim = authClaim
	it.PrivKHex = privKHex

	// add auth claim to claimsMT
	hi, hv, err := curve.Core.HiHv(authClaim)

	err = it.Clt.Add(context.Background(), hi, hv)
	if err != nil {
		t.Fatalf("Error adding Auth claim to Claims merkle tree: %v", err)
	}

	state := it.State(t)

	identifier, err := IDFromState(curve, state)
	if err != nil {
		t.Fatalf("Error generating id from state: %v", err)
	}

	it.ID = *identifier

	return &it
}

func NewEthereumBasedIdentity(t testing.TB, curve Curve, ethAddr string) *IdentityTest {

	it := IdentityTest{Curve: curve}
	var err error

	// init claims tree

	it.Clt, err = curve.Tree.NewMerkleTree(context.Background(), memory.NewMemoryStorage(), IdentityTreeLevels)
	if err != nil {
		t.Fatalf("Error creating Claims merkle tree: %v", err)
	}
	it.Ret, err = curve.Tree.NewMerkleTree(context.Background(), memory.NewMemoryStorage(), IdentityTreeLevels)
	if err != nil {
		t.Fatalf("Error creating Revocation merkle tree: %v", err)
	}
	it.Rot, err = curve.Tree.NewMerkleTree(context.Background(), memory.NewMemoryStorage(), IdentityTreeLevels)
	if err != nil {
		t.Fatalf("Error creating Roots merkle tree: %v", err)
	}

	addr := common.HexToAddress(ethAddr)
	currentState := core.GenesisFromEthAddress(addr)
	if err != nil {
		t.Fatalf("Error creating genesis state from address: %v", err)
	}

	didType, err := core.BuildDIDType(core.DIDMethodPolygonID, core.Polygon, core.Mumbai)
	if err != nil {
		t.Fatalf("Error creating did type: %v", err)
	}

	did, err := core.NewDID(didType, currentState)
	if err != nil {
		t.Fatalf("Error creating new did : %v", err)
	}

	it.ID, err = core.IDFromDID(*did)
	if err != nil {
		t.Fatalf("Error creating id from did: %v", err)
	}

	return &it
}

type NodeAuxValue struct {
	Key   string
	Value string
	NoAux string
}

func getNodeAuxValue(p *merkletree.Proof) NodeAuxValue {

	// proof of inclusion
	if p.Existence {
		return NodeAuxValue{
			Key:   merkletree.HashZero.BigInt().String(),
			Value: merkletree.HashZero.BigInt().String(),
			NoAux: "0",
		}
	}

	// proof of non-inclusion (NodeAux exists)
	if p.NodeAux != nil && p.NodeAux.Value != nil && p.NodeAux.Key != nil {
		return NodeAuxValue{
			Key:   p.NodeAux.Key.BigInt().String(),
			Value: p.NodeAux.Value.BigInt().String(),
			NoAux: "0",
		}
	}
	// proof of non-inclusion (NodeAux does not exist)
	return NodeAuxValue{
		Key:   merkletree.HashZero.BigInt().String(),
		Value: merkletree.HashZero.BigInt().String(),
		NoAux: "1",
	}
}
