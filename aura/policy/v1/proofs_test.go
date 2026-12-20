package policyv1_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"testing"

	"cosmossdk.io/log"
	"cosmossdk.io/store/metrics"
	"cosmossdk.io/store/rootmulti"
	storetypes "cosmossdk.io/store/types"
	dbm "github.com/cosmos/cosmos-db"

	"github.com/next-mirrorboards-mirrorboards/mirrorboards-chain-sdk/proof"

	catalogv1 "github.com/next-mirrorboards-aura/aura-chain-sdk/aura/catalog/v1"
	policyv1 "github.com/next-mirrorboards-aura/aura-chain-sdk/aura/policy/v1"
)

// updateProofs przepisuje testdata/policy/proofs.json: go test ./aura/policy/v1 -run TestProofVectors -args -update-proofs.
var updateProofs = flag.Bool("update-proofs", false, "write testdata/policy/proofs.json")

const proofsPath = "../../../testdata/policy/proofs.json"

// ProofVectors to wektory dowodów tego, co strażnik czyta z aury przy bramce polityki (KP3):
// przypięcia usługi w magazynie catalog oraz głowy i treści wpisu polityki w magazynie policy,
// prawdziwe dowody magazynu aury (rootmulti z IAVL, store v1), jakie oddaje zapytanie ABCI
// z prove=true, i ich przeróbki, które muszą zostać odrzucone. Largest to rozmiar odpowiedzi
// z treścią największej polityki: wartość i bajty operacji dowodu, z których strażnik wyprowadza
// limit odpowiedzi aury dla treści.
type ProofVectors struct {
	Description string      `json:"description"`
	Largest     Largest     `json:"largest"`
	Cases       []ProofCase `json:"cases"`
}

// Largest to rozmiar dowiedzionej treści polityki MaxPolicyBytes bajtów.
type Largest struct {
	ValueBytes int `json:"value_bytes"`
	ProofBytes int `json:"proof_bytes"`
}

// ProofCase to jeden przypadek: dowód wpisu key magazynu store z zapytania na wysokości height,
// sprawdzony korzeniem root (skrót zatwierdzenia height): obecność wartości value albo, przy value
// null, jej brak. Kind mówi, czym jest wartość: pin, head albo content.
type ProofCase struct {
	Name   string    `json:"name"`
	Kind   string    `json:"kind"`
	Store  string    `json:"store"`
	Key    string    `json:"key"`
	Height int64     `json:"height"`
	Root   string    `json:"root"`
	Ops    []ProofOp `json:"ops"`
	Value  *string   `json:"value"`
	Valid  bool      `json:"valid"`
	Reason string    `json:"reason,omitempty"`
}

// ProofOp to operacja dowodu z kluczem i danymi w hex.
type ProofOp struct {
	Type string `json:"type"`
	Key  string `json:"key"`
	Data string `json:"data"`
}

func unhexProof(t *testing.T, text string) []byte {
	t.Helper()

	data, err := hex.DecodeString(text)
	if err != nil {
		t.Fatal(err)
	}

	return data
}

func (c ProofCase) verify(t *testing.T) error {
	ops := make([]proof.Op, 0, len(c.Ops))
	for _, op := range c.Ops {
		ops = append(ops, proof.Op{Type: op.Type, Key: unhexProof(t, op.Key), Data: unhexProof(t, op.Data)})
	}

	if c.Value == nil {
		return proof.VerifyNonMembership(unhexProof(t, c.Root), c.Store, ops, unhexProof(t, c.Key))
	}

	return proof.VerifyMembership(unhexProof(t, c.Root), c.Store, ops, unhexProof(t, c.Key), unhexProof(t, *c.Value))
}

// auraStores to magazyn aury z magazynami catalog i policy obok innych magazynów węzła.
type auraStores struct {
	t     *testing.T
	store *rootmulti.Store
	keys  map[string]*storetypes.KVStoreKey
}

func newAuraStores(t *testing.T) *auraStores {
	a := &auraStores{
		t:     t,
		store: rootmulti.NewStore(dbm.NewMemDB(), log.NewNopLogger(), metrics.NewNoOpMetrics()),
		keys:  map[string]*storetypes.KVStoreKey{},
	}

	for _, name := range []string{"acc", catalogv1.StoreKey, "mirrorlink", policyv1.StoreKey} {
		a.keys[name] = storetypes.NewKVStoreKey(name)
		a.store.MountStoreWithDB(a.keys[name], storetypes.StoreTypeIAVL, nil)
	}

	if err := a.store.LoadLatestVersion(); err != nil {
		t.Fatal(err)
	}

	return a
}

func (a *auraStores) kv(name string) storetypes.KVStore {
	return a.store.GetKVStore(a.keys[name])
}

func (a *auraStores) commit() (int64, string) {
	id := a.store.Commit()

	return id.Version, hex.EncodeToString(id.Hash)
}

// prove pyta magazyn store o klucz key z dowodem na wysokości height, jak zapytanie ABCI
// /store/<magazyn>/key.
func (a *auraStores) prove(store string, key []byte, height int64) []ProofOp {
	a.t.Helper()

	response, err := a.store.Query(&storetypes.RequestQuery{
		Path:   fmt.Sprintf("/%s/key", store),
		Data:   key,
		Height: height,
		Prove:  true,
	})
	if err != nil {
		a.t.Fatal(err)
	}

	ops := make([]ProofOp, 0, len(response.ProofOps.Ops))
	for _, op := range response.ProofOps.Ops {
		ops = append(ops, ProofOp{Type: op.Type, Key: hex.EncodeToString(op.Key), Data: hex.EncodeToString(op.Data)})
	}

	return ops
}

type marshaler interface{ Marshal() ([]byte, error) }

func encode(t *testing.T, message marshaler) []byte {
	t.Helper()

	data, err := message.Marshal()
	if err != nil {
		t.Fatal(err)
	}

	return data
}

func hexValue(data []byte) *string {
	text := hex.EncodeToString(data)

	return &text
}

// buildProofs zakłada aurę z przypięciem usługi 7 do polityki 1, z polityką 1 w dwóch wersjach
// (dwa zatwierdzenia) i z polityką 3 największej treści, i układa przypadki.
func buildProofs(t *testing.T) ProofVectors {
	a := newAuraStores(t)

	pin := encode(t, &catalogv1.Pin{Policy: 1, Sequence: 2, MirrorboardsChainId: "mirrorboards-localnet", ClientId: "07-tendermint-0", Key: bytes.Repeat([]byte{2}, 33)})
	first := []byte("policy 1, version 1")
	second := []byte("policy 1, version 2")
	largest := bytes.Repeat([]byte{0x5a}, policyv1.MaxPolicyBytes)
	head := func(version uint64, content []byte) []byte {
		return encode(t, &policyv1.PolicyHead{Admin: "akash1admin", Owner: 20, Version: version, Hash: policyv1.ContentHash(content)})
	}

	a.kv("acc").Set([]byte("account-1"), []byte("balance-1"))
	a.kv("mirrorlink").Set([]byte{2}, []byte("current root"))
	a.kv(catalogv1.StoreKey).Set(catalogv1.PinKey(7), pin)
	a.kv(policyv1.StoreKey).Set(policyv1.HeadKey(1), head(1, first))
	a.kv(policyv1.StoreKey).Set(policyv1.ContentKey(1), first)
	firstHeight, firstRoot := a.commit()

	a.kv(policyv1.StoreKey).Set(policyv1.HeadKey(1), head(2, second))
	a.kv(policyv1.StoreKey).Set(policyv1.ContentKey(1), second)
	a.kv(policyv1.StoreKey).Set(policyv1.HeadKey(3), head(1, largest))
	a.kv(policyv1.StoreKey).Set(policyv1.ContentKey(3), largest)
	height, root := a.commit()

	p, c := policyv1.StoreKey, catalogv1.StoreKey
	pinOps := a.prove(c, catalogv1.PinKey(7), height)
	headOps := a.prove(p, policyv1.HeadKey(1), height)
	contentOps := a.prove(p, policyv1.ContentKey(1), height)
	firstContentOps := a.prove(p, policyv1.ContentKey(1), firstHeight)
	largestOps := a.prove(p, policyv1.ContentKey(3), height)

	relabel := func(ops []ProofOp, index int, key []byte) []ProofOp {
		copied := append([]ProofOp(nil), ops...)
		copied[index].Key = hex.EncodeToString(key)

		return copied
	}
	member := func(name, kind, store string, key []byte, at int64, root string, ops []ProofOp, value []byte, reason proof.Reason) ProofCase {
		return ProofCase{Name: name, Kind: kind, Store: store, Key: hex.EncodeToString(key), Height: at, Root: root, Ops: ops, Value: hexValue(value), Valid: reason == "", Reason: string(reason)}
	}
	absent := func(name, kind, store string, key []byte, ops []ProofOp, reason proof.Reason) ProofCase {
		return ProofCase{Name: name, Kind: kind, Store: store, Key: hex.EncodeToString(key), Height: height, Root: root, Ops: ops, Valid: reason == "", Reason: string(reason)}
	}

	proofBytes := 0
	for _, op := range largestOps {
		proofBytes += len(op.Type) + len(op.Key)/2 + len(op.Data)/2
	}

	cases := []ProofCase{
		member("the pin of a service", "pin", c, catalogv1.PinKey(7), height, root, pinOps, pin, ""),
		absent("no pin of a service that never pinned", "pin", c, catalogv1.PinKey(8), a.prove(c, catalogv1.PinKey(8), height), ""),
		member("the head of a policy", "head", p, policyv1.HeadKey(1), height, root, headOps, head(2, second), ""),
		absent("no head of a policy that does not exist", "head", p, policyv1.HeadKey(2), a.prove(p, policyv1.HeadKey(2), height), ""),
		member("the content of a policy", "content", p, policyv1.ContentKey(1), height, root, contentOps, second, ""),
		member("the content of the largest policy", "content", p, policyv1.ContentKey(3), height, root, largestOps, largest, ""),
		member("the content of the version before", "content", p, policyv1.ContentKey(1), height, root, contentOps, first, proof.ReasonValueNotProven),
		member("a proof of the content one height older than the root", "content", p, policyv1.ContentKey(1), firstHeight, root, firstContentOps, first, proof.ReasonStoreNotInRoot),
		member("the content of the height before against its own root", "content", p, policyv1.ContentKey(1), firstHeight, firstRoot, firstContentOps, first, ""),
		member("the proof of the content as a proof of the head", "head", p, policyv1.HeadKey(1), height, root, relabel(contentOps, 0, policyv1.HeadKey(1)), second, proof.ReasonValueNotProven),
		member("the proof of the head named as a proof of the catalog", "pin", c, policyv1.HeadKey(1), height, root, relabel(headOps, 1, []byte(c)), head(2, second), proof.ReasonStoreNotInRoot),
		absent("a present pin is not absent", "pin", c, catalogv1.PinKey(7), pinOps, proof.ReasonNotNonExistence),
	}

	return ProofVectors{
		Description: "Real proofs of what the guard reads from aura for the gate of a policy (KP3): the pin of a service in the " +
			"catalog store and the head and the content of a policy entry in the policy store, in a Cosmos SDK multistore " +
			"(IAVL, store v1) as an ABCI query with prove=true gives them, and changed proofs that must be refused. The " +
			"root of a case is the hash of the commit of its height. largest is the size of the proven content of a " +
			"policy of MaxPolicyBytes: its value and the bytes of its proof operations (type, key and data). Written by " +
			"go test ./aura/policy/v1 -run TestProofVectors -args -update-proofs.",
		Largest: Largest{ValueBytes: len(largest), ProofBytes: proofBytes},
		Cases:   cases,
	}
}

func TestProofVectors(t *testing.T) {
	data, err := json.MarshalIndent(buildProofs(t), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, '\n')

	if *updateProofs {
		if err := os.WriteFile(proofsPath, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	stored, err := os.ReadFile(proofsPath)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(stored, data) {
		t.Fatalf("%s differs from the proofs of the store; run go test ./aura/policy/v1 -run TestProofVectors -args -update-proofs", proofsPath)
	}
}

func TestTheProofsOfTheGateFollowTheVectors(t *testing.T) {
	data, err := os.ReadFile(proofsPath)
	if err != nil {
		t.Fatal(err)
	}

	var vectors ProofVectors
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}

	if len(vectors.Cases) == 0 || vectors.Largest.ValueBytes != policyv1.MaxPolicyBytes {
		t.Fatalf("%d cases, largest %+v", len(vectors.Cases), vectors.Largest)
	}

	for _, c := range vectors.Cases {
		t.Run(c.Name, func(t *testing.T) {
			err := c.verify(t)
			if c.Valid != (c.Reason == "") {
				t.Fatalf("valid %v with the reason %q", c.Valid, c.Reason)
			}
			if c.Valid && err != nil {
				t.Fatalf("refused: %v", err)
			}
			if !c.Valid && (!errors.Is(err, proof.ErrInvalidProof) || string(proof.ReasonOf(err)) != c.Reason) {
				t.Fatalf("err = %v (%s), want %v with %s", err, proof.ReasonOf(err), proof.ErrInvalidProof, c.Reason)
			}
			if c.Value == nil || !c.Valid {
				return
			}
			value := unhexProof(t, *c.Value)
			switch c.Kind {
			case "pin":
				var pin catalogv1.Pin
				if err := pin.Unmarshal(value); err != nil || pin.Sequence == 0 {
					t.Fatalf("the proven pin: %v %+v", err, &pin)
				}
			case "head":
				var head policyv1.PolicyHead
				if err := head.Unmarshal(value); err != nil || head.Version == 0 {
					t.Fatalf("the proven head: %v %+v", err, &head)
				}
			case "content":
				if len(value) == 0 || len(value) > policyv1.MaxPolicyBytes {
					t.Fatalf("the proven content has %d bytes", len(value))
				}
			default:
				t.Fatalf("a case of kind %q", c.Kind)
			}
		})
	}
}
