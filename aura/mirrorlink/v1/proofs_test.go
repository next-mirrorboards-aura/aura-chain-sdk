package mirrorlinkv1_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"cosmossdk.io/log"
	"cosmossdk.io/store/metrics"
	"cosmossdk.io/store/rootmulti"
	storetypes "cosmossdk.io/store/types"
	dbm "github.com/cosmos/cosmos-db"

	"github.com/next-mirrorboards-mirrorboards/mirrorboards-chain-sdk/proof"

	mirrorlinkv1 "github.com/next-mirrorboards-aura/aura-chain-sdk/aura/mirrorlink/v1"
)

// update przepisuje testdata/mirrorlink/proofs.json: go test -run TestProofVectors -update.
var update = flag.Bool("update", false, "write testdata/mirrorlink/proofs.json")

const vectorsPath = "../../../testdata/mirrorlink/proofs.json"

// Vectors to wektory dowodów bieżącego korzenia: prawdziwe dowody magazynu aury (rootmulti z IAVL,
// store v1 jak węzeł aury), jakie oddaje zapytanie ABCI z prove=true, z trzech kolejnych zatwierdzeń,
// i ich przeróbki, które muszą zostać odrzucone. Record to kodowanie rekordu z jego polami: Rust
// sprawdza na nim swój dekoder.
type Vectors struct {
	Description string `json:"description"`
	Store       string `json:"store"`
	Key         string `json:"key"`
	Record      Record `json:"record"`
	Cases       []Case `json:"cases"`
}

// Record to rekord bieżącego korzenia: pola i bajty, jak zapisuje je keeper.
type Record struct {
	ClientID       string `json:"client_id"`
	ChainID        string `json:"chain_id"`
	MaxAgeSeconds  uint64 `json:"max_age_seconds"`
	RevisionNumber uint64 `json:"revision_number"`
	RevisionHeight uint64 `json:"revision_height"`
	Timestamp      uint64 `json:"timestamp"`
	Root           string `json:"root"`
	Bytes          string `json:"bytes"`
}

// Case to jeden przypadek: dowód z zapytania na wysokości height sprawdzony korzeniem root
// (AppHash nagłówka height+1, czyli skrót zatwierdzenia height): obecność rekordu value albo,
// przy value null, jego brak.
type Case struct {
	Name   string  `json:"name"`
	Height int64   `json:"height"`
	Root   string  `json:"root"`
	Ops    []Op    `json:"ops"`
	Value  *string `json:"value"`
	Valid  bool    `json:"valid"`
	Reason string  `json:"reason,omitempty"`
	// Undecodable mówi, że udowodnione bajty nie są rekordem: czytelnik odrzuca je mimo dowodu.
	Undecodable bool `json:"undecodable,omitempty"`
}

// Op to operacja dowodu w wektorach, z kluczem i danymi w hex.
type Op struct {
	Type string `json:"type"`
	Key  string `json:"key"`
	Data string `json:"data"`
}

func unhex(t *testing.T, text string) []byte {
	t.Helper()

	data, err := hex.DecodeString(text)
	if err != nil {
		t.Fatal(err)
	}

	return data
}

func (c Case) verify(t *testing.T, store string, key []byte) error {
	ops := make([]proof.Op, 0, len(c.Ops))
	for _, op := range c.Ops {
		ops = append(ops, proof.Op{Type: op.Type, Key: unhex(t, op.Key), Data: unhex(t, op.Data)})
	}

	if c.Value == nil {
		return proof.VerifyNonMembership(unhex(t, c.Root), store, ops, key)
	}

	return proof.VerifyMembership(unhex(t, c.Root), store, ops, key, unhex(t, *c.Value))
}

// chain to magazyn aury z magazynem mirrorlink obok innych magazynów węzła.
type chain struct {
	t     *testing.T
	store *rootmulti.Store
	keys  map[string]*storetypes.KVStoreKey
}

func newChain(t *testing.T, extra ...string) *chain {
	c := &chain{
		t:     t,
		store: rootmulti.NewStore(dbm.NewMemDB(), log.NewNopLogger(), metrics.NewNoOpMetrics()),
		keys:  map[string]*storetypes.KVStoreKey{},
	}

	for _, name := range append([]string{"acc", "catalog", "ibc", mirrorlinkv1.StoreKey}, extra...) {
		c.keys[name] = storetypes.NewKVStoreKey(name)
		c.store.MountStoreWithDB(c.keys[name], storetypes.StoreTypeIAVL, nil)
	}

	if err := c.store.LoadLatestVersion(); err != nil {
		t.Fatal(err)
	}

	return c
}

func (c *chain) kv(name string) storetypes.KVStore {
	return c.store.GetKVStore(c.keys[name])
}

// commit zatwierdza wysokość i zwraca ją z jej skrótem (AppHash następnego nagłówka).
func (c *chain) commit() (int64, string) {
	id := c.store.Commit()

	return id.Version, hex.EncodeToString(id.Hash)
}

// prove pyta magazyn store o klucz bieżącego korzenia z dowodem na wysokości height, jak
// zapytanie ABCI /store/<magazyn>/key.
func (c *chain) prove(store string, height int64) []Op {
	c.t.Helper()

	return c.proveKey(store, mirrorlinkv1.CurrentRootKey(), height)
}

// proveKey pyta magazyn store o klucz key z dowodem na wysokości height.
func (c *chain) proveKey(store string, key []byte, height int64) []Op {
	c.t.Helper()

	response, err := c.store.Query(&storetypes.RequestQuery{
		Path:   fmt.Sprintf("/%s/key", store),
		Data:   key,
		Height: height,
		Prove:  true,
	})
	if err != nil {
		c.t.Fatal(err)
	}

	ops := make([]Op, 0, len(response.ProofOps.Ops))
	for _, op := range response.ProofOps.Ops {
		ops = append(ops, Op{Type: op.Type, Key: hex.EncodeToString(op.Key), Data: hex.EncodeToString(op.Data)})
	}

	return ops
}

func record(height uint64, root byte) mirrorlinkv1.CurrentRoot {
	return mirrorlinkv1.CurrentRoot{
		ClientId:      "07-tendermint-0",
		ChainId:       "mirrorboards-localnet-1",
		MaxAgeSeconds: 60,
		Root: &mirrorlinkv1.Root{
			RevisionNumber: 1,
			RevisionHeight: height,
			Timestamp:      1_766_000_000_000_000_000 + height*1_000_000_000,
			Root:           bytes.Repeat([]byte{root}, 32),
		},
	}
}

func marshal(t *testing.T, entry mirrorlinkv1.CurrentRoot) []byte {
	t.Helper()

	data, err := entry.Marshal()
	if err != nil {
		t.Fatal(err)
	}

	return data
}

func value(data []byte) *string {
	text := hex.EncodeToString(data)

	return &text
}

// build zakłada aurę z rekordem w dwóch kolejnych zatwierdzeniach i bez niego w trzecim (klient
// przestał być aktywny) i układa przypadki.
func build(t *testing.T) Vectors {
	c := newChain(t)
	key := mirrorlinkv1.CurrentRootKey()

	c.kv("acc").Set([]byte("account-1"), []byte("balance-1"))
	c.kv("catalog").Set([]byte{2, 'e', 'c', 'h', 'o'}, []byte("entry"))
	c.kv("ibc").Set([]byte("clients/07-tendermint-0/clientState"), []byte("client"))
	c.kv(mirrorlinkv1.StoreKey).Set([]byte{mirrorlinkv1.ParamsPrefix}, []byte("params"))
	first := marshal(t, record(41, 0xa1))
	c.kv(mirrorlinkv1.StoreKey).Set(key, first)
	firstHeight, firstRoot := c.commit()

	current := record(42, 0xa2)
	second := marshal(t, current)
	c.kv(mirrorlinkv1.StoreKey).Set(key, second)
	c.kv("acc").Set([]byte("account-2"), []byte("balance-2"))
	// Ten sam klucz z tą samą wartością w innym magazynie: jego prawdziwy dowód nie jest dowodem
	// rekordu mirrorlink.
	c.kv("catalog").Set(key, second)
	secondHeight, secondRoot := c.commit()

	c.kv(mirrorlinkv1.StoreKey).Delete(key)
	goneHeight, goneRoot := c.commit()

	garbage := []byte{0xff}
	c.kv(mirrorlinkv1.StoreKey).Set(key, garbage)
	garbageHeight, garbageRoot := c.commit()

	m := mirrorlinkv1.StoreKey
	firstOps, secondOps, goneOps := c.prove(m, firstHeight), c.prove(m, secondHeight), c.prove(m, goneHeight)
	catalogOps := c.prove("catalog", secondHeight)
	garbageOps := c.prove(m, garbageHeight)

	changed := current
	changedRoot := *current.Root
	changedRoot.Root = bytes.Repeat([]byte{0xbb}, 32)
	changed.Root = &changedRoot

	relabel := func(ops []Op, index int, key []byte) []Op {
		copied := append([]Op(nil), ops...)
		copied[index].Key = hex.EncodeToString(key)

		return copied
	}
	member := func(name string, height int64, root string, ops []Op, data []byte, reason proof.Reason) Case {
		return Case{Name: name, Height: height, Root: root, Ops: ops, Value: value(data), Valid: reason == "", Reason: string(reason)}
	}
	absent := func(name string, height int64, root string, ops []Op, reason proof.Reason) Case {
		return Case{Name: name, Height: height, Root: root, Ops: ops, Valid: reason == "", Reason: string(reason)}
	}

	cases := []Case{
		member("the current root at its height against the root of that height", secondHeight, secondRoot, secondOps, second, ""),
		member("the root of the height before against the root of the height before", firstHeight, firstRoot, firstOps, first, ""),
		// Dowód z wysokości L−1 sprawdza się korzeniem nagłówka L, czyli skrótem zatwierdzenia L−1:
		// dowód o wysokość za stary albo za nowy względem korzenia nie przechodzi.
		member("a proof one height older than the root", firstHeight, secondRoot, firstOps, first, proof.ReasonStoreNotInRoot),
		member("a proof one height newer than the root", secondHeight, firstRoot, secondOps, second, proof.ReasonStoreNotInRoot),
		absent("no record once the client is not active", goneHeight, goneRoot, goneOps, ""),
		member("a gone record is not present", goneHeight, goneRoot, goneOps, second, proof.ReasonNotExistence),
		absent("a present record is not absent", secondHeight, secondRoot, secondOps, proof.ReasonNotNonExistence),
		member("a changed record", secondHeight, secondRoot, secondOps, marshal(t, changed), proof.ReasonValueNotProven),
		{Name: "a proven entry that is not a record", Height: garbageHeight, Root: garbageRoot, Ops: garbageOps, Value: value(garbage), Valid: true, Undecodable: true},
		member("a proof of the same entry in the catalog", secondHeight, secondRoot, catalogOps, second, proof.ReasonStoreOperation),
		member("a proof of the same entry in the catalog named as mirrorlink", secondHeight, secondRoot, relabel(catalogOps, 1, []byte(m)), second, proof.ReasonStoreNotInRoot),
		member("the proof of the record as a proof of the params", secondHeight, secondRoot, relabel(secondOps, 0, []byte{mirrorlinkv1.ParamsPrefix}), second, proof.ReasonKeyOperation),
	}

	return Vectors{
		Description: "Real proofs of the current root of mirrorlink in a Cosmos SDK multistore (IAVL, store v1) as an ABCI " +
			"query with prove=true gives them, from three commits, and changed proofs that must be refused. The root " +
			"of a case is the hash of the commit of its height: the app hash of the next header. Written by go test " +
			"-run TestProofVectors -update in aura/mirrorlink/v1.",
		Store: mirrorlinkv1.StoreKey,
		Key:   hex.EncodeToString(key),
		Record: Record{
			ClientID:       current.ClientId,
			ChainID:        current.ChainId,
			MaxAgeSeconds:  current.MaxAgeSeconds,
			RevisionNumber: current.Root.RevisionNumber,
			RevisionHeight: current.Root.RevisionHeight,
			Timestamp:      current.Root.Timestamp,
			Root:           hex.EncodeToString(current.Root.Root),
			Bytes:          hex.EncodeToString(second),
		},
		Cases: cases,
	}
}

func TestProofVectors(t *testing.T) {
	data, err := json.MarshalIndent(build(t), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, '\n')

	if *update {
		if err := os.MkdirAll(filepath.Dir(vectorsPath), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(vectorsPath, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	stored, err := os.ReadFile(vectorsPath)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(stored, data) {
		t.Fatalf("%s differs from the proofs of the store; run go test -run TestProofVectors -update", vectorsPath)
	}
}

func TestTheProofsOfTheCurrentRootFollowTheVectors(t *testing.T) {
	data, err := os.ReadFile(vectorsPath)
	if err != nil {
		t.Fatal(err)
	}

	var vectors Vectors
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}

	if vectors.Store != mirrorlinkv1.StoreKey || vectors.Key != hex.EncodeToString(mirrorlinkv1.CurrentRootKey()) || len(vectors.Cases) == 0 {
		t.Fatalf("vectors of store %q key %s with %d cases", vectors.Store, vectors.Key, len(vectors.Cases))
	}

	for _, c := range vectors.Cases {
		t.Run(c.Name, func(t *testing.T) {
			err := c.verify(t, vectors.Store, unhex(t, vectors.Key))
			if c.Valid != (c.Reason == "") {
				t.Fatalf("valid %v with the reason %q", c.Valid, c.Reason)
			}
			if c.Valid && err != nil {
				t.Fatalf("refused: %v", err)
			}
			if !c.Valid && (!errors.Is(err, proof.ErrInvalidProof) || string(proof.ReasonOf(err)) != c.Reason) {
				t.Fatalf("err = %v (%s), want %v with %s", err, proof.ReasonOf(err), proof.ErrInvalidProof, c.Reason)
			}
			if c.Value != nil && c.Valid {
				var decoded mirrorlinkv1.CurrentRoot
				if err := decoded.Unmarshal(unhex(t, *c.Value)); (err != nil) != c.Undecodable {
					t.Fatalf("decoding the proven entry: %v, undecodable %v", err, c.Undecodable)
				}
			}
		})
	}

	var decoded mirrorlinkv1.CurrentRoot
	if err := decoded.Unmarshal(unhex(t, vectors.Record.Bytes)); err != nil {
		t.Fatal(err)
	}
	r := vectors.Record
	if decoded.ClientId != r.ClientID || decoded.ChainId != r.ChainID || decoded.MaxAgeSeconds != r.MaxAgeSeconds ||
		decoded.Root.RevisionNumber != r.RevisionNumber || decoded.Root.RevisionHeight != r.RevisionHeight ||
		decoded.Root.Timestamp != r.Timestamp || hex.EncodeToString(decoded.Root.Root) != r.Root {
		t.Fatalf("the record decodes to %+v, want %+v", &decoded, r)
	}
}

func TestTheCurrentRootIsTheKeyOfAnItemUnderItsPrefix(t *testing.T) {
	if !bytes.Equal(mirrorlinkv1.CurrentRootKey(), []byte{2}) || mirrorlinkv1.ParamsPrefix == mirrorlinkv1.CurrentRootPrefix {
		t.Fatalf("current root key %x, params prefix %d", mirrorlinkv1.CurrentRootKey(), mirrorlinkv1.ParamsPrefix)
	}
}
