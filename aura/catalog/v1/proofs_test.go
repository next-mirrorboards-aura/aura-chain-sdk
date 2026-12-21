package catalogv1_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"testing"

	"cosmossdk.io/collections"
	"cosmossdk.io/log"
	"cosmossdk.io/store/metrics"
	"cosmossdk.io/store/rootmulti"
	storetypes "cosmossdk.io/store/types"
	cmtproto "github.com/cometbft/cometbft/proto/tendermint/types"
	dbm "github.com/cosmos/cosmos-db"
	"github.com/cosmos/cosmos-sdk/codec"
	codectypes "github.com/cosmos/cosmos-sdk/codec/types"
	"github.com/cosmos/cosmos-sdk/runtime"
	sdk "github.com/cosmos/cosmos-sdk/types"

	catalogv1 "github.com/next-mirrorboards-aura/aura-chain-sdk/aura/catalog/v1"
)

// updateProofs przepisuje testdata/catalog/proofs.json: go test ./aura/catalog/v1 -run TestProofVectors -args -update-proofs.
var updateProofs = flag.Bool("update-proofs", false, "write testdata/catalog/proofs.json")

const proofsPath = "../../../testdata/catalog/proofs.json"

// ProofVectors to dowody tego, co `x` czyta z katalogu aury przed wywołaniem usługi (FW-296):
// najnowszej wersji typu (kolekcja Latest) i wpisu tej wersji (kolekcja Entries), zapisanych
// kolekcjami keepera katalogu, jakie oddaje zapytanie ABCI z prove=true, i ich przeróbki. Largest
// to rozmiar odpowiedzi z dowiedzionym wpisem o największym zestawie deskryptorów.
type ProofVectors struct {
	Description string      `json:"description"`
	Store       string      `json:"store"`
	Largest     Largest     `json:"largest"`
	Cases       []ProofCase `json:"cases"`
}

// Largest to rozmiar dowiedzionego wpisu z zestawem deskryptorów MaxDescriptorSetBytes bajtów:
// wartość i bajty operacji dowodu (typ, klucz i dane).
type Largest struct {
	ValueBytes int `json:"value_bytes"`
	ProofBytes int `json:"proof_bytes"`
}

// ProofCase to dowód wpisu Key magazynu katalogu (Kind: latest albo entry typu Type w wersji
// Version) sprawdzany korzeniem Root zatwierdzenia: obecność Value albo, przy Value null, brak.
// Error to nazwa odmowy: proof, undecodable albo entry (wpis innego typu albo innej wersji niż
// jego klucz); Reason to przy proof powód z proof.Reason.
type ProofCase struct {
	Name    string    `json:"name"`
	Kind    string    `json:"kind"`
	Type    string    `json:"type"`
	Version uint64    `json:"version,omitempty"`
	Key     string    `json:"key"`
	Root    string    `json:"root"`
	Ops     []ProofOp `json:"ops"`
	Value   *string   `json:"value"`
	Error   string    `json:"error,omitempty"`
	Reason  string    `json:"reason,omitempty"`
}

// ProofOp to operacja dowodu z kluczem i danymi w hex.
type ProofOp struct {
	Type string `json:"type"`
	Key  string `json:"key"`
	Data string `json:"data"`
}

// catalogStore to magazyn aury z magazynem katalogu obok innych magazynów węzła i kolekcje
// Latest i Entries tak jak w keeperze katalogu (ten sam przedrostek, klucz i wartość).
type catalogStore struct {
	t       *testing.T
	store   *rootmulti.Store
	keys    map[string]*storetypes.KVStoreKey
	latest  collections.Map[string, uint64]
	entries collections.Map[collections.Pair[string, uint64], catalogv1.Entry]
}

func newCatalogStore(t *testing.T) *catalogStore {
	s := &catalogStore{
		t:     t,
		store: rootmulti.NewStore(dbm.NewMemDB(), log.NewNopLogger(), metrics.NewNoOpMetrics()),
		keys:  map[string]*storetypes.KVStoreKey{},
	}
	for _, name := range []string{"acc", catalogv1.StoreKey, "policy"} {
		s.keys[name] = storetypes.NewKVStoreKey(name)
		s.store.MountStoreWithDB(s.keys[name], storetypes.StoreTypeIAVL, nil)
	}
	if err := s.store.LoadLatestVersion(); err != nil {
		t.Fatal(err)
	}
	cdc := codec.NewProtoCodec(codectypes.NewInterfaceRegistry())
	sb := collections.NewSchemaBuilder(runtime.NewKVStoreService(s.keys[catalogv1.StoreKey]))
	s.entries = collections.NewMap(sb, collections.NewPrefix(catalogv1.EntriesPrefix), "entries", collections.PairKeyCodec(collections.StringKey, collections.Uint64Key), codec.CollValue[catalogv1.Entry](cdc))
	s.latest = collections.NewMap(sb, collections.NewPrefix(catalogv1.LatestPrefix), "latest", collections.StringKey, collections.Uint64Value)
	if _, err := sb.Build(); err != nil {
		t.Fatal(err)
	}

	return s
}

func (s *catalogStore) context() sdk.Context {
	return sdk.NewContext(s.store, cmtproto.Header{}, false, log.NewNopLogger())
}

// publish zapisuje wpis jak keeper przy publikacji: wpis i najnowszą wersję typu.
func (s *catalogStore) publish(entry catalogv1.Entry) {
	s.t.Helper()
	ctx := s.context()
	if err := s.entries.Set(ctx, collections.Join(entry.Type, entry.Version), entry); err != nil {
		s.t.Fatal(err)
	}
	if err := s.latest.Set(ctx, entry.Type, entry.Version); err != nil {
		s.t.Fatal(err)
	}
}

func (s *catalogStore) latestKey(typ string) []byte {
	s.t.Helper()
	key, err := collections.EncodeKeyWithPrefix(collections.NewPrefix(catalogv1.LatestPrefix).Bytes(), collections.StringKey, typ)
	if err != nil {
		s.t.Fatal(err)
	}

	return key
}

func (s *catalogStore) entryKey(typ string, version uint64) []byte {
	s.t.Helper()
	key, err := collections.EncodeKeyWithPrefix(collections.NewPrefix(catalogv1.EntriesPrefix).Bytes(), collections.PairKeyCodec(collections.StringKey, collections.Uint64Key), collections.Join(typ, version))
	if err != nil {
		s.t.Fatal(err)
	}

	return key
}

func (s *catalogStore) commit() (int64, string) {
	id := s.store.Commit()

	return id.Version, hex.EncodeToString(id.Hash)
}

// prove pyta magazyn katalogu o key z dowodem na wysokości height, jak zapytanie ABCI
// /store/catalog/key.
func (s *catalogStore) prove(key []byte, height int64) []ProofOp {
	s.t.Helper()
	response, err := s.store.Query(&storetypes.RequestQuery{
		Path:   fmt.Sprintf("/%s/key", catalogv1.StoreKey),
		Data:   key,
		Height: height,
		Prove:  true,
	})
	if err != nil {
		s.t.Fatal(err)
	}
	ops := make([]ProofOp, 0, len(response.ProofOps.Ops))
	for _, op := range response.ProofOps.Ops {
		ops = append(ops, ProofOp{Type: op.Type, Key: hex.EncodeToString(op.Key), Data: hex.EncodeToString(op.Data)})
	}

	return ops
}

func (s *catalogStore) stored(key []byte) []byte {
	s.t.Helper()
	value := s.store.GetKVStore(s.keys[catalogv1.StoreKey]).Get(key)
	if value == nil {
		s.t.Fatalf("no value under %x", key)
	}

	return value
}

func buildCatalogProofs(t *testing.T) ProofVectors {
	s := newCatalogStore(t)
	const echo = "xboards.echo.v1.Echo"
	const other = "xboards.other.v1.Other"
	const largest = "xboards.large.v1.Large"
	publisher := "akash1publisher"
	s.publish(catalogv1.Entry{Type: echo, Version: 1, Publisher: publisher, DescriptorSet: []byte("echo, version 1")})
	s.publish(catalogv1.Entry{Type: echo, Version: 2, Publisher: publisher, DescriptorSet: []byte("echo, version 2")})
	s.publish(catalogv1.Entry{Type: largest, Version: 1, Publisher: publisher, DescriptorSet: bytes.Repeat([]byte{0x5a}, catalogv1.MaxDescriptorSetBytes)})
	// Wpis pod kluczem (other, 1), który mówi o innym typie i innej wersji.
	moved, err := (&catalogv1.Entry{Type: echo, Version: 2, Publisher: publisher, DescriptorSet: []byte("moved")}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	s.store.GetKVStore(s.keys[catalogv1.StoreKey]).Set(s.entryKey(other, 1), moved)
	if err := s.latest.Set(s.context(), other, 1); err != nil {
		t.Fatal(err)
	}
	// Wpisy, które różnią się od swojego klucza tylko wersją albo tylko typem.
	for version, entry := range map[uint64]catalogv1.Entry{
		3: {Type: other, Version: 4, Publisher: publisher, DescriptorSet: []byte("another version")},
		5: {Type: echo, Version: 5, Publisher: publisher, DescriptorSet: []byte("another type")},
	} {
		data, err := entry.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		s.store.GetKVStore(s.keys[catalogv1.StoreKey]).Set(s.entryKey(other, version), data)
	}
	// Wpis, który nie jest wpisem.
	s.store.GetKVStore(s.keys[catalogv1.StoreKey]).Set(s.entryKey(other, 2), []byte{0xff, 0xff, 0xff})
	// Najnowsza wersja, która nie ma 8 bajtów.
	const short = "xboards.short.v1.Short"
	s.store.GetKVStore(s.keys[catalogv1.StoreKey]).Set(s.latestKey(short), []byte{0, 0, 0, 1})
	height, root := s.commit()

	hexed := func(data []byte) *string {
		text := hex.EncodeToString(data)

		return &text
	}
	latest := func(name, typ, failure string) ProofCase {
		key := s.latestKey(typ)

		return ProofCase{Name: name, Kind: "latest", Type: typ, Key: hex.EncodeToString(key), Root: root, Ops: s.prove(key, height), Value: hexed(s.stored(key)), Error: failure}
	}
	entry := func(name, typ string, version uint64, failure string) ProofCase {
		key := s.entryKey(typ, version)

		return ProofCase{Name: name, Kind: "entry", Type: typ, Version: version, Key: hex.EncodeToString(key), Root: root, Ops: s.prove(key, height), Value: hexed(s.stored(key)), Error: failure}
	}

	cases := []ProofCase{
		latest("the latest version of a type", echo, ""),
		entry("the entry of the latest version", echo, 2, ""),
		entry("the entry of an older version", echo, 1, ""),
		entry("the entry of the largest descriptor set", largest, 1, ""),
		entry("an entry of another type and version under the key", other, 1, "entry"),
		entry("an entry of another version under the key", other, 3, "entry"),
		entry("an entry of another type under the key", other, 5, "entry"),
		entry("bytes that are not an entry", other, 2, "undecodable"),
		latest("a latest version that is not 8 bytes", short, "undecodable"),
	}

	// Wersja podmieniona pod prawdziwym dowodem.
	forged := latest("a version the proof does not prove", echo, "proof")
	version, err := collections.Uint64Value.Encode(1)
	if err != nil {
		t.Fatal(err)
	}
	forged.Value = hexed(version)
	cases = append(cases, forged)

	// Dowód wpisu starszej wersji podany jako dowód wpisu najnowszej.
	older := entry("the proof of the entry of an older version", echo, 1, "proof")
	older.Version = 2
	older.Key = hex.EncodeToString(s.entryKey(echo, 2))
	cases = append(cases, older)

	// Dowód wpisu starszej wersji z kluczem operacji przepisanym na klucz najnowszej: płytkie
	// sprawdzenie klucza operacji przechodzi, odmówić musi samo ICS-23.
	rewritten := entry("the proof of an older entry with its op key rewritten", echo, 1, "proof")
	rewritten.Version = 2
	rewritten.Key = hex.EncodeToString(s.entryKey(echo, 2))
	rewritten.Ops[0].Key = rewritten.Key
	cases = append(cases, rewritten)

	// Typ, którego katalog nie ma, z dowodem braku, i obecny typ podany jako brak.
	absentKey := s.latestKey("xboards.none.v1.None")
	cases = append(cases,
		ProofCase{Name: "no latest version of a type that is not in the catalog", Kind: "latest", Type: "xboards.none.v1.None", Key: hex.EncodeToString(absentKey), Root: root, Ops: s.prove(absentKey, height)},
		ProofCase{Name: "a present type is not absent", Kind: "latest", Type: echo, Key: hex.EncodeToString(s.latestKey(echo)), Root: root, Ops: s.prove(s.latestKey(echo), height), Error: "proof"},
	)
	// Wersja, której katalog nie ma, z dowodem braku, i obecny wpis podany jako brak.
	absentEntry := s.entryKey(echo, 3)
	cases = append(cases,
		ProofCase{Name: "no entry of a version that is not in the catalog", Kind: "entry", Type: echo, Version: 3, Key: hex.EncodeToString(absentEntry), Root: root, Ops: s.prove(absentEntry, height)},
		ProofCase{Name: "a present entry is not absent", Kind: "entry", Type: echo, Version: 2, Key: hex.EncodeToString(s.entryKey(echo, 2)), Root: root, Ops: s.prove(s.entryKey(echo, 2), height), Error: "proof"},
	)
	// Dowód braku innego typu z kluczem operacji przepisanym na obecny typ.
	neighbour := s.prove(absentKey, height)
	neighbour[0].Key = hex.EncodeToString(s.latestKey(echo))
	cases = append(cases, ProofCase{Name: "the absence of another type is not the absence of a present type", Kind: "latest", Type: echo, Key: hex.EncodeToString(s.latestKey(echo)), Root: root, Ops: neighbour, Error: "proof"})

	largestKey := s.entryKey(largest, 1)
	largestOps := s.prove(largestKey, height)
	largestValue := s.stored(largestKey)

	// Prawdziwy dowód sprawdzany korzeniem innej wysokości: zmiana w innym magazynie zmienia
	// korzeń, a nie magazyn katalogu.
	s.store.GetKVStore(s.keys["policy"]).Set([]byte{0x01}, []byte("a policy of the next height"))
	_, next := s.commit()
	later := latest("a proof checked with the root of another height", echo, "proof")
	later.Ops = s.prove(s.latestKey(echo), height)
	later.Root = next
	cases = append(cases, later)

	proofBytes := 0
	for _, op := range largestOps {
		proofBytes += len(op.Type) + len(op.Key)/2 + len(op.Data)/2
	}

	// Powód odmowy każdego dowodu, który musi odpaść: nazwa proof.Reason, ta sama w Go i w Rust.
	// Każdy przypadek z odmową proof ma powód i każdy powód ma przypadek.
	reasons := map[string]string{
		"a version the proof does not prove":                               "value_not_proven",
		"the proof of the entry of an older version":                       "key_operation",
		"the proof of an older entry with its op key rewritten":            "value_not_proven",
		"a present type is not absent":                                     "not_non_existence",
		"a present entry is not absent":                                    "not_non_existence",
		"the absence of another type is not the absence of a present type": "absence_not_proven",
		"a proof checked with the root of another height":                  "store_not_in_root",
	}
	for i := range cases {
		if cases[i].Error != "proof" {
			continue
		}
		reason, ok := reasons[cases[i].Name]
		if !ok {
			t.Fatalf("no reason for %q", cases[i].Name)
		}
		cases[i].Reason = reason
		delete(reasons, cases[i].Name)
	}
	if len(reasons) != 0 {
		t.Fatalf("reasons without a case: %v", reasons)
	}

	return ProofVectors{
		Description: "Proofs of what x reads from the aura catalog before it calls a service (FW-296): the latest version " +
			"of a type (collection Latest: the type, then the version as collections.Uint64Value) and the entry of that " +
			"version (collection Entries: the type with a zero byte, the version as 8 bytes big-endian), written as the " +
			"catalog keeper writes them, as an ABCI query with prove=true gives them, and changed ones that must be " +
			"refused. largest is the size of the proven entry with a descriptor set of max_descriptor_set_bytes: its " +
			"value and the bytes of its proof operations. Written by go test ./aura/catalog/v1 -run TestProofVectors " +
			"-args -update-proofs.",
		Store:   catalogv1.StoreKey,
		Largest: Largest{ValueBytes: len(largestValue), ProofBytes: proofBytes},
		Cases:   cases,
	}
}

func TestProofVectors(t *testing.T) {
	data, err := json.MarshalIndent(buildCatalogProofs(t), "", "  ")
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
		t.Fatalf("%s differs from the proofs of the store; run go test ./aura/catalog/v1 -run TestProofVectors -args -update-proofs", proofsPath)
	}
}
