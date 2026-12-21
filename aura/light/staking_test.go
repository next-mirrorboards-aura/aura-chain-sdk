package light_test

import (
	"encoding/hex"
	"fmt"
	"testing"
	"time"

	"cosmossdk.io/log"
	"cosmossdk.io/store/metrics"
	"cosmossdk.io/store/rootmulti"
	storetypes "cosmossdk.io/store/types"
	dbm "github.com/cosmos/cosmos-db"
	stakingtypes "github.com/cosmos/cosmos-sdk/x/staking/types"
	"google.golang.org/protobuf/encoding/protowire"
)

const stakingPath = "../../testdata/light/staking.json"

// Staking to dowody parametrów modułu staking aury (okres odwiązania, FW-299): prawdziwe dowody
// magazynu aury (rootmulti z IAVL), jakie oddaje zapytanie ABCI z prove=true, i ich przeróbki.
type Staking struct {
	Description string        `json:"description"`
	Store       string        `json:"store"`
	Key         string        `json:"key"`
	Cases       []StakingCase `json:"cases"`
}

// StakingCase to dowód wpisu Key magazynu Store z zapytania na wysokości Height, sprawdzany
// korzeniem Root (skrót zatwierdzenia Height): obecność Value albo, przy Value null, brak. Okres
// zaufania (sekundy i nanosekundy) albo nazwa odmowy: proof, absent, undecodable, invalid.
type StakingCase struct {
	Name   string    `json:"name"`
	Root   string    `json:"root"`
	Ops    []ProofOp `json:"ops"`
	Value  *string   `json:"value"`
	Period *Period   `json:"period,omitempty"`
	Error  string    `json:"error,omitempty"`
}

// Period to okres zaufania: krótszy z 14 dni i 2/3 okresu odwiązania.
type Period struct {
	Seconds uint64 `json:"seconds"`
	Nanos   uint32 `json:"nanos"`
}

// ProofOp to operacja dowodu z kluczem i danymi w hex.
type ProofOp struct {
	Type string `json:"type"`
	Key  string `json:"key"`
	Data string `json:"data"`
}

// stakingStore to magazyn aury z magazynem staking obok innych magazynów węzła.
type stakingStore struct {
	t     *testing.T
	store *rootmulti.Store
	keys  map[string]*storetypes.KVStoreKey
}

func newStakingStore(t *testing.T) *stakingStore {
	s := &stakingStore{
		t:     t,
		store: rootmulti.NewStore(dbm.NewMemDB(), log.NewNopLogger(), metrics.NewNoOpMetrics()),
		keys:  map[string]*storetypes.KVStoreKey{},
	}
	for _, name := range []string{"acc", "mirrorlink", stakingtypes.StoreKey} {
		s.keys[name] = storetypes.NewKVStoreKey(name)
		s.store.MountStoreWithDB(s.keys[name], storetypes.StoreTypeIAVL, nil)
	}
	if err := s.store.LoadLatestVersion(); err != nil {
		t.Fatal(err)
	}

	return s
}

// commit zapisuje wartość value pod key magazynu staking (nil usuwa) i zatwierdza.
func (s *stakingStore) commit(key, value []byte) (int64, string) {
	kv := s.store.GetKVStore(s.keys[stakingtypes.StoreKey])
	if value == nil {
		kv.Delete(key)
	} else {
		kv.Set(key, value)
	}
	s.store.GetKVStore(s.keys["acc"]).Set([]byte{1}, []byte("account"))
	id := s.store.Commit()

	return id.Version, hex.EncodeToString(id.Hash)
}

// prove pyta magazyn staking o key z dowodem na wysokości height, jak zapytanie ABCI
// /store/staking/key.
func (s *stakingStore) prove(key []byte, height int64) []ProofOp {
	s.t.Helper()
	response, err := s.store.Query(&storetypes.RequestQuery{
		Path:   fmt.Sprintf("/%s/key", stakingtypes.StoreKey),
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

// params to parametry staking aury z okresem odwiązania unbonding, zakodowane jak keeper
// (collections.Item z kodekiem proto).
func params(t *testing.T, unbonding time.Duration) []byte {
	t.Helper()
	p := stakingtypes.DefaultParams()
	p.UnbondingTime = unbonding
	data, err := p.Marshal()
	if err != nil {
		t.Fatal(err)
	}

	return data
}

// duration to Params z samym polem unbonding_time o surowych seconds i nanos (spoza kodeka Go).
func duration(seconds int64, nanos int32) []byte {
	var inner []byte
	inner = protowire.AppendTag(inner, 1, protowire.VarintType)
	inner = protowire.AppendVarint(inner, uint64(seconds))
	inner = protowire.AppendTag(inner, 2, protowire.VarintType)
	inner = protowire.AppendVarint(inner, uint64(int64(nanos)))
	var outer []byte
	outer = protowire.AppendTag(outer, 1, protowire.BytesType)

	return protowire.AppendBytes(outer, inner)
}

func stakingVectors(t *testing.T) Staking {
	s := newStakingStore(t)
	key := stakingtypes.ParamsKey
	hexed := func(data []byte) *string {
		text := hex.EncodeToString(data)

		return &text
	}
	present := func(name string, value []byte, period *Period, failure string) StakingCase {
		height, root := s.commit(key, value)

		return StakingCase{Name: name, Root: root, Ops: s.prove(key, height), Value: hexed(value), Period: period, Error: failure}
	}
	day := uint64(24 * 60 * 60)

	cases := []StakingCase{
		present("unbonding of 21 days: the cap of 14 days", params(t, 21*24*time.Hour), &Period{Seconds: 14 * day}, ""),
		present("unbonding of 6 days: 4 days", params(t, 6*24*time.Hour), &Period{Seconds: 4 * day}, ""),
		present("unbonding of 1.5 s: 1 s", params(t, 1500*time.Millisecond), &Period{Seconds: 1}, ""),
		present("unbonding below a second", duration(0, 1), nil, "invalid"),
		present("unbonding of 0", params(t, 0), nil, "invalid"),
		present("negative unbonding", params(t, -5*time.Second), nil, "invalid"),
		present("nanos of a full second", duration(1, 1_000_000_000), nil, "invalid"),
		present("negative nanos", duration(1, -1), nil, "invalid"),
		present("params without the unbonding time", []byte{0x10, 0x64}, nil, "invalid"),
		present("bytes that are not params", []byte{0xff, 0xff, 0xff}, nil, "undecodable"),
	}

	// Wartość podmieniona pod prawdziwym dowodem.
	forged := present("a value the proof does not prove", params(t, 21*24*time.Hour), nil, "proof")
	forged.Value = hexed(params(t, 365*24*time.Hour))
	cases = append(cases, forged)

	// Dowód innego klucza podany jako dowód parametrów.
	other := []byte{0x52}
	height, root := s.commit(other, []byte{1})
	cases = append(cases, StakingCase{
		Name: "the proof of another key", Root: root, Ops: s.prove(other, height),
		Value: hexed([]byte{1}), Error: "proof",
	})

	// Brak parametrów dowiedziony dowodem braku.
	height, root = s.commit(key, nil)
	cases = append(cases, StakingCase{
		Name: "no params in the store", Root: root, Ops: s.prove(key, height), Error: "absent",
	})

	return Staking{
		Description: "Proofs of the staking params of aura (FW-299): the trust period is the shorter of 14 days and 2/3 of the unbonding time. Generated by go test ./aura/light -run TestStakingVectors -update.",
		Store:       stakingtypes.StoreKey,
		Key:         hex.EncodeToString(key),
		Cases:       cases,
	}
}

func TestStakingVectors(t *testing.T) {
	written(t, stakingPath, stakingVectors(t))
}
