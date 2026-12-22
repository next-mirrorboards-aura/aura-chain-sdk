package mirrorlinkv1_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"testing"

	catalogv1 "github.com/next-mirrorboards-aura/aura-chain-sdk/aura/catalog/v1"
	mirrorlinkv1 "github.com/next-mirrorboards-aura/aura-chain-sdk/aura/mirrorlink/v1"
	policyv1 "github.com/next-mirrorboards-aura/aura-chain-sdk/aura/policy/v1"
)

// updateReaders przepisuje testdata/mirrorlink/readers.json: go test -run TestReaderStates
// -update-readers.
var updateReaders = flag.Bool("update-readers", false, "write testdata/mirrorlink/readers.json")

const readersPath = "../../../testdata/mirrorlink/readers.json"

// identityRoot to korzeń wektorów dowodów tożsamości Mirrorboards (`mirrorboards-chain-sdk`,
// testdata/proof/vectors.json). Rekordy mają go za korzeń, więc czytelnik (strażnik) sprawdza
// nimi prawdziwe dowody tożsamości; test czytelnika pilnuje, że korzenie są te same.
const identityRoot = "9b6834b7352c32107d896933e964e8480177b34e92d27ee1d2beb7b66b0a5967"

// olderIdentityRoot to korzeń starszej wysokości z tych samych wektorów: dowody tożsamości go nie
// dowodzą.
const olderIdentityRoot = "d5f12c0ac2662f72e0837b17fae7d955d6544cb9489cbc8c70eb7ae64ed3d86c"

// ReaderTime to czas korzeni rekordów: 1 800 000 000 s od epoki.
const ReaderTime = uint64(1_800_000_000) * 1_000_000_000

// Readers to stany aury dla testów czytelników bieżącego korzenia: każdy stan to rekord (albo jego
// brak) zatwierdzony na swojej wysokości, z prawdziwym dowodem i skrótem zatwierdzenia (AppHash
// nagłówka height+1).
type Readers struct {
	Description string `json:"description"`
	// MaxClockDriftNanos to MaxClockDrift: czytelnik w Rust ma tę samą stałą.
	MaxClockDriftNanos int64   `json:"max_clock_drift_nanos"`
	States             []State `json:"states"`
}

// State to jeden stan: rekord z polami, dowód na wysokości height i skrót jej zatwierdzenia,
// a obok wpisy bramki polityki z dowodami z tej samej wysokości.
type State struct {
	Name    string  `json:"name"`
	Height  int64   `json:"height"`
	AppHash string  `json:"app_hash"`
	Value   *string `json:"value"`
	Ops     []Op    `json:"ops"`
	Entries []Entry `json:"entries"`
}

// Entry to wpis magazynu aury, który strażnik czyta przy bramce polityki (przypięcie usługi,
// głowa i treść polityki), z dowodem: obecność wartości value albo, przy value null, jej brak.
type Entry struct {
	Store string  `json:"store"`
	Key   string  `json:"key"`
	Value *string `json:"value"`
	Ops   []Op    `json:"ops"`
}

// Usługa wektorów tożsamości: `mania/echo` o numerze 7 w przestrzeni 5, z kluczem 02 07…07.
const (
	gateService = 7
	gateOwner   = 5
)

// gateKey to klucz tożsamości usługi z wektorów tożsamości.
var gateKey = append([]byte{2}, bytes.Repeat([]byte{7}, 32)...)

// Typ usługi i wersja wpisu katalogu, którą obsługuje strażnik testów (FW-311).
const (
	gateType    = "xboards.echo.v1.Echo"
	gateVersion = 1
)

// gateKeys to klucze bramki, których dowody ma każdy stan: wpis katalogu wersji strażnika,
// przypięcie usługi i głowy z treściami polityk 1 i 2.
var gateKeys = []struct {
	store string
	key   []byte
}{
	{catalogv1.StoreKey, catalogv1.EntryKey(gateType, gateVersion)},
	{catalogv1.StoreKey, catalogv1.PinKey(gateService)},
	{policyv1.StoreKey, policyv1.HeadKey(1)},
	{policyv1.StoreKey, policyv1.ContentKey(1)},
	{policyv1.StoreKey, policyv1.HeadKey(2)},
	{policyv1.StoreKey, policyv1.ContentKey(2)},
}

// gatePin to przypięcie usługi do polityki policy z kluczem i klientem rekordu „current”.
func gatePin(t *testing.T, policy, sequence uint64, key []byte) []byte {
	t.Helper()

	return encodeGate(t, &catalogv1.Pin{
		Policy: policy, Sequence: sequence, MirrorboardsChainId: "mirrorboards-test",
		ClientId: "07-tendermint-0", Key: key,
	})
}

// gatePolicy to kanoniczna treść polityki id w wersji version przestrzeni usługi: zgoda na
// wywołanie każdej metody dla każdego albo, przy namespaces, tylko dla tych przestrzeni.
func gatePolicy(t *testing.T, id, version uint64, namespaces ...uint64) []byte {
	t.Helper()

	rule := &policyv1.Rule{
		Effect: policyv1.Effect_EFFECT_ALLOW,
		Who:    &policyv1.Rule_Anyone{Anyone: &policyv1.Anyone{}},
		What:   &policyv1.What{Call: &policyv1.What_CallAll{CallAll: &policyv1.All{}}},
	}
	if len(namespaces) > 0 {
		rule.Who = &policyv1.Rule_Namespaces{Namespaces: &policyv1.Namespaces{Ids: namespaces}}
	}
	data := encodeGate(t, &policyv1.ActionPolicy{Id: id, Owner: gateOwner, Version: version, Rules: []*policyv1.Rule{rule}})
	if _, err := policyv1.CheckPolicy(data); err != nil {
		t.Fatalf("the policy of the gate is not canonical: %v", err)
	}

	return data
}

// gateHead to głowa polityki w wersji version ze skrótem treści content.
func gateHead(t *testing.T, version uint64, content []byte) []byte {
	t.Helper()

	return encodeGate(t, &policyv1.PolicyHead{Admin: "akash1admin", Owner: gateOwner, Version: version, Hash: policyv1.ContentHash(content)})
}

func encodeGate(t *testing.T, message interface{ Marshal() ([]byte, error) }) []byte {
	t.Helper()

	data, err := message.Marshal()
	if err != nil {
		t.Fatal(err)
	}

	return data
}

// readerRecord to rekord stanu „current”; change zmienia go dla innych stanów.
func readerRecord(t *testing.T, change func(*mirrorlinkv1.CurrentRoot)) []byte {
	t.Helper()

	entry := mirrorlinkv1.CurrentRoot{
		ClientId:      "07-tendermint-0",
		ChainId:       "mirrorboards-test",
		MaxAgeSeconds: 60,
		Root: &mirrorlinkv1.Root{
			RevisionHeight: 10,
			Timestamp:      ReaderTime,
			Root:           unhex(t, identityRoot),
		},
	}
	change(&entry)

	return marshal(t, entry)
}

func buildReaders(t *testing.T) Readers {
	c := newChain(t, policyv1.StoreKey)
	key := mirrorlinkv1.CurrentRootKey()
	c.kv("acc").Set([]byte("account-1"), []byte("balance-1"))
	c.kv(mirrorlinkv1.StoreKey).Set([]byte{mirrorlinkv1.ParamsPrefix}, []byte("params"))
	// Wpisy innej usługi i innej polityki: brak wpisów bramki ma dowód braku w niepustym magazynie.
	c.kv(catalogv1.StoreKey).Set(catalogv1.PinKey(8), gatePin(t, 9, 1, gateKey))
	c.kv(policyv1.StoreKey).Set(policyv1.HeadKey(9), gateHead(t, 1, gatePolicy(t, 9, 1)))
	// Wpis katalogu wersji strażnika jest od początku; stan „no catalog entry” go usuwa.
	entry := encodeGate(t, &catalogv1.Entry{Type: gateType, Version: gateVersion, Publisher: "akash1publisher", DescriptorSet: []byte{0x0a, 0x00}})
	c.kv(catalogv1.StoreKey).Set(catalogv1.EntryKey(gateType, gateVersion), entry)

	first, second, third := gatePolicy(t, 1, 1), gatePolicy(t, 1, 2, 99), gatePolicy(t, 1, 3)
	other := gatePolicy(t, 2, 1)
	otherKey := append([]byte{3}, bytes.Repeat([]byte{7}, 32)...)
	set := func(store string, key, data []byte) func() {
		return func() { c.kv(store).Set(key, data) }
	}
	pin := func(policy, sequence uint64, key []byte) func() {
		return set(catalogv1.StoreKey, catalogv1.PinKey(gateService), gatePin(t, policy, sequence, key))
	}
	policy := func(id, version uint64, content []byte, stored []byte) func() {
		return func() {
			c.kv(policyv1.StoreKey).Set(policyv1.HeadKey(id), gateHead(t, version, content))
			c.kv(policyv1.StoreKey).Set(policyv1.ContentKey(id), stored)
		}
	}
	current := func(*mirrorlinkv1.CurrentRoot) {}

	states := []struct {
		name   string
		change func(*mirrorlinkv1.CurrentRoot)
		gate   []func()
	}{
		{"current", func(*mirrorlinkv1.CurrentRoot) {}, nil},
		{"higher", func(r *mirrorlinkv1.CurrentRoot) { r.Root.RevisionHeight = 13 }, nil},
		{"lower", func(r *mirrorlinkv1.CurrentRoot) { r.Root.RevisionHeight = 9 }, nil},
		{"new client lower", func(r *mirrorlinkv1.CurrentRoot) {
			r.ClientId = "07-tendermint-1"
			r.Root.RevisionHeight = 9
		}, nil},
		{"no client", func(r *mirrorlinkv1.CurrentRoot) { r.ClientId = "" }, nil},
		{"other chain", func(r *mirrorlinkv1.CurrentRoot) { r.ChainId = "mirrorboards-other" }, nil},
		{"no age limit", func(r *mirrorlinkv1.CurrentRoot) { r.MaxAgeSeconds = 0 }, nil},
		{"height 1", func(r *mirrorlinkv1.CurrentRoot) { r.Root.RevisionHeight = 1 }, nil},
		{"short root", func(r *mirrorlinkv1.CurrentRoot) { r.Root.Root = r.Root.Root[:31] }, nil},
		{"older root", func(r *mirrorlinkv1.CurrentRoot) { r.Root.Root = unhex(t, olderIdentityRoot) }, nil},
		{"absent", nil, nil},
		// Bramka polityki usługi 7 przy rekordzie „current”: kolejne zatwierdzenia, w tej kolejności.
		{"pinned", current, []func(){pin(1, 1, gateKey), policy(1, 1, first, first)}},
		{"pinned version 2", current, []func(){policy(1, 2, second, second)}},
		{"repinned", current, []func(){pin(2, 2, gateKey), policy(2, 1, other, other)}},
		{"unpinned", current, []func(){pin(0, 3, gateKey)}},
		{"pinned with another key", current, []func(){pin(1, 4, otherKey)}},
		{"older pin", current, []func(){pin(1, 1, gateKey)}},
		{"content of another hash", current, []func(){pin(1, 5, gateKey), policy(1, 3, third, second)}},
		{"older version", current, []func(){pin(1, 6, gateKey), policy(1, 2, second, second)}},
		// Ostatni: bez wpisu katalogu wersji strażnika, przy gotowej reszcie bramki.
		{"no catalog entry", current, []func(){
			pin(1, 7, gateKey), policy(1, 4, gatePolicy(t, 1, 4), gatePolicy(t, 1, 4)),
			func() { c.kv(catalogv1.StoreKey).Delete(catalogv1.EntryKey(gateType, gateVersion)) },
		}},
	}

	var out []State
	for _, state := range states {
		var data []byte
		if state.change == nil {
			c.kv(mirrorlinkv1.StoreKey).Delete(key)
		} else {
			data = readerRecord(t, state.change)
			c.kv(mirrorlinkv1.StoreKey).Set(key, data)
		}
		for _, change := range state.gate {
			change()
		}

		height, appHash := c.commit()
		entry := State{Name: state.name, Height: height, AppHash: appHash, Ops: c.prove(mirrorlinkv1.StoreKey, height)}
		if data != nil {
			entry.Value = value(data)
		}
		for _, gate := range gateKeys {
			stored := Entry{Store: gate.store, Key: hex.EncodeToString(gate.key), Ops: c.proveKey(gate.store, gate.key, height)}
			if data := c.kv(gate.store).Get(gate.key); data != nil {
				stored.Value = value(data)
			}
			entry.Entries = append(entry.Entries, stored)
		}
		out = append(out, entry)
	}

	return Readers{
		Description: "States of the aura chain for tests of the readers of the current root (the guard): each a record of " +
			"the current root, or none, committed at its height with its real proof and the hash of the commit, which " +
			"is the app hash of the next header. The roots of the records are the root of the identity proof vectors " +
			"of mirrorboards-chain-sdk. Beside the record each state has the entries the guard reads for the gate of " +
			"the policy of the service 7 (mania/echo, owner 5, of the identity vectors): the catalog entry of " +
			"xboards.echo.v1.Echo version 1 (absent only in the last state), its pin in catalog and the heads " +
			"and contents of policies 1 and 2, present or absent, with proofs of the same height; the gate states follow " +
			"one another in this order. Written by go test -run TestReaderStates -update-readers in aura/mirrorlink/v1.",
		MaxClockDriftNanos: int64(mirrorlinkv1.MaxClockDrift),
		States:             out,
	}
}

func TestReaderStates(t *testing.T) {
	readers := buildReaders(t)
	data, err := json.MarshalIndent(readers, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, '\n')

	if *updateReaders {
		if err := os.MkdirAll(filepath.Dir(readersPath), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(readersPath, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	stored, err := os.ReadFile(readersPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(stored, data) {
		t.Fatalf("%s differs from the states of the store; run go test -run TestReaderStates -update-readers", readersPath)
	}

	// Każdy stan ma dowód, który przechodzi swoim skrótem zatwierdzenia.
	for _, state := range readers.States {
		c := Case{Name: state.Name, Root: state.AppHash, Ops: state.Ops, Value: state.Value}
		if err := c.verify(t, mirrorlinkv1.StoreKey, mirrorlinkv1.CurrentRootKey()); err != nil {
			t.Fatalf("%s: %v", state.Name, err)
		}
		if len(state.Entries) != len(gateKeys) {
			t.Fatalf("%s: %d entries of the gate", state.Name, len(state.Entries))
		}
		for _, entry := range state.Entries {
			c := Case{Name: state.Name, Root: state.AppHash, Ops: entry.Ops, Value: entry.Value}
			if err := c.verify(t, entry.Store, unhex(t, entry.Key)); err != nil {
				t.Fatalf("%s, %s %s: %v", state.Name, entry.Store, entry.Key, err)
			}
		}
	}
}
