package mirrorlinkv1_test

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"testing"

	mirrorlinkv1 "github.com/next-mirrorboards-aura/aura-chain-sdk/aura/mirrorlink/v1"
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

// State to jeden stan: rekord z polami, dowód na wysokości height i skrót jej zatwierdzenia.
type State struct {
	Name    string  `json:"name"`
	Height  int64   `json:"height"`
	AppHash string  `json:"app_hash"`
	Value   *string `json:"value"`
	Ops     []Op    `json:"ops"`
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
	c := newChain(t)
	key := mirrorlinkv1.CurrentRootKey()
	c.kv("acc").Set([]byte("account-1"), []byte("balance-1"))
	c.kv(mirrorlinkv1.StoreKey).Set([]byte{mirrorlinkv1.ParamsPrefix}, []byte("params"))

	states := []struct {
		name   string
		change func(*mirrorlinkv1.CurrentRoot)
	}{
		{"current", func(*mirrorlinkv1.CurrentRoot) {}},
		{"higher", func(r *mirrorlinkv1.CurrentRoot) { r.Root.RevisionHeight = 13 }},
		{"lower", func(r *mirrorlinkv1.CurrentRoot) { r.Root.RevisionHeight = 9 }},
		{"new client lower", func(r *mirrorlinkv1.CurrentRoot) {
			r.ClientId = "07-tendermint-1"
			r.Root.RevisionHeight = 9
		}},
		{"no client", func(r *mirrorlinkv1.CurrentRoot) { r.ClientId = "" }},
		{"other chain", func(r *mirrorlinkv1.CurrentRoot) { r.ChainId = "mirrorboards-other" }},
		{"no age limit", func(r *mirrorlinkv1.CurrentRoot) { r.MaxAgeSeconds = 0 }},
		{"height 1", func(r *mirrorlinkv1.CurrentRoot) { r.Root.RevisionHeight = 1 }},
		{"short root", func(r *mirrorlinkv1.CurrentRoot) { r.Root.Root = r.Root.Root[:31] }},
		{"older root", func(r *mirrorlinkv1.CurrentRoot) { r.Root.Root = unhex(t, olderIdentityRoot) }},
		{"absent", nil},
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

		height, appHash := c.commit()
		entry := State{Name: state.name, Height: height, AppHash: appHash, Ops: c.prove(mirrorlinkv1.StoreKey, height)}
		if data != nil {
			entry.Value = value(data)
		}
		out = append(out, entry)
	}

	return Readers{
		Description: "States of the aura chain for tests of the readers of the current root (the guard): each a record of " +
			"the current root, or none, committed at its height with its real proof and the hash of the commit, which " +
			"is the app hash of the next header. The roots of the records are the root of the identity proof vectors " +
			"of mirrorboards-chain-sdk. Written by go test -run TestReaderStates -update-readers in aura/mirrorlink/v1.",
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
	}
}
