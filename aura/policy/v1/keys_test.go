package policyv1_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"flag"
	"math"
	"os"
	"path/filepath"
	"testing"

	"cosmossdk.io/collections"
	sdk "github.com/cosmos/cosmos-sdk/types"

	policyv1 "github.com/next-mirrorboards-aura/aura-chain-sdk/aura/policy/v1"
)

// keysPath to wektory kluczy i głów, które czyta też Rust (`aura_chain_sdk::policy`); pisze je
// -update-keys.
const keysPath = "../../../testdata/policy/keys.json"

var updateKeys = flag.Bool("update-keys", false, "write testdata/policy/keys.json")

// Keys to wektory magazynu modułu polityk.
type Keys struct {
	Description string `json:"description"`
	StoreKey    string `json:"store_key"`
	HeadsPrefix int    `json:"heads_prefix"`
	Heads       []Head `json:"heads"`
	// ContentsPrefix i Contents: surowe klucze treści; wartość to same zapisane bajty.
	ContentsPrefix int       `json:"contents_prefix"`
	Contents       []Content `json:"contents"`
	// Undecodable to bajty, które nie są głową.
	Undecodable []string `json:"undecodable"`
	// MaxPoliciesPerAdmin to najwięcej wpisów jednego admina: `x policy` nazywa po nim
	// przyczynę odmowy założenia w symulacji.
	MaxPoliciesPerAdmin int `json:"max_policies_per_admin"`
}

// Content to surowy klucz treści wpisu id.
type Content struct {
	ID  uint64 `json:"id,string"`
	Key string `json:"key"`
}

// Head to głowa wpisu id: surowy klucz i zakodowana wartość.
type Head struct {
	ID      uint64 `json:"id,string"`
	Key     string `json:"key"`
	Admin   string `json:"admin"`
	Owner   uint64 `json:"owner,string"`
	Version uint64 `json:"version,string"`
	Hash    string `json:"hash"`
	Value   string `json:"value"`
}

func buildKeys(t *testing.T) Keys {
	t.Helper()

	written := policyv1.ContentHash([]byte("policy bytes"))
	first := sdk.MustBech32ifyAddressBytes("akash", bytes.Repeat([]byte{1}, 20))
	second := sdk.MustBech32ifyAddressBytes("akash", bytes.Repeat([]byte{2}, 32))
	heads := []policyv1.PolicyHead{
		// Świeżo założony wpis: wersja 0, bez treści i skrótu.
		{Admin: first, Owner: 7},
		{Admin: first, Owner: 7, Version: 1, Hash: written},
		// Adres konta modułu (32 B) i największe liczby.
		{Admin: second, Owner: math.MaxUint64, Version: math.MaxUint64, Hash: written},
	}
	ids := []uint64{1, 256, math.MaxUint64}

	var out []Head
	for i, head := range heads {
		value, err := head.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, Head{
			ID:      ids[i],
			Key:     hex.EncodeToString(policyv1.HeadKey(ids[i])),
			Admin:   head.Admin,
			Owner:   head.Owner,
			Version: head.Version,
			Hash:    hex.EncodeToString(head.Hash),
			Value:   hex.EncodeToString(value),
		})
	}

	var contents []Content
	for _, id := range []uint64{0, 1, 256, math.MaxUint64} {
		contents = append(contents, Content{ID: id, Key: hex.EncodeToString(policyv1.ContentKey(id))})
	}

	return Keys{
		Description: "Keys and values of the heads of the policy module of aura: the raw key of the head of each id in the " +
			"store policy and the encoded PolicyHead, and the raw key of the content of each id, whose value is the written " +
			"bytes, and the most policy entries of one admin. Written by go test -run TestKeyVectors -update-keys in aura/policy/v1.",
		StoreKey:       policyv1.StoreKey,
		HeadsPrefix:    policyv1.HeadsPrefix,
		Heads:          out,
		ContentsPrefix: policyv1.ContentsPrefix,
		Contents:       contents,
		// Typ zapisu pola 1 to varint zamiast bajtów; pole urwane w połowie.
		Undecodable:         []string{"0807", "0a07616b617368"},
		MaxPoliciesPerAdmin: policyv1.MaxPoliciesPerAdmin,
	}
}

func TestKeyVectors(t *testing.T) {
	data, err := json.MarshalIndent(buildKeys(t), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, '\n')

	if *updateKeys {
		if err := os.MkdirAll(filepath.Dir(keysPath), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(keysPath, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	stored, err := os.ReadFile(keysPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(stored, data) {
		t.Fatalf("%s differs from the keys of the module; run go test -run TestKeyVectors -update-keys", keysPath)
	}

	for _, bad := range buildKeys(t).Undecodable {
		raw, _ := hex.DecodeString(bad)
		var head policyv1.PolicyHead
		if err := head.Unmarshal(raw); err == nil {
			t.Errorf("%s decodes as a head", bad)
		}
	}
}

// Klucz głowy to klucz, który keeper pisze kolekcją collections.Map z Uint64Key pod HeadsPrefix.
func TestTheKeyOfAHeadIsTheKeyOfItsCollection(t *testing.T) {
	prefix := collections.NewPrefix(policyv1.HeadsPrefix)
	for _, id := range []uint64{0, 1, 256, math.MaxUint64} {
		want, err := collections.EncodeKeyWithPrefix(prefix.Bytes(), collections.Uint64Key, id)
		if err != nil {
			t.Fatal(err)
		}
		if got := policyv1.HeadKey(id); !bytes.Equal(got, want) {
			t.Errorf("HeadKey(%d) = %x, the collection writes %x", id, got, want)
		}
	}
}

// Klucz treści to klucz, który keeper pisze kolekcją collections.Map z Uint64Key pod
// ContentsPrefix, a wartość to same bajty (collections.BytesValue).
func TestTheKeyOfAContentIsTheKeyOfItsCollection(t *testing.T) {
	prefix := collections.NewPrefix(policyv1.ContentsPrefix)
	for _, id := range []uint64{0, 1, 256, math.MaxUint64} {
		want, err := collections.EncodeKeyWithPrefix(prefix.Bytes(), collections.Uint64Key, id)
		if err != nil {
			t.Fatal(err)
		}
		if got := policyv1.ContentKey(id); !bytes.Equal(got, want) {
			t.Errorf("ContentKey(%d) = %x, the collection writes %x", id, got, want)
		}
	}

	written := []byte("policy bytes")
	value, err := collections.BytesValue.Encode(written)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(value, written) {
		t.Errorf("the collection writes %x for the bytes %x", value, written)
	}

}
