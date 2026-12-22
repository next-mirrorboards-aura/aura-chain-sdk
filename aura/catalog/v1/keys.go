package catalogv1

import "encoding/binary"

// Magazyn modułu katalogu: nazwa i przedrostki kolekcji. Keeper zapisuje nimi stan, a strażnik
// (Rust, `aura_chain_sdk::catalog`) czyta z dowodem przypięcia usług (FW-282) i ich wiązania
// z najmem (FW-316), więc to kontrakt obu stron (FW-71), z wektorami `testdata/catalog/pin.json`
// i `testdata/catalog/binding.json`.
const (
	// StoreKey to nazwa magazynu modułu w drzewie magazynów aury.
	StoreKey = "catalog"
	// ParamsPrefix to przedrostek parametrów (collections.Item).
	ParamsPrefix = 1
	// EntriesPrefix to przedrostek wpisów: (typ, wersja) → Entry (collections.Map).
	EntriesPrefix = 2
	// LatestPrefix to przedrostek najnowszej wersji typu: typ → wersja (collections.Map).
	LatestPrefix = 3
	// PinsPrefix to przedrostek przypięć: numer usługi (u64 BE) → Pin (collections.Map).
	PinsPrefix = 4
	// BindingsPrefix to przedrostek wiązań: numer usługi (u64 BE) → Binding (collections.Map).
	BindingsPrefix = 5
)

// EntryKey zwraca surowy klucz wpisu typu typ w wersji version: przedrostek, bajty typu z bajtem
// zero (collections.StringKey w środku pary) i wersja jako 8 bajtów big-endian
// (collections.Uint64Key). Strażnik czyta nim z dowodem wpis wersji, którą obsługuje (FW-311).
func EntryKey(typ string, version uint64) []byte {
	key := append([]byte{EntriesPrefix}, typ...)
	key = append(key, 0)
	return binary.BigEndian.AppendUint64(key, version)
}

// PinKey zwraca surowy klucz przypięcia usługi w magazynie modułu: przedrostek i numer jako 8
// bajtów big-endian (collections.Uint64Key).
func PinKey(service uint64) []byte {
	return binary.BigEndian.AppendUint64([]byte{PinsPrefix}, service)
}

// BindingKey zwraca surowy klucz wiązania usługi w magazynie modułu, jak PinKey.
func BindingKey(service uint64) []byte {
	return binary.BigEndian.AppendUint64([]byte{BindingsPrefix}, service)
}
