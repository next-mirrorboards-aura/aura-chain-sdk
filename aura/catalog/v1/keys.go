package catalogv1

import "encoding/binary"

// Magazyn modułu katalogu: nazwa i przedrostki kolekcji. Keeper zapisuje nimi stan, a strażnik
// (Rust, `aura_chain_sdk::catalog`) czyta z dowodem przypięcia usług (FW-282), więc to kontrakt
// obu stron (FW-71), z wektorami `testdata/catalog/pin.json`.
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
)

// PinKey zwraca surowy klucz przypięcia usługi w magazynie modułu: przedrostek i numer jako 8
// bajtów big-endian (collections.Uint64Key).
func PinKey(service uint64) []byte {
	return binary.BigEndian.AppendUint64([]byte{PinsPrefix}, service)
}
