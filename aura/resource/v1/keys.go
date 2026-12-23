package resourcev1

import "encoding/binary"

// Magazyn rejestru zasobów: nazwa i przedrostki kolekcji. Keeper zapisuje nimi stan, a strażnik, `x`
// i usługa kluczy (Rust, `aura_chain_sdk::resource`) czytają nimi wpisy z dowodem, więc to kontrakt
// obu stron (FW-71), z wektorami `testdata/resource/vectors.json`.
const (
	// StoreKey to nazwa magazynu modułu w drzewie magazynów aury.
	StoreKey = "resource"
	// ParamsPrefix to przedrostek parametrów (collections.Item).
	ParamsPrefix = 1
	// NextIDPrefix to przedrostek numeru następnego zasobu (collections.Item), od 1.
	NextIDPrefix = 2
	// ResourcesPrefix to przedrostek wpisów: numer zasobu (u64 BE) → Resource (collections.Map).
	ResourcesPrefix = 3
	// OwnersPrefix to przedrostek zapisów właścicieli: numer tożsamości (u64 BE) → Owner
	// (collections.Map).
	OwnersPrefix = 4
	// ByOwnerPrefix to przedrostek indeksu (właściciel, numer zasobu) (collections.KeySet).
	ByOwnerPrefix = 5
)

// ResourceKey zwraca surowy klucz wpisu zasobu id w magazynie modułu: przedrostek i numer jako 8
// bajtów big-endian (collections.Uint64Key).
func ResourceKey(id uint64) []byte {
	return binary.BigEndian.AppendUint64([]byte{ResourcesPrefix}, id)
}

// OwnerKey zwraca surowy klucz zapisów właściciela number w magazynie modułu, jak ResourceKey.
func OwnerKey(number uint64) []byte {
	return binary.BigEndian.AppendUint64([]byte{OwnersPrefix}, number)
}
