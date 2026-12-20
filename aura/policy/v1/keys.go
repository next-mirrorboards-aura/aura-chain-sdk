package policyv1

import (
	"crypto/sha256"
	"encoding/binary"
)

// Magazyn modułu policy: nazwa i przedrostki kolekcji. Keeper zapisuje nimi stan, a strażnik (Rust,
// `aura_chain_sdk::policy`) czyta nimi głowę i treść polityki z dowodem, więc to kontrakt obu stron
// (FW-71), z wektorami `testdata/policy/keys.json`.
const (
	// StoreKey to nazwa magazynu modułu w drzewie magazynów aury.
	StoreKey = "policy"
	// HeadsPrefix to przedrostek głów: id (u64 BE) → PolicyHead (collections.Map).
	HeadsPrefix = 1
	// ContentsPrefix to przedrostek treści: id (u64 BE) → zapisane bajty bieżącej wersji.
	ContentsPrefix = 2
	// ByAdminPrefix to przedrostek indeksu (admin, id) (collections.KeySet).
	ByAdminPrefix = 3
	// NextIDPrefix to przedrostek następnego numeru wpisu (collections.Item), od 1.
	NextIDPrefix = 4
	// OffersPrefix to przedrostek ofert: id (u64 BE) → konto, któremu admin oferuje wpis
	// (collections.Map).
	OffersPrefix = 5
)

const (
	// MaxPoliciesPerAdmin to najwięcej wpisów jednego admina.
	MaxPoliciesPerAdmin = 64
	// MaxPoliciesPerPage to najwięcej głów na stronie zapytania Policies.
	MaxPoliciesPerPage = 10
)

// HeadKey zwraca surowy klucz głowy wpisu id w magazynie modułu: przedrostek i id u64 BE, jak klucz
// collections.Map z Uint64Key.
func HeadKey(id uint64) []byte {
	return binary.BigEndian.AppendUint64([]byte{HeadsPrefix}, id)
}

// ContentKey zwraca surowy klucz treści wpisu id w magazynie modułu: przedrostek i id u64 BE, jak
// klucz collections.Map z Uint64Key; wartość to dokładnie zapisane bajty (collections.BytesValue).
func ContentKey(id uint64) []byte {
	return binary.BigEndian.AppendUint64([]byte{ContentsPrefix}, id)
}

// ContentHash to skrót treści w głowie: SHA-256 dokładnie zapisanych bajtów.
func ContentHash(policy []byte) []byte {
	sum := sha256.Sum256(policy)

	return sum[:]
}
