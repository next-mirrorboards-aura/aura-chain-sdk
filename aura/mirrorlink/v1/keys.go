package mirrorlinkv1

// Magazyn modułu mirrorlink: nazwa i przedrostki kolekcji. Keeper zapisuje nimi stan, a strażnik
// (Rust, `aura_chain_sdk::mirrorlink`) czyta nimi bieżący korzeń z dowodem, więc to kontrakt
// obu stron (FW-71), z wektorami `testdata/mirrorlink/proofs.json`.
const (
	// StoreKey to nazwa magazynu modułu w drzewie magazynów aury.
	StoreKey = "mirrorlink"
	// ParamsPrefix to przedrostek parametrów (collections.Item).
	ParamsPrefix = 1
	// CurrentRootPrefix to przedrostek bieżącego korzenia (collections.Item).
	CurrentRootPrefix = 2
)

// CurrentRootKey zwraca surowy klucz bieżącego korzenia w magazynie modułu: sam przedrostek, jak
// klucz collections.Item.
func CurrentRootKey() []byte {
	return []byte{CurrentRootPrefix}
}
