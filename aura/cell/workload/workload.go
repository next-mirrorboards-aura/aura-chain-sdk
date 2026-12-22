// Package workload liczy skrót programu komórki i jego ustawień (FW-306, K18.7): wpis usługi
// z manifestu Akasha bez zmiennych koperty strażnika. Najemca wpisuje go w kopertę
// (AURA_GUARD_WORKLOAD_DIGEST), więc wiązanie usługi z najmem zmienia się z każdą zmianą obrazu,
// zmiennych, argumentów, komendy czy zasobów; provider liczy go sam i odrzuca manifest z innym.
// Postać to ta sama, z której Akash liczy skrót manifestu (manifest.Version): JSON z typów
// Akasha, klucze posortowane przez SortJSON Cosmosa, bez odstępów. Rust (aura-chain-sdk,
// manifest::Service::workload_digest) daje te same bajty; plik testdata/manifest/vectors.json
// przypina oba.
package workload

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	sdk "github.com/cosmos/cosmos-sdk/types"
	mani "pkg.akt.dev/go/manifest/v2beta3"

	cell "github.com/next-mirrorboards-aura/aura-chain-sdk/aura/cell/v1alpha1"
)

// Digest to SHA-256 wpisu usługi service bez zmiennych z przedrostkiem koperty strażnika
// (cell.GuardEnvelopePrefix), w postaci, z której Akash liczy skrót manifestu. Pozostałe zmienne
// zostają w swojej kolejności; brak zmiennych to pusta lista, nie null, tak jak pisze ją `x`.
func Digest(service mani.Service) ([32]byte, error) {
	env := make([]string, 0, len(service.Env))
	for _, entry := range service.Env {
		if !strings.HasPrefix(entry, cell.GuardEnvelopePrefix) {
			env = append(env, entry)
		}
	}

	service.Env = slices.Clip(env)

	data, err := json.Marshal(service)
	if err != nil {
		return [32]byte{}, fmt.Errorf("the service of the manifest has no JSON: %w", err)
	}

	sorted, err := sdk.SortJSON(data)
	if err != nil {
		return [32]byte{}, fmt.Errorf("the JSON of the service of the manifest does not sort: %w", err)
	}

	return sha256.Sum256(sorted), nil
}
