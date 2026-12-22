package v1alpha1

import (
	"encoding/hex"
	"fmt"
	"strconv"
)

// ServiceGuard to to, co strażnik wie o usłudze i instalacji: z tego najemca składa kopertę
// strażnika (FW-306) w env usługi poufnej w manifeście. Trzech punktów łańcuchów w niej nie ma,
// bo zna je dopiero wybrany provider (GuardEndpoints); zmienne z wartością domyślną w strażniku
// zostają przy niej, bo wiąże ją pomiar jego kodu. To samo ma składać `x` w Ruście
// (cell::guard_envelope, krok K18.2): plik testdata/cell/guard-envelope.json ma przypiąć oba, gdy
// strona Rusta go przeczyta; do tego czasu przypina tylko Go.
// Nie jest typem zasobu: kopii głębokiej nie ma.
// +kubebuilder:object:generate=false
type ServiceGuard struct {
	// ServiceIdentity to pełna nazwa tożsamości usługi, np. mania/echo.
	ServiceIdentity string
	// ServiceType to typ usługi z katalogu.
	ServiceType string
	// CatalogVersion to wersja wpisu katalogu tego typu, którą obsługuje obraz usługi (FW-311),
	// od 1.
	CatalogVersion uint64
	// WorkloadDigest to skrót programu i jego ustawień: SHA-256 wpisu usługi z manifestu bez
	// zmiennych koperty (aura/cell/workload).
	WorkloadDigest [32]byte
	// Port to port usługi w komórce.
	Port uint16
	// Installation to chain-id aury instalacji.
	Installation string
	// MirrorboardsChainID to chain-id łańcucha Mirrorboards.
	MirrorboardsChainID string
	// CheckpointHeight i CheckpointHash to nagłówek aury, od którego strażnik ufa łańcuchowi
	// (FW-302).
	CheckpointHeight uint64
	CheckpointHash   [32]byte
	// Sender to klucz publiczny Ed25519 jedynego nadawcy sekretów.
	Sender [32]byte
	// Epoch to epoka klucza pakietów sekretów.
	Epoch uint64
}

// Envelope to koperta strażnika usługi: zmienne env usługi w manifeście, rosnąco po nazwie.
func (g ServiceGuard) Envelope() []GuardVar {
	return []GuardVar{
		{Name: "AURA_GUARD_CATALOG_VERSION", Value: strconv.FormatUint(g.CatalogVersion, 10)},
		{Name: "AURA_GUARD_CHAIN_ID", Value: g.MirrorboardsChainID},
		{Name: "AURA_GUARD_CHECKPOINT_HASH", Value: hex.EncodeToString(g.CheckpointHash[:])},
		{Name: "AURA_GUARD_CHECKPOINT_HEIGHT", Value: strconv.FormatUint(g.CheckpointHeight, 10)},
		{Name: "AURA_GUARD_EPOCH", Value: strconv.FormatUint(g.Epoch, 10)},
		{Name: "AURA_GUARD_INSTALLATION", Value: g.Installation},
		{Name: "AURA_GUARD_SENDER", Value: hex.EncodeToString(g.Sender[:])},
		{Name: "AURA_GUARD_SERVICE_IDENTITY", Value: g.ServiceIdentity},
		{Name: "AURA_GUARD_SERVICE_TYPE", Value: g.ServiceType},
		{Name: GuardUpstream, Value: fmt.Sprintf("127.0.0.1:%d", g.Port)},
		{Name: GuardWorkloadDigest, Value: hex.EncodeToString(g.WorkloadDigest[:])},
	}
}
