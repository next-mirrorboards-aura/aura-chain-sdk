package v1alpha1

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Strażnik komórki (K17, FW-306, FW-307): dziecko aura-cell, które przyjmuje wywołania usługi
// najmu i podaje je usłudze za sobą. Jego konfiguracja to koperty `aura_guard`, `korea_server`
// i `korea_caller`: część z SDL (koperta w Cell.spec.guard), część to stałe operatora, a adres
// nasłuchu ustawia sama aura-cell. Skrót całej konfiguracji wiąże pakiet sekretów, więc te
// zmienne i ich wartości stałe są wspólne dla operatora, nadawcy i `x deploy`; plik
// testdata/cell/guard-environment.json SDK przypina je dla Go i strażnika (aura-cell od cięcia K17).
const (
	// GuardPort to port strażnika w podzie komórki (stała GUARD_PORT aura-cell): na nim brama
	// i usługa najmu dosięgają strażnika.
	GuardPort int32 = 791

	// GuardStateVolume i GuardStatePath to wolumen stanu strażnika i jego ścieżka: tylko
	// w aura-cell, emptyDir w pamięci, bo stan strażnika nie wychodzi poza komórkę (restart poda
	// zaczyna od punktu kontrolnego z koperty, FW-302). Oba wolumeny w pamięci liczą się do pamięci
	// aura-cell (CellMemory), który je zapisuje.
	GuardStateVolume       = "aura-guard-state"
	GuardStatePath         = "/var/lib/aura-guard"
	GuardStateSize   int64 = 4 << 20

	// GuardTokenVolume i GuardTokenPath to wolumen tokenu strażnika: aura-cell pisze go do
	// GuardTokenFile, usługa najmu czyta go tylko do odczytu. Podkatalog `guard` zakłada aura-cell
	// z prawem odczytu dla usługi (M9 planu K17).
	GuardTokenVolume       = "aura-guard-token"
	GuardTokenPath         = "/run/aura-guard"
	GuardTokenFile         = GuardTokenPath + "/guard/token"
	GuardTokenSize   int64 = 1 << 20

	// GuardTokenEnv to zmienna, z której usługa najmu bierze ścieżkę tokenu strażnika (koperta
	// `korea_caller`); ustawia ją operator, najemca nie.
	GuardTokenEnv = "KOREA_CALLER_GUARD_TOKEN_FILE"

	// GuardValueLength to najdłuższa wartość zmiennej koperty strażnika.
	GuardValueLength = 512
)

// GuardEnvelopeNames to zmienne koperty strażnika, które może nieść Cell.spec.guard, rosnąco.
// Pozostałe zmienne konfiguracji strażnika to stałe (GuardConstants) i adres nasłuchu, który
// ustawia aura-cell.
var GuardEnvelopeNames = []string{
	"AURA_GUARD_AURA",
	"AURA_GUARD_AURA_RPC",
	"AURA_GUARD_BODY_TIMEOUT",
	"AURA_GUARD_CALLS_PER_IDENTITY",
	"AURA_GUARD_CHAIN",
	"AURA_GUARD_CHAIN_ID",
	"AURA_GUARD_CHAIN_TIMEOUT",
	"AURA_GUARD_CHECKPOINT_HASH",
	"AURA_GUARD_CHECKPOINT_HEIGHT",
	"AURA_GUARD_EPOCH",
	"AURA_GUARD_INSTALLATION",
	"AURA_GUARD_LIGHT_TIMEOUT",
	"AURA_GUARD_MAX_CALLS",
	"AURA_GUARD_ROOT_REFRESH",
	"AURA_GUARD_SENDER",
	"AURA_GUARD_SERVICE",
	"AURA_GUARD_SERVICE_IDENTITY",
	"AURA_GUARD_SERVICE_TYPE",
	"AURA_GUARD_STREAM_TIMEOUT",
	"AURA_GUARD_UNARY_TIMEOUT",
	"KOREA_SERVER_HTTP2_KEEPALIVE",
	"KOREA_SERVER_LOG",
	"KOREA_SERVER_MAX_STREAMS",
	"KOREA_SERVER_SHUTDOWN_GRACE",
	"KOREA_SERVER_SHUTDOWN_NOTICE",
}

// GuardConstants to zmienne konfiguracji strażnika, które operator ustawia w aura-cell sam,
// z tymi wartościami, rosnąco po nazwie.
func GuardConstants() []GuardVar {
	return []GuardVar{
		{Name: "AURA_GUARD_STATE", Value: GuardStatePath},
		{Name: GuardTokenEnv, Value: GuardTokenFile},
	}
}

// GuardListen to adres nasłuchu strażnika, który ustawia aura-cell (nie operator ani SDL), a który
// wchodzi do skrótu konfiguracji strażnika.
var GuardListen = GuardVar{Name: "KOREA_SERVER_LISTEN", Value: fmt.Sprintf("[::]:%d", GuardPort)}

// GuardVar to jedna zmienna koperty strażnika.
type GuardVar struct {
	// Name to nazwa zmiennej z GuardEnvelopeNames.
	// +kubebuilder:validation:Pattern=`^(AURA_GUARD|KOREA_SERVER)_[A-Z0-9_]+$`
	// +kubebuilder:validation:MaxLength=64
	Name string `json:"name"`

	// Value to wartość zmiennej, bez `$`: kubelet rozwija w wartości odwołania `$(ZMIENNA)`
	// i `$$`, więc strażnik dostałby co innego, niż sprawdza przyjęcie i liczy nadawca.
	// +kubebuilder:validation:MaxLength=512
	// +kubebuilder:validation:Pattern=`^[^$]*$`
	Value string `json:"value"`
}

// Błędy koperty strażnika.
var (
	// ErrGuardName to zmienna, której koperta strażnika nie niesie.
	ErrGuardName = errors.New("not a variable of the guard envelope")
	// ErrGuardTwice to zmienna podana w kopercie dwa razy.
	ErrGuardTwice = errors.New("a variable of the guard envelope given twice")
	// ErrGuardValue to wartość, której zmienna środowiska nie uniesie, którą kubelet by rozwinął
	// (`$`), albo zbyt długa.
	ErrGuardValue = errors.New("a value the guard envelope does not take")
)

// CheckGuard sprawdza kopertę strażnika: tylko zmienne z GuardEnvelopeNames, każda raz, wartości
// bez NUL i `$` i nie dłuższe niż GuardValueLength.
func CheckGuard(envelope []GuardVar) error {
	seen := make(map[string]bool, len(envelope))
	for _, variable := range envelope {
		if _, known := slices.BinarySearch(GuardEnvelopeNames, variable.Name); !known {
			return fmt.Errorf("%w: %q", ErrGuardName, variable.Name)
		}

		if seen[variable.Name] {
			return fmt.Errorf("%w: %s", ErrGuardTwice, variable.Name)
		}

		seen[variable.Name] = true

		if len(variable.Value) > GuardValueLength || strings.ContainsAny(variable.Value, "\x00$") {
			return fmt.Errorf("%w: %s", ErrGuardValue, variable.Name)
		}
	}

	return nil
}

// GuardEnvironment to środowisko konfiguracji strażnika, które operator daje aura-cell: koperta
// i stałe, rosnąco po nazwie. Wołający sprawdził kopertę (CheckGuard).
func GuardEnvironment(envelope []GuardVar) []GuardVar {
	environment := append(slices.Clone(envelope), GuardConstants()...)
	slices.SortFunc(environment, func(a, b GuardVar) int { return strings.Compare(a.Name, b.Name) })

	return environment
}
