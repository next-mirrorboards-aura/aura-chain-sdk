package v1alpha1

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// GuardConfigTag to znacznik skrótu jawnej konfiguracji strażnika (FW-306), jak w Ruście
// (aura-chain-sdk, cell::guard_config::GUARD_CONFIG_TAG).
const GuardConfigTag = "aura-cell/v1/guard-config"

// guardConfigPrefixes to przedrostki zmiennych jawnej konfiguracji strażnika i łącznika.
var guardConfigPrefixes = []string{"AURA_CONNECTOR_", "AURA_GUARD_", "KOREA_CALLER_", "KOREA_SERVER_"}

// ownPrefixes to rodziny nazw, z których skrót zna każdą zmienną: obejmuje ją, ma na liście
// OutsideTheHash swojego strażnika albo odmawia.
var ownPrefixes = []string{"AURA_", "KOREA_"}

// GuardOf mówi, czyj strażnik ma konfigurację: każdy ma własną listę zmiennych poza skrótem
// (OutsideTheHash), więc zmienna jednego jest u drugiego odmową.
type GuardOf string

const (
	// GuardOfCell to strażnik komórki poufnej.
	GuardOfCell GuardOf = "cell"
	// GuardOfShared to strażnik wspólnej usługi na miejscu u providera (FW-327).
	GuardOfShared GuardOf = "shared"
)

// OutsideTheHash to zmienne poza skrótem konfiguracji strażnika i powód każdej, te same co w Ruście
// (cell::guard_config::GuardOf::outside) i w testdata/cell/guard-config.json.
var OutsideTheHash = map[GuardOf]map[string]string{
	GuardOfCell: {
		"AURA_CELL_CONNECTOR_SOCKET": "read only by a build for tests",
		"AURA_CELL_CONNECTOR_USER":   "read only by a build for tests",
		"AURA_CELL_DEV":              "where the cell takes its report from: the sender reads it from the report",
		"AURA_CELL_GUARD_MEMORY":     "the limit of memory the guard plans its own bounds from: a wrong one only stops the guard, which the provider can do anyway",
		"AURA_CELL_GUARD_PORT":       "read only by a build for tests",
		"AURA_CELL_GUARD_USER":       "read only by a build for tests",
		"AURA_CELL_KEYS_SOCKET":      "read only by a build for tests",
		"AURA_CELL_LEASE":            "the binding names the lease itself",
		"AURA_CELL_MANIFEST_SERVICE": "the binding names the service of the manifest itself",
		"AURA_CELL_MOUNT_CONFIGFS":   "only whether the cell mounts the file system the kernel gives the report through: the report itself is signed by the hardware",
		"AURA_CELL_NODE":             "only where the cell checks the network policy of its pod: the network belongs to the provider, who can change it anyway",
		"AURA_CELL_POD_PROBES":       "read only by a build for tests",
		"AURA_CELL_PORT":             "read only by a build for tests",
		"AURA_CELL_PROBE_PORT":       "read only by a build for tests",
		"AURA_CELL_PROGRAM_USER":     "read only by a build for tests",
		"AURA_CELL_RESOLVER":         "read only by a build for tests",
		"AURA_CELL_SOCKET":           "read only by a build for tests",
	},
	GuardOfShared: {
		"AURA_SHARED_ADDRESS":        "the binding names the address itself",
		"AURA_SHARED_LEDGER_SOCKET":  "a path on the machine of the provider",
		"AURA_SHARED_MEMORY":         "the limit of memory the guard plans its own bounds from: a wrong one only stops the guard, which the provider can do anyway",
		"AURA_SHARED_PLACE":          "the binding names the place itself",
		"AURA_SHARED_SEALING_KEY":    "the binding names the sealing key itself",
		"AURA_SHARED_STATE_KEY_FILE": "a path on the machine of the provider",
	},
}

// ErrNotInTheHash to zmienna, której skrót konfiguracji nie zna: zmieniłaby strażnika albo łącznik,
// a skrót nie.
var ErrNotInTheHash = errors.New("neither in the hash of the configuration of the guard nor on the list of variables outside it")

// ErrRepeated to zmienna podana więcej niż raz, choćby z tą samą wartością: przy dwóch wartościach nie
// wiadomo, którą czyta strażnik, a którą ten, kto sprawdza kopertę.
var ErrRepeated = errors.New("given more than once")

// GuardConfigHash to skrót jawnej konfiguracji strażnika of ze zmiennych variables, ten sam co
// w Ruście (cell::guard_config::GuardConfig::hash): SHA-256(GuardConfigTag ‖ CBOR mapy nazwa →
// wartość) w kodowaniu deterministycznym. Zmienna z rodziny ownPrefixes, której nie ma ani
// w skrócie, ani na liście OutsideTheHash, to ErrNotInTheHash, a podana drugi raz ErrRepeated:
// skrót niczego nie pomija po cichu. Plik testdata/cell/guard-config.json przypina oba.
func GuardConfigHash(of GuardOf, variables []GuardVar) ([32]byte, error) {
	taken := map[string]string{}
	seen := map[string]bool{}
	for _, variable := range variables {
		if !hasPrefix(variable.Name, ownPrefixes) {
			continue
		}
		hashed := hasPrefix(variable.Name, guardConfigPrefixes)
		if _, outside := OutsideTheHash[of][variable.Name]; !hashed && !outside {
			return [32]byte{}, fmt.Errorf("%s is %w", variable.Name, ErrNotInTheHash)
		}
		if seen[variable.Name] {
			return [32]byte{}, fmt.Errorf("%s is %w", variable.Name, ErrRepeated)
		}
		seen[variable.Name] = true
		if hashed {
			taken[variable.Name] = variable.Value
		}
	}

	type entry struct{ name, value []byte }
	entries := make([]entry, 0, len(taken))
	for name, value := range taken {
		entries = append(entries, entry{cborText(name), cborText(value)})
	}
	slices.SortFunc(entries, func(a, b entry) int { return bytes.Compare(a.name, b.name) })

	encoded := cborHead(nil, 5, uint64(len(entries)))
	for _, entry := range entries {
		encoded = append(encoded, entry.name...)
		encoded = append(encoded, entry.value...)
	}

	return sha256.Sum256(append([]byte(GuardConfigTag), encoded...)), nil
}

// hasPrefix mówi, czy name ma któryś z przedrostków prefixes.
func hasPrefix(name string, prefixes []string) bool {
	return slices.ContainsFunc(prefixes, func(prefix string) bool { return strings.HasPrefix(name, prefix) })
}

// CellGuardConfigHash to skrót konfiguracji strażnika w komórce z kopertą envelope (env usługi
// w manifeście) u providera, który ogłasza punkty łańcuchów endpoints (nazwa zmiennej → adres):
// koperta, punkty, stałe operatora i adres nasłuchu, który ustawia aura-cell. Tak liczą go nadawca
// i właściciel; strażnik ze swojego środowiska.
func CellGuardConfigHash(envelope []GuardVar, endpoints map[string]string) ([32]byte, error) {
	variables := slices.Clone(envelope)
	for _, endpoint := range GuardEndpoints {
		variables = append(variables, GuardVar{Name: endpoint.Name, Value: endpoints[endpoint.Name]})
	}
	variables = append(variables, GuardConstants()...)
	variables = append(variables, GuardListen)

	return GuardConfigHash(GuardOfCell, variables)
}

// ConfigHash to skrót konfiguracji strażnika usługi g w komórce providera z punktami endpoints
// (CellGuardConfigHash jej koperty).
func (g ServiceGuard) ConfigHash(endpoints map[string]string) ([32]byte, error) {
	return CellGuardConfigHash(g.Envelope(), endpoints)
}

// cborText to tekst CBOR z najkrótszym nagłówkiem.
func cborText(value string) []byte {
	return append(cborHead(nil, 3, uint64(len(value))), value...)
}

// cborHead dopisuje nagłówek CBOR typu major z argumentem w najkrótszej formie.
func cborHead(out []byte, major byte, argument uint64) []byte {
	major <<= 5
	switch {
	case argument < 24:
		return append(out, major|byte(argument))
	case argument <= 0xff:
		return append(out, major|24, byte(argument))
	case argument <= 0xffff:
		return binary.BigEndian.AppendUint16(append(out, major|25), uint16(argument))
	case argument <= 0xffff_ffff:
		return binary.BigEndian.AppendUint32(append(out, major|26), uint32(argument))
	default:
		return binary.BigEndian.AppendUint64(append(out, major|27), argument)
	}
}
