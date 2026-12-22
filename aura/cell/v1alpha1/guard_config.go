package v1alpha1

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"slices"
	"strings"
)

// GuardConfigTag to znacznik skrótu jawnej konfiguracji strażnika (FW-306), jak w Ruście
// (aura-chain-sdk, cell::guard_config::GUARD_CONFIG_TAG).
const GuardConfigTag = "aura-cell/v1/guard-config"

// guardConfigPrefixes to przedrostki zmiennych jawnej konfiguracji strażnika.
var guardConfigPrefixes = []string{"AURA_GUARD_", "KOREA_SERVER_", "KOREA_CALLER_"}

// GuardConfigHash to skrót jawnej konfiguracji strażnika ze zmiennych variables, ten sam co
// w Ruście (cell::guard_config::GuardConfig::hash): SHA-256(GuardConfigTag ‖ CBOR mapy nazwa →
// wartość) w kodowaniu deterministycznym, tylko zmienne z przedrostkami strażnika. Plik
// testdata/cell/guard-config.json przypina oba. Nazwa podana dwa razy liczy się ostatnią
// wartością, jak w mapie Rusta.
func GuardConfigHash(variables []GuardVar) [32]byte {
	taken := map[string]string{}
	for _, variable := range variables {
		if slices.ContainsFunc(guardConfigPrefixes, func(prefix string) bool { return strings.HasPrefix(variable.Name, prefix) }) {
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

	return sha256.Sum256(append([]byte(GuardConfigTag), encoded...))
}

// CellGuardConfigHash to skrót konfiguracji strażnika w komórce z kopertą envelope (env usługi
// w manifeście) u providera, który ogłasza punkty łańcuchów endpoints (nazwa zmiennej → adres):
// koperta, punkty, stałe operatora i adres nasłuchu, który ustawia aura-cell. Tak liczą go nadawca
// i właściciel; strażnik ze swojego środowiska.
func CellGuardConfigHash(envelope []GuardVar, endpoints map[string]string) [32]byte {
	variables := slices.Clone(envelope)
	for _, endpoint := range GuardEndpoints {
		variables = append(variables, GuardVar{Name: endpoint.Name, Value: endpoints[endpoint.Name]})
	}
	variables = append(variables, GuardConstants()...)
	variables = append(variables, GuardListen)

	return GuardConfigHash(variables)
}

// ConfigHash to skrót konfiguracji strażnika usługi g w komórce providera z punktami endpoints
// (CellGuardConfigHash jej koperty).
func (g ServiceGuard) ConfigHash(endpoints map[string]string) [32]byte {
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
