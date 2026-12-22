package v1alpha1

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// Strażnik komórki (K17, FW-306, FW-307): dziecko aura-cell, które przyjmuje wywołania usługi
// najmu i podaje je usłudze za sobą. Jego konfiguracja to koperta `aura_guard` w Cell.spec.guard
// (zmienne `AURA_GUARD_*` z env usługi w manifeście i trzy punkty łańcuchów od providera), stałe
// operatora i adres nasłuchu `korea_server`, który ustawia sama aura-cell; reszta ustawień serwera
// strażnika to wartości domyślne korea w mierzonym obrazie. Skrót całej konfiguracji (FW-306)
// wiąże wiązanie usługi z najmem (FW-316), więc te zmienne i ich wartości stałe są wspólne dla
// operatora, providera, strażnika i `x`; plik testdata/cell/guard-environment.json SDK przypina je
// dla Go i strażnika (aura-cell od cięcia K17).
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
	// `korea_caller`); w komórce ze strażnikiem (Guarded) ustawia ją operator, najemca nie.
	GuardTokenEnv = "KOREA_CALLER_GUARD_TOKEN_FILE"

	// GuardValueLength to najdłuższa wartość zmiennej koperty strażnika.
	GuardValueLength = 512
)

// GuardWorkloadDigest to zmienna koperty ze skrótem programu i jego ustawień: SHA-256 wpisu usługi
// z manifestu bez zmiennych koperty (aura/cell/workload), małymi literami hex (FW-306, K18.7).
// Skrót konfiguracji strażnika obejmuje wtedy wszystko, co w manifeście może się zmienić, więc
// każda zmiana manifestu niesie nowe wiązanie. Provider liczy skrót sam i odrzuca manifest,
// w którym ta wartość jest inna.
const GuardWorkloadDigest = "AURA_GUARD_WORKLOAD_DIGEST"

// GuardUpstream to zmienna koperty z adresem programu za strażnikiem (`127.0.0.1:port`).
const GuardUpstream = "AURA_GUARD_UPSTREAM"

// GuardEnvelopePrefix to przedrostek zmiennych koperty strażnika: w env usługi komórki poufnej
// należą do strażnika, nie do najemcy.
const GuardEnvelopePrefix = "AURA_GUARD_"

// GuardEnvelopeNames to zmienne koperty strażnika, które może nieść Cell.spec.guard, rosnąco.
// Pozostałe zmienne konfiguracji strażnika to stałe (GuardConstants) i adres nasłuchu, który
// ustawia aura-cell.
var GuardEnvelopeNames = []string{
	"AURA_GUARD_AURA",
	"AURA_GUARD_AURA_RPC",
	"AURA_GUARD_BODY_TIMEOUT",
	"AURA_GUARD_CALLS_PER_IDENTITY",
	"AURA_GUARD_CATALOG_VERSION",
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
	"AURA_GUARD_SERVICE_IDENTITY",
	"AURA_GUARD_SERVICE_TYPE",
	"AURA_GUARD_STREAM_TIMEOUT",
	"AURA_GUARD_UNARY_TIMEOUT",
	"AURA_GUARD_UPSTREAM",
	"AURA_GUARD_WORKLOAD_DIGEST",
}

// GuardRequired to zmienne koperty bez wartości domyślnej w strażniku: koperta bez którejkolwiek
// z nich nie uruchomi strażnika. Rosnąco.
var GuardRequired = []string{
	"AURA_GUARD_AURA",
	"AURA_GUARD_AURA_RPC",
	"AURA_GUARD_CATALOG_VERSION",
	"AURA_GUARD_CHAIN",
	"AURA_GUARD_CHAIN_ID",
	"AURA_GUARD_CHECKPOINT_HASH",
	"AURA_GUARD_CHECKPOINT_HEIGHT",
	"AURA_GUARD_EPOCH",
	"AURA_GUARD_INSTALLATION",
	"AURA_GUARD_SENDER",
	"AURA_GUARD_SERVICE_IDENTITY",
	"AURA_GUARD_SERVICE_TYPE",
	"AURA_GUARD_UPSTREAM",
	"AURA_GUARD_WORKLOAD_DIGEST",
}

// GuardAddresses to zmienne koperty, których wartość to adres `IP:port` w postaci kanonicznej
// (GuardAddress). Rosnąco.
var GuardAddresses = []string{
	"AURA_GUARD_AURA",
	"AURA_GUARD_AURA_RPC",
	"AURA_GUARD_CHAIN",
	"AURA_GUARD_UPSTREAM",
}

// GuardEndpoint to punkt łańcucha, z którym strażnik rozmawia: zmienna koperty, którą wpisuje
// provider ze swojego ustawienia (najemca jej nie podaje), i klucz atrybutu providera, który ten
// punkt ogłasza i który poświadcza audytor (FW-319). Strażnik nie ufa punktowi: nagłówki sprawdza
// lekkim klientem od punktu kontrolnego, wpisy dowodami, więc punkt może tylko odmówić usługi.
type GuardEndpoint struct {
	Name      string
	Attribute string
}

// GuardEndpoints to trzy punkty łańcuchów strażnika, rosnąco po nazwie zmiennej.
var GuardEndpoints = []GuardEndpoint{
	{Name: "AURA_GUARD_AURA", Attribute: "aura-guard/aura"},
	{Name: "AURA_GUARD_AURA_RPC", Attribute: "aura-guard/aura-rpc"},
	{Name: "AURA_GUARD_CHAIN", Attribute: "aura-guard/chain"},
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
	// +kubebuilder:validation:Pattern=`^AURA_GUARD_[A-Z0-9_]+$`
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
	// ErrGuardValue to wartość pusta, której zmienna środowiska nie uniesie, którą kubelet by
	// rozwinął (`$`), albo zbyt długa.
	ErrGuardValue = errors.New("a value the guard envelope does not take")
	// ErrGuardMissing to koperta bez zmiennej z GuardRequired.
	ErrGuardMissing = errors.New("the guard envelope misses a variable it needs")
	// ErrGuardAddress to adres koperty, który nie jest kanonicznym `IP:port`.
	ErrGuardAddress = errors.New("not an address IP:port in its canonical form")
	// ErrGuardEndpoint to punkt łańcucha w env usługi: wpisuje go provider, nie najemca.
	ErrGuardEndpoint = errors.New("a chain endpoint of the guard is the provider's")
	// ErrGuardWorkload to skrót programu, który nie jest 32 bajtami małymi literami hex.
	ErrGuardWorkload = errors.New("not a workload digest of 64 lowercase hex digits")
	// ErrGuardEntry to wpis env usługi z przedrostkiem koperty, ale bez `=`.
	ErrGuardEntry = errors.New("an entry of the guard envelope without a value")
)

// CheckGuard sprawdza kopertę strażnika: tylko zmienne z GuardEnvelopeNames, każda raz, wartości
// niepuste, bez NUL i `$`, nie dłuższe niż GuardValueLength, adresy kanoniczne (GuardAddress),
// skrót programu z 64 małych cyfr hex i każda zmienna z GuardRequired.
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

		if variable.Value == "" || len(variable.Value) > GuardValueLength || strings.ContainsAny(variable.Value, "\x00$") {
			return fmt.Errorf("%w: %s", ErrGuardValue, variable.Name)
		}

		if _, address := slices.BinarySearch(GuardAddresses, variable.Name); address {
			if _, err := GuardAddress(variable.Value); err != nil {
				return fmt.Errorf("%s: %w", variable.Name, err)
			}
		}

		if variable.Name == GuardWorkloadDigest && !isDigest(variable.Value) {
			return fmt.Errorf("%w: %q", ErrGuardWorkload, variable.Value)
		}
	}

	for _, name := range GuardRequired {
		if !seen[name] {
			return fmt.Errorf("%w: %s", ErrGuardMissing, name)
		}
	}

	return nil
}

// CheckTenantGuard sprawdza kopertę strażnika z SDL najemcy, zanim provider dopisze do niej punkty
// łańcuchów (GuardEndpoints): te same reguły co CheckGuard, bez żadnego punktu łańcucha
// (ErrGuardEndpoint) i z każdą inną zmienną z GuardRequired. Tak sprawdza zgodę nadawca, zanim
// zna atrybuty providera; pełną konfigurację sprawdza potem CheckGuard.
func CheckTenantGuard(envelope []GuardVar) error {
	complete := slices.Clone(envelope)
	for _, endpoint := range GuardEndpoints {
		if slices.ContainsFunc(envelope, func(variable GuardVar) bool { return variable.Name == endpoint.Name }) {
			return fmt.Errorf("%w: %s", ErrGuardEndpoint, endpoint.Name)
		}
		// Kanoniczny adres w miejscu punktu, którego najemca nie podaje: CheckGuard sprawdza
		// resztę koperty, a ten adres nigdy jej nie opuszcza.
		complete = append(complete, GuardVar{Name: endpoint.Name, Value: "127.0.0.1:1"})
	}

	return CheckGuard(complete)
}

// GuardAddress to adres `IP:port` w postaci kanonicznej: tej, którą daje netip i którą strażnik
// pisze tak samo (Rust `SocketAddr`), z portem od 1, bez strefy i bez IPv4 w IPv6. Inna postać
// tego samego adresu dałaby inny skrót konfiguracji przy tym samym strażniku.
func GuardAddress(value string) (netip.AddrPort, error) {
	address, err := netip.ParseAddrPort(value)
	if err != nil || address.String() != value || address.Port() == 0 || address.Addr().Zone() != "" ||
		address.Addr().Is4In6() {
		return netip.AddrPort{}, fmt.Errorf("%w: %q", ErrGuardAddress, value)
	}

	return address, nil
}

// SplitGuard dzieli env usługi komórki poufnej z manifestu: wpisy z przedrostkiem
// GuardEnvelopePrefix (dokładnie, z wielkimi literami, nazwa do pierwszego `=`, bez przycinania)
// to koperta strażnika najemcy, rosnąco po nazwie, z powtórzeniami, które odrzuci CheckGuard;
// pozostałe zostają najemcy w tej samej kolejności. Wpis koperty bez `=` i punkt łańcucha
// (GuardEndpoints) to odmowa. Koperta nie jest jeszcze sprawdzona: brakuje jej punktów
// łańcuchów, które dopisuje provider.
func SplitGuard(env []string) (tenant []string, envelope []GuardVar, err error) {
	for _, entry := range env {
		if !strings.HasPrefix(entry, GuardEnvelopePrefix) {
			tenant = append(tenant, entry)

			continue
		}

		name, value, found := strings.Cut(entry, "=")
		if !found {
			return nil, nil, fmt.Errorf("%w: %q", ErrGuardEntry, name)
		}

		if slices.ContainsFunc(GuardEndpoints, func(endpoint GuardEndpoint) bool { return endpoint.Name == name }) {
			return nil, nil, fmt.Errorf("%w: %s", ErrGuardEndpoint, name)
		}

		envelope = append(envelope, GuardVar{Name: name, Value: value})
	}

	slices.SortStableFunc(envelope, func(a, b GuardVar) int { return strings.Compare(a.Name, b.Name) })

	return tenant, envelope, nil
}

// GuardEnvironment to środowisko konfiguracji strażnika, które operator daje aura-cell: koperta
// i stałe, rosnąco po nazwie. Wołający sprawdził kopertę (CheckGuard).
func GuardEnvironment(envelope []GuardVar) []GuardVar {
	environment := append(slices.Clone(envelope), GuardConstants()...)
	slices.SortFunc(environment, func(a, b GuardVar) int { return strings.Compare(a.Name, b.Name) })

	return environment
}

// isDigest mówi, czy value to 32 bajty zapisane 64 małymi cyframi hex.
func isDigest(value string) bool {
	if len(value) != 64 {
		return false
	}

	for i := range len(value) {
		if (value[i] < '0' || value[i] > '9') && (value[i] < 'a' || value[i] > 'f') {
			return false
		}
	}

	return true
}
