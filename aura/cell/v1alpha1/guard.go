package v1alpha1

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"filippo.io/edwards25519"

	"github.com/next-mirrorboards-aura/aura-chain-sdk/aura/address"
	"github.com/next-mirrorboards-aura/aura-chain-sdk/aura/cell/connections"
	"github.com/next-mirrorboards-aura/aura-chain-sdk/aura/cell/places"
)

// Strażnik komórki (K17, FW-306, FW-307): osobny kontener z obrazu aura-cell, który przyjmuje
// wywołania usługi najmu i podaje je usłudze za sobą. Jego konfiguracja to koperta `aura_guard` w Cell.spec.guard
// (zmienne `AURA_GUARD_*` z env usługi w manifeście i trzy punkty łańcuchów od providera), stałe
// operatora i adres nasłuchu `korea_server`, który ustawia sama aura-cell; oba kontenery dostają
// ją jednakową. Reszta ustawień serwera
// strażnika to wartości domyślne korea w mierzonym obrazie. Skrót całej konfiguracji (FW-306)
// wiąże wiązanie usługi z najmem (FW-316), więc te zmienne i ich wartości stałe są wspólne dla
// operatora, providera, strażnika i `x`; plik testdata/cell/guard-environment.json SDK przypina je
// dla Go i strażnika (aura-cell od cięcia K17).
const (
	// GuardName to nazwa kontenera strażnika; kontener najemcy jej nie nosi.
	GuardName = "aura-guard"

	// GuardArgument to argument CellBinary, z którym jest ona nadzorcą strażnika (GuardCommand).
	GuardArgument = "guard"

	// GuardUser to użytkownik i grupa kontenera strażnika w każdej klasie (stała GUARD_USER
	// aura-cell): tylko jemu aura-cell podaje port strażnika i klucz stanu. Kontener najemcy ani
	// pod nie działa jako on.
	GuardUser int64 = 64792

	// GuardPort to port strażnika w podzie komórki (stała GUARD_PORT aura-cell): na nim brama
	// i usługa najmu dosięgają strażnika. Trzyma go aura-cell i podaje strażnikowi.
	GuardPort int32 = 791

	// GuardStateVolume i GuardStatePath to wolumen stanu strażnika i jego ścieżka: tylko
	// w kontenerze strażnika, emptyDir w pamięci, bo stan strażnika nie wychodzi poza komórkę (restart poda
	// zaczyna od punktu kontrolnego z koperty, FW-302). Oba wolumeny w pamięci liczą się do pamięci
	// strażnika (class.GuardMemory), który je zapisuje.
	GuardStateVolume       = "aura-guard-state"
	GuardStatePath         = "/var/lib/aura-guard"
	GuardStateSize   int64 = 4 << 20

	// GuardTokenVolume i GuardTokenPath to wolumen tokenu strażnika: strażnik pisze go do
	// GuardTokenFile, usługa najmu czyta go tylko do odczytu. Podkatalog `guard` zakłada strażnik
	// z prawem odczytu dla usługi (M9 planu K17).
	GuardTokenVolume       = "aura-guard-token"
	GuardTokenPath         = "/run/aura-guard"
	GuardTokenFile         = GuardTokenPath + "/guard/token"
	GuardTokenSize   int64 = 1 << 20

	// GuardTokenEnv to zmienna, z której usługa najmu bierze ścieżkę tokenu strażnika (koperta
	// `korea_caller`); w komórce ze strażnikiem (Guarded) ustawia ją operator, najemca nie.
	GuardTokenEnv = "KOREA_CALLER_GUARD_TOKEN_FILE"

	// GuardValueLength to najdłuższa wartość zmiennej koperty strażnika poza listą połączeń i listą
	// miejsc, które mają własne limity (connections.MostBytes, places.MostBytes).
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

// guardEnvelopePrefixes to przedrostki zmiennych koperty strażnika i łącznika.
var guardEnvelopePrefixes = []string{"AURA_CONNECTOR_", "AURA_GUARD_"}

// InGuardEnvelope mówi, czy wpis entry z env usługi komórki poufnej (`NAZWA=wartość` albo sama nazwa)
// należy do koperty strażnika i łącznika, a nie do najemcy: obejmuje go skrót konfiguracji, a nie skrót
// programu. Koperta może nieść tylko GuardEnvelopeNames.
func InGuardEnvelope(entry string) bool {
	return hasPrefix(entry, guardEnvelopePrefixes)
}

// GuardEnvelopeNames to zmienne koperty strażnika i łącznika, które może nieść Cell.spec.guard, rosnąco.
// Pozostałe zmienne konfiguracji strażnika to stałe (GuardConstants) i adres nasłuchu, który
// ustawia aura-cell.
var GuardEnvelopeNames = []string{
	connections.Variable,
	places.Variable,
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
	"AURA_GUARD_OPERATOR",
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

// GuardConstants to zmienne konfiguracji strażnika, które operator ustawia w obu kontenerach sam,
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

// GuardVar to jedna zmienna koperty strażnika i łącznika. Lista połączeń i lista miejsc bywają długie, inne
// wartości nie.
// +kubebuilder:validation:XValidation:rule="size(self.value) <= (self.name == 'AURA_CONNECTOR_LIST' ? 16384 : self.name == 'AURA_CONNECTOR_PLACES' ? 4096 : 512)",message="a value is longer than its variable takes: 16384 characters of the list of connections, 4096 of the list of places, 512 of any other"
type GuardVar struct {
	// Name to nazwa zmiennej z GuardEnvelopeNames.
	// +kubebuilder:validation:Pattern=`^AURA_(GUARD|CONNECTOR)_[A-Z0-9_]+$`
	// +kubebuilder:validation:MaxLength=64
	Name string `json:"name"`

	// Value to wartość zmiennej, bez `$`: kubelet rozwija w wartości odwołania `$(ZMIENNA)`
	// i `$$`, więc strażnik dostałby co innego, niż sprawdza przyjęcie i liczy nadawca.
	// +kubebuilder:validation:MaxLength=16384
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
	// ErrGuardForm to wartość koperty, która nie ma swojego jedynego zapisu (GuardForm): jedna
	// wartość ma w kopercie jeden zapis, więc jeden skrót konfiguracji.
	ErrGuardForm = errors.New("a value of the guard envelope not in its one form")
	// ErrGuardUpstream to adres programu za strażnikiem inny niż pętla zwrotna poda na porcie,
	// który wystawia usługa (GuardUpstreamOf).
	ErrGuardUpstream = errors.New("the guard calls the service at 127.0.0.1 on the port the cell exposes")
	// ErrGuardPlaces to lista miejsc bez listy połączeń: miejsca należą do celów połączeń.
	ErrGuardPlaces = errors.New("the list of places stands only beside the list of connections")
	// ErrGuardCalls to przydział wywołań jednej tożsamości większy niż limit strażnika.
	ErrGuardCalls = errors.New("AURA_GUARD_CALLS_PER_IDENTITY is greater than AURA_GUARD_MAX_CALLS")
	// ErrGuardEntry to wpis env usługi z przedrostkiem koperty, ale bez `=`.
	ErrGuardEntry = errors.New("an entry of the guard envelope without a value")
)

// CheckGuard sprawdza kopertę strażnika: tylko zmienne z GuardEnvelopeNames, każda raz, wartości
// niepuste, bez NUL i `$`, nie dłuższe niż GuardValueLength, każda w swoim jedynym zapisie
// (GuardForm), lista miejsc tylko obok listy połączeń i z adresami, które przyjmuje aura z koperty,
// przydział tożsamości nie większy niż limit strażnika i każda zmienna z GuardRequired. Nazwa aury
// pochodzi tu od najemcy, więc sprawdza tylko zgodność koperty samej ze sobą: provider czyta listę
// miejsc drugi raz, z nazwą ze swojego węzła. Te same reguły ma `guard_envelope::check_values` SDK Rust, którym `x`
// sprawdza kopertę przed transakcją, a strażnik przy starcie; oba sprawdzają wektory
// testdata/cell/guard-values.json.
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

		if variable.Value == "" || len(variable.Value) > guardValueLength(variable.Name) || strings.ContainsAny(variable.Value, "\x00$") {
			return fmt.Errorf("%w: %s", ErrGuardValue, variable.Name)
		}

		if _, address := slices.BinarySearch(GuardAddresses, variable.Name); address {
			if _, err := GuardAddress(variable.Value); err != nil {
				return fmt.Errorf("%s: %w", variable.Name, err)
			}
		} else if form := GuardForm(variable.Name); !form.takes(variable.Value) {
			return fmt.Errorf("%w: %s is %q, not %s", ErrGuardForm, variable.Name, variable.Value, form.refusal(variable.Value))
		}
	}

	if err := checkPlaces(envelope); err != nil {
		return err
	}

	calls := func(name string, otherwise uint64) uint64 {
		value, set := guardValue(envelope, name)
		if !set {
			return otherwise
		}
		number, _ := strconv.ParseUint(value, 10, 64)

		return number
	}
	if calls(guardCallsPerIdentity, GuardDefaultCallsPerIdentity) > calls(guardMaxCalls, GuardDefaultMaxCalls) {
		return ErrGuardCalls
	}

	for _, name := range GuardRequired {
		if !seen[name] {
			return fmt.Errorf("%w: %s", ErrGuardMissing, name)
		}
	}

	return nil
}

// checkPlaces sprawdza listę miejsc wobec reszty koperty: stoi tylko obok listy połączeń, a jej adresy
// przyjmuje aura z guardInstallation (bez tej zmiennej: jak poza aura-localnet).
func checkPlaces(envelope []GuardVar) error {
	list, listed := guardValue(envelope, places.Variable)
	if !listed {
		return nil
	}

	if !HasConnector(envelope) {
		return fmt.Errorf("%w: %s", ErrGuardPlaces, places.Variable)
	}

	aura, _ := guardValue(envelope, guardInstallation)
	if _, err := places.Decode(list, aura); err != nil {
		return fmt.Errorf("%w: %s: %w", ErrGuardForm, places.Variable, err)
	}

	return nil
}

// guardValue to wartość zmiennej name koperty.
func guardValue(envelope []GuardVar, name string) (string, bool) {
	for _, variable := range envelope {
		if variable.Name == name {
			return variable.Value, true
		}
	}

	return "", false
}

// guardValueLength to najdłuższa wartość zmiennej koperty name.
func guardValueLength(name string) int {
	switch name {
	case connections.Variable:
		return connections.MostBytes
	case places.Variable:
		return places.MostBytes
	default:
		return GuardValueLength
	}
}

// HasConnector mówi, czy usługa z kopertą envelope ma łącznik: zmienna z listą połączeń jest dokładnie
// wtedy, gdy jest łącznik (AF-Q335).
func HasConnector(envelope []GuardVar) bool {
	return slices.ContainsFunc(envelope, func(variable GuardVar) bool { return variable.Name == connections.Variable })
}

// ConnectorAttribute i ConnectorOrdered to atrybut zamówienia usługi z łącznikiem i jego jedyna wartość.
// Provider poznaje z niego narzut komórki (class.OverheadOf), zanim zobaczy manifest, a łańcuch przyjmuje
// ofertę tylko od providera, który ten atrybut ogłasza. Zamówienie bez łącznika atrybutu nie ma.
const (
	ConnectorAttribute = "aura/connector"
	ConnectorOrdered   = "true"
)

// ErrConnectorOrder to atrybut ConnectorAttribute z inną wartością niż ConnectorOrdered.
var ErrConnectorOrder = errors.New("the attribute " + ConnectorAttribute + " of an order is " + ConnectorOrdered + " or is not there")

// OrdersConnector mówi, czy zamówienie jest z łącznikiem: value to wartość atrybutu ConnectorAttribute,
// a present mówi, czy atrybut jest.
func OrdersConnector(value string, present bool) (bool, error) {
	if present && value != ConnectorOrdered {
		return false, fmt.Errorf("%w, not %q", ErrConnectorOrder, value)
	}

	return present, nil
}

// GuardUpstreamOf to adres programu za strażnikiem w komórce usługi, która wystawia port port:
// pętla zwrotna poda, na której strażnik woła usługę.
func GuardUpstreamOf(port uint32) string {
	return netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), uint16(port)).String()
}

// CheckServiceGuard sprawdza pełną kopertę strażnika usługi, która wystawia port port: CheckGuard
// i AURA_GUARD_UPSTREAM równe GuardUpstreamOf(port) (ErrGuardUpstream).
func CheckServiceGuard(envelope []GuardVar, port uint32) error {
	if err := CheckGuard(envelope); err != nil {
		return err
	}

	for _, variable := range envelope {
		if variable.Name == GuardUpstream && variable.Value != GuardUpstreamOf(port) {
			return fmt.Errorf("%w: %s, not %s", ErrGuardUpstream, variable.Value, GuardUpstreamOf(port))
		}
	}

	return nil
}

// CheckTenantGuard sprawdza kopertę strażnika z SDL najemcy usługi, która wystawia port port,
// zanim provider dopisze do niej punkty łańcuchów (GuardEndpoints): te same reguły co
// CheckServiceGuard, bez żadnego punktu łańcucha (ErrGuardEndpoint) i z każdą inną zmienną
// z GuardRequired. Tak sprawdza zgodę nadawca, zanim zna atrybuty providera; pełną konfigurację
// sprawdza potem CheckServiceGuard.
func CheckTenantGuard(envelope []GuardVar, port uint32) error {
	complete := slices.Clone(envelope)
	for _, endpoint := range GuardEndpoints {
		if slices.ContainsFunc(envelope, func(variable GuardVar) bool { return variable.Name == endpoint.Name }) {
			return fmt.Errorf("%w: %s", ErrGuardEndpoint, endpoint.Name)
		}
		// Kanoniczny adres w miejscu punktu, którego najemca nie podaje: CheckGuard sprawdza
		// resztę koperty, a ten adres nigdy jej nie opuszcza.
		complete = append(complete, GuardVar{Name: endpoint.Name, Value: "127.0.0.1:1"})
	}

	return CheckServiceGuard(complete, port)
}

// GuardAddress to adres `IP:port` w postaci kanonicznej: tej, którą daje netip i którą strażnik
// pisze tak samo (Rust `SocketAddr`), z portem od 1, bez strefy i bez IPv4 w IPv6. Inna postać
// tego samego adresu dałaby inny skrót konfiguracji przy tym samym strażniku.
func GuardAddress(value string) (netip.AddrPort, error) {
	socket, ok := address.Socket(value)
	if !ok {
		return netip.AddrPort{}, fmt.Errorf("%w: %q", ErrGuardAddress, value)
	}

	return socket, nil
}

// SplitGuard dzieli env usługi komórki poufnej z manifestu: wpisy, które
// wskazuje InGuardEnvelope (dokładnie, z wielkimi literami, nazwa do pierwszego `=`, bez przycinania),
// to koperta strażnika najemcy, rosnąco po nazwie, z powtórzeniami, które odrzuci CheckGuard;
// pozostałe zostają najemcy w tej samej kolejności. Wpis koperty bez `=` i punkt łańcucha
// (GuardEndpoints) to odmowa. Koperta nie jest jeszcze sprawdzona: brakuje jej punktów
// łańcuchów, które dopisuje provider.
func SplitGuard(env []string) (tenant []string, envelope []GuardVar, err error) {
	for _, entry := range env {
		if !InGuardEnvelope(entry) {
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

// GuardCommand to polecenie kontenera strażnika. Każde wywołanie zwraca nową wartość.
func GuardCommand() []string {
	return []string{CellBinary, GuardArgument}
}

// GuardEnvironment to środowisko konfiguracji strażnika, które operator daje obu kontenerom: koperta
// i stałe, rosnąco po nazwie. Wołający sprawdził kopertę (CheckGuard).
func GuardEnvironment(envelope []GuardVar) []GuardVar {
	environment := append(slices.Clone(envelope), GuardConstants()...)
	slices.SortFunc(environment, func(a, b GuardVar) int { return strings.Compare(a.Name, b.Name) })

	return environment
}

// isDigest mówi, czy value to 32 bajty zapisane 64 małymi cyframi hex.
// Limity wywołań strażnika: domyślne wartości koperty, gdy zmiennej nie ma, i najwyższy limit
// wywołań w locie, przy którym okna HTTP/2 wszystkich wywołań mieszczą się w jednym połączeniu
// z usługą (8191 × 256 KiB ≤ 2³¹ − 1, `service_connection_window` strażnika).
const (
	GuardDefaultMaxCalls         uint64 = 128
	GuardDefaultCallsPerIdentity uint64 = 32
	GuardMostCalls               uint64 = 8191
)

// GuardCallsPerConnection to najwięcej wywołań na jednym połączeniu HTTP/2 ze strażnikiem. Brama
// przed nim zna tę liczbę z góry i dalsze wywołania wysyła następnym połączeniem.
const GuardCallsPerConnection uint32 = 16

// GuardServiceName to usługa samego strażnika (`aura.guard.v1.Guard`): usługa za strażnikiem
// nie może nią być, bo jej metody strażnik obsługuje sam.
const GuardServiceName = "aura.guard.v1.Guard"

const (
	guardInstallation     = "AURA_GUARD_INSTALLATION"
	guardMaxCalls         = "AURA_GUARD_MAX_CALLS"
	guardCallsPerIdentity = "AURA_GUARD_CALLS_PER_IDENTITY"
)

// Form to jedyny zapis wartości jednej zmiennej koperty: opis dla odmowy i sprawdzenie.
// +kubebuilder:object:generate=false
type Form struct {
	what  string
	takes func(string) bool
	// one, gdy jest, daje jedyny zapis tej samej wartości w innym zapisie: odmowa podaje go do
	// wpisania.
	one func(string) (string, bool)
}

// What to opis zapisu, który podaje odmowa.
func (f Form) What() string { return f.what }

// refusal to opis zapisu w odmowie wartości value: jej jedyny zapis do wpisania, gdy ta sama
// wartość ma go w innym zapisie, inaczej opis zapisu.
func (f Form) refusal(value string) string {
	if f.one != nil {
		if one, ok := f.one(value); ok {
			return "in the largest unit that divides it: write " + one
		}
	}

	return f.what
}

// GuardForm to jedyny zapis wartości zmiennej koperty name (oprócz adresów, GuardAddress):
//   - skróty (`CHECKPOINT_HASH`, `WORKLOAD_DIGEST`): 64 małe cyfry hex;
//   - klucz operatora instalacji i klucz nadawcy (`OPERATOR`, `SENDER`): 64 małe cyfry hex punktu edwards25519 w jego jedynym zapisie,
//     spoza małej podgrupy (jak SenderKey w Rust);
//   - liczby: zapis dziesiętny bez znaku i zer wiodących (`0` sam), w zakresie zmiennej;
//   - czasy (`*_TIMEOUT`, `ROOT_REFRESH`): liczba od 1 bez zer wiodących i jednostka `ms`, `s`
//     albo `m`, najwyżej doba (GuardMostDuration), w największej jednostce, która ją dzieli;
//   - lista połączeń: jedyny zapis pakietu connections;
//   - lista miejsc: jedyny zapis pakietu places, z adresami, które przyjmuje aura-localnet, bo sama
//     zmienna nie mówi, na której jest aurze (CheckGuard);
//   - tekst: UTF-8 bez białych znaków Unicode na brzegach; typ usługi inny niż GuardServiceName.
//
// Wartość przycięta albo przepisana przez czytającego miałaby drugi zapis i drugi skrót.
func GuardForm(name string) Form {
	switch name {
	case connections.Variable:
		return Form{what: "the one form of a list of at least one connection", takes: func(value string) bool {
			_, err := connections.Decode(value)

			return err == nil
		}}
	case places.Variable:
		return Form{what: "the one form of a list of at least one place", takes: func(value string) bool {
			_, err := places.Decode(value, address.LocalnetChainID)

			return err == nil
		}}
	case "AURA_GUARD_CHECKPOINT_HASH", GuardWorkloadDigest:
		return Form{what: "64 lowercase hex digits", takes: isDigest}
	case "AURA_GUARD_OPERATOR", "AURA_GUARD_SENDER":
		return Form{what: "64 lowercase hex digits of a point of edwards25519 in its one encoding, outside its small subgroup", takes: isSenderKey}
	case "AURA_GUARD_CATALOG_VERSION":
		return integer(1, math.MaxUint64)
	case "AURA_GUARD_EPOCH":
		return integer(0, math.MaxUint64)
	case "AURA_GUARD_CHECKPOINT_HEIGHT":
		return integer(3, math.MaxInt64)
	case guardMaxCalls:
		return integer(1, GuardMostCalls)
	case guardCallsPerIdentity:
		return integer(1, GuardMostCalls)
	case "AURA_GUARD_BODY_TIMEOUT", "AURA_GUARD_CHAIN_TIMEOUT", "AURA_GUARD_LIGHT_TIMEOUT",
		"AURA_GUARD_ROOT_REFRESH", "AURA_GUARD_STREAM_TIMEOUT", "AURA_GUARD_UNARY_TIMEOUT":
		return Form{what: "a number from 1 without a leading zero and the unit ms, s or m, at most a day, in the largest unit that divides it", takes: isDuration, one: guardDuration}
	case "AURA_GUARD_SERVICE_TYPE":
		return Form{what: "text without white space at its ends, other than " + GuardServiceName, takes: func(value string) bool {
			return isText(value) && value != GuardServiceName
		}}
	default:
		return Form{what: "text without white space at its ends", takes: isText}
	}
}

// integer to zapis dziesiętny liczby od least do most.
func integer(least, most uint64) Form {
	return Form{what: fmt.Sprintf("a decimal number from %d to %d without a sign or a leading zero", least, most), takes: func(value string) bool {
		number, ok := decimal(value)

		return ok && number >= least && number <= most
	}}
}

// decimal czyta liczbę w zapisie `0` albo od cyfry 1, bez znaku, mieszczącą się w 64 bitach.
func decimal(value string) (uint64, bool) {
	if value == "" || (value[0] == '0' && len(value) > 1) {
		return 0, false
	}

	// ParseUint in base 10 takes digits alone: no sign, no underscore, no space.
	number, err := strconv.ParseUint(value, 10, 64)

	return number, err == nil
}

// GuardMostDuration to najdłuższy czas koperty: żaden limit ani okres strażnika nie jest dłuższy,
// a każda chwila strażnika go mieści.
const GuardMostDuration = 24 * time.Hour

// guardDuration czyta value jako czas strażnika: liczba od 1 bez zer wiodących i jednostka `ms`, `s`
// albo `m`, najwyżej GuardMostDuration; daje jedyny zapis tego czasu, w największej jednostce, która
// go dzieli.
func guardDuration(value string) (string, bool) {
	digits := strings.TrimRightFunc(value, func(r rune) bool { return r < '0' || r > '9' })
	number, ok := decimal(digits)
	if !ok || number == 0 {
		return "", false
	}

	var unit uint64
	switch value[len(digits):] {
	case "ms":
		unit = 1
	case "s":
		unit = 1000
	case "m":
		unit = 60_000
	default:
		return "", false
	}
	if number > uint64(GuardMostDuration.Milliseconds())/unit {
		return "", false
	}

	millis := number * unit
	switch {
	case millis%60_000 == 0:
		return strconv.FormatUint(millis/60_000, 10) + "m", true
	case millis%1000 == 0:
		return strconv.FormatUint(millis/1000, 10) + "s", true
	default:
		return strconv.FormatUint(millis, 10) + "ms", true
	}
}

// isDuration mówi, czy value to czas w jedynym zapisie strażnika.
func isDuration(value string) bool {
	one, ok := guardDuration(value)

	return ok && one == value
}

// isText mówi, czy value to tekst UTF-8 bez białych znaków Unicode na brzegach.
func isText(value string) bool {
	if !utf8.ValidString(value) {
		return false
	}

	first, _ := utf8.DecodeRuneInString(value)
	last, _ := utf8.DecodeLastRuneInString(value)

	return value != "" && !unicode.IsSpace(first) && !unicode.IsSpace(last)
}

// isSenderKey mówi, czy value to klucz nadawcy w jedynym zapisie: 32 bajty punktu edwards25519,
// którego zapis po ponownym zakodowaniu jest ten sam (bez y ≥ p i bez -0; SetBytes przyjmuje je
// jak większość implementacji), spoza małej podgrupy.
// Te same reguły ma SenderKey::from_bytes w Rust, którym strażnik czyta klucz przy starcie.
func isSenderKey(value string) bool {
	if !isDigest(value) {
		return false
	}
	encoding, err := hex.DecodeString(value)
	if err != nil {
		return false
	}
	point, err := new(edwards25519.Point).SetBytes(encoding)
	if err != nil || !bytes.Equal(point.Bytes(), encoding) {
		return false
	}

	return new(edwards25519.Point).MultByCofactor(point).Equal(edwards25519.NewIdentityPoint()) == 0
}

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
