package v1alpha1

import corev1 "k8s.io/api/core/v1"

// Łącznik komórki (FW-182, FW-254, FW-338): osobny kontener z obrazu aura-cell, przez który program
// usługi woła inne usługi z listy połączeń. Stoi tylko w komórce z niepustą listą. Klucze dostaje od
// aura-cell przez gniazdo, a program rozmawia z nim przez drugie; operator i aura-cell mają te same
// nazwy z pliku testdata/cell/containers.json.
const (
	// ConnectorName to nazwa kontenera łącznika; kontener najemcy jej nie nosi.
	ConnectorName = "aura-connector"

	// ConnectorArgument to argument CellBinary, z którym jest ona nadzorcą łącznika (ConnectorCommand).
	ConnectorArgument = "connector"

	// ConnectorUser to użytkownik i grupa kontenera łącznika (stała CONNECTOR_USER aura-cell): tylko jemu
	// aura-cell podaje klucze łącznika.
	ConnectorUser int64 = 64791

	// ProgramUser to użytkownik i grupa kontenera programu w komórce ze strażnikiem (stała PROGRAM_USER
	// aura-cell): tylko od niego łącznik przyjmuje wywołania. Nadaje go operator, USER obrazu nie
	// obowiązuje.
	ProgramUser int64 = 64793

	// ConnectorKeysSocket to gniazdo na wolumenie CellLinkVolume, przez które aura-cell podaje klucze
	// łącznikowi (stała KEYS_SOCKET aura-cell).
	ConnectorKeysSocket = CellLinkPath + "/keys.sock"

	// ConnectorVolume i ConnectorPath to wolumen z gniazdem łącznika i jego ścieżka: łącznik montuje go
	// z zapisem, program tylko do odczytu, a inne kontenery nigdy.
	ConnectorVolume       = "aura-connector-link"
	ConnectorPath         = "/run/aura-connector"
	ConnectorSize   int64 = 1 << 20

	// ConnectorSocket to gniazdo, na którym łącznik przyjmuje wywołania programu (stała CONNECTOR_SOCKET
	// aura-cell).
	ConnectorSocket = ConnectorPath + "/connector.sock"

	// ProbeConnectedPath to ścieżka na ProbePort, na której aura-cell odpowiada 200, gdy ma łącze
	// z łącznikiem, a 503 w przeciwnym razie. Na jego klucze sonda nie czeka.
	ProbeConnectedPath = "/connected"
)

// ConnectorCommand to polecenie kontenera łącznika. Każde wywołanie zwraca nową wartość.
func ConnectorCommand() []string {
	return []string{CellBinary, ConnectorArgument}
}

// ConnectorStartupProbe to sonda startu kontenera łącznika: GET ProbeConnectedPath na ProbePort, na którym
// odpowiada aura-cell, w kształcie CellStartupProbe. Kontener programu startuje dopiero po niej. Każde
// wywołanie zwraca nową wartość.
func ConnectorStartupProbe() *corev1.Probe {
	return cellProbe(ProbeConnectedPath, 1, 60, 1)
}

// ConnectorStage to stan kluczy łącznika, pod nazwą z `/info` aura-cell. Zbiór jest zamknięty.
type ConnectorStage string

const (
	// ConnectorUnknown: brama nie odczytała jeszcze stanu.
	ConnectorUnknown ConnectorStage = "unknown"
	// ConnectorAwaiting: aura-cell nie ma kluczy łącznika.
	ConnectorAwaiting ConnectorStage = "awaiting"
	// ConnectorHeld: ma je w terminie.
	ConnectorHeld ConnectorStage = "held"
	// ConnectorExpired: minął ich termin (FW-333), więc już ich nie ma.
	ConnectorExpired ConnectorStage = "expired"
)

// ConnectorStages to stany, które aura-cell podaje w `/info` (testdata/cell/delivery.json).
var ConnectorStages = []ConnectorStage{ConnectorAwaiting, ConnectorHeld, ConnectorExpired}

// ConnectorState to stan łącznika w [CellEvent]. Zerowa wartość to komórka bez łącznika i pola wtedy nie ma.
//
// +kubebuilder:object:generate=false
type ConnectorState struct {
	// State to stan kluczy w aura-cell.
	State ConnectorStage `json:"state"`
	// IssuedAt to czas podpisu dostawy, której część ma sam łącznik; bez niej 0 i pola nie ma. Dostawa
	// doszła do łącznika, gdy jest tu jej czas albo późniejszy.
	IssuedAt uint64 `json:"issued_at,omitzero"`
	// ExpiresAt to koniec terminu kluczy, które ma aura-cell; bez nich 0 i pola nie ma.
	ExpiresAt uint64 `json:"expires_at,omitzero"`
}

// awaits mówi, czy łącznik potrzebuje dostawy, której aura-cell przy tym stanie strażnika nie wyrzuci: gdy
// wiązanie wskazuje inny najem albo strażnik odmawia do końca, klucze i tak by zniknęły.
func (c ConnectorState) awaits(guard GuardStage) bool {
	empty := c.State == ConnectorAwaiting || c.State == ConnectorExpired

	return empty && (guard == GuardStarting || guard == GuardServing)
}
