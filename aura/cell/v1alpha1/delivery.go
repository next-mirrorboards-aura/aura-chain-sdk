package v1alpha1

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
)

// Dostawa klucza stanu do komórki przez bramę providera (K17 S7.3): kontrakt nadawcy, bramy
// providera i aura-cell. Nadawca obserwuje komórki najmu strumieniem bramy ([CellEvent]), prosi
// o raport w domenie sekretów konkretnego przebiegu aura-cell ([HeaderCellPod], [HeaderCellRun])
// i dostarcza pakiet temu samemu przebiegowi. Brama nie jest granicą zaufania: pakiet jest
// zaszyfrowany do klucza z raportu i podpisany przez nadawcę. Uwierzytelniona jest tylko odpowiedź
// [OutcomeAccepted] albo [OutcomeAlreadyHeld] z dobrym dowodem trzymania klucza; każdą odmowę
// może podrobić provider.

// MostPackageBytes to największy pakiet, który aura-cell przyjmuje, a brama przenosi, ten sam co w Ruście
// (secrets::MOST_PACKAGE_BYTES); plik testdata/cell/delivery.json trzyma go razem z odmowami dla Go i aura-cell.
const MostPackageBytes = 48 * 1024

// Nagłówki bramy przy raporcie w domenie sekretów i przy dostawie.
const (
	// HeaderCellPod to nazwa poda, którego aura-cell odpowiedziała.
	HeaderCellPod = "Aura-Cell-Pod"
	// HeaderCellRun to przebieg aura-cell, która odpowiedziała ([RunOf]).
	HeaderCellRun = "Aura-Cell-Run"
	// HeaderGateway niesie własną odmowę bramy ([GatewayRefusal]). Przy domenie sekretów bez niego
	// status i ciało są komórki, bez zmian; przy manifeście odmowę mówi samo ciało.
	HeaderGateway = "Aura-Gateway"
)

// GatewayRefusal to własna odmowa bramy, w nagłówku [HeaderGateway].
type GatewayRefusal string

const (
	// GatewayNoCell: najem nie ma poda z tym przebiegiem aura-cell, który wystartował (404).
	GatewayNoCell GatewayRefusal = "no_cell"
	// GatewayCellRestarted: aura-cell tego poda to już inny przebieg niż ten, o który pytano (503).
	GatewayCellRestarted GatewayRefusal = "cell_restarted"
)

// Odmowy bramy, która nie przyjmuje manifestu z listą miejsc (places.Variable), obie ze statusem 422.
const (
	// GatewayPlacesUnlisted: wpisu listy nie ma co do znaku w atrybucie providera (places.Attribute).
	GatewayPlacesUnlisted GatewayRefusal = "places_unlisted"
	// GatewayPlacesNone: provider nie ma żadnego miejsca dla komórki, bo go nie ogłasza, jego atrybut
	// jest zły albo to nie aura-localnet.
	GatewayPlacesNone GatewayRefusal = "places_none"
)

// RunOf to przebieg aura-cell z ID jego kontenera: pierwsze 16 bajtów SHA-256 w hex. Restart
// kontenera daje nowy przebieg; sam ID kontenera nie wychodzi poza providera.
func RunOf(containerID string) string {
	sum := sha256.Sum256([]byte(containerID))
	return hex.EncodeToString(sum[:16])
}

// IsRun mówi, czy run ma kształt przebiegu z RunOf: 32 małe cyfry szesnastkowe.
func IsRun(run string) bool {
	if len(run) != 32 {
		return false
	}
	for _, c := range run {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}

	return true
}

// CellEvent to stan poda komórki najmu w strumieniu bramy, przy każdej jego zmianie. Tylko
// wyzwalacz: prawdę daje raport i odpowiedź komórki.
//
// +kubebuilder:object:generate=false
type CellEvent struct {
	// Service to usługa manifestu.
	Service string `json:"service"`
	// Pod to nazwa poda.
	Pod string `json:"pod"`
	// UID to UID poda.
	UID string `json:"uid"`
	// Run to przebieg aura-cell ([RunOf]); pusty, zanim kontener ruszył.
	Run string `json:"run"`
	// Started: aura-cell przeszła sondę startu w tym przebiegu, a pod działa (Running) i nie jest
	// usuwany, więc brama może jej dostarczyć pakiet. Pod w Pending ma false, także gdy aura-cell już
	// wstała.
	Started bool `json:"started"`
	// Ready: kontener aura-cell jest gotowy (nie gotowość poda). Niegotowy nie znaczy bez klucza:
	// to mówi Guard.
	Ready bool `json:"ready"`
	// Guard to stan strażnika, który brama czyta z aura-cell przy każdej zmianie poda.
	Guard GuardStage `json:"guard"`
	// Connector to stan łącznika z tego samego odczytu co Guard; komórka bez łącznika pola nie ma.
	Connector ConnectorState `json:"connector,omitzero"`
	// Gone: pod zniknął; pozostałe pola jak przy ostatniej zmianie.
	Gone bool `json:"gone"`
}

// AwaitsKey mówi, czy tej komórce brama może teraz dostarczyć pakiet, a brakuje jej klucza stanu strażnika
// albo kluczy łącznika. Poza odświeżeniem kluczy łącznika (FW-333) tylko wtedy nadawca prosi o raport.
func (e CellEvent) AwaitsKey() bool {
	return e.Started && !e.Gone && (e.Guard == GuardAwaitingSecrets || e.Connector.awaits(e.Guard))
}

// GuardStage to stan strażnika komórki, pod nazwą z `/info` aura-cell. Zbiór jest zamknięty: każdą inną
// nazwę brama podaje jako [GuardUnknown].
type GuardStage string

const (
	// GuardUnknown: brama nie odczytała jeszcze stanu; czyta go od nowa, dopóki go nie zna.
	GuardUnknown GuardStage = "unknown"
	// GuardAwaitingSecrets: strażnik czeka na klucz stanu.
	GuardAwaitingSecrets GuardStage = "awaiting_secrets"
	// GuardStarting: ma klucz i wstaje.
	GuardStarting GuardStage = "starting"
	// GuardUnbound: ma klucz, ale wiązanie usługi wskazuje inny najem albo inną konfigurację.
	GuardUnbound GuardStage = "unbound"
	// GuardServing: obsługuje.
	GuardServing GuardStage = "serving"
	// GuardRefusing: odmawia wszystkiego do końca procesu.
	GuardRefusing GuardStage = "refusing"
)

// GuardStages to stany, które aura-cell podaje w `/info` (testdata/cell/delivery.json).
var GuardStages = []GuardStage{GuardAwaitingSecrets, GuardStarting, GuardUnbound, GuardServing, GuardRefusing}

// GuardStageOf to stan pod nazwą name z `/info`; nieznana nazwa to [GuardUnknown].
func GuardStageOf(name string) GuardStage {
	if stage := GuardStage(name); slices.Contains(GuardStages, stage) {
		return stage
	}

	return GuardUnknown
}

// Outcome to przyjęcie pakietu (200, JSON `{"outcome", "held"}`).
type Outcome string

const (
	// OutcomeAccepted: strażnik przyjął klucz stanu z tego pakietu.
	OutcomeAccepted Outcome = "accepted"
	// OutcomeAlreadyHeld: strażnik już ma ten klucz stanu.
	OutcomeAlreadyHeld Outcome = "already_held"
)

// Refusal to kod odmowy komórki albo strażnika (tekst `<kod>: <szczegół>` przy 409 i 422).
type Refusal string

const (
	RefusalNoOffer         Refusal = "no_offer"
	RefusalFormat          Refusal = "format"
	RefusalEpoch           Refusal = "epoch"
	RefusalSender          Refusal = "sender"
	RefusalSignature       Refusal = "signature"
	RefusalRecipientKey    Refusal = "recipient_key"
	RefusalRecipientGuard  Refusal = "recipient_guard"
	RefusalDecrypt         Refusal = "decrypt"
	RefusalContent         Refusal = "content"
	RefusalWrongSecrets    Refusal = "wrong_secrets"
	RefusalKeyHeld         Refusal = "key_held"
	RefusalIssuedLater     Refusal = "issued_later"
	RefusalNotForThisGuard Refusal = "not_for_this_guard"
)

// Kind to rodzaj odmowy dla nadawcy.
type Kind int

const (
	// KindTransient: nadawca ponawia w granicy prób zdarzenia.
	KindTransient Kind = iota + 1
	// KindPermanent: nazwany stan do zmiany (nowy UID, przebieg, przejście gotowości, warunki).
	KindPermanent
	// KindHeld: strażnik ma klucz, ale nie przyjął go z tego pakietu; to nie błąd, nadawca czeka
	// na przejście gotowości aura-cell z true na false.
	KindHeld
	// KindClockSkew: zegar strażnika jest za podpisem; nazwany stan w granicy prób, bez cofania
	// czasu podpisu.
	KindClockSkew
)

// Refusals to zamknięty zbiór odmów z ich rodzajem.
var Refusals = map[Refusal]Kind{
	// Inny przebieg, stara albo wymieniona oferta: nowy raport.
	RefusalNoOffer:      KindTransient,
	RefusalRecipientKey: KindTransient,
	RefusalDecrypt:      KindTransient,
	// Pakiet nadawcy nie pasuje do tej komórki albo jej strażnika.
	RefusalFormat:          KindPermanent,
	RefusalEpoch:           KindPermanent,
	RefusalSender:          KindPermanent,
	RefusalSignature:       KindPermanent,
	RefusalRecipientGuard:  KindPermanent,
	RefusalContent:         KindPermanent,
	RefusalWrongSecrets:    KindPermanent,
	RefusalNotForThisGuard: KindPermanent,
	RefusalKeyHeld:         KindHeld,
	RefusalIssuedLater:     KindClockSkew,
}

// ParseRefusal czyta kod z tekstu odmowy `<kod>: <szczegół>` albo `<kod>`. Nieznany kod to
// fałsz: nadawca traktuje go jako przejściowy w granicy prób, nigdy jako trwały.
func ParseRefusal(text string) (Refusal, Kind, bool) {
	code, _, _ := strings.Cut(strings.TrimSpace(text), ":")
	refusal := Refusal(code)
	kind, known := Refusals[refusal]

	return refusal, kind, known
}
