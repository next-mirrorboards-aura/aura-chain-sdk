package v1alpha1

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"filippo.io/edwards25519"
	"github.com/hdevalence/ed25519consensus"
)

// Wejście nadawcy sekretów do bramy providera (FW-316). Nadawca, którego klucz stoi
// w kopercie strażnika usługi (AURA_GUARD_SENDER), podpisuje każde żądanie tym kluczem. Brama
// daje mu cztery trasy tej jednej usługi ([SenderRoute]) i nic więcej. Plik
// testdata/cell/sender-request.json przypina podpisywane bajty.
//
// Powtórkę żądania brama przyjmuje do jego terminu. Podpisu nie wolno używać jako znacznika
// przeciw powtórkom: ZIP-215 dopuszcza inne kodowania tego samego podpisu.

// SenderRequestTag to znacznik podpisu żądania. Klucz nadawcy podpisuje też pakiety, z innym
// znacznikiem (PACKAGE_TAG w Ruście); żaden znacznik nie jest początkiem innego.
const SenderRequestTag = "aura-cell/v1/sender-request"

// SenderScheme to schemat nagłówka Authorization żądania nadawcy.
const SenderScheme = "Aura-Sender"

const (
	// SenderRequestAhead to najdalszy termin, jaki nadawca wpisuje.
	SenderRequestAhead = 60 * time.Second
	// SenderClockSkew to różnica zegarów, którą brama dopuszcza w obie strony.
	SenderClockSkew = 30 * time.Second
	// MostGuardAnswerBytes to największa odpowiedź trasy [SenderGuard].
	MostGuardAnswerBytes = 32 << 10
	// MostCellsMessageBytes to największa wiadomość strumienia [SenderCells].
	MostCellsMessageBytes = 4 << 10
	// CellsLongest to najdłuższy czas strumienia [SenderCells]; brama skraca go losowo o najwyżej
	// jedną dziesiątą. Otwarcie daje pełny stan, więc tyle najdłużej czeka komórka, której zmiany nie
	// pokazało żadne zdarzenie poda.
	CellsLongest = 5 * time.Minute
)

// SenderRoute to trasa bramy dla nadawcy.
type SenderRoute string

const (
	// SenderGuard: koperta strażnika usługi ([GuardAnswer]). GET.
	SenderGuard SenderRoute = "guard"
	// SenderCells: strumień stanu podów usługi ([CellsMessage]). GET, WebSocket.
	SenderCells SenderRoute = "cells"
	// SenderQuote: raport przebiegu aura-cell w domenie sekretów. POST z celem.
	SenderQuote SenderRoute = "quote"
	// SenderSecrets: pakiet dla przebiegu aura-cell. POST z celem.
	SenderSecrets SenderRoute = "secrets"
)

// Odmowy bramy na trasach nadawcy, obok [GatewayNoCell] i [GatewayCellRestarted]. Każda jest
// przejściowa: nadawca ponawia z odstępem, a żadna nie kończy pracy nad usługą.
const (
	// GatewaySender: nie ma takiego najmu, usługi albo strażnika, albo podpis nie jest od klucza
	// z jego koperty (401). Jedna odpowiedź na wszystkie przypadki, co do bajtu.
	GatewaySender GatewayRefusal = "sender"
	// GatewayExpired: termin żądania minął albo jest za daleko (401).
	GatewayExpired GatewayRefusal = "expired"
	// GatewayRate: za dużo żądań (429).
	GatewayRate GatewayRefusal = "rate"
)

// Powody, z którymi brama kończy strumień [SenderCells]. Nadawca otwiera go od nowa, z nowym
// podpisem; żaden z nich nie jest porażką.
const (
	// CellsRenew: minął czas strumienia ([CellsLongest]) albo zajął jego miejsce nowszy.
	CellsRenew = "renew"
	// CellsGuardChanged: koperta strażnika usługi się zmieniła albo komórka zniknęła.
	CellsGuardChanged = "guard_changed"
)

// GuardAnswer to odpowiedź trasy [SenderGuard]: koperta z Cell usługi i nic poza nią.
//
// +kubebuilder:object:generate=false
type GuardAnswer struct {
	Guard []GuardVar `json:"guard"`
}

// CellsMessage to jedna wiadomość strumienia [SenderCells], z dokładnie jednym polem. Po otwarciu brama
// podaje każdy pod usługi, potem Synced, a potem każdą zmianę. Po Synced nadawca zapomina pody, których
// w tym otwarciu nie było.
//
// +kubebuilder:object:generate=false
type CellsMessage struct {
	Cell   *CellEvent `json:"cell,omitempty"`
	Synced bool       `json:"synced,omitempty"`
}

// Valid mówi, czy wiadomość ma dokładnie jedno pole.
func (m CellsMessage) Valid() bool { return (m.Cell != nil) != m.Synced }

// Błędy żądania nadawcy.
var (
	// ErrSenderKey to klucz, który nie jest 64 małymi cyframi szesnastkowymi punktu krzywej spoza
	// małej podgrupy.
	ErrSenderKey = errors.New("not a key of a sender")
	// ErrSenderRequest to żądanie bez najmu albo usługi, z nieznaną trasą albo z celem, którego
	// trasa nie bierze.
	ErrSenderRequest = errors.New("not a request of a sender")
	// ErrSenderHeader to nagłówek, który nie jest `Aura-Sender <base64>` terminu i podpisu.
	ErrSenderHeader = errors.New("not the authorization of a sender")
	// ErrSenderExpired to termin, który minął albo jest dalej niż [SenderRequestAhead].
	ErrSenderExpired = errors.New("the request of the sender expired or its time is too far ahead")
)

// SenderRequest to żądanie nadawcy bez terminu. Brama składa je z tego, co przyszło, więc w żądaniu
// żadna wartość nie stoi dwa razy.
//
// +kubebuilder:object:generate=false
type SenderRequest struct {
	// ChainID to łańcuch aury.
	ChainID string
	// Lease to najem w jedynej formie `owner/dseq/gseq/oseq/provider` (attestation.ParseLease).
	Lease string
	// Service to usługa manifestu.
	Service string
	// Route to trasa.
	Route SenderRoute
	// Pod i Run to cel tras [SenderQuote] i [SenderSecrets]; przy pozostałych puste.
	Pod, Run string
	// Body to ciało żądania; puste przy [SenderGuard] i [SenderCells].
	Body []byte
}

// SenderPath to ścieżka trasy route dla usługi service najmu. Providera w niej nie ma: jest nim
// brama, a podpis obejmuje go w najmie.
func SenderPath(owner string, dseq uint64, gseq, oseq uint32, service string, route SenderRoute) string {
	return fmt.Sprintf("/sender/lease/%s/%d/%d/%d/%s/%s", url.PathEscape(owner), dseq, gseq, oseq, url.PathEscape(service), route)
}

// check mówi, czy żądanie ma kształt, który nadawca podpisuje, a brama przyjmuje.
func (r SenderRequest) check() error {
	if r.ChainID == "" || r.Lease == "" || r.Service == "" {
		return fmt.Errorf("%w: no chain, lease or service", ErrSenderRequest)
	}

	switch r.Route {
	case SenderGuard, SenderCells:
		if r.Pod != "" || r.Run != "" || len(r.Body) != 0 {
			return fmt.Errorf("%w: %s takes no pod, run or body", ErrSenderRequest, r.Route)
		}
	case SenderQuote, SenderSecrets:
		if r.Pod == "" || !IsRun(r.Run) || len(r.Body) == 0 || len(r.Body) > MostPackageBytes {
			return fmt.Errorf("%w: %s takes a pod, a run and a body up to %d bytes", ErrSenderRequest, r.Route, MostPackageBytes)
		}
	default:
		return fmt.Errorf("%w: unknown route", ErrSenderRequest)
	}

	return nil
}

// signed to bajty podpisu: znacznik ‖ deterministyczny CBOR tablicy [łańcuch, najem, usługa, trasa,
// pod, przebieg, SHA-256 ciała, termin].
func (r SenderRequest) signed(expires uint64) []byte {
	out := cborHead([]byte(SenderRequestTag), 4, 8)
	for _, value := range []string{r.ChainID, r.Lease, r.Service, string(r.Route), r.Pod, r.Run} {
		out = append(out, cborText(value)...)
	}
	body := sha256.Sum256(r.Body)
	out = append(cborHead(out, 2, uint64(len(body))), body[:]...)

	return cborHead(out, 0, expires)
}

// Authorize podpisuje żądanie kluczem key na [SenderRequestAhead] od now i daje wartość nagłówka
// Authorization.
func (r SenderRequest) Authorize(key ed25519.PrivateKey, now time.Time) (string, error) {
	if err := r.check(); err != nil {
		return "", err
	}
	if len(key) != ed25519.PrivateKeySize {
		return "", ErrSenderKey
	}
	expires := uint64(now.Add(SenderRequestAhead).Unix())
	authorization := binary.BigEndian.AppendUint64(nil, expires)
	authorization = append(authorization, ed25519.Sign(key, r.signed(expires))...)

	return SenderScheme + " " + base64.StdEncoding.EncodeToString(authorization), nil
}

// SenderAuthorization to przeczytany nagłówek żądania w terminie: jeszcze nie prawo, bo podpis
// sprawdza dopiero [SenderAuthorization.Signs].
//
// +kubebuilder:object:generate=false
type SenderAuthorization struct {
	expires   uint64
	signature [ed25519.SignatureSize]byte
}

// ReadSenderAuthorization czyta wartość nagłówka Authorization i sprawdza termin wobec now. Nie
// potrzebuje klucza ani klastra, więc brama robi to najpierw. Błąd to [ErrSenderHeader] (odmowa
// [GatewaySender]) albo [ErrSenderExpired] (odmowa [GatewayExpired]).
func ReadSenderAuthorization(header string, now time.Time) (SenderAuthorization, error) {
	var out SenderAuthorization
	encoded, ok := strings.CutPrefix(header, SenderScheme+" ")
	const size = 8 + ed25519.SignatureSize
	if !ok || len(encoded) != base64.StdEncoding.EncodedLen(size) {
		return out, ErrSenderHeader
	}
	read, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(read) != size {
		return out, ErrSenderHeader
	}
	out.expires = binary.BigEndian.Uint64(read)
	copy(out.signature[:], read[8:])

	// Zegar sprzed 1970 daje z ujemnej liczby bardzo dużą, więc też odmowę.
	earliest, latest := now.Add(-SenderClockSkew).Unix(), now.Add(SenderRequestAhead+SenderClockSkew).Unix()
	if out.expires < uint64(earliest) || out.expires > uint64(latest) {
		return SenderAuthorization{}, ErrSenderExpired
	}

	return out, nil
}

// Signs mówi, czy klucz key podpisał żądanie request z tym terminem.
func (a SenderAuthorization) Signs(key SenderKey, request SenderRequest) bool {
	return request.check() == nil &&
		ed25519consensus.Verify(key.key, request.signed(a.expires), a.signature[:])
}

// SenderKey to klucz publiczny nadawcy z koperty strażnika. Zerowa wartość niczego nie przyjmuje.
//
// +kubebuilder:object:generate=false
type SenderKey struct{ key ed25519.PublicKey }

// ParseSenderKey czyta klucz z AURA_GUARD_SENDER: 64 małe cyfry szesnastkowe, punkt krzywej spoza
// małej podgrupy. Klucz małego rzędu przyjąłby podpis każdego.
func ParseSenderKey(text string) (SenderKey, error) {
	key, err := hex.DecodeString(text)
	if err != nil || len(key) != ed25519.PublicKeySize || hex.EncodeToString(key) != text {
		return SenderKey{}, ErrSenderKey
	}
	point, err := new(edwards25519.Point).SetBytes(key)
	if err != nil || new(edwards25519.Point).MultByCofactor(point).Equal(edwards25519.NewIdentityPoint()) == 1 {
		return SenderKey{}, ErrSenderKey
	}

	return SenderKey{key: key}, nil
}
