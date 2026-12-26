package v1alpha1

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"filippo.io/edwards25519"
	"github.com/cosmos/cosmos-sdk/types/bech32"
	"github.com/hdevalence/ed25519consensus"
	"k8s.io/apimachinery/pkg/util/validation"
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
	MostGuardAnswerBytes = 64 << 10
	// MostCellsMessageBytes to największa wiadomość strumienia [SenderCells].
	MostCellsMessageBytes = 4 << 10
	// MostCellAnswerBytes to największa odpowiedź komórki na trasach [SenderQuote]
	// i [SenderSecrets]: raport w domenie sekretów albo odpowiedź na pakiet.
	MostCellAnswerBytes = 64 << 10
	// CellsLongest to najdłuższy czas strumienia [SenderCells]; brama skraca go losowo o najwyżej
	// jedną dziesiątą. Otwarcie daje pełny stan, więc tyle najdłużej czeka komórka, której zmiany nie
	// pokazało żadne zdarzenie poda.
	CellsLongest = 5 * time.Minute
)

// SenderRoute to trasa bramy dla nadawcy.
type SenderRoute string

const (
	// SenderGuard: koperta strażnika usługi ([GuardAnswer]).
	SenderGuard SenderRoute = "guard"
	// SenderCells: strumień stanu podów usługi ([CellsMessage]) przez WebSocket.
	SenderCells SenderRoute = "cells"
	// SenderQuote: raport przebiegu aura-cell w domenie sekretów, z celem.
	SenderQuote SenderRoute = "quote"
	// SenderSecrets: pakiet dla przebiegu aura-cell, z celem.
	SenderSecrets SenderRoute = "secrets"
)

// Method to metoda HTTP trasy.
func (r SenderRoute) Method() string {
	if r == SenderQuote || r == SenderSecrets {
		return http.MethodPost
	}

	return http.MethodGet
}

// Parametry zapytania z celem tras [SenderQuote] i [SenderSecrets].
const (
	SenderPodQuery = "pod"
	SenderRunQuery = "run"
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
	// CellsCloseCode to kod zamknięcia WebSocket przy obu.
	CellsCloseCode = 1000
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
	// ErrSenderRequest to żądanie bez łańcucha, z najmem, usługą albo podem, które nimi nie są,
	// z nieznaną trasą albo z celem, którego trasa nie bierze.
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

// Target to ścieżka z zapytaniem, pod którą idzie to żądanie, z tych samych pól co podpis:
// `/sender/lease/{owner}/{dseq}/{gseq}/{oseq}/{service}/{trasa}`, a przy celu `?pod=…&run=…`.
// Providera w niej nie ma: jest nim brama, a podpis obejmuje go w najmie.
func (r SenderRequest) Target() (string, error) {
	if err := r.check(); err != nil {
		return "", err
	}
	target := "/sender/lease/" + r.Lease[:strings.LastIndexByte(r.Lease, '/')] + "/" + r.Service + "/" + string(r.Route)
	if r.Pod != "" {
		target += "?" + url.Values{SenderPodQuery: {r.Pod}, SenderRunQuery: {r.Run}}.Encode()
	}

	return target, nil
}

// leaseShape to kształt najmu; czy adresy są adresami, sprawdza attestation.ParseLease.
var leaseShape = regexp.MustCompile(`^[a-z0-9]+/[1-9][0-9]{0,19}/[1-9][0-9]{0,9}/[1-9][0-9]{0,9}/[a-z0-9]+$`)

// check mówi, czy żądanie ma kształt, który nadawca podpisuje, a brama przyjmuje.
func (r SenderRequest) check() error {
	if r.ChainID == "" || !leaseShape.MatchString(r.Lease) || len(validation.IsDNS1123Label(r.Service)) != 0 {
		return fmt.Errorf("%w: no chain, or not a lease or a service", ErrSenderRequest)
	}

	switch r.Route {
	case SenderGuard, SenderCells:
		if r.Pod != "" || r.Run != "" || len(r.Body) != 0 {
			return fmt.Errorf("%w: %s takes no pod, run or body", ErrSenderRequest, r.Route)
		}
	case SenderQuote, SenderSecrets:
		if len(validation.IsDNS1123Subdomain(r.Pod)) != 0 || !IsRun(r.Run) || len(r.Body) == 0 || len(r.Body) > MostPackageBytes {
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

// standInKey to klucz, którym [SenderAuthorization.Signs] liczy podpis, gdy klucza nie ma: punkt bazowy
// krzywej. Każdy zna jego klucz prywatny, więc wynik się nie liczy.
var standInKey = ed25519.PublicKey(edwards25519.NewGeneratorPoint().Bytes())

// Signs mówi, czy klucz key podpisał żądanie request z tym terminem. Przy zerowym kluczu odmawia
// w tym samym czasie co przy złym podpisie: brama woła je także bez koperty, żeby nie zdradzić, czy
// usługa ma strażnika.
func (a SenderAuthorization) Signs(key SenderKey, request SenderRequest) bool {
	if request.check() != nil {
		return false
	}
	public, held := key.key, key.key != nil
	if !held {
		public = standInKey
	}

	return ed25519consensus.Verify(public, request.signed(a.expires), a.signature[:]) && held
}

// SenderKey to klucz publiczny nadawcy z koperty strażnika. Zerowa wartość niczego nie przyjmuje.
//
// +kubebuilder:object:generate=false
type SenderKey struct{ key ed25519.PublicKey }

// SenderKeyPrefix to przedrostek tekstu klucza nadawcy, przed `1` (SENDER_KEY_PREFIX w Ruście).
const SenderKeyPrefix = "aurasender"

// String to tekst klucza z sumą kontrolną, który czyta i przepisuje osoba: Bech32 jego 32 bajtów pod
// SenderKeyPrefix, 69 znaków. Czyta go tylko Rust (SenderKey::parse); oba języki piszą teksty
// z testdata/cell/sender-key.json. AURA_GUARD_SENDER ma klucz szesnastkowo. Zerowa wartość nie ma tekstu.
func (k SenderKey) String() string {
	if len(k.key) == 0 {
		return ""
	}
	text, err := bech32.ConvertAndEncode(SenderKeyPrefix, k.key)
	if err != nil {
		return ""
	}

	return text
}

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
