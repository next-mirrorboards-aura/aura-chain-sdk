package catalogv1

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/next-mirrorboards-aura/aura-chain-sdk/aura/attestation"
)

// MaxPlaceNameBytes to najdłuższa nazwa miejsca: etykieta DNS krótsza niż etykieta hosta najmu
// (52 znaki, ingress.Domain.Host). Host miejsca nigdy więc nie jest hostem najmu i mieści się przed
// każdą domeną wejścia (ingress.Domain.PlaceHost).
const MaxPlaceNameBytes = 51

// SealingKeyBytes to długość klucza pieczętowania: klucz publiczny X25519.
const SealingKeyBytes = 32

var (
	// ErrPlace to tekst, który nie jest miejscem wspólnej usługi w jedynej formie.
	ErrPlace = errors.New("not a place of a shared service")
	// ErrSealingKey to klucz, którego nikt nie przyjmie do pieczętowania.
	ErrSealingKey = errors.New("not a key to seal to")
)

// placeName to nazwa miejsca: etykieta DNS, litera na początku, bez `-` na końcu.
var placeName = regexp.MustCompile(`^[a-z]([-a-z0-9]*[a-z0-9])?$`)

// Place to miejsce, w którym provider prowadzi wspólną usługę poza najmem: jego konto i nazwa, którą
// sam nadał. Delegacja usługi wiąże się z miejscem tak, jak delegacja usługi w komórce z najmem.
type Place struct {
	// Provider to konto providera, kanoniczny adres aury.
	Provider string
	// Name to nazwa miejsca u tego providera.
	Name string
}

// ParsePlace czyta miejsce z tekstu `provider/nazwa`, tylko w jego jedynej formie.
func ParsePlace(text string) (Place, error) {
	provider, name, found := strings.Cut(text, "/")
	if !found {
		return Place{}, fmt.Errorf("%w: %q is not provider/name", ErrPlace, text)
	}
	if err := attestation.CheckAddress(provider); err != nil {
		return Place{}, fmt.Errorf("%w: provider: %w", ErrPlace, err)
	}
	if len(name) > MaxPlaceNameBytes || !placeName.MatchString(name) {
		return Place{}, fmt.Errorf("%w: the name %q", ErrPlace, name)
	}

	return Place{Provider: provider, Name: name}, nil
}

// String to jedyna forma, którą czyta ParsePlace.
func (p Place) String() string { return p.Provider + "/" + p.Name }

// smallOrder to współrzędne u punktów małego rzędu Curve25519 i jej skręcenia (RFC 7748, §6.1), po 32
// bajty little-endian: z każdym wspólny sekret X25519 jest zerem, więc koperty zapieczętowanej do
// takiego klucza nie chroni nic. Inne zapisy tych punktów nie są kanoniczne.
var smallOrder = [][SealingKeyBytes]byte{
	{},
	{1},
	{
		0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4, 0x6a,
		0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49, 0xb8, 0x00,
	},
	{
		0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef, 0x5b,
		0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f, 0x11, 0x57,
	},
	{
		0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
	},
}

// CheckSealingKey sprawdza klucz pieczętowania: 32 bajty współrzędnej u mniejszej od 2^255 − 19
// (little-endian, jedyny zapis), która nie jest punktem małego rzędu.
func CheckSealingKey(key []byte) error {
	if len(key) != SealingKeyBytes {
		return fmt.Errorf("%w: %d bytes, want %d", ErrSealingKey, len(key), SealingKeyBytes)
	}
	// p = 2^255 − 19: bajty 0xed, potem 30 razy 0xff, na końcu 0x7f.
	below := key[31] < 0x7f || key[31] == 0x7f && (key[0] < 0xed || slices.ContainsFunc(key[1:31], func(b byte) bool { return b != 0xff }))
	if !below {
		return fmt.Errorf("%w: not in its one form", ErrSealingKey)
	}
	if slices.Contains(smallOrder, [SealingKeyBytes]byte(key)) {
		return fmt.Errorf("%w: a point of small order", ErrSealingKey)
	}

	return nil
}
