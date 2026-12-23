package catalogv1

import (
	"crypto/sha256"
	"regexp"

	errorsmod "cosmossdk.io/errors"

	mtypes "pkg.akt.dev/go/node/market/v1"

	"github.com/next-mirrorboards-aura/aura-chain-sdk/aura/address"
	"github.com/next-mirrorboards-aura/aura-chain-sdk/aura/attestation"
)

// BindingDomain to domena podpisu wiązania: klucz tożsamości usługi podpisuje
// SHA-256(BindingDomain || bajty BindingContent).
const BindingDomain = "aura/catalog/binding/v2"

// GuardConfigHashBytes to długość skrótu jawnej konfiguracji strażnika (FW-306).
const GuardConfigHashBytes = sha256.Size

// MaxManifestServiceBytes to najdłuższa nazwa usługi manifestu: etykieta DNS, bo provider robi
// z niej nazwy obiektów klastra.
const MaxManifestServiceBytes = 63

// manifestService to nazwa usługi, którą przyjmuje manifest Akasha.
var manifestService = regexp.MustCompile(`^[a-z]([-a-z0-9]*[a-z0-9])?$`)

// ValidateBasic sprawdza kształt wiązania (ValidateSigned).
func (m *MsgBindServiceRequest) ValidateBasic() error {
	return ValidateSigned(m.GetService(), m)
}

// Bound to pola wiązania, które mówią, gdzie działa usługa: te same w treści i w stanie.
type Bound interface {
	GetLease() string
	GetManifestService() string
	GetPlace() string
	GetAddress() string
	GetSealingKey() []byte
	GetGuardConfigHash() []byte
}

var (
	_ Bound = (*BindingContent)(nil)
	_ Bound = (*Binding)(nil)
)

// At to miejsce, na które wskazuje wiązanie: najem albo miejsce wspólnej usługi, a po odwołaniu
// żadne z nich.
type At struct {
	Lease *mtypes.LeaseID
	Place *Place
}

// Account to konto aury, które wnosi wiązanie z tym miejscem: właściciel najmu albo provider
// miejsca; puste po odwołaniu, które wnosi każdy.
func (a At) Account() string {
	switch {
	case a.Lease != nil:
		return a.Lease.Owner
	case a.Place != nil:
		return a.Place.Provider
	}

	return ""
}

// CheckBinding sprawdza, co wiązanie mówi o miejscu usługi, tak samo w treści i w stanie. Wiązanie ma
// jedną z trzech postaci, a pola innej są puste:
//   - najem w swojej jedynej formie (attestation.ParseLease) z nazwą usługi z manifestu;
//   - miejsce (ParsePlace) z adresem strażnika (address.ParseEndpoint), a u usługi kluczy także
//     z kluczem pieczętowania (CheckSealingKey); zasięg adresu sprawdza dzwoniący;
//   - odwołanie: nic.
//
// Dwie pierwsze mają skrót konfiguracji strażnika o 32 bajtach.
func CheckBinding(b Bound) (At, error) {
	refuse := func(format string, args ...any) (At, error) {
		return At{}, errorsmod.Wrapf(ErrInvalidMessage, format, args...)
	}

	var at At
	switch {
	case b.GetLease() != "" && b.GetPlace() != "":
		return refuse("a binding names a lease or a place, not both")
	case b.GetLease() != "":
		if b.GetAddress() != "" || len(b.GetSealingKey()) != 0 {
			return refuse("a binding to a lease names no address and no sealing key")
		}
		lease, err := attestation.ParseLease(b.GetLease())
		if err != nil {
			return refuse("%v", err)
		}
		if service := b.GetManifestService(); len(service) > MaxManifestServiceBytes || !manifestService.MatchString(service) {
			return refuse("%q is not a name of a manifest service", service)
		}
		at.Lease = &lease
	case b.GetPlace() != "":
		if b.GetManifestService() != "" {
			return refuse("a binding to a place names no manifest service")
		}
		place, err := ParsePlace(b.GetPlace())
		if err != nil {
			return refuse("%v", err)
		}
		if _, err := address.ParseEndpoint(b.GetAddress()); err != nil {
			return refuse("%v", err)
		}
		if key := b.GetSealingKey(); len(key) != 0 {
			if err := CheckSealingKey(key); err != nil {
				return refuse("%v", err)
			}
		}
		at.Place = &place
	default:
		if b.GetManifestService() != "" || b.GetAddress() != "" || len(b.GetSealingKey()) != 0 || len(b.GetGuardConfigHash()) != 0 {
			return refuse("a revoked binding names no manifest service, address, sealing key or guard config")
		}

		return At{}, nil
	}

	if hash := b.GetGuardConfigHash(); len(hash) != GuardConfigHashBytes {
		return refuse("a guard config hash of %d bytes, want %d", len(hash), GuardConfigHashBytes)
	}

	return at, nil
}
