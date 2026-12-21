package catalogv1

import (
	"crypto/sha256"
	"regexp"

	errorsmod "cosmossdk.io/errors"

	mtypes "pkg.akt.dev/go/node/market/v1"

	"github.com/next-mirrorboards-aura/aura-chain-sdk/aura/attestation"
)

// BindingDomain to domena podpisu wiązania: klucz tożsamości usługi podpisuje
// SHA-256(BindingDomain || bajty BindingContent).
const BindingDomain = "aura/catalog/binding/v1"

// GuardConfigHashBytes to długość skrótu jawnej konfiguracji strażnika (FW-306).
const GuardConfigHashBytes = sha256.Size

// MaxManifestServiceBytes to najdłuższa nazwa usługi manifestu: etykieta DNS, bo provider robi
// z niej nazwy obiektów klastra.
const MaxManifestServiceBytes = 63

// manifestService to nazwa usługi, którą przyjmuje manifest Akasha.
var manifestService = regexp.MustCompile(`^[a-z]([-a-z0-9]*[a-z0-9])?$`)

// ValidateBasic sprawdza kształt wiązania (ValidateSigned).
func (m *MsgBindLeaseRequest) ValidateBasic() error {
	return ValidateSigned(m)
}

// CheckBinding sprawdza, co wiązanie mówi o najmie, tak samo w treści i w stanie: albo wszystkie
// trzy pola są puste (odwołanie, zwraca nil), albo najem jest w swojej jedynej formie
// (attestation.ParseLease), nazwa usługi jest nazwą z manifestu, a skrót ma 32 bajty.
func CheckBinding(lease, service string, guardConfigHash []byte) (*mtypes.LeaseID, error) {
	if lease == "" {
		if service != "" || len(guardConfigHash) != 0 {
			return nil, errorsmod.Wrap(ErrInvalidMessage, "a revoked binding names no manifest service and no guard config")
		}

		return nil, nil
	}

	parsed, err := attestation.ParseLease(lease)
	if err != nil {
		return nil, errorsmod.Wrap(ErrInvalidMessage, err.Error())
	}
	if len(service) > MaxManifestServiceBytes || !manifestService.MatchString(service) {
		return nil, errorsmod.Wrapf(ErrInvalidMessage, "%q is not a name of a manifest service", service)
	}
	if len(guardConfigHash) != GuardConfigHashBytes {
		return nil, errorsmod.Wrapf(ErrInvalidMessage, "a guard config hash of %d bytes, want %d", len(guardConfigHash), GuardConfigHashBytes)
	}

	return &parsed, nil
}
