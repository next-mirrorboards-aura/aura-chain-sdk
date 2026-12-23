package resourcev1

import (
	"crypto/sha256"

	errorsmod "cosmossdk.io/errors"

	catalogv1 "github.com/next-mirrorboards-aura/aura-chain-sdk/aura/catalog/v1"
	"github.com/next-mirrorboards-mirrorboards/mirrorboards-chain-sdk/services"
)

const (
	// WriteDomain to domena podpisu zapisu: klucz tożsamości właściciela podpisuje
	// SHA-256(WriteDomain || bajty WriteContent).
	WriteDomain = "aura/resource/write/v1"
	// DescriptionHashBytes to długość skrótu opisu.
	DescriptionHashBytes = sha256.Size
	// MaxResourcesPerPage to najwięcej wpisów na stronie zapytania Resources: wpis ma kilkaset bajtów.
	MaxResourcesPerPage = 100
	// DefaultRetentionSeconds to domyślny czas od zamknięcia zasobu do skasowania danych: 7 dni.
	DefaultRetentionSeconds = 7 * 24 * 60 * 60
)

var _ catalogv1.Signed = (*MsgWriteRequest)(nil)

// ValidateBasic sprawdza kształt zapisu (catalogv1.ValidateSigned).
func (m *MsgWriteRequest) ValidateBasic() error {
	return catalogv1.ValidateSigned(m.GetOwner(), m)
}

// Fields to pola wpisu, które mówią, co to za zasób i w jakim jest stanie: te same w treści zapisu
// i w stanie.
type Fields interface {
	GetOwner() uint64
	GetPayer() uint64
	GetType() string
	GetService() uint64
	GetState() State
	GetDeleteFrom() uint64
	GetDescriptionVersion() uint64
	GetDescriptionHash() []byte
}

var (
	_ Fields = (*WriteContent)(nil)
	_ Fields = (*Resource)(nil)
)

// CheckFields sprawdza pola wpisu, tak samo w treści i w stanie: właściciel i usługa mają numery,
// płatnik jest właścicielem, typ jest pełną nazwą usługi (FW-76, FW-77), czas kasowania ma tylko zasób
// zamknięty i zawsze, wersja opisu jest od 1, a skrót ma 32 bajty.
func CheckFields(f Fields) error {
	refuse := func(format string, args ...any) error { return errorsmod.Wrapf(ErrFields, format, args...) }

	switch {
	case f.GetOwner() == 0:
		return refuse("no owner")
	case f.GetPayer() != f.GetOwner():
		return refuse("the payer is %d, not the owner %d", f.GetPayer(), f.GetOwner())
	case !services.IsType(f.GetType()):
		return refuse("%q is not a full service name <publisher>.<product>.v1.<Service>", f.GetType())
	case f.GetService() == 0:
		return refuse("no service")
	case f.GetState() != State_STATE_OPEN && f.GetState() != State_STATE_CLOSED:
		return refuse("the state %d", f.GetState())
	case f.GetState() == State_STATE_OPEN && f.GetDeleteFrom() != 0:
		return refuse("an open resource with a time to delete it from")
	case f.GetState() == State_STATE_CLOSED && f.GetDeleteFrom() == 0:
		return refuse("a closed resource without a time to delete it from")
	case f.GetDescriptionVersion() == 0:
		return refuse("the description version 0")
	case len(f.GetDescriptionHash()) != DescriptionHashBytes:
		return refuse("a description hash of %d bytes, want %d", len(f.GetDescriptionHash()), DescriptionHashBytes)
	}

	return nil
}
