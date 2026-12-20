package catalogv1

import (
	"time"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"

	errorsmod "cosmossdk.io/errors"

	cosmossecp256k1 "github.com/cosmos/cosmos-sdk/crypto/keys/secp256k1"

	identityv1 "github.com/next-mirrorboards-mirrorboards/mirrorboards-chain-sdk/mirrorboards/identity/v1"
)

// PinDomain to domena podpisu przypięcia: klucz tożsamości usługi podpisuje SHA-256(PinDomain ||
// bajty PinContent). Żadna domena podpisów aury i Mirrorboards nie jest przedrostkiem innej i żadna
// nie zaczyna się bajtem 0x0a (SignDoc) ani `{` (amino JSON), bo klucz tożsamości najwyższego
// poziomu jest też kluczem konta.
const PinDomain = "aura/catalog/pin/v2"

// Granice przypięcia, sprawdzane przed dowodem i podpisem.
const (
	// MaxPinContentBytes to najdłuższa treść przypięcia.
	MaxPinContentBytes = 1024
	// PinSignatureBytes to długość podpisu: r || s, po 32 bajty.
	PinSignatureBytes = 64
	// PinProofOps to liczba operacji dowodu tożsamości: magazyn tożsamości i drzewo magazynów.
	PinProofOps = 2
	// MaxPinProofOpBytes to najdłuższe dane jednej operacji dowodu.
	MaxPinProofOpBytes = 16 * 1024
	// MaxPinProofOpTypeBytes to najdłuższy typ operacji dowodu (`ics23:iavl`, `ics23:simple`).
	MaxPinProofOpTypeBytes = 16
	// MaxPinProofOpKeyBytes to najdłuższy klucz operacji dowodu: klucz tożsamości w magazynie
	// albo nazwa magazynu.
	MaxPinProofOpKeyBytes = 64
	// DefaultPinRootMaxAgeSeconds to domyślny najstarszy korzeń mirrorlink przypięcia (parametr
	// `pin_root_max_age_seconds`): 10 minut.
	DefaultPinRootMaxAgeSeconds = 600
	// MaxPinLifetime to najdłuższy czas od bloku przypięcia do `expires_at`.
	MaxPinLifetime = time.Hour
	// PinRootWindow to najstarszy stan Mirrorboards, z którego przypięcie dowodzi tożsamości:
	// czas jego nagłówka najwyżej tyle przed czasem najnowszego nagłówka przypiętego klienta
	// (FW-282, AF-Q236).
	PinRootWindow = 30 * time.Second
)

// PinSignBytes to bajty, które podpisuje klucz tożsamości: domena i treść. Weryfikacja haszuje je
// raz (SHA-256).
func PinSignBytes(content []byte) []byte {
	return append([]byte(PinDomain), content...)
}

// VerifyPinSignature sprawdza podpis treści przypięcia kluczem tożsamości key: 64 bajty, jawnie
// 0 < r < N i 0 < s ≤ N/2 (bez polegania na redukcji modulo N w bibliotece), potem ECDSA nad
// SHA-256(PinSignBytes(content)).
func VerifyPinSignature(key, content, signature []byte) error {
	if len(signature) != PinSignatureBytes {
		return errorsmod.Wrapf(ErrInvalidPinSignature, "%d bytes, want %d", len(signature), PinSignatureBytes)
	}

	var r, s secp256k1.ModNScalar
	if overflow := r.SetByteSlice(signature[:32]); overflow || r.IsZero() {
		return errorsmod.Wrap(ErrInvalidPinSignature, "r is not in (0, N)")
	}
	if overflow := s.SetByteSlice(signature[32:]); overflow || s.IsZero() || s.IsOverHalfOrder() {
		return errorsmod.Wrap(ErrInvalidPinSignature, "s is not in (0, N/2]")
	}

	parsed, err := identityv1.ParseKey(key)
	if err != nil {
		return errorsmod.Wrapf(ErrInvalidPinSignature, "the identity key: %v", err)
	}

	if !(&cosmossecp256k1.PubKey{Key: parsed.Key}).VerifySignature(PinSignBytes(content), signature) {
		return errorsmod.Wrap(ErrInvalidPinSignature, "the signature does not verify")
	}

	return nil
}

// ValidateBasic odrzuca już w CheckTx przypięcie, które przekracza granice kształtu: numer usługi
// 0, podpis innej długości, treść dłuższą niż MaxPinContentBytes, tożsamość dłuższą niż
// najdłuższa, którą łańcuch Mirrorboards przyjmuje, dowód z inną liczbą operacji niż PinProofOps
// albo operację z typem, kluczem albo danymi ponad ich limity. Resztę sprawdza keeper.
func (m *MsgPinPolicyRequest) ValidateBasic() error {
	switch {
	case m.Service == 0:
		return errorsmod.Wrap(ErrInvalidPin, "service 0")
	case len(m.Signature) != PinSignatureBytes:
		return errorsmod.Wrapf(ErrInvalidPinSignature, "%d bytes, want %d", len(m.Signature), PinSignatureBytes)
	case len(m.Content) > MaxPinContentBytes:
		return errorsmod.Wrapf(ErrInvalidPin, "content of %d bytes, the most is %d", len(m.Content), MaxPinContentBytes)
	case len(m.Identity) > identityv1.MaxIdentityBytes:
		return errorsmod.Wrapf(ErrInvalidIdentityProof, "identity of %d bytes, the most is %d", len(m.Identity), identityv1.MaxIdentityBytes)
	case len(m.Proof) != PinProofOps:
		return errorsmod.Wrapf(ErrInvalidIdentityProof, "%d proof operations, want %d", len(m.Proof), PinProofOps)
	}

	for i, op := range m.Proof {
		if op == nil || len(op.Type) > MaxPinProofOpTypeBytes || len(op.Key) > MaxPinProofOpKeyBytes || len(op.Data) > MaxPinProofOpBytes {
			return errorsmod.Wrapf(ErrInvalidIdentityProof, "proof operation %d is empty or over its limits (type %d, key %d, data %d bytes)", i, MaxPinProofOpTypeBytes, MaxPinProofOpKeyBytes, MaxPinProofOpBytes)
		}
	}

	return nil
}
