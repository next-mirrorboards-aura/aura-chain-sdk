package catalogv1

import (
	"time"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"

	errorsmod "cosmossdk.io/errors"

	cosmossecp256k1 "github.com/cosmos/cosmos-sdk/crypto/keys/secp256k1"

	identityv1 "github.com/next-mirrorboards-mirrorboards/mirrorboards-chain-sdk/mirrorboards/identity/v1"
)

// Granice wiadomości podpisanych kluczem tożsamości (przypięcie, wiązanie i wpis zasobu), sprawdzane
// przed dowodem i podpisem.
const (
	// MaxContentBytes to najdłuższa treść.
	MaxContentBytes = 1024
	// SignatureBytes to długość podpisu: r || s, po 32 bajty.
	SignatureBytes = 64
	// ProofOps to liczba operacji dowodu tożsamości: magazyn tożsamości i drzewo magazynów.
	ProofOps = 2
	// MaxProofOpBytes to najdłuższe dane jednej operacji dowodu.
	MaxProofOpBytes = 16 * 1024
	// MaxProofOpTypeBytes to najdłuższy typ operacji dowodu (`ics23:iavl`, `ics23:simple`).
	MaxProofOpTypeBytes = 16
	// MaxProofOpKeyBytes to najdłuższy klucz operacji dowodu: klucz tożsamości w magazynie albo
	// nazwa magazynu.
	MaxProofOpKeyBytes = 64
	// DefaultRootMaxAgeSeconds to domyślny najstarszy korzeń mirrorlink dowodu tożsamości
	// (parametr `root_max_age_seconds`): 10 minut.
	DefaultRootMaxAgeSeconds = 600
	// MaxLifetime to najdłuższy czas od bloku wiadomości do `expires_at`.
	MaxLifetime = time.Hour
	// RootWindow to najstarszy stan Mirrorboards, z którego wiadomość dowodzi tożsamości: czas
	// jego nagłówka najwyżej tyle przed czasem najnowszego nagłówka przypiętego klienta (FW-282,
	// AF-Q236).
	RootWindow = 30 * time.Second
)

// Signed to wiadomość, której treść podpisuje klucz tożsamości: przypięcie polityki, wiązanie usługi
// albo wpis zasobu (moduł resource). Numer tej tożsamości podaje obok niej ten, kto ją sprawdza, bo
// każda wiadomość nazywa ją po swojemu.
type Signed interface {
	GetSigner() string
	GetContent() []byte
	GetSignature() []byte
	GetIdentity() []byte
	GetIdentityHeight() uint64
	GetProof() []*ProofOp
}

var (
	_ Signed = (*MsgPinPolicyRequest)(nil)
	_ Signed = (*MsgBindServiceRequest)(nil)
)

// SignBytes to bajty, które podpisuje klucz tożsamości: domena i treść. Weryfikacja haszuje je raz
// (SHA-256). Żadna domena podpisów aury i Mirrorboards nie jest przedrostkiem innej i żadna nie
// zaczyna się bajtem 0x0a (SignDoc) ani `{` (amino JSON), bo klucz tożsamości najwyższego poziomu
// jest też kluczem konta.
func SignBytes(domain string, content []byte) []byte {
	return append([]byte(domain), content...)
}

// VerifySignature sprawdza podpis treści w domenie domain kluczem tożsamości key: 64 bajty, jawnie
// 0 < r < N i 0 < s ≤ N/2 (bez polegania na redukcji modulo N w bibliotece), potem ECDSA nad
// SHA-256(SignBytes(domain, content)).
func VerifySignature(domain string, key, content, signature []byte) error {
	if len(signature) != SignatureBytes {
		return errorsmod.Wrapf(ErrInvalidSignature, "%d bytes, want %d", len(signature), SignatureBytes)
	}

	var r, s secp256k1.ModNScalar
	if overflow := r.SetByteSlice(signature[:32]); overflow || r.IsZero() {
		return errorsmod.Wrap(ErrInvalidSignature, "r is not in (0, N)")
	}
	if overflow := s.SetByteSlice(signature[32:]); overflow || s.IsZero() || s.IsOverHalfOrder() {
		return errorsmod.Wrap(ErrInvalidSignature, "s is not in (0, N/2]")
	}

	parsed, err := identityv1.ParseKey(key)
	if err != nil {
		return errorsmod.Wrapf(ErrInvalidSignature, "the identity key: %v", err)
	}

	if !(&cosmossecp256k1.PubKey{Key: parsed.Key}).VerifySignature(SignBytes(domain, content), signature) {
		return errorsmod.Wrap(ErrInvalidSignature, "the signature does not verify")
	}

	return nil
}

// ValidateSigned odrzuca już w CheckTx wiadomość tożsamości identity, która przekracza granice
// kształtu: numer tożsamości 0, podpis innej długości, treść dłuższą niż MaxContentBytes, tożsamość dłuższą niż najdłuższa,
// którą łańcuch Mirrorboards przyjmuje, dowód z inną liczbą operacji niż ProofOps albo operację
// z typem, kluczem albo danymi ponad ich limity. Resztę sprawdza keeper.
func ValidateSigned(identity uint64, m Signed) error {
	switch {
	case identity == 0:
		return errorsmod.Wrap(ErrInvalidMessage, "identity 0")
	case len(m.GetSignature()) != SignatureBytes:
		return errorsmod.Wrapf(ErrInvalidSignature, "%d bytes, want %d", len(m.GetSignature()), SignatureBytes)
	case len(m.GetContent()) > MaxContentBytes:
		return errorsmod.Wrapf(ErrInvalidMessage, "content of %d bytes, the most is %d", len(m.GetContent()), MaxContentBytes)
	case len(m.GetIdentity()) > identityv1.MaxIdentityBytes:
		return errorsmod.Wrapf(ErrInvalidIdentityProof, "identity of %d bytes, the most is %d", len(m.GetIdentity()), identityv1.MaxIdentityBytes)
	case len(m.GetProof()) != ProofOps:
		return errorsmod.Wrapf(ErrInvalidIdentityProof, "%d proof operations, want %d", len(m.GetProof()), ProofOps)
	}

	for i, op := range m.GetProof() {
		if op == nil || len(op.Type) > MaxProofOpTypeBytes || len(op.Key) > MaxProofOpKeyBytes || len(op.Data) > MaxProofOpBytes {
			return errorsmod.Wrapf(ErrInvalidIdentityProof, "proof operation %d is empty or over its limits (type %d, key %d, data %d bytes)", i, MaxProofOpTypeBytes, MaxProofOpKeyBytes, MaxProofOpBytes)
		}
	}

	return nil
}
