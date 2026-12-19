package attestation

import (
	"crypto/sha512"
	"fmt"

	mtypes "pkg.akt.dev/go/node/market/v1"
)

// The tags of report_data (FW-279): a report of aura-cell always carries the kind of what it binds,
// so a nonce a caller chose never passes for the binding of a TLS key.
const (
	// NonceTag tags the report_data of a report bound to a lease and a nonce.
	NonceTag = "aura-cell/v1/nonce"
	// TLSTag tags the report_data of a report bound to a lease, the TLS key of aura-cell and a
	// nonce.
	TLSTag = "aura-cell/v1/tls"
)

// spkiSize is the size of the SubjectPublicKeyInfo of a P-384 key in DER, the TLS key of aura-cell.
const spkiSize = 120

// NonceData is the report_data of a report of the cell of lease bound to nonce:
// SHA-512(NonceTag || EncodeLease(lease) || nonce). The lease makes the report of the cell of one
// lease never pass for one of another, also when a tenant passes the request on to the cell of
// another lease.
func NonceData(lease mtypes.LeaseID, nonce [64]byte) ([64]byte, error) {
	encoded, err := EncodeLease(lease)
	if err != nil {
		return [64]byte{}, err
	}

	hash := sha512.New()
	hash.Write([]byte(NonceTag))
	hash.Write(encoded)
	hash.Write(nonce[:])

	return [64]byte(hash.Sum(nil)), nil
}

// TLSData is the report_data of a report of the cell of lease bound to its TLS key spki (the
// SubjectPublicKeyInfo of a P-384 key in DER, 120 bytes) and nonce:
// SHA-512(TLSTag || EncodeLease(lease) || spki || nonce). The lease carries its own lengths and
// spki and nonce have fixed ones, so the concatenation is unambiguous.
func TLSData(lease mtypes.LeaseID, spki []byte, nonce [64]byte) ([64]byte, error) {
	if len(spki) != spkiSize {
		return [64]byte{}, fmt.Errorf("attestation: an SPKI of %d bytes, not the %d of a P-384 key", len(spki), spkiSize)
	}

	encoded, err := EncodeLease(lease)
	if err != nil {
		return [64]byte{}, err
	}

	hash := sha512.New()
	hash.Write([]byte(TLSTag))
	hash.Write(encoded)
	hash.Write(spki)
	hash.Write(nonce[:])

	return [64]byte(hash.Sum(nil)), nil
}
