package attestation

import (
	"crypto/sha512"
	"encoding/binary"
	"fmt"

	"github.com/next-mirrorboards-mirrorboards/mirrorboards-chain-sdk/names"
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
	// SecretsTag tags the report_data of a report bound to a lease, the service of the cell, the
	// algorithm suite and HPKE key the cell takes secrets with, and a nonce (FW-304).
	SecretsTag = "aura-cell/v1/secrets"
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

// SecretsData is the report_data of a report of the cell of lease that takes the secrets of service
// (a name of the Mirrorboards chain, such as mania/echo) with the HPKE key hpkeKey (an X25519 key)
// of algorithm suite suite (FW-209), bound to nonce (FW-304):
// SHA-512(SecretsTag || EncodeLease(lease) || u8 len(service) || service || u64be suite || hpkeKey
// || nonce). The lease and the service carry their lengths and the rest has fixed ones, so the
// concatenation is unambiguous.
func SecretsData(lease mtypes.LeaseID, service string, suite uint64, hpkeKey [32]byte, nonce [64]byte) ([64]byte, error) {
	if _, ok := names.Split(service); !ok {
		return [64]byte{}, fmt.Errorf("attestation: %q is not a name of a service", service)
	}

	encoded, err := EncodeLease(lease)
	if err != nil {
		return [64]byte{}, err
	}

	hash := sha512.New()
	hash.Write([]byte(SecretsTag))
	hash.Write(encoded)
	hash.Write([]byte{byte(len(service))})
	hash.Write([]byte(service))
	hash.Write(binary.BigEndian.AppendUint64(nil, suite))
	hash.Write(hpkeKey[:])
	hash.Write(nonce[:])

	return [64]byte(hash.Sum(nil)), nil
}
