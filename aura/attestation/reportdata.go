package attestation

import "crypto/sha512"

// The tags of report_data (FW-279): a report of aura-cell always carries the kind of what it binds,
// so a nonce a caller chose never passes for the binding of a TLS key.
const (
	// NonceTag tags the report_data of a report bound to a nonce alone.
	NonceTag = "aura-cell/v1/nonce"
	// TLSTag tags the report_data of a report bound to the TLS key of aura-cell and a nonce.
	TLSTag = "aura-cell/v1/tls"
)

// NonceData is the report_data of a report bound to nonce alone: SHA-512(NonceTag || nonce).
func NonceData(nonce [64]byte) [64]byte {
	hash := sha512.New()
	hash.Write([]byte(NonceTag))
	hash.Write(nonce[:])

	return [64]byte(hash.Sum(nil))
}

// TLSData is the report_data of a report bound to the TLS key spki (its SubjectPublicKeyInfo in
// DER) and nonce: SHA-512(TLSTag || spki || nonce). The SPKI of a P-384 key has 120 bytes and a
// nonce 64, so the concatenation is unambiguous.
func TLSData(spki []byte, nonce [64]byte) [64]byte {
	hash := sha512.New()
	hash.Write([]byte(TLSTag))
	hash.Write(spki)
	hash.Write(nonce[:])

	return [64]byte(hash.Sum(nil))
}
