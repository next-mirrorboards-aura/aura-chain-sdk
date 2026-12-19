// Package attestation verifies the attestation quotes of TEE leases: the one place where a client
// of aura (provider-services of the tenant, later the guard and x) takes a quote as proof.
//
// The report_data of a quote is always tagged by its kind (FW-279, NonceData and TLSData), and the
// verifier computes it itself from what it checks.
//
// It takes the "dev" quotes of the localnet only on its chain (LocalnetChainID), and refuses the
// SNP and TDX ones as unsupported until it verifies their certificate chains (AMD, Intel): a quote
// it cannot verify is refused, never taken.
package attestation

import (
	"bytes"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"

	leasev1 "pkg.akt.dev/go/provider/lease/v1"
)

// LocalnetChainID is the chain id of the aura chain of the localnet (axmx): the only chain on
// which a dev quote is taken.
const LocalnetChainID = "aura-localnet"

// PlatformDev is the dev TEE platform of the localnet (--tee-dev-platform of the provider).
const PlatformDev = "dev"

// devMagic opens a dev report, which carries the 64 bytes of report_data after it.
var devMagic = []byte{'D', 'E', 'V', 0}

const devReportSize = 4 + 64

var (
	// ErrUnsupported is a quote of a hardware platform, whose verification is not there yet.
	ErrUnsupported = errors.New("attestation: the platform is not verified yet")
	// ErrUnknownPlatform is a quote of a platform no verifier knows.
	ErrUnknownPlatform = errors.New("attestation: unknown platform")
	// ErrDevOffLocalnet is a dev quote on a chain other than the localnet's.
	ErrDevOffLocalnet = errors.New("attestation: a dev quote is taken only on the localnet chain")
	// ErrMalformed is a quote that is not what its platform makes.
	ErrMalformed = errors.New("attestation: malformed quote")
	// ErrNonce is a quote whose report_data is not NonceData of the nonce the caller sent.
	ErrNonce = errors.New("attestation: the report is not for the nonce sent")
)

// Verify takes quote as proof for nonce, the 64 random bytes the caller sent with its request,
// on the chain chainID, or says why not. chainID is the chain the caller's node reports (its
// NodeInfo.Network), checked to be the chain the caller expects: never a chain id from the
// caller's configuration alone, which a client left configured for the localnet would carry to
// another chain, where a dev quote proves nothing.
func Verify(quote *leasev1.AttestationQuoteResponse, chainID string, nonce [64]byte) error {
	if quote == nil {
		return fmt.Errorf("%w: no quote", ErrMalformed)
	}

	switch quote.TeePlatform {
	case PlatformDev:
		return verifyDev(quote, chainID, nonce)
	case "snp", "tdx":
		return fmt.Errorf("%w: %s", ErrUnsupported, quote.TeePlatform)
	default:
		return fmt.Errorf("%w: %q", ErrUnknownPlatform, quote.TeePlatform)
	}
}

// verifyDev takes a dev quote on the localnet chain: the dev magic and NonceData of the nonce as
// report_data,
// with nothing of a hardware quote (no certificate chain, aux blob, GPU report or TLS binding).
func verifyDev(quote *leasev1.AttestationQuoteResponse, chainID string, nonce [64]byte) error {
	if chainID != LocalnetChainID {
		return fmt.Errorf("%w: the chain is %q", ErrDevOffLocalnet, chainID)
	}

	if quote.CertChain != "" || quote.Auxblob != "" || len(quote.GpuReports) != 0 || quote.TlsBound {
		return fmt.Errorf("%w: a dev quote with a certificate chain, aux blob, GPU report or TLS binding", ErrMalformed)
	}

	report, err := base64.StdEncoding.DecodeString(quote.Report)
	if err != nil {
		return fmt.Errorf("%w: the report: %w", ErrMalformed, err)
	}

	if len(report) != devReportSize || !bytes.Equal(report[:len(devMagic)], devMagic) {
		return fmt.Errorf("%w: not a dev report (%d bytes)", ErrMalformed, len(report))
	}

	want := NonceData(nonce)
	if subtle.ConstantTimeCompare(report[len(devMagic):], want[:]) != 1 {
		return ErrNonce
	}

	return nil
}
