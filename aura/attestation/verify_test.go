package attestation

import (
	"bytes"
	"encoding/base64"
	"errors"
	"testing"

	leasev1 "pkg.akt.dev/go/provider/lease/v1"
)

func nonceOf(b byte) [64]byte {
	var nonce [64]byte
	for i := range nonce {
		nonce[i] = b + byte(i)
	}

	return nonce
}

// devQuote is the quote aura-cell gives on the localnet (AURA_CELL_DEV) for report_data; for a
// nonce that is NonceData(nonce).
func devQuote(reportData [64]byte) *leasev1.AttestationQuoteResponse {
	return &leasev1.AttestationQuoteResponse{
		Report:      base64.StdEncoding.EncodeToString(append([]byte("DEV\x00"), reportData[:]...)),
		TeePlatform: PlatformDev,
	}
}

// A dev quote for the nonce sent is taken on the localnet chain.
func TestADevQuoteIsTakenOnTheLocalnet(t *testing.T) {
	nonce := nonceOf(1)
	if err := Verify(devQuote(NonceData(nonce)), LocalnetChainID, nonce); err != nil {
		t.Fatal(err)
	}
}

// A dev quote is refused on another chain, for another nonce, with anything of a hardware quote,
// and when it is not a dev report; a hardware quote is refused as unsupported, whatever it
// carries (also the MOCK report of the upstream mock, which posed as SNP or TDX), and a platform
// no one knows as unknown.
func TestEveryOtherQuoteIsRefused(t *testing.T) {
	nonce := nonceOf(1)
	good := NonceData(nonce)
	spki := bytes.Repeat([]byte{7}, 120)

	mock := make([]byte, 144)
	copy(mock, "MOCK")
	copy(mock[80:], nonce[:])

	withChain := devQuote(good)
	withChain.CertChain = "AAAA"
	withAux := devQuote(good)
	withAux.Auxblob = "AAAA"
	withGPU := devQuote(good)
	withGPU.GpuReports = []leasev1.AttestationGPUReport{{}}
	bound := devQuote(good)
	bound.TlsBound = true
	short := devQuote(good)
	short.Report = base64.StdEncoding.EncodeToString([]byte("DEV\x00"))
	magic := devQuote(good)
	magic.Report = base64.StdEncoding.EncodeToString(append([]byte("MOCK"), nonce[:]...))
	garbled := devQuote(good)
	garbled.Report = "not base64!"

	for _, c := range []struct {
		name    string
		quote   *leasev1.AttestationQuoteResponse
		chainID string
		want    error
	}{
		{"another chain", devQuote(good), "aura-1", ErrDevOffLocalnet},
		{"no chain", devQuote(good), "", ErrDevOffLocalnet},
		{"another nonce", devQuote(NonceData(nonceOf(2))), LocalnetChainID, ErrNonce},
		// The nonce without its tag, as the Go sidecar gave it (protocol 4).
		{"the bare nonce", devQuote(nonce), LocalnetChainID, ErrNonce},
		{"the TLS data of the nonce", devQuote(TLSData(spki, nonce)), LocalnetChainID, ErrNonce},
		// H1 (FW-279): a caller passes the binding of its key to the nonce as its own nonce; the
		// report carries it under the nonce tag and is not the binding.
		{"a binding passed as a nonce", devQuote(NonceData(TLSData(spki, nonce))), LocalnetChainID, ErrNonce},
		{"a certificate chain", withChain, LocalnetChainID, ErrMalformed},
		{"an aux blob", withAux, LocalnetChainID, ErrMalformed},
		{"a GPU report", withGPU, LocalnetChainID, ErrMalformed},
		{"a TLS binding", bound, LocalnetChainID, ErrMalformed},
		{"a short report", short, LocalnetChainID, ErrMalformed},
		{"another magic", magic, LocalnetChainID, ErrMalformed},
		{"no base64", garbled, LocalnetChainID, ErrMalformed},
		{"no quote", nil, LocalnetChainID, ErrMalformed},
		{"SNP", &leasev1.AttestationQuoteResponse{TeePlatform: "snp", Report: base64.StdEncoding.EncodeToString(mock)}, LocalnetChainID, ErrUnsupported},
		{"TDX", &leasev1.AttestationQuoteResponse{TeePlatform: "tdx", Report: base64.StdEncoding.EncodeToString(mock)}, "aura-1", ErrUnsupported},
		// Confidential cells with GPUs are refused (FW-271): their platforms are no platforms.
		{"SNP GPU", &leasev1.AttestationQuoteResponse{TeePlatform: "snp-gpu"}, LocalnetChainID, ErrUnknownPlatform},
		{"TDX GPU", &leasev1.AttestationQuoteResponse{TeePlatform: "tdx-gpu"}, LocalnetChainID, ErrUnknownPlatform},
		{"no platform", &leasev1.AttestationQuoteResponse{Report: devQuote(good).Report}, LocalnetChainID, ErrUnknownPlatform},
		{"DEV", &leasev1.AttestationQuoteResponse{TeePlatform: "DEV", Report: devQuote(good).Report}, LocalnetChainID, ErrUnknownPlatform},
	} {
		if err := Verify(c.quote, c.chainID, nonce); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
}
