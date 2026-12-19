package rest

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	mtypes "pkg.akt.dev/go/node/market/v1"
)

// quoteServer is a provider's REST gateway with the certificate cert whose quote handler is
// handle; reached counts the requests that get to it.
func quoteServer(t *testing.T, cert tls.Certificate, handle http.HandlerFunc) (*httptest.Server, *atomic.Int32) {
	t.Helper()

	var reached atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached.Add(1)
		handle(w, r)
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}
	server.StartTLS()
	t.Cleanup(server.Close)

	return server, &reached
}

func quoteNonce() [64]byte {
	var nonce [64]byte
	for i := range nonce {
		nonce[i] = byte(i + 1)
	}

	return nonce
}

// The client asks the lease's quote with a POST of the nonce, with its token, and takes the
// quote of the sidecar as the provider gives it; an answer that is not 200 is an error.
func TestAttestationQuoteAsksTheLeasesQuoteForTheNonce(t *testing.T) {
	provider := account(1)
	own := selfIssued(t, provider.String(), 7)
	chain := onChain{provider.String() + "/7": own.Leaf}
	lease := mtypes.LeaseID{Owner: account(3).String(), DSeq: 12, GSeq: 2, OSeq: 3, Provider: provider.String()}
	nonce := quoteNonce()

	server, _ := quoteServer(t, own, func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			Nonce string `json:"nonce"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Errorf("the request: %v", err)
		}

		got, _ := base64.StdEncoding.DecodeString(request.Nonce)
		if r.Method != http.MethodPost || r.URL.Path != "/lease/12/2/3/attestation/quote" || r.Header.Get("Authorization") != "Bearer token of the tenant" || !bytes.Equal(got, nonce[:]) {
			t.Errorf("%s %s, authorization %q, nonce %x", r.Method, r.URL.Path, r.Header.Get("Authorization"), got)
		}

		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"report":"UkVQT1JU","cert_chain":"Q0hBSU4=","tee_platform":"snp-gpu","auxblob":"","gpu_reports":[{"device_index":2,"report":"R1BV"}],"tls_bound":true}`))
	})

	client, err := NewClient(context.Background(), provider, WithProviderURL(server.URL), WithCertQuerier(chain), WithAuthToken("token of the tenant"))
	if err != nil {
		t.Fatal(err)
	}

	quote, err := client.AttestationQuote(context.Background(), lease, nonce)
	if err != nil {
		t.Fatal(err)
	}

	if quote.Report != "UkVQT1JU" || quote.CertChain != "Q0hBSU4=" || quote.TeePlatform != "snp-gpu" || !quote.TlsBound ||
		len(quote.GpuReports) != 1 || quote.GpuReports[0].DeviceIndex != 2 || quote.GpuReports[0].Report != "R1BV" {
		t.Fatalf("quote %+v", quote)
	}

	for _, answer := range []struct {
		status int
		body   string
	}{
		{http.StatusServiceUnavailable, "attestation quote failed"},
		{http.StatusOK, "not json"},
		// Valid JSON one byte over the limit: the client refuses it rather than read it.
		{http.StatusOK, `{"report":"` + string(bytes.Repeat([]byte("A"), attestationQuoteLimit+1-len(`{"report":""}`))) + `"}`},
	} {
		server, _ := quoteServer(t, own, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(answer.status)
			_, _ = w.Write([]byte(answer.body))
		})

		client, err := NewClient(context.Background(), provider, WithProviderURL(server.URL), WithCertQuerier(chain), WithAuthToken("token of the tenant"))
		if err != nil {
			t.Fatal(err)
		}

		quote, err := client.AttestationQuote(context.Background(), lease, nonce)
		if err == nil {
			t.Errorf("%d with %d bytes: quote %+v", answer.status, len(answer.body), quote)
		}

		var refused ClientResponseError
		if answer.status != http.StatusOK && (!errors.As(err, &refused) || refused.Status != answer.status) {
			t.Errorf("%d: %v", answer.status, err)
		}
	}
}

// A quote comes only from the provider the client calls (AF-Q207): a gateway with the valid
// on-chain certificate of another provider fails the handshake, and neither the token nor the
// nonce reaches it.
func TestAttestationQuoteGoesOnlyToTheProviderItCalls(t *testing.T) {
	provider, other := account(1), account(2)
	own := selfIssued(t, provider.String(), 7)
	others := selfIssued(t, other.String(), 7)
	chain := onChain{provider.String() + "/7": own.Leaf, other.String() + "/7": others.Leaf}
	// A querier that answers for the called provider with another provider's certificate (stale,
	// or wrong): only the check of the common name refuses that certificate then.
	confused := onChain{provider.String() + "/7": others.Leaf}
	lease := mtypes.LeaseID{Owner: account(3).String(), DSeq: 1, GSeq: 1, OSeq: 1, Provider: provider.String()}

	for _, c := range []struct {
		name  string
		cert  tls.Certificate
		chain onChain
		ok    bool
	}{
		{"its own on-chain certificate", own, chain, true},
		{"the valid on-chain certificate of another provider", others, chain, false},
		{"another provider's certificate that the querier gives for it", others, confused, false},
	} {
		server, reached := quoteServer(t, c.cert, func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"tee_platform":"dev"}`))
		})

		client, err := NewClient(context.Background(), provider, WithProviderURL(server.URL), WithCertQuerier(c.chain), WithAuthToken("token of the tenant"))
		if err != nil {
			t.Fatal(err)
		}

		_, err = client.AttestationQuote(context.Background(), lease, quoteNonce())
		if c.ok && (err != nil || reached.Load() != 1) {
			t.Errorf("%s: err = %v, reached %d, want the request", c.name, err, reached.Load())
		}

		if !c.ok && (err == nil || reached.Load() != 0) {
			t.Errorf("%s: err = %v, reached %d, want a failed handshake and no request", c.name, err, reached.Load())
		}
	}
}

// A caller with no deadline does not wait without end for a provider that holds the quote.
func TestAttestationQuoteDoesNotWaitWithoutEnd(t *testing.T) {
	provider := account(1)
	own := selfIssued(t, provider.String(), 7)
	chain := onChain{provider.String() + "/7": own.Leaf}
	lease := mtypes.LeaseID{Owner: account(3).String(), DSeq: 12, GSeq: 2, OSeq: 3, Provider: provider.String()}

	held := make(chan struct{})
	server, _ := quoteServer(t, own, func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-held:
		}
	})
	defer close(held)

	timeout := attestationQuoteTimeout
	attestationQuoteTimeout = 200 * time.Millisecond
	defer func() { attestationQuoteTimeout = timeout }()

	client, err := NewClient(context.Background(), provider, WithProviderURL(server.URL), WithCertQuerier(chain), WithAuthToken("token of the tenant"))
	if err != nil {
		t.Fatal(err)
	}

	done := make(chan error, 1)
	go func() {
		_, err := client.AttestationQuote(context.Background(), lease, quoteNonce())
		done <- err
	}()

	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("a held quote: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the client waits without end for a held quote")
	}
}
