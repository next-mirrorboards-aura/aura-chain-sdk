package rest

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cosmos/cosmos-sdk/crypto/hd"
	"github.com/cosmos/cosmos-sdk/crypto/keyring"
	sdk "github.com/cosmos/cosmos-sdk/types"
	"github.com/golang-jwt/jwt/v5"
	mtypes "pkg.akt.dev/go/node/market/v1"
	"pkg.akt.dev/go/sdkutil"
	ajwt "pkg.akt.dev/go/util/jwt"
)

// onChain is a certificate querier with the on-chain certificates of owners by serial.
type onChain map[string]*x509.Certificate

func (c onChain) GetAccountCertificate(_ context.Context, owner sdk.Address, serial *big.Int) (*x509.Certificate, crypto.PublicKey, error) {
	cert, ok := c[owner.String()+"/"+serial.String()]
	if !ok {
		return nil, nil, errors.New("certificate not found")
	}

	return cert, cert.PublicKey, nil
}

// selfIssued is a provider's self-signed server certificate with common name cn and serial.
func selfIssued(t *testing.T, cn string, serial int64) tls.Certificate {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	template := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: cn},
		Issuer:                pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}

	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}

	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

func account(b byte) sdk.AccAddress {
	return sdk.AccAddress(append(make([]byte, 19), b))
}

// The client talks only to the provider it was made for. The attack: a server on the path with
// the valid on-chain certificate of another provider. It must fail the handshake, so the client's
// token never leaves (AF-Q207; aura-chain-sdk 41a4fce7 of the old workspace).
func TestTheClientSendsItsTokenOnlyToTheProviderItCalls(t *testing.T) {
	provider, other := account(1), account(2)
	own := selfIssued(t, provider.String(), 7)
	others := selfIssued(t, other.String(), 7)
	forged := selfIssued(t, provider.String(), 7)
	chain := onChain{provider.String() + "/7": own.Leaf, other.String() + "/7": others.Leaf}

	// A querier that answers for the called provider with another provider's certificate (stale,
	// or wrong): only the check of the common name refuses that certificate then.
	confused := onChain{provider.String() + "/7": others.Leaf}

	cases := []struct {
		name  string
		cert  tls.Certificate
		chain onChain
		ok    bool
	}{
		{"its own on-chain certificate", own, chain, true},
		{"the valid on-chain certificate of another provider", others, chain, false},
		{"its common name and serial with another key", forged, chain, false},
		{"another provider's certificate that the querier gives for it", others, confused, false},
	}

	for _, c := range cases {
		// The token, or in mTLS the tenant's certificate, goes only to the provider; the server
		// counts the requests that reach it with either.
		tenant := selfIssued(t, account(3).String(), 9)
		for _, auth := range []struct {
			name   string
			option ClientOption
		}{
			{"token", WithAuthToken("token of the tenant")},
			{"certificate", WithAuthCerts([]tls.Certificate{tenant})},
		} {
			var reached atomic.Int32
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "" || (r.TLS != nil && len(r.TLS.PeerCertificates) == 1) {
					reached.Add(1)
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{}`))
			}))
			server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{c.cert}, ClientAuth: tls.RequestClientCert}
			server.StartTLS()

			client, err := NewClient(context.Background(), provider, WithProviderURL(server.URL), WithCertQuerier(c.chain), auth.option)
			if err != nil {
				t.Fatal(err)
			}

			_, err = client.LeaseStatus(context.Background(), mtypes.LeaseID{Owner: account(3).String(), DSeq: 1, GSeq: 1, OSeq: 1, Provider: provider.String()})
			server.Close()

			if c.ok && (err != nil || reached.Load() != 1) {
				t.Errorf("%s, %s: err = %v, reached %d, want the request with it", c.name, auth.name, err, reached.Load())
			}

			if !c.ok && (err == nil || reached.Load() != 0) {
				t.Errorf("%s, %s: err = %v, reached %d, want a failed handshake and no request", c.name, auth.name, err, reached.Load())
			}
		}
	}
}

// The token the client signs names the provider it calls as its audience, so the provider that
// receives it cannot use it at another provider of the tenant (AF-Q208).
func TestTheClientsTokenNamesTheProviderItCalls(t *testing.T) {
	kr, tenant := tenantKey(t)

	provider := account(1)
	own := selfIssued(t, provider.String(), 7)
	chain := onChain{provider.String() + "/7": own.Leaf}

	tokens := make(chan string, 1)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tokens <- r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{own}}
	server.StartTLS()
	defer server.Close()

	client, err := NewClient(context.Background(), provider, WithProviderURL(server.URL), WithCertQuerier(chain), WithAuthJWTSigner(ajwt.NewSigner(kr, tenant)))
	if err != nil {
		t.Fatal(err)
	}

	if _, err := client.LeaseStatus(context.Background(), mtypes.LeaseID{Owner: tenant.String(), DSeq: 1, GSeq: 1, OSeq: 1, Provider: provider.String()}); err != nil {
		t.Fatal(err)
	}

	var claims ajwt.Claims
	if _, _, err := jwt.NewParser().ParseUnverified(strings.TrimPrefix(<-tokens, "Bearer "), &claims); err != nil {
		t.Fatal(err)
	}

	if len(claims.Audience) != 1 || claims.Audience[0] != provider.String() || claims.Issuer != tenant.String() {
		t.Fatalf("audience %v, issuer %s; want [%s], %s", claims.Audience, claims.Issuer, provider, tenant)
	}
}

// Without a provider address the client signs no token at all.
func TestTheClientSignsNoTokenWithoutAProvider(t *testing.T) {
	kr, tenant := tenantKey(t)

	c := &client{opts: clientOptions{signer: ajwt.NewSigner(kr, tenant)}}
	if _, err := c.newJWT(); err == nil {
		t.Fatal("a token without an audience")
	}
}

// tenantKey is a tenant's key in a keyring in memory.
func tenantKey(t *testing.T) (keyring.Keyring, sdk.AccAddress) {
	t.Helper()

	kr := keyring.NewInMemory(sdkutil.MakeEncodingConfig().Codec)

	record, _, err := kr.NewMnemonic("tenant", keyring.English, sdk.FullFundraiserPath, keyring.DefaultBIP39Passphrase, hd.Secp256k1)
	if err != nil {
		t.Fatal(err)
	}

	tenant, err := record.GetAddress()
	if err != nil {
		t.Fatal(err)
	}

	return kr, tenant
}

// The client talks to a provider only over TLS: a URL that is not https is refused before any
// request, so neither the token nor a request leaves in clear text.
func TestTheClientTakesOnlyAnHTTPSProviderURL(t *testing.T) {
	for _, u := range []string{"http://provider.example:8443", "ws://provider.example", "provider.example:8443", "https://", "https://:8443"} {
		if _, err := NewClient(context.Background(), account(1), WithProviderURL(u), WithAuthToken("token")); err == nil {
			t.Errorf("%q: no error", u)
		}
	}

	if _, err := NewClient(context.Background(), account(1), WithProviderURL("https://provider.example:8443")); err != nil {
		t.Fatal(err)
	}
}
