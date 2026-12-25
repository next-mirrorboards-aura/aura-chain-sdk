package rest

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	sdk "github.com/cosmos/cosmos-sdk/types"
	"github.com/gorilla/websocket"
	mtypes "pkg.akt.dev/go/node/market/v1"

	"github.com/next-mirrorboards-aura/aura-chain-sdk/aura/address"
	cell "github.com/next-mirrorboards-aura/aura-chain-sdk/aura/cell/v1alpha1"
)

// senderRig is a gateway of a provider for a sender: its TLS server with the certificate of the
// provider on the chain, and a sender gateway that calls it on the localnet.
type senderRig struct {
	t        *testing.T
	lease    mtypes.LeaseID
	key      ed25519.PrivateKey
	sender   cell.SenderKey
	gateway  *SenderGateway
	server   *httptest.Server
	reached  *atomic.Int32
	provider string
}

func newSenderRig(t *testing.T, handle func(w http.ResponseWriter, r *http.Request, request cell.SenderRequest)) *senderRig {
	t.Helper()

	provider := account(1)
	own := selfIssued(t, provider.String(), 7)
	public, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	sender, err := cell.ParseSenderKey(hex.EncodeToString(public))
	if err != nil {
		t.Fatal(err)
	}
	rig := &senderRig{
		t:        t,
		lease:    mtypes.LeaseID{Owner: account(3).String(), DSeq: 12, GSeq: 2, OSeq: 3, Provider: provider.String()},
		key:      key,
		sender:   sender,
		provider: provider.String(),
	}

	rig.server, rig.reached = quoteServer(t, own, func(w http.ResponseWriter, r *http.Request) {
		request, ok := rig.check(r)
		if !ok {
			w.Header().Set(cell.HeaderGateway, string(cell.GatewaySender))
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		handle(w, r, request)
	})
	rig.gateway, err = NewSenderGateway(provider, localGateway(rig.server), onChain{provider.String() + "/7": own.Leaf}, LocalnetChainID, address.Localnet, key)
	if err != nil {
		t.Fatal(err)
	}

	return rig
}

// check reads the request of the sender as the gateway does: from the path, the query and the body,
// and checks its signature with the key of the sender.
func (rig *senderRig) check(r *http.Request) (cell.SenderRequest, bool) {
	prefix := "/sender/lease/" + rig.lease.Owner + "/12/2/3/"
	rest, ok := strings.CutPrefix(r.URL.Path, prefix)
	if !ok {
		return cell.SenderRequest{}, false
	}
	service, route, ok := strings.Cut(rest, "/")
	if !ok {
		return cell.SenderRequest{}, false
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return cell.SenderRequest{}, false
	}
	request := cell.SenderRequest{
		ChainID: LocalnetChainID, Lease: rig.lease.String(), Service: service, Route: cell.SenderRoute(route),
		Pod: r.URL.Query().Get("pod"), Run: r.URL.Query().Get("run"), Body: body,
	}
	authorization, err := cell.ReadSenderAuthorization(r.Header.Get("Authorization"), time.Now())

	return request, err == nil && authorization.Signs(rig.sender, request)
}

const senderRun = "0123456789abcdef0123456789abcdef"

// Each route of the sender goes to the path of its lease and service with a request the key of
// the sender signs, its target in the query and its body as it is; the answer comes as the
// gateway gives it.
func TestTheSenderCallsEachRouteSignedForItsLeaseAndService(t *testing.T) {
	nonce := quoteNonce()
	rig := newSenderRig(t, func(w http.ResponseWriter, r *http.Request, request cell.SenderRequest) {
		switch request.Route {
		case cell.SenderGuard:
			if r.Method != http.MethodGet || request.Service != "echo" {
				t.Errorf("guard: %s %s", r.Method, request.Service)
			}
			_, _ = w.Write([]byte(`{"guard":[{"name":"AURA_GUARD_EPOCH","value":"1"}]}`))
		case cell.SenderQuote:
			var body struct {
				Nonce []byte `json:"nonce"`
			}
			if err := json.Unmarshal(request.Body, &body); err != nil || !bytes.Equal(body.Nonce, nonce[:]) || r.Method != http.MethodPost ||
				r.Header.Get("Content-Type") != contentTypeJSON || request.Pod != "echo-0" || request.Run != senderRun {
				t.Errorf("quote: %s %q %+v", r.Method, request.Body, request)
			}
			w.Header().Set(cell.HeaderCellPod, "echo-0")
			w.Header().Set(cell.HeaderCellRun, senderRun)
			_, _ = w.Write([]byte(`{"offer":1}`))
		case cell.SenderSecrets:
			if !bytes.Equal(request.Body, []byte("package")) || r.Header.Get("Content-Type") != "application/octet-stream" {
				t.Errorf("secrets: %q %s", request.Body, r.Header.Get("Content-Type"))
			}
			w.Header().Set(cell.HeaderGateway, string(cell.GatewayNoCell))
			w.WriteHeader(http.StatusConflict)
		}
	})
	ctx := context.Background()

	guard, err := rig.gateway.Guard(ctx, rig.lease, "echo")
	if err != nil || len(guard) != 1 || guard[0].Name != "AURA_GUARD_EPOCH" || guard[0].Value != "1" {
		t.Fatalf("guard %+v, %v", guard, err)
	}

	target := SenderTarget{Pod: "echo-0", Run: senderRun}
	quote, err := rig.gateway.Quote(ctx, rig.lease, "echo", target, nonce)
	if err != nil || quote.Status != http.StatusOK || string(quote.Body) != `{"offer":1}` || quote.Pod != "echo-0" || quote.Run != senderRun || quote.Gateway != "" {
		t.Fatalf("quote %+v, %v", quote, err)
	}

	secrets, err := rig.gateway.Secrets(ctx, rig.lease, "echo", target, []byte("package"))
	if err != nil || secrets.Status != http.StatusConflict || secrets.Gateway != cell.GatewayNoCell {
		t.Fatalf("secrets %+v, %v", secrets, err)
	}
	if rig.reached.Load() != 3 {
		t.Fatalf("%d requests reached the gateway", rig.reached.Load())
	}
}

// An answer of the route guard that is not an envelope, carries more, or is over its bound is
// no envelope; a refusal of the gateway comes as one.
func TestTheEnvelopeIsOnlyAnEnvelope(t *testing.T) {
	for _, c := range []struct {
		name   string
		status int
		body   string
		refuse cell.GatewayRefusal
	}{
		{"another field", http.StatusOK, `{"guard":[],"manifest":{}}`, ""},
		{"two documents", http.StatusOK, `{"guard":[]}{"guard":[]}`, ""},
		{"over the bound", http.StatusOK, `{"guard":[{"name":"A","value":"` + strings.Repeat("x", cell.MostGuardAnswerBytes) + `"}]}`, ""},
		{"a refusal", http.StatusTooManyRequests, "", cell.GatewayRate},
	} {
		rig := newSenderRig(t, func(w http.ResponseWriter, _ *http.Request, _ cell.SenderRequest) {
			if c.refuse != "" {
				w.Header().Set(cell.HeaderGateway, string(c.refuse))
			}
			w.WriteHeader(c.status)
			_, _ = w.Write([]byte(c.body))
		})

		guard, err := rig.gateway.Guard(context.Background(), rig.lease, "echo")
		var refused SenderRefusal
		switch {
		case err == nil:
			t.Errorf("%s: the envelope %+v", c.name, guard)
		case c.refuse != "" && (!errors.As(err, &refused) || refused.Gateway != c.refuse):
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

// The stream of the cells gives each message of the gateway, up to its end and why it ended; a
// message that is not one valid message of the cells, or one over its bound, ends it.
func TestTheStreamOfTheCellsGivesValidMessagesAndWhyItEnded(t *testing.T) {
	upgrader := websocket.Upgrader{}
	messages := []string{
		`{"cell":{"service":"echo","pod":"echo-0","uid":"u","run":"` + senderRun + `","started":true,"ready":false,"guard":"awaiting_secrets"}}`,
		`{"synced":true}`,
	}
	ending := func(conn *websocket.Conn) {
		_ = conn.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, cell.CellsRenew))
	}
	for _, c := range []struct {
		name string
		last func(conn *websocket.Conn)
		why  string
	}{
		{"renew", ending, cell.CellsRenew},
		{"guard changed", func(conn *websocket.Conn) {
			_ = conn.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(cell.CellsCloseCode, cell.CellsGuardChanged))
		}, cell.CellsGuardChanged},
		// renew only with its code: any other end is a break.
		{"renew with another code", func(conn *websocket.Conn) {
			_ = conn.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseTryAgainLater, cell.CellsRenew))
		}, "with 1013: renew"},
		{"another reason", func(conn *websocket.Conn) {
			_ = conn.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(cell.CellsCloseCode, "bye"))
		}, "with 1000: bye"},
		{"both fields", func(conn *websocket.Conn) {
			_ = conn.WriteMessage(websocket.TextMessage, []byte(`{"cell":{},"synced":true}`))
		}, "not a message of the cells"},
		{"no field", func(conn *websocket.Conn) { _ = conn.WriteMessage(websocket.TextMessage, []byte(`{}`)) }, "not a message of the cells"},
		{"unknown field", func(conn *websocket.Conn) {
			_ = conn.WriteMessage(websocket.TextMessage, []byte(`{"synced":true,"more":1}`))
		}, "not a message of the cells"},
		{"binary", func(conn *websocket.Conn) { _ = conn.WriteMessage(websocket.BinaryMessage, []byte(`{"synced":true}`)) }, "not text"},
		{"over the bound", func(conn *websocket.Conn) {
			_ = conn.WriteMessage(websocket.TextMessage, []byte(`{"synced":true,"x":"`+strings.Repeat("x", cell.MostCellsMessageBytes)+`"}`))
		}, "read limit"},
	} {
		rig := newSenderRig(t, func(w http.ResponseWriter, r *http.Request, request cell.SenderRequest) {
			if request.Route != cell.SenderCells || request.Service != "echo" {
				t.Errorf("%s: %+v", c.name, request)
			}
			conn, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				t.Errorf("%s: %v", c.name, err)
				return
			}
			defer conn.Close()
			for _, message := range messages {
				_ = conn.WriteMessage(websocket.TextMessage, []byte(message))
			}
			c.last(conn)
			_, _, _ = conn.ReadMessage()
		})

		cells, err := rig.gateway.Cells(context.Background(), rig.lease, "echo")
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		var got []cell.CellsMessage
		for message := range cells.Stream {
			got = append(got, message)
		}
		why := <-cells.OnClose
		if len(got) != 2 || got[0].Cell == nil || !got[0].Cell.AwaitsKey() || got[0].Cell.Run != senderRun || !got[1].Synced {
			t.Errorf("%s: messages %+v", c.name, got)
		}
		if (c.why == cell.CellsRenew || c.why == cell.CellsGuardChanged) != (why == c.why) || !strings.Contains(why, c.why) {
			t.Errorf("%s: the stream ended with %q, want %q", c.name, why, c.why)
		}
	}
}

// A refusal of the gateway at the handshake of the stream comes as a refusal.
func TestTheStreamOfTheCellsRefusedComesAsARefusal(t *testing.T) {
	rig := newSenderRig(t, func(w http.ResponseWriter, _ *http.Request, _ cell.SenderRequest) {
		w.Header().Set(cell.HeaderGateway, string(cell.GatewayExpired))
		w.WriteHeader(http.StatusUnauthorized)
	})

	_, err := rig.gateway.Cells(context.Background(), rig.lease, "echo")
	var refused SenderRefusal
	if !errors.As(err, &refused) || refused.Status != http.StatusUnauthorized || refused.Gateway != cell.GatewayExpired {
		t.Fatalf("%v", err)
	}
}

// The sender reaches only the provider of the lease: a gateway with a certificate the chain does
// not give for the provider (another provider's, one of WebPKI) fails the handshake, and no request
// reaches it; a lease of another provider is not sent at all.
func TestTheSenderCallsOnlyTheProviderOnTheChain(t *testing.T) {
	provider, other := account(1), account(2)
	own := selfIssued(t, provider.String(), 7)
	others := selfIssued(t, other.String(), 7)
	// impostor has the name and the serial of the certificate of the provider on the chain, but a key
	// of its own: a gateway that poses as the provider.
	impostor := selfIssued(t, provider.String(), 7)
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	lease := mtypes.LeaseID{Owner: account(3).String(), DSeq: 1, GSeq: 1, OSeq: 1, Provider: provider.String()}

	for _, c := range []struct {
		name  string
		cert  tls.Certificate
		chain onChain
		ok    bool
	}{
		{"its own certificate on the chain", own, onChain{provider.String() + "/7": own.Leaf}, true},
		{"the certificate of another provider", others, onChain{provider.String() + "/7": own.Leaf, other.String() + "/7": others.Leaf}, false},
		{"a certificate the chain does not have", own, onChain{}, false},
		// A chain (or a node) that gives the certificate of another provider for this one: only the
		// check of the common name refuses it.
		{"another provider's certificate the chain gives for it", others, onChain{provider.String() + "/7": others.Leaf}, false},
		// The name and the serial of its certificate on the chain with another key: only the check of
		// the signature against the certificate on the chain refuses it.
		{"its name and serial with another key", impostor, onChain{provider.String() + "/7": own.Leaf}, false},
	} {
		server, reached := quoteServer(t, c.cert, func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"guard":[]}`))
		})
		gateway, err := NewSenderGateway(provider, localGateway(server), c.chain, LocalnetChainID, address.Localnet, key)
		if err != nil {
			t.Fatal(err)
		}
		gateway.dialTimeout = testDialTimeout

		_, err = gateway.Guard(context.Background(), lease, "echo")
		if c.ok != (err == nil) || c.ok != (reached.Load() == 1) {
			t.Errorf("%s: %v, %d requests", c.name, err, reached.Load())
		}
	}

	server, reached := quoteServer(t, own, func(w http.ResponseWriter, _ *http.Request) {})
	gateway, err := NewSenderGateway(provider, localGateway(server), onChain{provider.String() + "/7": own.Leaf}, LocalnetChainID, address.Localnet, key)
	if err != nil {
		t.Fatal(err)
	}
	another := lease
	another.Provider = other.String()
	if _, err := gateway.Guard(context.Background(), another, "echo"); err == nil || reached.Load() != 0 {
		t.Fatalf("a lease of another provider: %v, %d requests", err, reached.Load())
	}
}

// localGateway is the gateway of server as the localnet writes it on the chain: at localhost.
func localGateway(server *httptest.Server) string {
	return "https://localhost" + server.URL[strings.LastIndex(server.URL, ":"):]
}

// Go takes the host URI of a provider in the same one form as Rust: the gateways of the shared file,
// whose reasons only Rust names.
func TestTheGatewaysAreThoseOfTheFile(t *testing.T) {
	data, err := os.ReadFile("../../../testdata/address/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Gateways []struct {
			URI       string  `json:"uri"`
			Reach     string  `json:"reach"`
			Refused   *string `json:"refused"`
			Authority *string `json:"authority"`
		} `json:"gateways"`
	}
	if err := json.Unmarshal(data, &file); err != nil || len(file.Gateways) == 0 {
		t.Fatalf("%d gateways, %v", len(file.Gateways), err)
	}
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range file.Gateways {
		reach, chainID := address.Public, "aura-mainnet"
		if c.Reach == "localnet" {
			reach, chainID = address.Localnet, LocalnetChainID
		}
		gateway, err := NewSenderGateway(account(1), c.URI, onChain{}, chainID, reach, key)
		if (err == nil) != (c.Refused == nil) {
			t.Errorf("%q: %v, want a refusal: %v", c.URI, err, c.Refused != nil)
			continue
		}
		if err == nil && !strings.HasPrefix(*c.Authority, gateway.host.Host) {
			t.Errorf("%q: %q, want %q", c.URI, gateway.host.Host, *c.Authority)
		}
	}
}

// Outside the localnet the sender calls no address the rules of an address refuse (package
// address), whatever the provider wrote: every address of the host from DNS is public, or none is
// called, and the error names none; the host URI is a name in its one form; only https gateways
// exist; the reach and the chain of the sender agree; a proxy of the environment never stands
// between the sender and the gateway. On the localnet it calls localhost at 127.0.0.1 and asks no
// DNS.
func TestTheSenderCallsNoPrivateAddressAndNoProxy(t *testing.T) {
	provider := account(1)
	own := selfIssued(t, provider.String(), 7)
	chain := onChain{provider.String() + "/7": own.Leaf}
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	lease := mtypes.LeaseID{Owner: account(3).String(), DSeq: 1, GSeq: 1, OSeq: 1, Provider: provider.String()}

	server, reached := quoteServer(t, own, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"guard":[]}`))
	})
	port := server.URL[strings.LastIndex(server.URL, ":"):]
	for _, private := range []string{
		"127.0.0.1", "10.1.2.3", "192.168.1.1", "169.254.1.1", "::1", "fd00::1", "0.0.0.0", "::ffff:10.0.0.1",
		"100.64.0.1", "198.18.0.1", "240.0.0.1", "64:ff9b::a00:1", "64:ff9b:1::1", "2002:a00:1::1",
	} {
		gateway, err := NewSenderGateway(provider, "https://gateway.example"+port, chain, "aura-mainnet", address.Public, key)
		if err != nil {
			t.Fatal(err)
		}
		gateway.dialTimeout = testDialTimeout
		var asked []string
		gateway.resolve = func(_ context.Context, host string) ([]netip.Addr, error) {
			asked = append(asked, host)
			return []netip.Addr{netip.MustParseAddr("93.184.215.14"), netip.MustParseAddr(private)}, nil
		}
		_, err = gateway.Guard(context.Background(), lease, "echo")
		if !errors.Is(err, ErrGatewaySilent) || strings.Contains(err.Error(), private) {
			t.Errorf("%s: %v", private, err)
		}
		if len(asked) != 1 || asked[0] != "gateway.example." {
			t.Errorf("%s: DNS asked for %q", private, asked)
		}
	}
	if reached.Load() != 0 {
		t.Fatalf("%d requests reached a private address", reached.Load())
	}

	for _, url := range []string{
		"http://gateway.example", "https://", "https://user@gateway.example", "https://gateway.example/", "https://gateway.example/path",
		"https://gateway.example?q=1", "https://gateway.example#f", "https://provid%65r.example",
		"https://Gateway.example", "https://gateway.example.", "https://gateway", "https://127.0.0.1",
		"https://[::1]", "https://localhost", "https://gateway.example:0", "https://gateway.example:0443",
		"https://gateway.example:65536", "https://gateway.example:", " https://gateway.example",
	} {
		if _, err := NewSenderGateway(provider, url, chain, "aura-mainnet", address.Public, key); err == nil {
			t.Errorf("the gateway %q", url)
		}
	}
	for _, url := range []string{"https://gateway.example", "https://gateway.example:443", "https://gw-1.provider.example:65535"} {
		if _, err := NewSenderGateway(provider, url, chain, "aura-mainnet", address.Public, key); err != nil {
			t.Errorf("the gateway %q: %v", url, err)
		}
	}
	for _, url := range []string{"https://gateway.example", "https://127.0.0.1" + port, "https://[::1]" + port} {
		if _, err := NewSenderGateway(provider, url, chain, LocalnetChainID, address.Localnet, key); err == nil {
			t.Errorf("the gateway %q on the localnet", url)
		}
	}
	// The reach comes from the configuration of the sender as its chain does, and only the localnet
	// has the reach of the localnet: each host below passes the rules of the reach it is given.
	for _, c := range []struct {
		url     string
		chainID string
		reach   address.Reach
	}{
		{"https://localhost" + port, "aura-mainnet", address.Localnet},
		{"https://gateway.example", LocalnetChainID, address.Public},
		{"https://gateway.example", "aura-mainnet", address.Reach(2)},
		{"https://localhost" + port, LocalnetChainID, address.Reach(2)},
	} {
		if _, err := NewSenderGateway(provider, c.url, chain, c.chainID, c.reach, key); err == nil {
			t.Errorf("the reach %d with the chain %q", c.reach, c.chainID)
		}
	}

	// The localnet asks no DNS: localhost is 127.0.0.1, where its provider listens.
	local, err := NewSenderGateway(provider, "https://provider.localhost"+port, chain, LocalnetChainID, address.Localnet, key)
	if err != nil {
		t.Fatal(err)
	}
	local.resolve = func(context.Context, string) ([]netip.Addr, error) {
		t.Error("the localnet asked DNS")
		return []netip.Addr{netip.IPv6Loopback()}, nil
	}
	if _, err := local.Guard(context.Background(), lease, "echo"); err != nil || reached.Load() != 1 {
		t.Fatalf("a gateway of the localnet: %v, %d requests", err, reached.Load())
	}

	// Go reads the proxy of the environment once a process and never for loopback, so the test
	// checks the transport and the dialer themselves: neither takes a proxy.
	gateway, err := NewSenderGateway(provider, localGateway(server), chain, LocalnetChainID, address.Localnet, key)
	if err != nil {
		t.Fatal(err)
	}
	if gateway.transport().Proxy != nil || gateway.dialer(new(*handshakeConn)).Proxy != nil {
		t.Fatal("a proxy stands between the sender and the gateway")
	}
}

// A gateway the provider points anywhere gets a ClientHello and not a byte of the request until its
// certificate is the provider's on the chain.
func TestTheSenderSendsNothingBeforeTheCertificate(t *testing.T) {
	f := newSenderFixture(t)
	others := selfIssued(t, account(2).String(), 7)
	after := make(chan []byte, 1)
	another, _ := tcpListener(t, func(conn net.Conn) {
		server := tls.Server(conn, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{others}})
		if err := server.Handshake(); err != nil {
			after <- nil
			return
		}
		data, _ := io.ReadAll(server)
		after <- data
	})
	gateway, err := NewSenderGateway(f.provider, localURL(another), f.chain, LocalnetChainID, address.Localnet, f.key)
	if err != nil {
		t.Fatal(err)
	}
	gateway.dialTimeout = testDialTimeout

	if _, err := gateway.Guard(context.Background(), f.lease, "echo"); !errors.Is(err, ErrGatewaySilent) {
		t.Fatalf("a gateway with another certificate: %v", err)
	}
	if data := <-after; len(data) != 0 {
		t.Fatalf("a server with another certificate got %q", data)
	}
}

// The sender follows no redirect of a gateway: the answer is the gateway's own.
func TestTheSenderFollowsNoRedirect(t *testing.T) {
	rig := newSenderRig(t, func(w http.ResponseWriter, r *http.Request, _ cell.SenderRequest) {
		http.Redirect(w, r, "https://example.org/", http.StatusTemporaryRedirect)
	})

	answer, err := rig.gateway.Secrets(context.Background(), rig.lease, "echo", SenderTarget{Pod: "p", Run: senderRun}, []byte("package"))
	if err != nil || answer.Status != http.StatusTemporaryRedirect || rig.reached.Load() != 1 {
		t.Fatalf("%+v, %v, %d requests", answer, err, rig.reached.Load())
	}
}

// The header of an answer of the gateway is bounded, at a call and at the handshake of the stream
// of the cells: a header within the bound passes, one above it ends the call.
func TestTheHeaderOfAnAnswerOfTheGatewayIsBounded(t *testing.T) {
	upgrader := websocket.Upgrader{}
	for _, c := range []struct {
		name   string
		header int
		passes bool
	}{
		{"within the bound", mostHeaderBytes / 2, true},
		{"above the bound", mostHeaderBytes + 1, false},
	} {
		rig := newSenderRig(t, func(w http.ResponseWriter, r *http.Request, request cell.SenderRequest) {
			big := http.Header{"X-Long": {strings.Repeat("x", c.header)}}
			if request.Route != cell.SenderCells {
				w.Header()["X-Long"] = big["X-Long"]
				_, _ = w.Write([]byte(`{}`))
				return
			}
			conn, err := upgrader.Upgrade(w, r, big)
			if err != nil {
				return
			}
			defer conn.Close()
			_ = conn.WriteMessage(websocket.TextMessage, []byte(`{"synced":true}`))
			_, _, _ = conn.ReadMessage()
		})

		_, err := rig.gateway.Guard(context.Background(), rig.lease, "echo")
		if called := err == nil || !strings.Contains(err.Error(), "header"); called != c.passes {
			t.Errorf("%s: the call ended with %v", c.name, err)
		}
		cells, err := rig.gateway.Cells(context.Background(), rig.lease, "echo")
		if (err == nil) != c.passes {
			t.Fatalf("%s: the handshake of the stream ended with %v", c.name, err)
		}
		if err != nil {
			if !errors.Is(err, errHeaderTooLarge) {
				t.Errorf("%s: %v", c.name, err)
			}
			continue
		}
		if message := <-cells.Stream; !message.Synced {
			t.Errorf("%s: %+v", c.name, message)
		}
	}
}

// The bound of the header ends with the handshake: the stream of the cells reads far more than it
// in its messages, each within its own bound.
func TestTheStreamOfTheCellsReadsBeyondTheBoundOfTheHeader(t *testing.T) {
	upgrader := websocket.Upgrader{}
	message := []byte(`{"cell":{"service":"echo","pod":"echo-0","uid":"u","run":"` + senderRun + `","started":true,"ready":false,"guard":"awaiting_secrets"}}`)
	count := 4*mostHeaderBytes/len(message) + 1
	rig := newSenderRig(t, func(w http.ResponseWriter, r *http.Request, _ cell.SenderRequest) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		for range count {
			_ = conn.WriteMessage(websocket.TextMessage, message)
		}
		_ = conn.WriteMessage(websocket.TextMessage, []byte(`{"synced":true}`))
		_, _, _ = conn.ReadMessage()
	})

	cells, err := rig.gateway.Cells(context.Background(), rig.lease, "echo")
	if err != nil {
		t.Fatal(err)
	}
	for got := 0; ; got++ {
		next, ok := <-cells.Stream
		if !ok {
			t.Fatalf("the stream ended after %d messages: %s", got, <-cells.OnClose)
		}
		if next.Synced {
			if got != count {
				t.Fatalf("%d messages before synced, want %d", got, count)
			}
			return
		}
	}
}

// testDialTimeout is the time of a connection in the tests of its failures, and slack how much later
// than its moment a failure may end on a loaded machine.
const (
	testDialTimeout = 300 * time.Millisecond
	slack           = time.Second
)

// senderFixture is a provider with its certificate (own) on the chain, a lease of it and the key of
// a sender.
type senderFixture struct {
	provider sdk.AccAddress
	own      tls.Certificate
	chain    onChain
	key      ed25519.PrivateKey
	lease    mtypes.LeaseID
}

func newSenderFixture(t *testing.T) senderFixture {
	t.Helper()
	provider := account(1)
	own := selfIssued(t, provider.String(), 7)
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}

	return senderFixture{
		provider: provider,
		own:      own,
		chain:    onChain{provider.String() + "/7": own.Leaf},
		key:      key,
		lease:    mtypes.LeaseID{Owner: account(3).String(), DSeq: 1, GSeq: 1, OSeq: 1, Provider: provider.String()},
	}
}

// publicGateway is the gateway at https://gateway.example outside the localnet, with
// testDialTimeout: DNS answers for its host with resolve, and the sender connects to an address
// through at, which names the listener on loopback for it. connected gives each address the sender
// connected to.
func (f senderFixture) publicGateway(t *testing.T, resolve func(context.Context, string) ([]netip.Addr, error), at map[string]string) (gateway *SenderGateway, connected func() []string) {
	t.Helper()
	gateway, err := NewSenderGateway(f.provider, "https://gateway.example", f.chain, "aura-mainnet", address.Public, f.key)
	if err != nil {
		t.Fatal(err)
	}
	gateway.dialTimeout = testDialTimeout
	gateway.resolve = resolve
	var mu sync.Mutex
	var addresses []string
	gateway.connect = func(ctx context.Context, network, addr string) (net.Conn, error) {
		mu.Lock()
		addresses = append(addresses, addr)
		mu.Unlock()
		listener, ok := at[addr]
		if !ok {
			t.Errorf("a connection to %s", addr)
			return nil, errors.New("no listener")
		}
		return new(net.Dialer).DialContext(ctx, network, listener)
	}

	return gateway, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(addresses)
	}
}

// answer is DNS that gives texts for the host of the gateway.
func answer(texts ...string) func(context.Context, string) ([]netip.Addr, error) {
	return func(_ context.Context, host string) ([]netip.Addr, error) {
		if host != "gateway.example." {
			return nil, errors.New("no such host")
		}
		addrs := make([]netip.Addr, len(texts))
		for i, text := range texts {
			addrs[i] = netip.MustParseAddr(text)
		}
		return addrs, nil
	}
}

// tcpListener serves each connection on loopback with serve; accepted gives the address each
// connection came from, in the order of the accepts.
func tcpListener(t *testing.T, serve func(net.Conn)) (addr string, accepted <-chan string) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	from := make(chan string, 64)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			from <- conn.RemoteAddr().String()
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				serve(conn)
			}()
		}
	}()

	return listener.Addr().String(), from
}

// closedPort is an address on loopback where nothing listens.
func closedPort(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().String()
	_ = listener.Close()

	return addr
}

// localURL is the gateway of the localnet at the port of addr.
func localURL(addr string) string {
	return "https://localhost" + addr[strings.LastIndex(addr, ":"):]
}

// mute takes a connection and answers nothing until the sender closes it.
func mute(conn net.Conn) { _, _ = io.Copy(io.Discard, conn) }

// plain answers the ClientHello with bytes that are not TLS.
func plain(conn net.Conn) {
	_, _ = conn.Read(make([]byte, 1))
	_, _ = conn.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
}

// senderCalls are the public calls of a sender gateway, each to its first error.
var senderCalls = map[string]func(ctx context.Context, g *SenderGateway, lease mtypes.LeaseID) error{
	"guard": func(ctx context.Context, g *SenderGateway, lease mtypes.LeaseID) error {
		_, err := g.Guard(ctx, lease, "echo")
		return err
	},
	"quote": func(ctx context.Context, g *SenderGateway, lease mtypes.LeaseID) error {
		_, err := g.Quote(ctx, lease, "echo", SenderTarget{Pod: "echo-0", Run: senderRun}, quoteNonce())
		return err
	},
	"secrets": func(ctx context.Context, g *SenderGateway, lease mtypes.LeaseID) error {
		_, err := g.Secrets(ctx, lease, "echo", SenderTarget{Pod: "echo-0", Run: senderRun}, []byte("package"))
		return err
	},
	"cells": func(ctx context.Context, g *SenderGateway, lease mtypes.LeaseID) error {
		_, err := g.Cells(ctx, lease, "echo")
		return err
	},
}

// The sender connects to one address of the answer of DNS, the least, whatever its order, and to no
// other: a listener at another address of the host gets no connection, whether the least address
// refuses it or takes it and answers with no TLS.
func TestTheSenderConnectsToTheLeastAddressAlone(t *testing.T) {
	f := newSenderFixture(t)
	other, otherAccepted := tcpListener(t, mute)
	least, leastAccepted := tcpListener(t, plain)
	orders := [][]string{{"1.1.1.1", "8.8.8.8"}, {"8.8.8.8", "1.1.1.1"}}

	t.Run("calls", func(t *testing.T) {
		for name, at := range map[string]string{"refusing": closedPort(t), "with no TLS": least} {
			for _, order := range orders {
				for call, do := range senderCalls {
					t.Run(name+"/"+strings.Join(order, ",")+"/"+call, func(t *testing.T) {
						t.Parallel()
						gateway, connected := f.publicGateway(t, answer(order...), map[string]string{"1.1.1.1:443": at, "8.8.8.8:443": other})
						if err := do(context.Background(), gateway, f.lease); !errors.Is(err, ErrGatewaySilent) {
							t.Errorf("%v", err)
						}
						if got := connected(); !slices.Equal(got, []string{"1.1.1.1:443"}) {
							t.Errorf("the sender connected to %q", got)
						}
					})
				}
			}
		}
	})

	// The least address took a connection of each call; the other address took none, so the first
	// connection it accepts is one made here after all the calls.
	if t.Failed() {
		return
	}
	for range len(orders) * len(senderCalls) {
		select {
		case <-leastAccepted:
		case <-time.After(5 * time.Second):
			t.Fatal("the least address did not take a connection of each call")
		}
	}
	after, err := net.Dial("tcp", other)
	if err != nil {
		t.Fatal(err)
	}
	defer after.Close()
	if first := <-otherAccepted; first != after.LocalAddr().String() {
		t.Fatalf("the other address got a connection from %s", first)
	}
}

// Every failure of a connection to the gateway ends at its deadline, counted from before DNS, with
// ErrGatewaySilent alone and one error of each call, after one question to DNS: no answer of DNS, an
// answer the rules of an address refuse, a port that refuses, a silent one, one that answers the
// ClientHello with no TLS, and a handshake with a certificate that is not the provider's on the
// chain: another provider's, the name and serial of the provider's with another key, one the
// parser does not read, none at all, or the provider's own with another after it.
func TestEveryFailureOfAConnectionEndsAtItsDeadlineWithOneError(t *testing.T) {
	f := newSenderFixture(t)
	silent, _ := tcpListener(t, mute)
	notTLS, _ := tcpListener(t, plain)
	others := selfIssued(t, account(2).String(), 7)
	another, _ := tcpListener(t, func(conn net.Conn) {
		server := tls.Server(conn, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{others}})
		if server.Handshake() == nil {
			_, _ = io.Copy(io.Discard, server)
		}
	})
	own := f.own
	tlsServer := func(certificate tls.Certificate) string {
		addr, _ := tcpListener(t, func(conn net.Conn) {
			server := tls.Server(conn, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{certificate}})
			if server.Handshake() == nil {
				_, _ = io.Copy(io.Discard, server)
			}
		})
		return addr
	}
	// impostor has the name and the serial of the certificate of the provider on the chain, which
	// the querier gives for that serial, but bytes and a key of its own.
	impostor := tlsServer(selfIssued(t, f.provider.String(), 7))
	unread := tlsServer(tls.Certificate{Certificate: [][]byte{[]byte("not a certificate")}, PrivateKey: own.PrivateKey})
	empty := tlsServer(tls.Certificate{PrivateKey: own.PrivateKey})
	twice := tlsServer(tls.Certificate{Certificate: [][]byte{own.Certificate[0], others.Certificate[0]}, PrivateKey: own.PrivateKey})
	var many []string
	for n := range address.MostAddresses + 1 {
		many = append(many, netip.AddrFrom4([4]byte{8, 8, byte(n + 1), 8}).String())
	}
	public := answer("1.1.1.1")

	cases := map[string]struct {
		resolve func(context.Context, string) ([]netip.Addr, error)
		at      string
	}{
		"no answer of DNS":              {func(context.Context, string) ([]netip.Addr, error) { return nil, errors.New("no such host") }, ""},
		"no address":                    {answer(), ""},
		"an address that is not public": {answer("1.1.1.1", "10.0.0.1"), ""},
		"too many addresses":            {answer(many...), ""},
		"a port that refuses":           {public, closedPort(t)},
		"a silent port":                 {public, silent},
		"a port with no TLS":            {public, notTLS},
		"another certificate":           {public, another},
		"the serial with another key":   {public, impostor},
		"a certificate not read":        {public, unread},
		"no certificate":                {public, empty},
		"two certificates":              {public, twice},
	}
	var mu sync.Mutex
	errs := map[string][]string{}
	t.Run("calls", func(t *testing.T) {
		for name, c := range cases {
			for call, do := range senderCalls {
				t.Run(name+"/"+call, func(t *testing.T) {
					t.Parallel()
					var asked atomic.Int32
					gateway, _ := f.publicGateway(t, func(ctx context.Context, host string) ([]netip.Addr, error) {
						asked.Add(1)
						return c.resolve(ctx, host)
					}, map[string]string{"1.1.1.1:443": c.at})
					start := time.Now()
					err := do(context.Background(), gateway, f.lease)
					took := time.Since(start)
					if !errors.Is(err, ErrGatewaySilent) || took < testDialTimeout || took >= testDialTimeout+slack {
						t.Errorf("%v after %v", err, took)
					}
					if asked.Load() != 1 {
						t.Errorf("DNS asked %d times", asked.Load())
					}
					if err != nil {
						mu.Lock()
						errs[call] = append(errs[call], err.Error())
						mu.Unlock()
					}
				})
			}
		}
	})
	for call, texts := range errs {
		if len(texts) != len(cases) || len(slices.Compact(slices.Sorted(slices.Values(texts)))) != 1 {
			t.Errorf("%s: the errors differ: %q", call, texts)
		}
	}
}

// A context of the caller that ends before the deadline of the connection ends a failed call at its
// own end, with its own error, the same for a port that refuses and a silent one, through a call
// and through the stream of the cells.
func TestACallerThatEndsFirstEndsAFailedCallWithItsError(t *testing.T) {
	const caller = 200 * time.Millisecond
	f := newSenderFixture(t)
	silent, _ := tcpListener(t, mute)
	var mu sync.Mutex
	errs := map[string][]string{}
	t.Run("calls", func(t *testing.T) {
		for name, at := range map[string]string{"refusing": closedPort(t), "silent": silent} {
			for _, call := range []string{"guard", "cells"} {
				t.Run(name+"/"+call, func(t *testing.T) {
					t.Parallel()
					gateway, _ := f.publicGateway(t, answer("1.1.1.1"), map[string]string{"1.1.1.1:443": at})
					gateway.dialTimeout = caller + 3*slack
					start := time.Now()
					ctx, cancel := context.WithTimeout(context.Background(), caller)
					defer cancel()
					err := senderCalls[call](ctx, gateway, f.lease)
					took := time.Since(start)
					if !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrGatewaySilent) || took < caller || took >= caller+slack {
						t.Errorf("%v after %v", err, took)
					}
					if err != nil {
						mu.Lock()
						errs[call] = append(errs[call], err.Error())
						mu.Unlock()
					}
				})
			}
		}
	})
	for call, texts := range errs {
		if len(texts) != 2 || texts[0] != texts[1] {
			t.Errorf("%s: the errors differ: %q", call, texts)
		}
	}
}

// A gateway asks DNS once at each connection, whatever the connection before it gave: it keeps
// neither a good answer nor a bad one.
func TestTheSenderAsksDNSOnceAtEachConnection(t *testing.T) {
	f := newSenderFixture(t)
	server, reached := quoteServer(t, f.own, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"guard":[]}`))
	})
	var asked atomic.Int32
	var fail atomic.Bool
	gateway, _ := f.publicGateway(t, func(ctx context.Context, host string) ([]netip.Addr, error) {
		asked.Add(1)
		if fail.Load() {
			return nil, errors.New("no such host")
		}
		return answer("1.1.1.1")(ctx, host)
	}, map[string]string{"1.1.1.1:443": server.Listener.Addr().String()})

	for i, failing := range []bool{false, false, true, true, false, true} {
		fail.Store(failing)
		_, err := gateway.Guard(context.Background(), f.lease, "echo")
		if failing != errors.Is(err, ErrGatewaySilent) || failing == (err == nil) {
			t.Fatalf("connection %d: %v", i, err)
		}
		if asked.Load() != int32(i+1) {
			t.Fatalf("connection %d: DNS asked %d times in all", i, asked.Load())
		}
	}
	if reached.Load() != 3 {
		t.Fatalf("%d requests reached the gateway", reached.Load())
	}
}
