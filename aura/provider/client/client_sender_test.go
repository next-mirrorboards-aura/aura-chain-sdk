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
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	mtypes "pkg.akt.dev/go/node/market/v1"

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
	rig.gateway, err = NewSenderGateway(provider, localGateway(rig.server), onChain{provider.String() + "/7": own.Leaf}, LocalnetChainID, key)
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
		gateway, err := NewSenderGateway(provider, localGateway(server), c.chain, LocalnetChainID, key)
		if err != nil {
			t.Fatal(err)
		}

		_, err = gateway.Guard(context.Background(), lease, "echo")
		if c.ok != (err == nil) || c.ok != (reached.Load() == 1) {
			t.Errorf("%s: %v, %d requests", c.name, err, reached.Load())
		}
	}

	server, reached := quoteServer(t, own, func(w http.ResponseWriter, _ *http.Request) {})
	gateway, err := NewSenderGateway(provider, localGateway(server), onChain{provider.String() + "/7": own.Leaf}, LocalnetChainID, key)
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

// Outside the localnet the sender calls no address the rules of an address refuse (package
// address), whatever the provider wrote: every address of the host from DNS is public, or none is
// called; the host URI is a name in its one form; only https gateways exist; a proxy of the
// environment never stands between the sender and the gateway. On the localnet it calls
// localhost at 127.0.0.1 and asks no DNS.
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
		gateway, err := NewSenderGateway(provider, "https://gateway.example"+port, chain, "aura-mainnet", key)
		if err != nil {
			t.Fatal(err)
		}
		var asked []string
		gateway.resolve = func(_ context.Context, host string) ([]netip.Addr, error) {
			asked = append(asked, host)
			return []netip.Addr{netip.MustParseAddr("93.184.215.14"), netip.MustParseAddr(private)}, nil
		}
		_, err = gateway.Guard(context.Background(), lease, "echo")
		if !errors.Is(err, ErrPrivateGateway) || strings.Contains(err.Error(), private) {
			t.Errorf("%s: %v", private, err)
		}
		if len(asked) != 1 || asked[0] != "gateway.example." {
			t.Errorf("%s: DNS asked for %q", private, asked)
		}
	}
	if reached.Load() != 0 {
		t.Fatalf("%d requests reached a private address", reached.Load())
	}

	// No answer of DNS and no address look like a private one: the provider learns nothing of
	// the names behind its host.
	for name, resolve := range map[string]func(context.Context, string) ([]netip.Addr, error){
		"no answer": func(context.Context, string) ([]netip.Addr, error) {
			return nil, errors.New("no such host internal.example")
		},
		"no address": func(context.Context, string) ([]netip.Addr, error) { return nil, nil },
	} {
		gateway, err := NewSenderGateway(provider, "https://gateway.example"+port, chain, "aura-mainnet", key)
		if err != nil {
			t.Fatal(err)
		}
		gateway.resolve = resolve
		if _, err := gateway.Guard(context.Background(), lease, "echo"); !errors.Is(err, ErrPrivateGateway) || strings.Contains(err.Error(), "internal") {
			t.Errorf("%s: %v", name, err)
		}
	}

	for _, url := range []string{
		"http://gateway.example", "https://", "https://user@gateway.example", "https://gateway.example/path",
		"https://gateway.example?q=1", "https://gateway.example#f", "https://provid%65r.example",
		"https://Gateway.example", "https://gateway.example.", "https://gateway", "https://127.0.0.1",
		"https://[::1]", "https://localhost", "https://gateway.example:0", "https://gateway.example:0443",
		"https://gateway.example:65536", "https://gateway.example:", " https://gateway.example",
	} {
		if _, err := NewSenderGateway(provider, url, chain, "aura-mainnet", key); err == nil {
			t.Errorf("the gateway %q", url)
		}
	}
	for _, url := range []string{"https://gateway.example", "https://gateway.example:443/", "https://gw-1.provider.example:65535"} {
		if _, err := NewSenderGateway(provider, url, chain, "aura-mainnet", key); err != nil {
			t.Errorf("the gateway %q: %v", url, err)
		}
	}
	for _, url := range []string{"https://gateway.example", "https://127.0.0.1" + port, "https://[::1]" + port} {
		if _, err := NewSenderGateway(provider, url, chain, LocalnetChainID, key); err == nil {
			t.Errorf("the gateway %q on the localnet", url)
		}
	}

	// The localnet asks no DNS: localhost is 127.0.0.1, where its provider listens.
	local, err := NewSenderGateway(provider, "https://provider.localhost"+port, chain, LocalnetChainID, key)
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
	gateway, err := NewSenderGateway(provider, localGateway(server), chain, LocalnetChainID, key)
	if err != nil {
		t.Fatal(err)
	}
	if gateway.transport().Proxy != nil || gateway.dialer(new(*handshakeConn)).Proxy != nil {
		t.Fatal("a proxy stands between the sender and the gateway")
	}
}

// A gateway the provider points anywhere gets a ClientHello and not a byte of the request until its
// certificate is the provider's on the chain, and the sender tells a closed port, a server with
// another certificate and one that answers with no TLS apart by nothing: the error is one.
func TestTheSenderSendsNothingBeforeTheCertificateAndTellsNoPort(t *testing.T) {
	provider := account(1)
	own := selfIssued(t, provider.String(), 7)
	others := selfIssued(t, account(2).String(), 7)
	chain := onChain{provider.String() + "/7": own.Leaf}
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	lease := mtypes.LeaseID{Owner: account(3).String(), DSeq: 1, GSeq: 1, OSeq: 1, Provider: provider.String()}

	// silent is the reason of a failed call, with no URL of the call.
	silent := func(err error) string {
		var call *url.Error
		if !errors.As(err, &call) {
			t.Fatalf("%v: no error of a call", err)
		}
		return call.Err.Error()
	}

	// serve answers each connection with serve and gives what the sender sent past the handshake.
	listen := func(serve func(net.Conn) []byte) (string, chan []byte) {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = listener.Close() })
		after := make(chan []byte, 8)
		go func() {
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				go func() {
					defer conn.Close()
					_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
					after <- serve(conn)
				}()
			}
		}()
		return "https://localhost" + listener.Addr().String()[strings.LastIndex(listener.Addr().String(), ":"):], after
	}

	another, seen := listen(func(conn net.Conn) []byte {
		server := tls.Server(conn, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{others}})
		if err := server.Handshake(); err != nil {
			return nil
		}
		data, _ := io.ReadAll(server)
		return data
	})
	plain, _ := listen(func(conn net.Conn) []byte {
		_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\n\r\n"))
		return nil
	})
	// mute takes the connection and answers nothing until the sender gives up.
	mute, _ := listen(func(conn net.Conn) []byte {
		_, _ = io.Copy(io.Discard, conn)
		return nil
	})

	var refusals []string
	for _, url := range []string{another, plain, mute} {
		gateway, err := NewSenderGateway(provider, url, chain, LocalnetChainID, key)
		if err != nil {
			t.Fatal(err)
		}
		gateway.dialTimeout = 300 * time.Millisecond
		_, err = gateway.Guard(context.Background(), lease, "echo")
		if !errors.Is(err, ErrGatewaySilent) {
			t.Fatalf("%s: %v", url, err)
		}
		refusals = append(refusals, silent(err))
	}
	if data := <-seen; len(data) != 0 {
		t.Fatalf("a server with another certificate got %q", data)
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().String()[strings.LastIndex(listener.Addr().String(), ":"):]
	_ = listener.Close()
	gateway, err := NewSenderGateway(provider, "https://localhost"+port, chain, LocalnetChainID, key)
	if err != nil {
		t.Fatal(err)
	}
	_, err = gateway.Guard(context.Background(), lease, "echo")
	if !errors.Is(err, ErrGatewaySilent) {
		t.Fatalf("a closed port: %v", err)
	}
	refusals = append(refusals, silent(err))
	for _, refusal := range refusals[1:] {
		if refusal != refusals[0] {
			t.Fatalf("the sender tells the ports apart: %q", refusals)
		}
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
