package rest

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"sync/atomic"
	"time"

	sdk "github.com/cosmos/cosmos-sdk/types"
	"github.com/gorilla/websocket"
	mtypes "pkg.akt.dev/go/node/market/v1"
	atls "pkg.akt.dev/go/util/tls"

	"github.com/next-mirrorboards-aura/aura-chain-sdk/aura/address"
	cell "github.com/next-mirrorboards-aura/aura-chain-sdk/aura/cell/v1alpha1"
)

// The routes of a sender of secrets at the gateway of a provider (FW-316, AF-Q307): every request
// signed with the key the envelope of the guard names (cell.SenderRequest), no token of a tenant.
// Every answer is the provider's to forge: the sender trusts only a report it checks and an accepted
// package with a proof of the key it holds.

// LocalnetChainID is the only aura chain on which the gateway of a provider is at localhost
// (address.Localnet): the localnet runs every provider on loopback. A sender names the reach of its
// chain itself, from its configuration, and NewSenderGateway refuses a reach that does not agree
// with the chain.
const LocalnetChainID = "aura-localnet"

// senderCallTimeout bounds one call of a sender to the gateway, the handshake of the stream
// included.
const senderCallTimeout = 30 * time.Second

// senderDialTimeout is the time of a connection to the gateway within a call, from before its
// question to DNS to the end of the handshake of TLS: every failure of the connection ends exactly
// then, before the call, with ErrGatewaySilent alone (dialTLS).
const senderDialTimeout = senderCallTimeout * 2 / 3

// mostHeaderBytes bounds the header of an answer of the gateway, the answer to the handshake of the
// stream of the cells included.
const mostHeaderBytes = 16 << 10

// errHeaderTooLarge is an answer to the handshake of the stream of the cells whose header does not
// end within mostHeaderBytes.
var errHeaderTooLarge = fmt.Errorf("the header of the answer of the gateway is above %d bytes", mostHeaderBytes)

// ErrGatewaySilent is every failure of a connection to the gateway (dialTLS): no answer of DNS, an
// answer the rules of an address (package address) refuse, a port that refuses, one that is silent
// and one that answers with no certificate of the provider. All of them end at the same moment of
// the connection with this one error, so that the moment and the outcome of a failed connection
// tell nothing of the network of the sender.
var ErrGatewaySilent = errors.New("the gateway of the provider does not answer as the provider")

// SenderGateway is the gateway of one provider as a sender calls it.
type SenderGateway struct {
	host     *url.URL
	provider sdk.AccAddress
	certs    atls.CertificateQuerier
	chainID  string
	key      ed25519.PrivateKey
	reach    address.Reach
	// now is the clock of the terms of requests; time.Now outside tests.
	now func() time.Time
	// resolve gives the addresses of a host, which dialTLS gives with a dot at its end;
	// net.DefaultResolver outside tests. The localnet never asks it.
	// connect opens TCP to the address address.Dial gives; net.Dialer outside tests, where it
	// takes a public address to a listener on loopback.
	// dialTimeout is senderDialTimeout outside tests.
	dialTimeout time.Duration
	resolve     func(ctx context.Context, host string) ([]netip.Addr, error)
	connect     func(ctx context.Context, network, address string) (net.Conn, error)
}

// NewSenderGateway is the gateway at gateway (the host URI of provider on the chain) of provider,
// for the sender with key on the aura chain chainID, which it signs into each request. reach comes
// from the configuration of the sender, as chainID does, and the two agree: address.Localnet only
// with LocalnetChainID, address.Public with every other chain. The host passes the rules of an
// address (address.CheckHost) at reach; the certificate of the gateway passes only as the
// provider's on the chain, never through WebPKI; no proxy of the environment stands between them.
//
// certs is the querier of the own trusted node of the sender, which gives a certificate only in its
// valid state: a certificate it gives is the one the gateway must show.
func NewSenderGateway(provider sdk.AccAddress, gateway string, certs atls.CertificateQuerier, chainID string, reach address.Reach, key ed25519.PrivateKey) (*SenderGateway, error) {
	uri, err := url.Parse(gateway)
	if err != nil {
		return nil, err
	}
	// The one form: the URI is the scheme and the host as they are written, so no percent-encoding,
	// user, path, query or fragment, and a port from 1 without a leading zero after a colon.
	if uri.Scheme != schemeHTTPS || (gateway != schemeHTTPS+"://"+uri.Host && gateway != schemeHTTPS+"://"+uri.Host+"/") || !onePort(uri) {
		return nil, fmt.Errorf("the gateway %q: want https://<host>[:<port>]", gateway)
	}
	switch {
	case reach == address.Localnet && chainID != LocalnetChainID:
		return nil, fmt.Errorf("the reach of the localnet with the chain %q", chainID)
	case reach == address.Public && chainID == LocalnetChainID:
		return nil, fmt.Errorf("a public reach with the chain %q", chainID)
	case reach != address.Localnet && reach != address.Public:
		return nil, fmt.Errorf("the reach %d", reach)
	}
	if err := address.CheckHost(uri.Hostname(), reach); err != nil {
		return nil, fmt.Errorf("the gateway %q: %w", gateway, err)
	}
	if provider.Empty() || certs == nil || chainID == "" || len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("a sender gateway needs a provider, its certificates, a chain and a key")
	}

	return &SenderGateway{
		host:        &url.URL{Scheme: schemeHTTPS, Host: uri.Host},
		provider:    provider,
		certs:       certs,
		chainID:     chainID,
		key:         key,
		reach:       reach,
		now:         time.Now,
		dialTimeout: senderDialTimeout,
		resolve: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		},
		connect: new(net.Dialer).DialContext,
	}, nil
}

// onePort says whether uri has no port (443) or one from 1 to 65535 in its one form, after a colon
// that is there for it alone.
func onePort(uri *url.URL) bool {
	port := uri.Port()
	if port == "" {
		return uri.Host == uri.Hostname()
	}
	number, err := strconv.ParseUint(port, 10, 16)

	return err == nil && number != 0 && port == strconv.FormatUint(number, 10)
}

// SenderTarget is the run of aura-cell a report and a package are for.
type SenderTarget struct {
	Pod string
	Run string
}

// CellAnswer is the answer to a call in the secrets domain as it came, with the gateway's own
// refusal (cell.HeaderGateway, empty when the status and body are aura-cell's) and the run that
// answered.
type CellAnswer struct {
	Status  int
	Body    []byte
	Gateway cell.GatewayRefusal
	Pod     string
	Run     string
}

// mostCellAnswerBytes bounds an answer of aura-cell to a package or a report in the secrets domain.
const mostCellAnswerBytes = 64 << 10

// Guard is the envelope of the guard of service in the Cell of lease; an answer of the gateway that
// is no envelope is a CellAnswer error with its refusal.
func (g *SenderGateway) Guard(ctx context.Context, lease mtypes.LeaseID, service string) ([]cell.GuardVar, error) {
	answer, err := g.call(ctx, lease, cell.SenderRequest{Service: service, Route: cell.SenderGuard}, "", cell.MostGuardAnswerBytes)
	if err != nil {
		return nil, err
	}
	if answer.Status != http.StatusOK || answer.Gateway != "" {
		return nil, SenderRefusal{Status: answer.Status, Gateway: answer.Gateway}
	}

	var guard cell.GuardAnswer
	decoder := json.NewDecoder(bytes.NewReader(answer.Body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&guard); err != nil || decoder.More() {
		return nil, errors.New("the answer of the gateway is not an envelope of a guard")
	}

	return guard.Guard, nil
}

// Quote asks target for a report in the secrets domain for nonce.
func (g *SenderGateway) Quote(ctx context.Context, lease mtypes.LeaseID, service string, target SenderTarget, nonce [64]byte) (CellAnswer, error) {
	body, err := json.Marshal(struct {
		Nonce []byte `json:"nonce"`
	}{nonce[:]})
	if err != nil {
		return CellAnswer{}, err
	}

	return g.call(ctx, lease, cell.SenderRequest{Service: service, Route: cell.SenderQuote, Pod: target.Pod, Run: target.Run, Body: body},
		contentTypeJSON, mostCellAnswerBytes)
}

// Secrets gives target the package pkg.
func (g *SenderGateway) Secrets(ctx context.Context, lease mtypes.LeaseID, service string, target SenderTarget, pkg []byte) (CellAnswer, error) {
	return g.call(ctx, lease, cell.SenderRequest{Service: service, Route: cell.SenderSecrets, Pod: target.Pod, Run: target.Run, Body: pkg},
		"application/octet-stream", mostCellAnswerBytes)
}

// SenderRefusal is a refusal of the gateway: its status and its own refusal (cell.HeaderGateway),
// empty when the status is not the gateway's own.
type SenderRefusal struct {
	Status  int
	Gateway cell.GatewayRefusal
}

func (r SenderRefusal) Error() string {
	if r.Gateway != "" {
		return fmt.Sprintf("the gateway refuses: %s", r.Gateway)
	}

	return fmt.Sprintf("the gateway answers %d", r.Status)
}

// request signs r for the gateway now and makes its HTTP request, with the method and the target
// of the very request it signs: a target made apart would differ from the signature, and the
// gateway would refuse it as of another sender.
func (g *SenderGateway) request(ctx context.Context, lease mtypes.LeaseID, r cell.SenderRequest, contentType string) (*http.Request, error) {
	r.ChainID, r.Lease = g.chainID, lease.String()
	authorization, err := r.Authorize(g.key, g.now())
	if err != nil {
		return nil, err
	}
	target, err := r.Target()
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, r.Route.Method(), g.host.String()+target, bytes.NewReader(r.Body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", authorization)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}

	return req, nil
}

// call makes one signed call and reads its answer up to most bytes.
func (g *SenderGateway) call(ctx context.Context, lease mtypes.LeaseID, r cell.SenderRequest, contentType string, most int) (CellAnswer, error) {
	if lease.Provider != g.provider.String() {
		return CellAnswer{}, errors.New("the lease is not of the provider of the gateway")
	}
	ctx, cancel := context.WithTimeout(ctx, senderCallTimeout)
	defer cancel()

	req, err := g.request(ctx, lease, r, contentType)
	if err != nil {
		return CellAnswer{}, err
	}
	// Each call has a transport of its own: a connection kept idle would stay open for the life of
	// a sender, one for each call.
	req.Close = true
	resp, err := (&http.Client{Transport: g.transport(), CheckRedirect: noRedirect}).Do(req)
	if err != nil {
		return CellAnswer{}, err
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	answer, err := io.ReadAll(io.LimitReader(resp.Body, int64(most)+1))
	if err != nil {
		return CellAnswer{}, err
	}
	if len(answer) > most {
		return CellAnswer{}, fmt.Errorf("the answer of the gateway is over %d bytes", most)
	}

	return CellAnswer{
		Status:  resp.StatusCode,
		Body:    answer,
		Gateway: cell.GatewayRefusal(resp.Header.Get(cell.HeaderGateway)),
		Pod:     resp.Header.Get(cell.HeaderCellPod),
		Run:     resp.Header.Get(cell.HeaderCellRun),
	}, nil
}

func noRedirect(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

// SenderCells is a stream of the state of the pods of one service (cell.CellsMessage, each valid).
// Stream ends when the stream does; OnClose then says why: cell.CellsRenew or cell.CellsGuardChanged
// only for a close of the gateway with cell.CellsCloseCode and that reason (no failure), anything
// else for a break.
type SenderCells struct {
	Stream  <-chan cell.CellsMessage
	OnClose <-chan string
}

// Cells streams the state of every pod of service in lease: first all of it up to a message
// synced, then at every change, until ctx ends or the gateway closes the stream. A message over
// cell.MostCellsMessageBytes or one that is not a valid cell.CellsMessage ends it.
func (g *SenderGateway) Cells(ctx context.Context, lease mtypes.LeaseID, service string) (*SenderCells, error) {
	if lease.Provider != g.provider.String() {
		return nil, errors.New("the lease is not of the provider of the gateway")
	}
	handshake, cancel := context.WithTimeout(ctx, senderCallTimeout)
	defer cancel()

	req, err := g.request(handshake, lease, cell.SenderRequest{Service: service, Route: cell.SenderCells}, "")
	if err != nil {
		return nil, err
	}
	endpoint := *req.URL
	endpoint.Scheme = schemeWSS
	var dialed *handshakeConn
	conn, response, err := g.dialer(&dialed).DialContext(handshake, endpoint.String(), http.Header{"Authorization": req.Header["Authorization"]})
	if err != nil {
		if errors.Is(err, websocket.ErrBadHandshake) && response != nil {
			_ = response.Body.Close()
			return nil, SenderRefusal{Status: response.StatusCode, Gateway: cell.GatewayRefusal(response.Header.Get(cell.HeaderGateway))}
		}

		return nil, err
	}
	// The handshake is over: from here the stream bounds each message, not the bytes in all.
	dialed.handshakeDone()
	conn.SetReadLimit(cell.MostCellsMessageBytes)
	if err := conn.SetReadDeadline(time.Now().Add(PingWait)); err != nil {
		_ = conn.Close()
		return nil, err
	}
	conn.SetPingHandler(func(string) error {
		if err := conn.WriteControl(websocket.PongMessage, nil, time.Now().Add(time.Second)); err != nil {
			return err
		}

		return conn.SetReadDeadline(time.Now().Add(PingWait))
	})

	stream := make(chan cell.CellsMessage)
	onClose := make(chan string, 1)
	// done ends the closer with the stream, not with ctx: a sender opens many streams in one ctx.
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
		case <-done:
		}
		_ = conn.Close()
	}()
	go func() {
		defer func() {
			close(stream)
			close(onClose)
			close(done)
		}()

		for {
			kind, message, err := conn.ReadMessage()
			if err != nil {
				var closed *websocket.CloseError
				switch {
				case errors.As(err, &closed) && closed.Code == cell.CellsCloseCode && (closed.Text == cell.CellsRenew || closed.Text == cell.CellsGuardChanged):
					onClose <- closed.Text
				case errors.As(err, &closed):
					onClose <- fmt.Sprintf("the gateway closed the stream with %d: %s", closed.Code, closed.Text)
				default:
					onClose <- err.Error()
				}
				return
			}
			if kind != websocket.TextMessage {
				onClose <- "a message of the stream that is not text"
				return
			}
			var read cell.CellsMessage
			decoder := json.NewDecoder(bytes.NewReader(message))
			decoder.DisallowUnknownFields()
			if err := decoder.Decode(&read); err != nil || decoder.More() || !read.Valid() {
				onClose <- "a message of the stream that is not a message of the cells"
				return
			}
			select {
			case stream <- read:
			case <-ctx.Done():
				return
			}
		}
	}()

	return &SenderCells{Stream: stream, OnClose: onClose}, nil
}

// dialer is the WebSocket dialer of the stream of the cells: no proxy, the checked address, the
// certificate of the provider on the chain, and a connection that reads at most mostHeaderBytes
// until the handshake is done; it puts that connection in dialed.
func (g *SenderGateway) dialer(dialed **handshakeConn) *websocket.Dialer {
	return &websocket.Dialer{
		Proxy: nil,
		NetDialTLSContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			conn, err := g.dialTLS(ctx, network, address)
			if err != nil {
				return nil, err
			}
			*dialed = newHandshakeConn(conn, mostHeaderBytes)
			return *dialed, nil
		},
		HandshakeTimeout: senderCallTimeout,
		ReadBufferSize:   cell.MostCellsMessageBytes,
	}
}

// transport is an HTTP transport to the gateway alone: no proxy, the checked address, the
// certificate of the provider on the chain.
func (g *SenderGateway) transport() *http.Transport {
	return &http.Transport{
		Proxy:          nil,
		DialTLSContext: g.dialTLS,
		// Only https exists; a plain connection never leaves the sender.
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("the sender calls the gateway only over TLS")
		},
		DisableKeepAlives:  true,
		ForceAttemptHTTP2:  false,
		DisableCompression: true,
		// The answers of the gateway are small; their header is never above this.
		MaxResponseHeaderBytes: mostHeaderBytes,
	}
}

// handshakeConn is a connection that reads at most a number of bytes until its handshake is done,
// and without a bound after it. The reader of the handshake may take a little of the stream with
// the header; the bound counts that too.
type handshakeConn struct {
	net.Conn
	// left is what the connection may still read; below zero once the handshake is done.
	left atomic.Int64
}

func newHandshakeConn(conn net.Conn, most int64) *handshakeConn {
	c := &handshakeConn{Conn: conn}
	c.left.Store(most)
	return c
}

func (c *handshakeConn) Read(p []byte) (int, error) {
	left := c.left.Load()
	if left < 0 {
		return c.Conn.Read(p)
	}
	if left == 0 {
		return 0, errHeaderTooLarge
	}
	if int64(len(p)) > left {
		p = p[:left]
	}
	n, err := c.Conn.Read(p)
	c.left.Add(-int64(n))
	return n, err
}

// handshakeDone lifts the bound: the stream bounds each of its messages.
func (c *handshakeConn) handshakeDone() {
	c.left.Store(-1)
}

// dialTLS connects to the one address of the host of the gateway the rules of an address give
// (address.Dial: 127.0.0.1 on the localnet with no DNS, elsewhere the least address from DNS when
// all are public), and checks the certificate of the provider on the chain in the handshake, before
// a byte of the request: no resumption of a session, no early data.
//
// The connection has one deadline, g.dialTimeout from its start, before DNS. Every failure of it
// (DNS, the rules, TCP, TLS) closes what it opened and ends at that deadline with ErrGatewaySilent
// alone, or earlier with the error of ctx when ctx ends first, whatever failed: the moment and the
// outcome of a failed connection tell nothing of the target.
func (g *SenderGateway) dialTLS(ctx context.Context, network, hostPort string) (net.Conn, error) {
	start := time.Now()
	host, port, err := net.SplitHostPort(hostPort)
	if err != nil {
		return nil, err
	}
	if host != g.host.Hostname() {
		return nil, fmt.Errorf("a connection to %q, not to the gateway", host)
	}
	deadline := start.Add(g.dialTimeout)
	dial, stop := context.WithDeadline(ctx, deadline)
	defer stop()
	if conn, err := g.handshake(dial, network, host, port); err == nil {
		return conn, nil
	}

	wait := time.NewTimer(time.Until(deadline))
	defer wait.Stop()
	select {
	case <-ctx.Done():
	case <-wait.C:
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	return nil, ErrGatewaySilent
}

// handshake is the connection of dialTLS up to its first failure, which it gives as it is: an error
// of DNS, a refusal of the rules, of TCP or of TLS. It leaves no socket open after a failure.
func (g *SenderGateway) handshake(ctx context.Context, network, host, port string) (net.Conn, error) {
	var resolved []netip.Addr
	if g.reach.Resolves() {
		var err error
		if resolved, err = g.resolve(ctx, host+"."); err != nil {
			return nil, err
		}
	}
	addr, err := address.Dial(host, g.reach, resolved)
	if err != nil {
		return nil, err
	}

	raw, err := g.connect(ctx, network, net.JoinHostPort(addr.String(), port))
	if err != nil {
		return nil, err
	}
	conn := tls.Client(raw, &tls.Config{
		MinVersion:             tls.VersionTLS13,
		ServerName:             host,
		InsecureSkipVerify:     true, // nolint: gosec // verifyOnChain checks the certificate
		VerifyPeerCertificate:  func(certificates [][]byte, _ [][]*x509.Certificate) error { return g.verifyOnChain(ctx, certificates) },
		NextProtos:             []string{"http/1.1"},
		SessionTicketsDisabled: true,
	})
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, err
	}

	return conn, nil
}

// verifyOnChain passes only one self-signed certificate of the provider of the gateway that is its
// valid certificate on the chain: never a certificate of WebPKI, never one of another provider.
func (g *SenderGateway) verifyOnChain(ctx context.Context, certificates [][]byte) error {
	if len(certificates) != 1 {
		return atls.CertificateInvalidError{Reason: atls.EmptyPeerCertificate}
	}
	leaf, err := x509.ParseCertificate(certificates[0])
	if err != nil {
		return err
	}
	if leaf.Subject.CommonName != g.provider.String() || leaf.Issuer.CommonName != leaf.Subject.CommonName {
		return atls.CertificateInvalidError{Cert: leaf, Reason: atls.InvalidCN}
	}
	if leaf.SerialNumber == nil {
		return atls.CertificateInvalidError{Cert: leaf, Reason: atls.InvalidSN}
	}

	onChain, _, err := g.certs.GetAccountCertificate(ctx, g.provider, leaf.SerialNumber)
	if err != nil || onChain == nil {
		return fmt.Errorf("%w: (%v)", atls.CertificateInvalidError{Cert: leaf, Reason: atls.Expired}, err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(onChain)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: time.Now(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
		return fmt.Errorf("%w: (%w)", atls.CertificateInvalidError{Cert: leaf, Reason: atls.Verify}, err)
	}

	return nil
}
