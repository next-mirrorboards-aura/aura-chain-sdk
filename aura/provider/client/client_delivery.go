package rest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/gorilla/websocket"
	mtypes "pkg.akt.dev/go/node/market/v1"

	cell "github.com/next-mirrorboards-aura/aura-chain-sdk/aura/cell/v1alpha1"
)

// The delivery of a state key to a cell through the gateway (K17 S7.3, cell.CellEvent and the
// headers of package v1alpha1). Every answer here is the provider's to forge: the caller trusts
// only a report it checks and an accepted package with a proof of the key it holds.

// mostCellAnswerBytes bounds an answer of aura-cell to a package or a report in the secrets domain.
const mostCellAnswerBytes = 64 << 10

// CellTarget is the run of aura-cell a report and a package are for.
type CellTarget struct {
	Service string
	Pod     string
	Run     string
}

func (t CellTarget) query() string {
	return url.Values{"service": {t.Service}, "pod": {t.Pod}, "run": {t.Run}}.Encode()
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

// SecretsQuote asks target for a report in the secrets domain for nonce.
func (c *client) SecretsQuote(ctx context.Context, id mtypes.LeaseID, target CellTarget, nonce [64]byte) (CellAnswer, error) {
	body, err := json.Marshal(struct {
		Nonce   []byte `json:"nonce"`
		Secrets bool   `json:"secrets"`
	}{nonce[:], true})
	if err != nil {
		return CellAnswer{}, err
	}

	return c.cellCall(ctx, AttestationQuotePath(id), target, contentTypeJSON, body)
}

// DeliverSecrets gives target the package.
func (c *client) DeliverSecrets(ctx context.Context, id mtypes.LeaseID, target CellTarget, pkg []byte) (CellAnswer, error) {
	if len(pkg) > cell.MostPackageBytes {
		return CellAnswer{}, fmt.Errorf("the package is over %d bytes", cell.MostPackageBytes)
	}

	return c.cellCall(ctx, AttestationSecretsPath(id), target, "application/octet-stream", pkg)
}

func (c *client) cellCall(ctx context.Context, path string, target CellTarget, contentType string, body []byte) (CellAnswer, error) {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, attestationQuoteTimeout)
		defer cancel()
	}

	uri, err := MakeURI(c.host, path)
	if err != nil {
		return CellAnswer{}, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, uri+"?"+target.query(), bytes.NewReader(body))
	if err != nil {
		return CellAnswer{}, err
	}
	req.Header.Set("Content-Type", contentType)
	// Each call has a transport of its own (NewReqClient): a connection kept idle would stay open
	// for the life of a sender, one for each call.
	req.Close = true
	if err := c.setAuth(req.Header); err != nil {
		return CellAnswer{}, err
	}

	resp, err := c.NewReqClient(ctx).Do(req)
	if err != nil {
		return CellAnswer{}, err
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	answer, err := io.ReadAll(io.LimitReader(resp.Body, mostCellAnswerBytes+1))
	if err != nil {
		return CellAnswer{}, err
	}
	if len(answer) > mostCellAnswerBytes {
		return CellAnswer{}, fmt.Errorf("the answer of the cell is over %d bytes", mostCellAnswerBytes)
	}

	return CellAnswer{
		Status:  resp.StatusCode,
		Body:    answer,
		Gateway: cell.GatewayRefusal(resp.Header.Get(cell.HeaderGateway)),
		Pod:     resp.Header.Get(cell.HeaderCellPod),
		Run:     resp.Header.Get(cell.HeaderCellRun),
	}, nil
}

// LeaseCells is the stream of the cells of a lease; OnClose says why it ended.
type LeaseCells struct {
	Stream  <-chan cell.CellEvent
	OnClose <-chan string
}

// LeaseCells streams the state of every pod of a cell of the lease, first as it is, then at every
// change, until ctx ends or the provider closes the stream.
func (c *client) LeaseCells(ctx context.Context, id mtypes.LeaseID) (*LeaseCells, error) {
	endpoint, err := url.Parse(c.host.String() + "/" + LeaseCellsPath(id))
	if err != nil {
		return nil, err
	}
	switch endpoint.Scheme {
	case schemeWSS, schemeHTTPS:
		endpoint.Scheme = schemeWSS
	default:
		return nil, fmt.Errorf("invalid uri scheme %s. supported schemes http|https|ws|wss", endpoint.Scheme)
	}

	header := make(http.Header)
	if err := c.setAuth(header); err != nil {
		return nil, err
	}
	conn, response, err := c.NewReqClient(ctx).DialContext(ctx, endpoint.String(), header)
	if err != nil {
		if errors.Is(err, websocket.ErrBadHandshake) {
			buf := &bytes.Buffer{}
			_, _ = io.Copy(buf, io.LimitReader(response.Body, mostCellAnswerBytes))

			return nil, ClientResponseError{Status: response.StatusCode, Message: buf.String()}
		}

		return nil, err
	}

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

	stream := make(chan cell.CellEvent)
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
				if errors.As(err, &closed) {
					onClose <- parseCloseMessage(err.Error())
				} else {
					onClose <- err.Error()
				}
				return
			}
			if kind != websocket.TextMessage {
				continue
			}
			var event cell.CellEvent
			if err := json.Unmarshal(message, &event); err != nil {
				onClose <- err.Error()
				return
			}
			select {
			case stream <- event:
			case <-ctx.Done():
				return
			}
		}
	}()

	return &LeaseCells{Stream: stream, OnClose: onClose}, nil
}
