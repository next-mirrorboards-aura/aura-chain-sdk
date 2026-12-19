package rest

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"unicode/utf8"

	mtypes "pkg.akt.dev/go/node/market/v1"
)

// The message of a provider's error answer goes to the user's terminal: it keeps the text, new
// lines and tabs, and loses what would drive the terminal or hide text.
func TestTheProviderMessageCannotDriveTheTerminal(t *testing.T) {
	const bad = string(utf8.RuneError)

	for _, c := range []struct {
		name, body, want string
	}{
		{"text", "lease not found\n\tdseq 12", "lease not found\n\tdseq 12"},
		{"UTF-8", "dzień dobry", "dzień dobry"},
		{"an escape sequence", "\x1b]52;c;cGF5\x07\x1b[2J", bad + "]52;c;cGF5" + bad + bad + "[2J"},
		{"a carriage return", "ok\rFAIL", "ok" + bad + "FAIL"},
		{"a C1 control", "a\u009bb", "a" + bad + "b"},
		{"a bidi override", "a\u202eb\u2066c", "a" + bad + "b" + bad + "c"},
		{"bytes that are not UTF-8", "a\xffb", "a" + bad + "b"},
		{"DEL", "a\x7fb", "a" + bad + "b"},
	} {
		if got := responseError(http.StatusBadRequest, []byte(c.body)); got.Message != c.want || got.Status != http.StatusBadRequest {
			t.Errorf("%s: %d %q, want %q", c.name, got.Status, got.Message, c.want)
		}
	}

	long := responseError(http.StatusBadRequest, bytes.Repeat([]byte("x"), 4*errorMessageLimit))
	if !strings.HasPrefix(long.Message, strings.Repeat("x", errorMessageLimit)+"\n") || len(long.Message) > errorMessageLimit+64 {
		t.Errorf("a long answer gives a message of %d bytes", len(long.Message))
	}

	exact := responseError(http.StatusBadRequest, bytes.Repeat([]byte("x"), errorMessageLimit))
	if exact.Message != strings.Repeat("x", errorMessageLimit) {
		t.Errorf("an answer of the limit is cut: %d bytes", len(exact.Message))
	}
}

// The client's answers go through it: an error answer of the provider comes to the caller clean.
func TestTheClientGivesTheProviderMessageClean(t *testing.T) {
	provider := account(1)
	own := selfIssued(t, provider.String(), 7)
	chain := onChain{provider.String() + "/7": own.Leaf}
	lease := mtypes.LeaseID{Owner: account(3).String(), DSeq: 12, GSeq: 2, OSeq: 3, Provider: provider.String()}

	server, _ := quoteServer(t, own, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte("no quote\x1b[2J"))
	})

	client, err := NewClient(context.Background(), provider, WithProviderURL(server.URL), WithCertQuerier(chain), WithAuthToken("token of the tenant"))
	if err != nil {
		t.Fatal(err)
	}

	_, err = client.AttestationQuote(context.Background(), lease, quoteNonce())

	var refused ClientResponseError
	if !errors.As(err, &refused) || refused.Message != "no quote"+string(utf8.RuneError)+"[2J" {
		t.Fatalf("%v: %q", err, refused.Message)
	}
}

// A refused shell handshake gives the provider's answer the same way.
func TestTheShellGivesTheProviderMessageClean(t *testing.T) {
	provider := account(1)
	own := selfIssued(t, provider.String(), 7)
	chain := onChain{provider.String() + "/7": own.Leaf}
	lease := mtypes.LeaseID{Owner: account(3).String(), DSeq: 12, GSeq: 2, OSeq: 3, Provider: provider.String()}

	server, _ := quoteServer(t, own, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("\x1b[2J" + strings.Repeat("x", 4*errorMessageLimit)))
	})

	client, err := NewClient(context.Background(), provider, WithProviderURL(server.URL), WithCertQuerier(chain), WithAuthToken("token of the tenant"))
	if err != nil {
		t.Fatal(err)
	}

	err = client.LeaseShell(context.Background(), lease, "web", 0, []string{"sh"}, nil, io.Discard, io.Discard, false, nil)

	var refused ClientResponseError
	if !errors.As(err, &refused) || refused.Status != http.StatusForbidden || strings.ContainsRune(refused.Message, '\x1b') ||
		!strings.HasPrefix(refused.Message, string(utf8.RuneError)+"[2J") {
		t.Fatalf("%v: %d bytes", err, len(refused.Message))
	}
}
