package v1alpha1

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"filippo.io/edwards25519"
)

type senderVector struct {
	Name    string `json:"name"`
	Request struct {
		ChainID string `json:"chain_id"`
		Lease   string `json:"lease"`
		Service string `json:"service"`
		Route   string `json:"route"`
		Pod     string `json:"pod"`
		Run     string `json:"run"`
		Body    string `json:"body"`
		Expires uint64 `json:"expires"`
	} `json:"request"`
	Method string `json:"method"`
	Target string `json:"target"`
	Signed string `json:"signed"`
}

func (v senderVector) request() SenderRequest {
	r := v.Request
	return SenderRequest{ChainID: r.ChainID, Lease: r.Lease, Service: r.Service, Route: SenderRoute(r.Route), Pod: r.Pod, Run: r.Run, Body: []byte(r.Body)}
}

func senderVectors(t *testing.T) (tags []string, cases []senderVector) {
	t.Helper()
	data, err := os.ReadFile("../../../testdata/cell/sender-request.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Tags  []string       `json:"tags"`
		Cases []senderVector `json:"cases"`
	}
	if err := json.Unmarshal(data, &file); err != nil || len(file.Cases) == 0 {
		t.Fatalf("%v %d", err, len(file.Cases))
	}

	return file.Tags, file.Cases
}

func senderPair(t *testing.T, seed byte) (ed25519.PrivateKey, SenderKey) {
	t.Helper()
	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize))
	key, err := ParseSenderKey(hex.EncodeToString(private[ed25519.SeedSize:]))
	if err != nil {
		t.Fatal(err)
	}

	return private, key
}

// Nadawca podpisuje bajty z wektorów niezależnego generatora, a nagłówek niesie termin i podpis.
func TestTheSenderSignsTheBytesOfTheVectors(t *testing.T) {
	tags, cases := senderVectors(t)
	if !slices.Contains(tags, SenderRequestTag) {
		t.Fatalf("no %s in %v", SenderRequestTag, tags)
	}
	for i, tag := range tags {
		for j, other := range tags {
			if i != j && strings.HasPrefix(tag, other) {
				t.Errorf("the tag %s begins with %s", tag, other)
			}
		}
	}
	private, key := senderPair(t, 1)
	for _, c := range cases {
		request, now := c.request(), time.Unix(int64(c.Request.Expires), 0).Add(-SenderRequestAhead)
		if got := hex.EncodeToString(request.signed(c.Request.Expires)); got != c.Signed {
			t.Errorf("%s: %s, want %s", c.Name, got, c.Signed)
		}
		header, err := request.Authorize(private, now)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		signed, _ := hex.DecodeString(c.Signed)
		want := append(binary.BigEndian.AppendUint64(nil, c.Request.Expires), ed25519.Sign(private, signed)...)
		if header != "Aura-Sender "+base64.StdEncoding.EncodeToString(want) {
			t.Errorf("%s: %s", c.Name, header)
		}
		read, err := ReadSenderAuthorization(header, now)
		if err != nil || !read.Signs(key, request) {
			t.Errorf("%s: %v, not signed", c.Name, err)
		}
		if target, err := request.Target(); err != nil || target != c.Target || request.Route.Method() != c.Method {
			t.Errorf("%s: %s %s %v, want %s %s", c.Name, request.Route.Method(), target, err, c.Method, c.Target)
		}
	}
}

// Podpis jest dla jednego żądania jednego klucza: zmiana każdego pola z osobna go unieważnia.
func TestASignatureOfTheSenderIsForOneRequestOnly(t *testing.T) {
	now := time.Unix(1766416000, 0)
	private, key := senderPair(t, 1)
	_, other := senderPair(t, 2)
	request := SenderRequest{ChainID: "c", Lease: "o/1/1/1/p", Service: "s", Route: SenderQuote, Pod: "s-0", Run: strings.Repeat("a", 32), Body: []byte("b")}
	header, err := request.Authorize(private, now)
	if err != nil {
		t.Fatal(err)
	}
	read, err := ReadSenderAuthorization(header, now)
	if err != nil || !read.Signs(key, request) {
		t.Fatalf("%v, not signed", err)
	}
	if read.Signs(other, request) || read.Signs(SenderKey{}, request) || (SenderAuthorization{}).Signs(key, request) {
		t.Error("another key or no signature passes")
	}
	for name, change := range map[string]func(*SenderRequest){
		"chain": func(r *SenderRequest) { r.ChainID = "d" }, "lease": func(r *SenderRequest) { r.Lease = "o/1/1/1/q" },
		"service": func(r *SenderRequest) { r.Service = "t" }, "route": func(r *SenderRequest) { r.Route = SenderSecrets },
		"pod": func(r *SenderRequest) { r.Pod = "s-1" }, "run": func(r *SenderRequest) { r.Run = strings.Repeat("b", 32) },
		"body": func(r *SenderRequest) { r.Body = []byte("c") },
	} {
		changed := request
		change(&changed)
		if read.Signs(key, changed) {
			t.Errorf("another %s passes", name)
		}
	}
	later := read
	later.expires++
	if later.Signs(key, request) {
		t.Error("another time passes")
	}
}

// Żądań z listy refused wektorów nadawca nie podpisuje, a brama ich nie przyjmuje.
func TestTheSenderRefusesTheRequestsOfTheVectors(t *testing.T) {
	data, err := os.ReadFile("../../../testdata/cell/sender-request.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Refused []senderVector `json:"refused"`
	}
	if err := json.Unmarshal(data, &file); err != nil || len(file.Refused) == 0 {
		t.Fatalf("%v %d", err, len(file.Refused))
	}
	private, key := senderPair(t, 1)
	for _, c := range file.Refused {
		request := c.request()
		if _, err := request.Authorize(private, time.Unix(1766416000, 0)); !errors.Is(err, ErrSenderRequest) {
			t.Errorf("%s: %v", c.Name, err)
		}
		if target, err := request.Target(); err == nil {
			t.Errorf("%s: goes to %s", c.Name, target)
		}
		authorization := SenderAuthorization{expires: 1}
		copy(authorization.signature[:], ed25519.Sign(private, request.signed(1)))
		if authorization.Signs(key, request) {
			t.Errorf("%s: the gateway takes it", c.Name)
		}
	}
}

// Termin żyje od podpisu do 60 s, z 30 s różnicy zegarów w obie strony.
func TestARequestOfTheSenderExpires(t *testing.T) {
	signed := time.Unix(1766416000, 0)
	private, _ := senderPair(t, 1)
	header, err := SenderRequest{ChainID: "c", Lease: "o/1/1/1/p", Service: "s", Route: SenderGuard}.Authorize(private, signed)
	if err != nil {
		t.Fatal(err)
	}
	for after, want := range map[time.Duration]error{
		-30 * time.Second: nil, 0: nil, 90 * time.Second: nil,
		-31 * time.Second: ErrSenderExpired, 91 * time.Second: ErrSenderExpired,
	} {
		if _, err := ReadSenderAuthorization(header, signed.Add(after)); !errors.Is(err, want) {
			t.Errorf("after %s: %v, want %v", after, err, want)
		}
	}
	for _, expires := range []uint64{0, 1 << 63, ^uint64(0)} {
		raw := append(binary.BigEndian.AppendUint64(nil, expires), make([]byte, 64)...)
		if _, err := ReadSenderAuthorization(SenderScheme+" "+base64.StdEncoding.EncodeToString(raw), signed); !errors.Is(err, ErrSenderExpired) {
			t.Errorf("%d: %v", expires, err)
		}
	}
}

// Nagłówek ma jedną formę.
func TestTheAuthorizationOfTheSenderHasOneForm(t *testing.T) {
	now := time.Unix(1766416000, 0)
	good := base64.StdEncoding.EncodeToString(append(binary.BigEndian.AppendUint64(nil, uint64(now.Unix())), make([]byte, 64)...))
	if _, err := ReadSenderAuthorization("Aura-Sender "+good, now); err != nil {
		t.Fatal(err)
	}
	for _, header := range []string{"", good, "Bearer " + good, "aura-sender " + good, "Aura-Sender  " + good, "Aura-Sender " + good + " ",
		"Aura-Sender " + good[:95] + "\n", "Aura-Sender " + good[:92], "Aura-Sender " + strings.Repeat("-", 96)} {
		if _, err := ReadSenderAuthorization(header, now); !errors.Is(err, ErrSenderHeader) {
			t.Errorf("%q: %v", header, err)
		}
	}
}

// Nadawca nie podpisuje, a brama nie przyjmuje żądania bez celu tam, gdzie trasa go bierze, ani
// z celem tam, gdzie nie.
func TestARequestOfTheSenderHasTheShapeOfItsRoute(t *testing.T) {
	private, key := senderPair(t, 1)
	run := strings.Repeat("a", 32)
	for name, r := range map[string]SenderRequest{
		"no chain":                {Lease: "o/1/1/1/p", Service: "s", Route: SenderGuard},
		"no lease":                {ChainID: "c", Service: "s", Route: SenderGuard},
		"a lease of four":         {ChainID: "c", Lease: "o/1/1/1", Service: "s", Route: SenderGuard},
		"a lease with a zero":     {ChainID: "c", Lease: "o/01/1/1/p", Service: "s", Route: SenderGuard},
		"a service up a path":     {ChainID: "c", Lease: "o/1/1/1/p", Service: "../s", Route: SenderGuard},
		"a pod up a path":         {ChainID: "c", Lease: "o/1/1/1/p", Service: "s", Route: SenderQuote, Pod: "../p", Run: run, Body: []byte("b")},
		"a pod with a line":       {ChainID: "c", Lease: "o/1/1/1/p", Service: "s", Route: SenderQuote, Pod: "p\n", Run: run, Body: []byte("b")},
		"no service":              {ChainID: "c", Lease: "o/1/1/1/p", Route: SenderGuard},
		"unknown route":           {ChainID: "c", Lease: "o/1/1/1/p", Service: "s", Route: "logs"},
		"an envelope of a pod":    {ChainID: "c", Lease: "o/1/1/1/p", Service: "s", Route: SenderGuard, Pod: "p"},
		"a stream of a run":       {ChainID: "c", Lease: "o/1/1/1/p", Service: "s", Route: SenderCells, Run: run},
		"a stream with a body":    {ChainID: "c", Lease: "o/1/1/1/p", Service: "s", Route: SenderCells, Body: []byte("b")},
		"a quote of no pod":       {ChainID: "c", Lease: "o/1/1/1/p", Service: "s", Route: SenderQuote, Run: run, Body: []byte("b")},
		"a quote of no run":       {ChainID: "c", Lease: "o/1/1/1/p", Service: "s", Route: SenderQuote, Pod: "p", Run: "r", Body: []byte("b")},
		"no package":              {ChainID: "c", Lease: "o/1/1/1/p", Service: "s", Route: SenderSecrets, Pod: "p", Run: run},
		"a package over the most": {ChainID: "c", Lease: "o/1/1/1/p", Service: "s", Route: SenderSecrets, Pod: "p", Run: run, Body: make([]byte, MostPackageBytes+1)},
	} {
		if _, err := r.Authorize(private, time.Unix(1766416000, 0)); !errors.Is(err, ErrSenderRequest) {
			t.Errorf("%s: %v", name, err)
		}
		authorization := SenderAuthorization{expires: 1}
		copy(authorization.signature[:], ed25519.Sign(private, r.signed(1)))
		if authorization.Signs(key, r) {
			t.Errorf("%s: the gateway takes it", name)
		}
		if target, err := r.Target(); err == nil {
			t.Errorf("%s: goes to %s", name, target)
		}
	}
}

// Klucz małego rzędu przyjąłby podpis każdego, a zapis z dużymi cyframi to drugi zapis tego samego.
func TestAKeyOfASenderIsNoPointOfSmallOrderAndHasLowerDigits(t *testing.T) {
	_, key := senderPair(t, 1)
	good := hex.EncodeToString(key.key)
	for name, text := range map[string]string{
		"the identity":       "01" + strings.Repeat("00", 31),
		"a point of order 4": strings.Repeat("00", 32),
		"a point of order 8": "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
		"not on the curve":   "02" + strings.Repeat("00", 31),
		"capital digits":     strings.ToUpper(good),
		"too short":          good[:62],
		"nothing":            "",
	} {
		if _, err := ParseSenderKey(text); !errors.Is(err, ErrSenderKey) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Tekst klucza jest ten sam co w Ruście, a zerowa wartość go nie ma.
func TestTheTextOfAKeyOfASenderIsThatOfTheFile(t *testing.T) {
	data, err := os.ReadFile("../../../testdata/cell/sender-key.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Keys []struct {
			Key  string `json:"key"`
			Text string `json:"text"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(data, &file); err != nil || len(file.Keys) == 0 {
		t.Fatalf("%d keys, %v", len(file.Keys), err)
	}
	for _, c := range file.Keys {
		key, err := ParseSenderKey(c.Key)
		if err != nil || key.String() != c.Text {
			t.Errorf("%s: %q %v, want %q", c.Key, key.String(), err, c.Text)
		}
		if _, err := ParseSenderKey(c.Text); !errors.Is(err, ErrSenderKey) {
			t.Errorf("%s: %v", c.Text, err)
		}
	}
	if text := (SenderKey{}).String(); text != "" {
		t.Errorf("no key has the text %q", text)
	}
}

// signature to podpis message skalarem secret, z punktem jednorazowym przesuniętym o extra.
func signature(t *testing.T, secret *edwards25519.Scalar, extra *edwards25519.Point, message []byte) (out [ed25519.SignatureSize]byte) {
	t.Helper()
	once, err := new(edwards25519.Scalar).SetUniformBytes(bytes.Repeat([]byte{7}, 64))
	if err != nil {
		t.Fatal(err)
	}
	point := new(edwards25519.Point).ScalarBaseMult(once)
	point.Add(point, extra)
	public := new(edwards25519.Point).ScalarBaseMult(secret).Bytes()
	hash := sha512.Sum512(slices.Concat(point.Bytes(), public, message))
	challenge, err := new(edwards25519.Scalar).SetUniformBytes(hash[:])
	if err != nil {
		t.Fatal(err)
	}
	copy(out[:32], point.Bytes())
	copy(out[32:], new(edwards25519.Scalar).MultiplyAdd(challenge, secret, once).Bytes())

	return out
}

// Klucz prywatny klucza zastępczego to 1, więc każdy umie nim podpisać. Brama bez koperty i tak odmawia.
func TestASignatureOfTheStandInKeyOpensNothing(t *testing.T) {
	one, err := new(edwards25519.Scalar).SetCanonicalBytes(append([]byte{1}, make([]byte, 31)...))
	if err != nil {
		t.Fatal(err)
	}
	request := SenderRequest{ChainID: "c", Lease: "o/1/1/1/p", Service: "s", Route: SenderGuard}
	read := SenderAuthorization{expires: 1, signature: signature(t, one, edwards25519.NewIdentityPoint(), request.signed(1))}
	if key, err := ParseSenderKey(hex.EncodeToString(standInKey)); err != nil || !read.Signs(key, request) {
		t.Fatalf("%v, the signature is not of the stand-in key", err)
	}
	if read.Signs(SenderKey{}, request) {
		t.Error("a gateway without a key takes the signature of the stand-in")
	}
}

// Podpis sprawdza ZIP-215, jak pakiet w Ruście: punkt jednorazowy z małą podgrupą przechodzi, choć
// crypto/ed25519 go odrzuca.
func TestTheSignatureIsCheckedByZIP215(t *testing.T) {
	secret, err := new(edwards25519.Scalar).SetUniformBytes(bytes.Repeat([]byte{9}, 64))
	if err != nil {
		t.Fatal(err)
	}
	small, err := new(edwards25519.Point).SetBytes(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	request := SenderRequest{ChainID: "c", Lease: "o/1/1/1/p", Service: "s", Route: SenderGuard}
	read := SenderAuthorization{expires: 1, signature: signature(t, secret, small, request.signed(1))}
	public := new(edwards25519.Point).ScalarBaseMult(secret).Bytes()
	key, err := ParseSenderKey(hex.EncodeToString(public))
	if err != nil || !read.Signs(key, request) || ed25519.Verify(public, request.signed(1), read.signature[:]) {
		t.Errorf("%v: not the rules of ZIP-215", err)
	}
}

// Nazwy i granice, które brama i nadawca mają wspólne, są te z pliku.
func TestTheNamesAndLimitsOfTheGatewayAreThoseOfTheFile(t *testing.T) {
	data, err := os.ReadFile("../../../testdata/cell/sender-request.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Refusals []GatewayRefusal `json:"refusals"`
		Ends     struct {
			Code    int      `json:"code"`
			Reasons []string `json:"reasons"`
		} `json:"ends"`
		Limits map[string]int64 `json:"limits"`
	}
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	limits := map[string]int64{
		"ahead_seconds": int64(SenderRequestAhead / time.Second), "skew_seconds": int64(SenderClockSkew / time.Second),
		"guard_answer_bytes": MostGuardAnswerBytes, "cells_message_bytes": MostCellsMessageBytes, "cell_answer_bytes": MostCellAnswerBytes, "cells_seconds": int64(CellsLongest / time.Second),
	}
	if !slices.Equal(file.Refusals, []GatewayRefusal{GatewaySender, GatewayExpired, GatewayRate}) || file.Ends.Code != CellsCloseCode ||
		!slices.Equal(file.Ends.Reasons, []string{CellsRenew, CellsGuardChanged}) || !maps.Equal(file.Limits, limits) {
		t.Errorf("%+v", file)
	}
	for value, want := range map[string]any{
		`{"cell":{"service":"s","pod":"p","uid":"u","run":"r","started":true,"ready":false,"guard":"unknown","gone":false}}`: CellsMessage{Cell: &CellEvent{Service: "s", Pod: "p", UID: "u", Run: "r", Started: true, Guard: GuardUnknown}},
		`{"guard":[{"name":"n","value":"v"}]}`: GuardAnswer{Guard: []GuardVar{{Name: "n", Value: "v"}}},
	} {
		if got, err := json.Marshal(want); err != nil || string(got) != value {
			t.Errorf("%s %v, want %s", got, err, value)
		}
	}
}

func TestAKeyOfAnotherLengthSignsNothing(t *testing.T) {
	request := SenderRequest{ChainID: "c", Lease: "o/1/1/1/p", Service: "s", Route: SenderGuard}
	if _, err := request.Authorize(make([]byte, 32), time.Unix(1766416000, 0)); !errors.Is(err, ErrSenderKey) {
		t.Error(err)
	}
}
