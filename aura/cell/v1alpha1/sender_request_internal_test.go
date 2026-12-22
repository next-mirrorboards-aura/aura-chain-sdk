package v1alpha1

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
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

// Termin żyje od podpisu do 60 s, z 30 s różnicy zegarów w obie strony.
func TestARequestOfTheSenderExpires(t *testing.T) {
	signed := time.Unix(1766416000, 0)
	private, _ := senderPair(t, 1)
	header, err := SenderRequest{ChainID: "c", Lease: "l", Service: "s", Route: SenderGuard}.Authorize(private, signed)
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
		"no chain":             {Lease: "l", Service: "s", Route: SenderGuard},
		"no lease":             {ChainID: "c", Service: "s", Route: SenderGuard},
		"no service":           {ChainID: "c", Lease: "l", Route: SenderGuard},
		"unknown route":        {ChainID: "c", Lease: "l", Service: "s", Route: "logs"},
		"an envelope of a pod": {ChainID: "c", Lease: "l", Service: "s", Route: SenderGuard, Pod: "p"},
		"a stream of a run":    {ChainID: "c", Lease: "l", Service: "s", Route: SenderCells, Run: run},
		"a stream with a body": {ChainID: "c", Lease: "l", Service: "s", Route: SenderCells, Body: []byte("b")},
		"a quote of no pod":    {ChainID: "c", Lease: "l", Service: "s", Route: SenderQuote, Run: run, Body: []byte("b")},
		"a quote of no run":    {ChainID: "c", Lease: "l", Service: "s", Route: SenderQuote, Pod: "p", Run: "r", Body: []byte("b")},
		"no package":           {ChainID: "c", Lease: "l", Service: "s", Route: SenderSecrets, Pod: "p", Run: run},
		"a package over 4 KiB": {ChainID: "c", Lease: "l", Service: "s", Route: SenderSecrets, Pod: "p", Run: run, Body: make([]byte, MostPackageBytes+1)},
	} {
		if _, err := r.Authorize(private, time.Unix(1766416000, 0)); !errors.Is(err, ErrSenderRequest) {
			t.Errorf("%s: %v", name, err)
		}
		authorization := SenderAuthorization{expires: 1}
		copy(authorization.signature[:], ed25519.Sign(private, r.signed(1)))
		if authorization.Signs(key, r) {
			t.Errorf("%s: the gateway takes it", name)
		}
	}
}

// Klucz małego rzędu przyjąłby podpis każdego, a zapis z dużymi cyframi to drugi zapis tego samego.
func TestAKeyOfASenderIsAPointOfTheMainGroupInOneForm(t *testing.T) {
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

func TestThePathOfARouteOfTheSender(t *testing.T) {
	if path := SenderPath("akash1owner", 7, 1, 2, "cell", SenderQuote); path != "/sender/lease/akash1owner/7/1/2/cell/quote" {
		t.Error(path)
	}
}
