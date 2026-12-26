package v1alpha1_test

import (
	"bytes"
	"encoding/json"
	"maps"
	"os"
	"slices"
	"testing"

	v1alpha1 "github.com/next-mirrorboards-aura/aura-chain-sdk/aura/cell/v1alpha1"
)

// Zbiór odmów Go to zbiór z pliku, który czyta też aura-cell.
func TestTheRefusalsAndThePackageLimitAreThoseOfTheSharedFile(t *testing.T) {
	data, err := os.ReadFile("../../../testdata/cell/delivery.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		MostPackageBytes int                       `json:"most_package_bytes"`
		GuardStages      []v1alpha1.GuardStage     `json:"guard_stages"`
		ConnectorStages  []v1alpha1.ConnectorStage `json:"connector_stages"`
		GatewayHeaders   map[string]string         `json:"gateway_headers"`
		GatewayRefusals  []v1alpha1.GatewayRefusal `json:"gateway_refusals"`
		Refusals         map[string]string         `json:"refusals"`
	}
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	kinds := map[string]v1alpha1.Kind{
		"transient": v1alpha1.KindTransient, "permanent": v1alpha1.KindPermanent,
		"held": v1alpha1.KindHeld, "clock_skew": v1alpha1.KindClockSkew,
	}
	if file.MostPackageBytes != v1alpha1.MostPackageBytes {
		t.Fatalf("the file has packages up to %d bytes, Go %d", file.MostPackageBytes, v1alpha1.MostPackageBytes)
	}
	if !slices.Equal(file.GuardStages, v1alpha1.GuardStages) {
		t.Fatalf("the file has the stages %v, Go %v", file.GuardStages, v1alpha1.GuardStages)
	}
	if !slices.Equal(file.ConnectorStages, v1alpha1.ConnectorStages) {
		t.Fatalf("the file has the stages of the connector %v, Go %v", file.ConnectorStages, v1alpha1.ConnectorStages)
	}
	headers := map[string]string{"pod": v1alpha1.HeaderCellPod, "run": v1alpha1.HeaderCellRun, "refusal": v1alpha1.HeaderGateway}
	if !maps.Equal(file.GatewayHeaders, headers) {
		t.Fatalf("the file has the headers %v, Go %v", file.GatewayHeaders, headers)
	}
	if refusals := []v1alpha1.GatewayRefusal{v1alpha1.GatewayNoCell, v1alpha1.GatewayCellRestarted}; !slices.Equal(file.GatewayRefusals, refusals) {
		t.Fatalf("the file has the refusals of the gateway %v, Go %v", file.GatewayRefusals, refusals)
	}
	if len(file.Refusals) != len(v1alpha1.Refusals) {
		t.Fatalf("the file has %d refusals, Go %d", len(file.Refusals), len(v1alpha1.Refusals))
	}
	for code, kind := range file.Refusals {
		want, ok := kinds[kind]
		if !ok {
			t.Fatalf("%s: unknown kind %q", code, kind)
		}
		if got, ok := v1alpha1.Refusals[v1alpha1.Refusal(code)]; !ok || got != want {
			t.Errorf("%s: Go has %v, the file %s", code, got, kind)
		}
	}
}

func TestARefusalIsReadFromItsCodeAndAnUnknownOneIsNotPermanent(t *testing.T) {
	for _, c := range []struct {
		text  string
		code  v1alpha1.Refusal
		kind  v1alpha1.Kind
		known bool
	}{
		{"sender: the package is not from the sender this cell takes", v1alpha1.RefusalSender, v1alpha1.KindPermanent, true},
		{"recipient_key", v1alpha1.RefusalRecipientKey, v1alpha1.KindTransient, true},
		{"key_held: the guard holds a key", v1alpha1.RefusalKeyHeld, v1alpha1.KindHeld, true},
		{"issued_later: x", v1alpha1.RefusalIssuedLater, v1alpha1.KindClockSkew, true},
		{"recipient: key", "recipient", 0, false},
		{"", "", 0, false},
	} {
		code, kind, known := v1alpha1.ParseRefusal(c.text)
		if code != c.code || kind != c.kind || known != c.known {
			t.Errorf("%q: %q %v %v", c.text, code, kind, known)
		}
	}
}

func TestTheRunOfAuraCellHidesItsContainerAndChangesWithIt(t *testing.T) {
	a, b := v1alpha1.RunOf("containerd://1"), v1alpha1.RunOf("containerd://2")
	if len(a) != 32 || a == b || a != v1alpha1.RunOf("containerd://1") {
		t.Fatalf("%s %s", a, b)
	}
}

func TestARunIsOnlyWhatRunOfGives(t *testing.T) {
	if !v1alpha1.IsRun(v1alpha1.RunOf("containerd://1")) {
		t.Fatal("a run of RunOf is no run")
	}
	for _, run := range []string{"", "0123456789abcdef0123456789abcde", "0123456789abcdef0123456789abcdef0",
		"0123456789ABCDEF0123456789abcdef", "0123456789abcdef0123456789abcdeg", "app=echo,x=y0123456789abcdef012"} {
		if v1alpha1.IsRun(run) {
			t.Errorf("%q is a run", run)
		}
	}
}

// Klucza czeka tylko działająca komórka, której strażnik sam to mówi; nieznany stan to nie prośba.
func TestOnlyACellWhoseGuardAwaitsItsKeyTakesOne(t *testing.T) {
	for _, stage := range append([]v1alpha1.GuardStage{v1alpha1.GuardUnknown, ""}, v1alpha1.GuardStages...) {
		event := v1alpha1.CellEvent{Started: true, Guard: stage}
		if event.AwaitsKey() != (stage == v1alpha1.GuardAwaitingSecrets) {
			t.Errorf("%q: %v", stage, event.AwaitsKey())
		}
	}
	for _, event := range []v1alpha1.CellEvent{{Guard: v1alpha1.GuardAwaitingSecrets}, {Started: true, Gone: true, Guard: v1alpha1.GuardAwaitingSecrets}} {
		if event.AwaitsKey() {
			t.Errorf("%+v takes a key", event)
		}
	}
	if v1alpha1.GuardStageOf("unbound") != v1alpha1.GuardUnbound || v1alpha1.GuardStageOf("other") != v1alpha1.GuardUnknown || v1alpha1.GuardStageOf("") != v1alpha1.GuardUnknown {
		t.Error("a name outside /info is not unknown")
	}
}

// Zdarzenia pliku, które czyta też nadawca, mają w Go ten sam zapis, a prośba o raport ten sam wynik.
func TestTheEventsOfTheStreamOfCellsAreThoseOfTheFile(t *testing.T) {
	data, err := os.ReadFile("../../../testdata/cell/sender-request.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Events []struct {
			Name      string          `json:"name"`
			Message   json.RawMessage `json:"message"`
			AwaitsKey bool            `json:"awaits_key"`
		} `json:"events"`
	}
	if err := json.Unmarshal(data, &file); err != nil || len(file.Events) == 0 {
		t.Fatalf("%d events, %v", len(file.Events), err)
	}
	for _, event := range file.Events {
		decoder := json.NewDecoder(bytes.NewReader(event.Message))
		decoder.DisallowUnknownFields()
		var message v1alpha1.CellsMessage
		if err := decoder.Decode(&message); err != nil || !message.Valid() {
			t.Errorf("%s: %+v %v", event.Name, message, err)
			continue
		}
		var want bytes.Buffer
		if err := json.Compact(&want, event.Message); err != nil {
			t.Fatal(err)
		}
		if got, err := json.Marshal(message); err != nil || string(got) != want.String() {
			t.Errorf("%s: %s %v, want %s", event.Name, got, err, want.String())
		}
		if awaits := message.Cell != nil && message.Cell.AwaitsKey(); awaits != event.AwaitsKey {
			t.Errorf("%s: asks for a report: %v", event.Name, awaits)
		}
	}
}

// Wiadomość strumienia mówi jedno: stan poda albo koniec stanu otwarcia.
func TestAMessageOfTheStreamOfCellsHasOneField(t *testing.T) {
	event := v1alpha1.CellEvent{Pod: "p"}
	for _, c := range []struct {
		message v1alpha1.CellsMessage
		want    bool
	}{{v1alpha1.CellsMessage{Cell: &event}, true}, {v1alpha1.CellsMessage{Synced: true}, true}, {v1alpha1.CellsMessage{}, false}, {v1alpha1.CellsMessage{Cell: &event, Synced: true}, false}} {
		if c.message.Valid() != c.want {
			t.Errorf("%+v: %v", c.message, c.message.Valid())
		}
	}
	if synced, err := json.Marshal(v1alpha1.CellsMessage{Synced: true}); err != nil || string(synced) != `{"synced":true}` {
		t.Errorf("%s %v", synced, err)
	}
}
