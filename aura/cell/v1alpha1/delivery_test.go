package v1alpha1_test

import (
	"encoding/json"
	"os"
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
		MostPackageBytes int               `json:"most_package_bytes"`
		Refusals         map[string]string `json:"refusals"`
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
