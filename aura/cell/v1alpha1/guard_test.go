package v1alpha1_test

import (
	"encoding/json"
	"errors"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/next-mirrorboards-aura/aura-chain-sdk/aura/cell/v1alpha1"
)

// guardEnvironment to plik zmiennych strażnika, który przypina je też dla strażnika i aura-cell.
const guardEnvironment = "../../../testdata/cell/guard-environment.json"

// The variables of the guard in Go are the variables the file pins for the guard and aura-cell.
func TestTheGuardVariablesAreTheFileOfTheSDK(t *testing.T) {
	raw, err := os.ReadFile(guardEnvironment)
	if err != nil {
		t.Fatal(err)
	}

	var file struct {
		Envelope []string          `json:"envelope"`
		Operator map[string]string `json:"operator"`
		Cell     map[string]string `json:"cell"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}

	if !slices.Equal(v1alpha1.GuardEnvelopeNames, file.Envelope) {
		t.Errorf("envelope: Go %v, file %v", v1alpha1.GuardEnvelopeNames, file.Envelope)
	}

	if !slices.IsSorted(v1alpha1.GuardEnvelopeNames) {
		t.Error("the names of the envelope are not sorted")
	}

	operator := map[string]string{}
	for _, variable := range v1alpha1.GuardConstants() {
		operator[variable.Name] = variable.Value
	}

	if !maps.Equal(operator, file.Operator) {
		t.Errorf("operator: Go %v, file %v", operator, file.Operator)
	}

	cell := map[string]string{v1alpha1.GuardListen.Name: v1alpha1.GuardListen.Value}
	if !maps.Equal(cell, file.Cell) {
		t.Errorf("cell: Go %v, file %v", cell, file.Cell)
	}

	// Zmienna jest w jednym miejscu: koperta nie niesie stałych ani adresu nasłuchu.
	for name := range operator {
		if slices.Contains(file.Envelope, name) {
			t.Errorf("%s is in the envelope and a constant", name)
		}
	}

	if slices.Contains(file.Envelope, v1alpha1.GuardListen.Name) {
		t.Errorf("%s is in the envelope", v1alpha1.GuardListen.Name)
	}
}

// The token file of the guard lies in its own directory on the token volume, and the state on
// its own volume.
func TestTheGuardFilesLieOnTheirVolumes(t *testing.T) {
	if !strings.HasPrefix(v1alpha1.GuardTokenFile, v1alpha1.GuardTokenPath+"/guard/") {
		t.Error(v1alpha1.GuardTokenFile)
	}

	if strings.HasPrefix(v1alpha1.GuardStatePath, v1alpha1.GuardTokenPath) || strings.HasPrefix(v1alpha1.GuardTokenPath, v1alpha1.GuardStatePath) {
		t.Error("the state and the token share a path")
	}
}

// An envelope takes only its own variables, each once, with values an environment carries.
func TestAGuardEnvelopeTakesOnlyItsVariables(t *testing.T) {
	good := []v1alpha1.GuardVar{
		{Name: "AURA_GUARD_SERVICE", Value: "127.0.0.1:8091"},
		{Name: "KOREA_SERVER_LOG", Value: "info"},
		{Name: "AURA_GUARD_CHECKPOINT_HASH", Value: strings.Repeat("ab", 32)},
	}
	if err := v1alpha1.CheckGuard(good); err != nil {
		t.Fatal(err)
	}

	if err := v1alpha1.CheckGuard(nil); err != nil {
		t.Fatal(err)
	}

	for name, envelope := range map[string]struct {
		vars []v1alpha1.GuardVar
		want error
	}{
		"state":      {[]v1alpha1.GuardVar{{Name: "AURA_GUARD_STATE", Value: "/tmp"}}, v1alpha1.ErrGuardName},
		"state key":  {[]v1alpha1.GuardVar{{Name: "AURA_GUARD_STATE_KEY", Value: "ab"}}, v1alpha1.ErrGuardName},
		"listen":     {[]v1alpha1.GuardVar{{Name: "KOREA_SERVER_LISTEN", Value: "[::]:1"}}, v1alpha1.ErrGuardName},
		"token file": {[]v1alpha1.GuardVar{{Name: "KOREA_CALLER_GUARD_TOKEN_FILE", Value: "/tmp/t"}}, v1alpha1.ErrGuardName},
		"cell":       {[]v1alpha1.GuardVar{{Name: "AURA_CELL_PORT", Value: "1"}}, v1alpha1.ErrGuardName},
		"other":      {[]v1alpha1.GuardVar{{Name: "PATH", Value: "/bin"}}, v1alpha1.ErrGuardName},
		"lower case": {[]v1alpha1.GuardVar{{Name: "aura_guard_service", Value: "x"}}, v1alpha1.ErrGuardName},
		"twice":      {[]v1alpha1.GuardVar{{Name: "AURA_GUARD_EPOCH", Value: "1"}, {Name: "AURA_GUARD_EPOCH", Value: "2"}}, v1alpha1.ErrGuardTwice},
		"nul":        {[]v1alpha1.GuardVar{{Name: "AURA_GUARD_CHAIN_ID", Value: "a\x00b"}}, v1alpha1.ErrGuardValue},
		"reference":  {[]v1alpha1.GuardVar{{Name: "AURA_GUARD_SERVICE_IDENTITY", Value: "$(AURA_CELL_LEASE)"}}, v1alpha1.ErrGuardValue},
		"dollars":    {[]v1alpha1.GuardVar{{Name: "AURA_GUARD_CHAIN_ID", Value: "a$$b"}}, v1alpha1.ErrGuardValue},
		"long":       {[]v1alpha1.GuardVar{{Name: "AURA_GUARD_CHAIN_ID", Value: strings.Repeat("a", v1alpha1.GuardValueLength+1)}}, v1alpha1.ErrGuardValue},
	} {
		if err := v1alpha1.CheckGuard(envelope.vars); !errors.Is(err, envelope.want) {
			t.Errorf("%s: %v", name, err)
		}
	}

	longest := []v1alpha1.GuardVar{{Name: "AURA_GUARD_CHAIN_ID", Value: strings.Repeat("a", v1alpha1.GuardValueLength)}}
	if err := v1alpha1.CheckGuard(longest); err != nil {
		t.Error(err)
	}
}

// The environment of the guard in aura-cell is the envelope and the constants, sorted, and
// leaves the envelope it was given as it was.
func TestTheGuardEnvironmentIsTheEnvelopeAndTheConstants(t *testing.T) {
	// Z zapasem pojemności: dopisanie do koperty w miejscu zmieniłoby tablicę wołającego.
	envelope := make([]v1alpha1.GuardVar, 0, 8)
	envelope = append(envelope,
		v1alpha1.GuardVar{Name: "KOREA_SERVER_LOG", Value: "info"},
		v1alpha1.GuardVar{Name: "AURA_GUARD_SERVICE", Value: "127.0.0.1:8091"},
	)
	given := slices.Clone(envelope)

	want := []v1alpha1.GuardVar{
		{Name: "AURA_GUARD_SERVICE", Value: "127.0.0.1:8091"},
		{Name: "AURA_GUARD_STATE", Value: "/var/lib/aura-guard"},
		{Name: "KOREA_CALLER_GUARD_TOKEN_FILE", Value: "/run/aura-guard/guard/token"},
		{Name: "KOREA_SERVER_LOG", Value: "info"},
	}
	if got := v1alpha1.GuardEnvironment(envelope); !slices.Equal(got, want) {
		t.Errorf("got %v", got)
	}

	if !slices.Equal(envelope, given) || !slices.Equal(envelope[:cap(envelope)][:len(given)], given) ||
		envelope[:cap(envelope)][len(given)] != (v1alpha1.GuardVar{}) {
		t.Errorf("the envelope changed: %v", envelope)
	}
}
