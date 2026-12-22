package v1alpha1_test

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	v1alpha1 "github.com/next-mirrorboards-aura/aura-chain-sdk/aura/cell/v1alpha1"
)

// Skrót konfiguracji strażnika w Go to skrót z wektorów niezależnego generatora, które sprawdza
// też Rust.
func TestTheHashOfTheConfigurationOfTheGuardIsThatOfTheVectors(t *testing.T) {
	data, err := os.ReadFile("../../../testdata/cell/guard-config.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		Cases []struct {
			Name      string      `json:"name"`
			Variables [][2]string `json:"variables"`
			Hash      string      `json:"hash"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(data, &vectors); err != nil || len(vectors.Cases) == 0 {
		t.Fatalf("%v %d", err, len(vectors.Cases))
	}
	for _, c := range vectors.Cases {
		variables := make([]v1alpha1.GuardVar, 0, len(c.Variables))
		for _, pair := range c.Variables {
			variables = append(variables, v1alpha1.GuardVar{Name: pair[0], Value: pair[1]})
		}
		hash := v1alpha1.GuardConfigHash(variables)
		if got := hex.EncodeToString(hash[:]); got != c.Hash {
			t.Errorf("%s: %s, want %s", c.Name, got, c.Hash)
		}
	}
}

// Skrót strażnika usługi obejmuje kopertę, punkty łańcuchów, stałe operatora i adres nasłuchu.
func TestTheConfigHashOfAServiceTakesItsEnvelopeTheEndpointsAndTheConstants(t *testing.T) {
	guard := v1alpha1.ServiceGuard{ServiceIdentity: "mania/echo", ServiceType: "xboards.echo.v1.Echo", CatalogVersion: 1,
		Port: 8091, Installation: "i", MirrorboardsChainID: "c", CheckpointHeight: 3, Epoch: 1}
	endpoints := map[string]string{"AURA_GUARD_AURA": "10.0.2.2:9090", "AURA_GUARD_AURA_RPC": "10.0.2.2:26657", "AURA_GUARD_CHAIN": "10.0.2.2:9190"}
	variables := guard.Envelope()
	for _, endpoint := range v1alpha1.GuardEndpoints {
		variables = append(variables, v1alpha1.GuardVar{Name: endpoint.Name, Value: endpoints[endpoint.Name]})
	}
	variables = append(append(variables, v1alpha1.GuardConstants()...), v1alpha1.GuardListen)
	if guard.ConfigHash(endpoints) != v1alpha1.GuardConfigHash(variables) || v1alpha1.CellGuardConfigHash(guard.Envelope(), endpoints) != v1alpha1.GuardConfigHash(variables) {
		t.Fatal("the hash of the service is not that of its variables")
	}
	other := map[string]string{"AURA_GUARD_AURA": "10.0.2.3:9090", "AURA_GUARD_AURA_RPC": "10.0.2.2:26657", "AURA_GUARD_CHAIN": "10.0.2.2:9190"}
	if guard.ConfigHash(endpoints) == guard.ConfigHash(other) {
		t.Fatal("another endpoint gives the same hash")
	}
}
