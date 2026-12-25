package v1alpha1_test

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"strings"
	"testing"

	v1alpha1 "github.com/next-mirrorboards-aura/aura-chain-sdk/aura/cell/v1alpha1"
)

// Skrót konfiguracji strażnika w Go to skrót z wektorów niezależnego generatora, które sprawdza
// też Rust: ten sam skrót, ta sama odmowa zmiennej, której skrót nie zna albo która stoi dwa razy,
// i ta sama lista zmiennych poza nim.
func TestTheHashOfTheConfigurationOfTheGuardIsThatOfTheVectors(t *testing.T) {
	data, err := os.ReadFile("../../../testdata/cell/guard-config.json")
	if err != nil {
		t.Fatal(err)
	}
	type result struct {
		Hash     string `json:"hash"`
		Refused  string `json:"refused"`
		Repeated string `json:"repeated"`
	}
	var vectors struct {
		Outside map[v1alpha1.GuardOf][]struct {
			Name string `json:"name"`
			Why  string `json:"why"`
		} `json:"outside"`
		Cases []struct {
			Name      string      `json:"name"`
			Variables [][2]string `json:"variables"`
			Cell      result      `json:"cell"`
			Shared    result      `json:"shared"`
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
		for guard, want := range map[v1alpha1.GuardOf]result{v1alpha1.GuardOfCell: c.Cell, v1alpha1.GuardOfShared: c.Shared} {
			hash, err := v1alpha1.GuardConfigHash(guard, variables)
			name, refusal := want.Refused, v1alpha1.ErrNotInTheHash
			if want.Repeated != "" {
				name, refusal = want.Repeated, v1alpha1.ErrRepeated
			}
			if name != "" {
				if !errors.Is(err, refusal) || !strings.HasPrefix(err.Error(), name+" ") {
					t.Errorf("%s of a %s: %x %v, want %s is %v", c.Name, guard, hash, err, name, refusal)
				}

				continue
			}
			if got := hex.EncodeToString(hash[:]); err != nil || got != want.Hash {
				t.Errorf("%s of a %s: %s %v, want %s", c.Name, guard, got, err, want.Hash)
			}
		}
	}

	outside := map[v1alpha1.GuardOf]map[string]string{}
	for guard, variables := range vectors.Outside {
		outside[guard] = map[string]string{}
		for _, variable := range variables {
			outside[guard][variable.Name] = variable.Why
		}
	}
	if !maps.EqualFunc(outside, v1alpha1.OutsideTheHash, maps.Equal[map[string]string, map[string]string]) {
		t.Errorf("outside the hash: %v, want %v", v1alpha1.OutsideTheHash, outside)
	}
}

// Skrót strażnika usługi obejmuje kopertę, punkty łańcuchów, stałe operatora i adres nasłuchu.
func TestTheConfigHashOfAServiceTakesItsEnvelopeTheEndpointsAndTheConstants(t *testing.T) {
	guard := v1alpha1.ServiceGuard{ServiceIdentity: "mania/echo", ServiceType: "xboards.echo.v1.Echo", CatalogVersion: 1,
		Port: 8091, Installation: "i", MirrorboardsChainID: "c", CheckpointHeight: 3, Epoch: 1}
	of := func(hash [32]byte, err error) [32]byte {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}

		return hash
	}
	endpoints := map[string]string{"AURA_GUARD_AURA": "10.0.2.2:9090", "AURA_GUARD_AURA_RPC": "10.0.2.2:26657", "AURA_GUARD_CHAIN": "10.0.2.2:9190"}
	variables := guard.Envelope()
	for _, endpoint := range v1alpha1.GuardEndpoints {
		variables = append(variables, v1alpha1.GuardVar{Name: endpoint.Name, Value: endpoints[endpoint.Name]})
	}
	variables = append(append(variables, v1alpha1.GuardConstants()...), v1alpha1.GuardListen)
	want := of(v1alpha1.GuardConfigHash(v1alpha1.GuardOfCell, variables))
	if of(guard.ConfigHash(endpoints)) != want || of(v1alpha1.CellGuardConfigHash(guard.Envelope(), endpoints)) != want {
		t.Fatal("the hash of the service is not that of its variables")
	}
	other := map[string]string{"AURA_GUARD_AURA": "10.0.2.3:9090", "AURA_GUARD_AURA_RPC": "10.0.2.2:26657", "AURA_GUARD_CHAIN": "10.0.2.2:9190"}
	if of(guard.ConfigHash(other)) == want {
		t.Fatal("another endpoint gives the same hash")
	}
	connected := append(guard.Envelope(), v1alpha1.GuardVar{Name: "AURA_CONNECTOR_LIST", Value: `[{"methods":["/aura.xs3.v1.Bucket/GetObject"],"name":"files","service":12,"target":"aura/xs3"}]`})
	if of(v1alpha1.CellGuardConfigHash(connected, endpoints)) == want {
		t.Fatal("a list of connections gives the same hash")
	}
	unknown := append(guard.Envelope(), v1alpha1.GuardVar{Name: "AURA_OTHER", Value: "1"})
	if _, err := v1alpha1.CellGuardConfigHash(unknown, endpoints); !errors.Is(err, v1alpha1.ErrNotInTheHash) {
		t.Fatalf("a variable the hash does not know: %v", err)
	}
	again := append(guard.Envelope(), v1alpha1.GuardVar{Name: "AURA_GUARD_AURA", Value: "10.0.2.2:9090"})
	if _, err := v1alpha1.CellGuardConfigHash(again, endpoints); !errors.Is(err, v1alpha1.ErrRepeated) {
		t.Fatalf("an endpoint in the envelope: %v", err)
	}
}
