package v1alpha1_test

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"slices"
	"testing"

	"github.com/next-mirrorboards-aura/aura-chain-sdk/aura/cell/v1alpha1"
)

// guardEnvelopeVectors to plik kopert strażnika wspólny dla Go i Rusta.
const guardEnvelopeVectors = "../../../testdata/cell/guard-envelope.json"

type guardEnvelopeCase struct {
	Name  string `json:"name"`
	Guard struct {
		ServiceIdentity     string `json:"service_identity"`
		ServiceType         string `json:"service_type"`
		CatalogVersion      uint64 `json:"catalog_version"`
		WorkloadDigest      string `json:"workload_digest"`
		Port                uint16 `json:"port"`
		Installation        string `json:"installation"`
		MirrorboardsChainID string `json:"mirrorboards_chain_id"`
		CheckpointHeight    uint64 `json:"checkpoint_height"`
		CheckpointHash      string `json:"checkpoint_hash"`
		Sender              string `json:"sender"`
		Epoch               uint64 `json:"epoch"`
	} `json:"guard"`
	Envelope [][2]string `json:"envelope"`
}

func key(t *testing.T, text string) [32]byte {
	t.Helper()

	var key [32]byte
	if n, err := hex.Decode(key[:], []byte(text)); err != nil || n != len(key) {
		t.Fatalf("%q is no 32 bytes in hex: %v", text, err)
	}

	return key
}

// The envelope of every vector is the one ServiceGuard gives, its names are the variables of the
// envelope the tenant gives (the envelope names without the chain endpoints and the defaults of
// the guard), and with the endpoints of a provider it is an envelope the guard takes.
func TestTheEnvelopeOfAServiceIsTheOneOfTheVectors(t *testing.T) {
	data, err := os.ReadFile(guardEnvelopeVectors)
	if err != nil {
		t.Fatal(err)
	}

	var vectors struct {
		Cases []guardEnvelopeCase `json:"cases"`
	}
	if err := json.Unmarshal(data, &vectors); err != nil || len(vectors.Cases) == 0 {
		t.Fatalf("%s: %v", guardEnvelopeVectors, err)
	}

	for _, c := range vectors.Cases {
		g := c.Guard
		envelope := v1alpha1.ServiceGuard{
			ServiceIdentity:     g.ServiceIdentity,
			ServiceType:         g.ServiceType,
			CatalogVersion:      g.CatalogVersion,
			WorkloadDigest:      key(t, g.WorkloadDigest),
			Port:                g.Port,
			Installation:        g.Installation,
			MirrorboardsChainID: g.MirrorboardsChainID,
			CheckpointHeight:    g.CheckpointHeight,
			CheckpointHash:      key(t, g.CheckpointHash),
			Sender:              key(t, g.Sender),
			Epoch:               g.Epoch,
		}.Envelope()

		want := make([]v1alpha1.GuardVar, 0, len(c.Envelope))
		for _, pair := range c.Envelope {
			want = append(want, v1alpha1.GuardVar{Name: pair[0], Value: pair[1]})
		}
		if !slices.Equal(envelope, want) {
			t.Errorf("%s: %v, want %v", c.Name, envelope, want)
		}

		var names, tenant []string
		for _, v := range envelope {
			names = append(names, v.Name)
		}
		for _, name := range v1alpha1.GuardRequired {
			if !slices.ContainsFunc(v1alpha1.GuardEndpoints, func(e v1alpha1.GuardEndpoint) bool { return e.Name == name }) {
				tenant = append(tenant, name)
			}
		}
		if !slices.Equal(names, tenant) {
			t.Errorf("%s: the names %v, want the required ones without the endpoints %v", c.Name, names, tenant)
		}

		full := slices.Clone(envelope)
		for _, endpoint := range v1alpha1.GuardEndpoints {
			full = append(full, v1alpha1.GuardVar{Name: endpoint.Name, Value: "192.0.2.7:9090"})
		}
		slices.SortFunc(full, func(a, b v1alpha1.GuardVar) int {
			if a.Name < b.Name {
				return -1
			}
			if a.Name > b.Name {
				return 1
			}
			return 0
		})
		if err := v1alpha1.CheckGuard(full); err != nil {
			t.Errorf("%s: the guard does not take it with the endpoints: %v", c.Name, err)
		}
	}
}
