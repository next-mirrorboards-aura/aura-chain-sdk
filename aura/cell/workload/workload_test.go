package workload_test

import (
	"crypto/sha256"
	"encoding/json"
	"slices"
	"testing"

	sdk "github.com/cosmos/cosmos-sdk/types"
	mani "pkg.akt.dev/go/manifest/v2beta3"

	"github.com/next-mirrorboards-aura/aura-chain-sdk/aura/cell/workload"
)

// echo to usługa komórki echo z kopertą strażnika wśród zmiennych.
func echo() mani.Service {
	return mani.Service{
		Name:  "service",
		Image: "localhost:5000/xboards-echo@sha256:" + "0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a",
		Env:   []string{"AURA_GUARD_UPSTREAM=127.0.0.1:8091", "GREETING=hi", "AURA_GUARD_EPOCH=1", "MODE=fast"},
		Count: 1,
		Expose: mani.ServiceExposes{{
			Port: 8091, ExternalPort: 80, Proto: mani.TCP, Global: true,
			HTTPOptions: mani.ServiceExposeHTTPOptions{
				MaxBodySize: 1048576, ReadTimeout: 60000, SendTimeout: 60000, NextTries: 3,
				NextCases: []string{"error", "timeout"},
			},
		}},
		Params: &mani.ServiceParams{TEE: &mani.TEEParams{Type: "cpu", Attestation: true}},
	}
}

func digest(t *testing.T, service mani.Service) [32]byte {
	t.Helper()

	d, err := workload.Digest(service)
	if err != nil {
		t.Fatal(err)
	}

	return d
}

// Every change of the program or its settings gives another digest, and a change of the guard
// envelope alone does not.
func TestTheDigestChangesWithTheWorkloadAndNotWithTheEnvelope(t *testing.T) {
	base := digest(t, echo())

	for name, change := range map[string]func(*mani.Service){
		"a variable":          func(s *mani.Service) { s.Env[1] = "GREETING=hello" },
		"a new variable":      func(s *mani.Service) { s.Env = append(s.Env, "DEBUG=1") },
		"no variable":         func(s *mani.Service) { s.Env = []string{"AURA_GUARD_EPOCH=1"} },
		"the variable order":  func(s *mani.Service) { s.Env[1], s.Env[3] = s.Env[3], s.Env[1] },
		"an argument":         func(s *mani.Service) { s.Args = []string{"--fast"} },
		"the command":         func(s *mani.Service) { s.Command = []string{"/bin/echo"} },
		"the image":           func(s *mani.Service) { s.Image = s.Image[:len(s.Image)-1] + "b" },
		"the port":            func(s *mani.Service) { s.Expose[0].Port = 8092 },
		"the count":           func(s *mani.Service) { s.Count = 2 },
		"the name":            func(s *mani.Service) { s.Name = "other" },
		"a guard-like tenant": func(s *mani.Service) { s.Env[1] = "AURA_GUARDIAN=1" },
	} {
		s := echo()
		change(&s)

		if digest(t, s) == base {
			t.Errorf("%s: the same digest", name)
		}
	}

	for name, change := range map[string]func(*mani.Service){
		"a value of the envelope":   func(s *mani.Service) { s.Env[0] = "AURA_GUARD_UPSTREAM=127.0.0.1:9000" },
		"another envelope variable": func(s *mani.Service) { s.Env = append(s.Env, "AURA_GUARD_WORKLOAD_DIGEST=00") },
		"no envelope":               func(s *mani.Service) { s.Env = []string{"GREETING=hi", "MODE=fast"} },
		"the envelope moved": func(s *mani.Service) {
			s.Env = []string{"GREETING=hi", "AURA_GUARD_EPOCH=1", "MODE=fast", "AURA_GUARD_UPSTREAM=1"}
		},
	} {
		s := echo()
		change(&s)

		if digest(t, s) != base {
			t.Errorf("%s: another digest", name)
		}
	}
}

// The digest is SHA-256 of the sorted JSON of the service without the envelope, the form of the hash
// of a manifest, and leaves the service it was given as it was.
func TestTheDigestIsOfTheSortedJSONOfTheService(t *testing.T) {
	s := echo()
	given := slices.Clone(s.Env)
	got := digest(t, s)

	if !slices.Equal(s.Env, given) {
		t.Errorf("the service changed: %v", s.Env)
	}

	s.Env = []string{"GREETING=hi", "MODE=fast"}
	data, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	sorted, err := sdk.SortJSON(data)
	if err != nil {
		t.Fatal(err)
	}
	if got != sha256.Sum256(sorted) {
		t.Errorf("not the digest of %s", sorted)
	}

	// Bez zmiennych to pusta lista, tak jak pisze ją x, także po samej kopercie.
	none := echo()
	none.Env = nil
	only := echo()
	only.Env = []string{"AURA_GUARD_EPOCH=1"}
	empty := echo()
	empty.Env = []string{}
	if digest(t, none) != digest(t, empty) || digest(t, only) != digest(t, empty) {
		t.Error("no variables are not an empty list")
	}
}
