package workload_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"slices"
	"testing"

	sdk "github.com/cosmos/cosmos-sdk/types"
	mani "pkg.akt.dev/go/manifest/v2beta3"

	cell "github.com/next-mirrorboards-aura/aura-chain-sdk/aura/cell/v1alpha1"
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

// seen to to, co z env usługi widzą oba skróty: skrót programu i skrót konfiguracji strażnika
// (z kopertą najemcy i punktami providera), albo odmowa koperty, gdy provider jej nie przyjmie.
func seen(t *testing.T, env []string) (workloadDigest, configHash [32]byte, refused error) {
	t.Helper()

	s := echo()
	s.Env = env
	workloadDigest = digest(t, s)

	_, envelope, err := cell.SplitGuard(env)
	if err == nil {
		err = cell.CheckTenantGuard(envelope, 8091)
	}
	if err != nil {
		return workloadDigest, [32]byte{}, err
	}

	endpoints := map[string]string{}
	for _, endpoint := range cell.GuardEndpoints {
		endpoints[endpoint.Name] = "192.0.2.7:9090"
	}

	config, err := cell.CellGuardConfigHash(envelope, endpoints)

	return workloadDigest, config, err
}

// Every change of the env of a service is seen by one of the two digests or refused: a variable
// the digest of the workload leaves out is a variable of the envelope, which goes into the
// configuration hash, or one the provider refuses. Unknown names, a name given twice and names in
// another case are the ones that could slip between them.
func TestNoChangeOfTheEnvSlipsBetweenTheTwoDigests(t *testing.T) {
	var envelope []string
	for _, variable := range (cell.ServiceGuard{
		ServiceIdentity: "mania/echo", ServiceType: "xboards.echo.v1.Echo", CatalogVersion: 1, Port: 8091,
		Installation: "aura-localnet", MirrorboardsChainID: "mirrorboards-localnet", Epoch: 1,
		CheckpointHeight: 7, Sender: [32]byte(bytes.Repeat([]byte{0xcd}, 32)),
	}).Envelope() {
		envelope = append(envelope, variable.Name+"="+variable.Value)
	}
	base := append(slices.Clone(envelope), "GREETING=hi")

	workloadDigest, configHash, err := seen(t, base)
	if err != nil {
		t.Fatal(err)
	}

	for name, env := range map[string][]string{
		"an unknown variable of the envelope":        append(slices.Clone(base), "AURA_GUARD_FOO=1"),
		"a variable of the envelope twice":           append(slices.Clone(base), "AURA_GUARD_EPOCH=2"),
		"the same variable twice":                    append(slices.Clone(base), "AURA_GUARD_EPOCH=1"),
		"a variable of the envelope without a value": append(slices.Clone(base), "AURA_GUARD_EPOCH"),
		"a chain endpoint from the tenant":           append(slices.Clone(base), "AURA_GUARD_AURA=192.0.2.7:9090"),
	} {
		if _, _, err := seen(t, env); err == nil {
			t.Errorf("%s: taken", name)
		}
	}

	for name, env := range map[string][]string{
		"the envelope in lower case":       append(slices.Clone(base), "aura_guard_epoch=2"),
		"the envelope in mixed case":       append(slices.Clone(base), "Aura_Guard_Epoch=2"),
		"a tenant variable like the guard": append(slices.Clone(base), "AURA_GUARDIAN=1"),
		"a value of the envelope":          append(slices.Clone(envelope[1:]), envelope[0]+"0", "GREETING=hi"),
		"a tenant variable":                append(slices.Clone(envelope), "GREETING=hello"),
	} {
		w, c, err := seen(t, env)
		if err != nil {
			t.Errorf("%s: refused: %v", name, err)

			continue
		}
		if w == workloadDigest && c == configHash {
			t.Errorf("%s: neither digest sees it", name)
		}
	}
}
