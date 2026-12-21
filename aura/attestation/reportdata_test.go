package attestation

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"testing"

	mtypes "pkg.akt.dev/go/node/market/v1"
)

// reportDataVectors are the known vectors of FW-279 (testdata/report-data.json): report_data of
// leases and nonces, and the texts of leases both sides refuse.
type reportDataVectors struct {
	Vectors []struct {
		Kind  string `json:"kind"`
		Lease struct {
			Owner    string `json:"owner"`
			DSeq     string `json:"dseq"`
			GSeq     string `json:"gseq"`
			OSeq     string `json:"oseq"`
			Provider string `json:"provider"`
		} `json:"lease"`
		LeaseText  string `json:"lease_text"`
		LeaseBytes string `json:"lease_bytes"`
		SPKI       string `json:"spki"`
		Service    string `json:"service"`
		Suite      uint64 `json:"suite"`
		HPKEKey    string `json:"hpke_key"`
		Nonce      string `json:"nonce"`
		ReportData string `json:"report_data"`
	} `json:"vectors"`
	Rejected []struct {
		Why       string `json:"why"`
		LeaseText string `json:"lease_text"`
	} `json:"rejected"`
}

func unhex(t *testing.T, text string) []byte {
	t.Helper()

	data, err := hex.DecodeString(text)
	if err != nil {
		t.Fatal(err)
	}

	return data
}

func number(t *testing.T, text string, bits int) uint64 {
	t.Helper()

	n, err := strconv.ParseUint(text, 10, bits)
	if err != nil {
		t.Fatal(err)
	}

	return n
}

func knownVectors(t *testing.T) reportDataVectors {
	t.Helper()

	data, err := os.ReadFile("testdata/report-data.json")
	if err != nil {
		t.Fatal(err)
	}

	var vectors reportDataVectors
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}

	return vectors
}

// The lease, its bytes and the report data are those of the known vectors aura-cell checks too.
func TestTheReportDataIsThatOfTheKnownVectors(t *testing.T) {
	vectors := knownVectors(t)
	if len(vectors.Vectors) != 9 {
		t.Fatalf("%d vectors", len(vectors.Vectors))
	}

	for _, vector := range vectors.Vectors {
		lease := mtypes.LeaseID{
			Owner:    vector.Lease.Owner,
			DSeq:     number(t, vector.Lease.DSeq, 64),
			GSeq:     uint32(number(t, vector.Lease.GSeq, 32)),
			OSeq:     uint32(number(t, vector.Lease.OSeq, 32)),
			Provider: vector.Lease.Provider,
		}

		parsed, err := ParseLease(vector.LeaseText)
		if err != nil || parsed != lease || lease.String() != vector.LeaseText {
			t.Errorf("%s: parsed %v (%v), want %v", vector.LeaseText, parsed, err, lease)
		}

		encoded, err := EncodeLease(lease)
		if err != nil || !bytes.Equal(encoded, unhex(t, vector.LeaseBytes)) {
			t.Errorf("%s: encoded %x (%v)", vector.LeaseText, encoded, err)
		}

		nonce := [64]byte(unhex(t, vector.Nonce))
		var got [64]byte
		switch vector.Kind {
		case "nonce":
			got, err = NonceData(lease, nonce)
		case "tls":
			got, err = TLSData(lease, unhex(t, vector.SPKI), nonce)
		case "secrets":
			got, err = SecretsData(lease, vector.Service, vector.Suite, [32]byte(unhex(t, vector.HPKEKey)), nonce)
		default:
			t.Fatalf("a vector of kind %q", vector.Kind)
		}

		if err != nil || !bytes.Equal(got[:], unhex(t, vector.ReportData)) {
			t.Errorf("%s %s: %x (%v)", vector.Kind, vector.LeaseText, got, err)
		}
	}
}

// The secrets domain takes only the name of a service: no text the chain does not take as a name
// passes, also one of more than 255 bytes, whose length would not fit its byte.
func TestTheSecretsDataTakesOnlyTheNameOfAService(t *testing.T) {
	lease, err := ParseLease(knownVectors(t).Vectors[0].LeaseText)
	if err != nil {
		t.Fatal(err)
	}

	for _, service := range []string{"", "ma/echo", "mania/", "mania/echo/x", "Mania/echo", string(make([]byte, 256))} {
		if _, err := SecretsData(lease, service, 1, [32]byte{}, [64]byte{}); err == nil {
			t.Errorf("%q taken as a service", service)
		}
	}
}

// Every lease text of the rejected vectors is refused, as aura-cell refuses it.
func TestTheRejectedLeasesOfTheVectorsAreRefused(t *testing.T) {
	vectors := knownVectors(t)
	if len(vectors.Rejected) < 20 {
		t.Fatalf("%d rejected vectors", len(vectors.Rejected))
	}

	for _, vector := range vectors.Rejected {
		if lease, err := ParseLease(vector.LeaseText); !errors.Is(err, ErrLease) {
			t.Errorf("%s: %q parsed as %v (%v)", vector.Why, vector.LeaseText, lease, err)
		}
	}
}

// The vectors of the SDK are those of aura-cell, byte for byte: both sides of FW-279 check the same
// ones. The workspace is the one build root, so aura-cell is always next to the SDK.
func TestTheVectorsAreThoseOfAuraCell(t *testing.T) {
	ours, err := os.ReadFile("testdata/report-data.json")
	if err != nil {
		t.Fatal(err)
	}

	theirs, err := os.ReadFile("../../../aura-cell/tests/report-data.json")
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(ours, theirs) {
		t.Error("testdata/report-data.json is not tests/report-data.json of aura-cell")
	}
}

// testLease is the lease of the first vector.
func testLease(t *testing.T) mtypes.LeaseID {
	t.Helper()

	lease, err := ParseLease(knownVectors(t).Vectors[0].LeaseText)
	if err != nil {
		t.Fatal(err)
	}

	return lease
}

// Every field of the lease is in report_data: a lease that differs in any one gives another, for
// both kinds.
func TestEveryFieldOfTheLeaseChangesTheReportData(t *testing.T) {
	lease := testLease(t)
	other := knownVectors(t).Vectors[2].Lease
	nonce := nonceOf(1)
	spki := bytes.Repeat([]byte{7}, spkiSize)

	for name, change := range map[string]func(*mtypes.LeaseID){
		"owner":    func(l *mtypes.LeaseID) { l.Owner = other.Owner },
		"dseq":     func(l *mtypes.LeaseID) { l.DSeq++ },
		"gseq":     func(l *mtypes.LeaseID) { l.GSeq++ },
		"oseq":     func(l *mtypes.LeaseID) { l.OSeq++ },
		"provider": func(l *mtypes.LeaseID) { l.Provider = other.Provider },
	} {
		changed := lease
		change(&changed)

		a, errA := NonceData(lease, nonce)
		b, errB := NonceData(changed, nonce)
		if errA != nil || errB != nil || a == b {
			t.Errorf("nonce, %s: %v %v", name, errA, errB)
		}

		a, errA = TLSData(lease, spki, nonce)
		b, errB = TLSData(changed, spki, nonce)
		if errA != nil || errB != nil || a == b {
			t.Errorf("tls, %s: %v %v", name, errA, errB)
		}
	}
}

// A lease the chain does not take has no report data: a bseq other than 0 (which the text of a
// lease cannot carry) is refused like the rejected texts, and so is the SPKI of no P-384 key.
func TestALeaseOffTheChainOrAnSPKIOfAnotherSizeHasNoReportData(t *testing.T) {
	lease := testLease(t)
	lease.BSeq = 1
	if _, err := EncodeLease(lease); !errors.Is(err, ErrLease) {
		t.Errorf("bseq 1: %v", err)
	}
	if _, err := NonceData(lease, nonceOf(1)); !errors.Is(err, ErrLease) {
		t.Errorf("nonce, bseq 1: %v", err)
	}
	if _, err := TLSData(lease, bytes.Repeat([]byte{7}, spkiSize), nonceOf(1)); !errors.Is(err, ErrLease) {
		t.Errorf("tls, bseq 1: %v", err)
	}

	// A lease the caller builds itself, not parsed from text, with a sequence 0.
	for name, zero := range map[string]func(l *mtypes.LeaseID){
		"dseq": func(l *mtypes.LeaseID) { l.DSeq = 0 },
		"gseq": func(l *mtypes.LeaseID) { l.GSeq = 0 },
		"oseq": func(l *mtypes.LeaseID) { l.OSeq = 0 },
	} {
		zeroed := testLease(t)
		zero(&zeroed)
		if _, err := EncodeLease(zeroed); !errors.Is(err, ErrLease) {
			t.Errorf("%s 0: %v", name, err)
		}
	}

	lease.BSeq = 0
	for _, size := range []int{0, spkiSize - 1, spkiSize + 1} {
		if _, err := TLSData(lease, make([]byte, size), nonceOf(1)); err == nil {
			t.Errorf("an SPKI of %d bytes", size)
		}
	}
}
