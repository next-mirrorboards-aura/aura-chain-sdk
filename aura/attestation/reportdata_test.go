package attestation

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

// reportDataVectors are the known vectors of FW-279 (testdata/report-data.json).
type reportDataVectors struct {
	Vectors []struct {
		Kind       string `json:"kind"`
		SPKI       string `json:"spki"`
		Nonce      string `json:"nonce"`
		ReportData string `json:"report_data"`
	} `json:"vectors"`
}

func unhex(t *testing.T, text string) []byte {
	t.Helper()

	data, err := hex.DecodeString(text)
	if err != nil {
		t.Fatal(err)
	}

	return data
}

// The report data is that of the known vectors aura-cell checks too.
func TestTheReportDataIsThatOfTheKnownVectors(t *testing.T) {
	data, err := os.ReadFile("testdata/report-data.json")
	if err != nil {
		t.Fatal(err)
	}

	var vectors reportDataVectors
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}

	if len(vectors.Vectors) != 5 {
		t.Fatalf("%d vectors", len(vectors.Vectors))
	}

	for _, vector := range vectors.Vectors {
		nonce := [64]byte(unhex(t, vector.Nonce))
		var got [64]byte
		switch vector.Kind {
		case "nonce":
			got = NonceData(nonce)
		case "tls":
			got = TLSData(unhex(t, vector.SPKI), nonce)
		default:
			t.Fatalf("a vector of kind %q", vector.Kind)
		}

		if !bytes.Equal(got[:], unhex(t, vector.ReportData)) {
			t.Errorf("%s %s: %x", vector.Kind, vector.Nonce, got)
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
