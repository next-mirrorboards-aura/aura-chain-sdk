package policyv1

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// shapeVector is a case of shape of testdata/policy/vectors.json, which aura-policy (Rust) writes.
type shapeVector struct {
	Name  string  `json:"name"`
	Hex   *string `json:"hex"`
	Zeros *int    `json:"zeros"`
	Error *string `json:"error"`
}

func (v shapeVector) bytes(t *testing.T) []byte {
	t.Helper()

	switch {
	case v.Hex != nil:
		b, err := hex.DecodeString(*v.Hex)
		if err != nil {
			t.Fatalf("%s: %v", v.Name, err)
		}

		return b
	case v.Zeros != nil:
		return make([]byte, *v.Zeros)
	}
	t.Fatalf("%s: no bytes", v.Name)

	return nil
}

// shapeVectors are the cases of shape of a file of testdata/policy: vectors.json, or limits.json
// with the limits of the format together.
func shapeVectors(t *testing.T, name string) []shapeVector {
	t.Helper()

	data, err := os.ReadFile(filepath.Join("..", "..", "..", "testdata", "policy", name))
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Shape []shapeVector `json:"shape"`
	}
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}

	return file.Shape
}

// codeOf is the code of a refusal of CheckPolicy, or "" when it takes the policy.
func codeOf(t *testing.T, err error) string {
	t.Helper()

	if err == nil {
		return ""
	}
	var refusal *PolicyError
	if !errors.As(err, &refusal) {
		t.Fatalf("an error without a code: %v", err)
	}

	return refusal.Code
}

// Every case of shape of the vectors gets the code aura-policy gives it, and a policy taken is
// encoded again to exactly its bytes (FW-71).
func TestEveryShapeVectorHasTheCodeOfRust(t *testing.T) {
	vectors, limits := shapeVectors(t, "vectors.json"), shapeVectors(t, "limits.json")
	if len(vectors) < 90 || len(limits) < 6 {
		t.Fatalf("%d cases of shape and %d of limits", len(vectors), len(limits))
	}
	vectors = append(vectors, limits...)

	for _, v := range vectors {
		want := ""
		if v.Error != nil {
			want = *v.Error
		}
		policy, err := CheckPolicy(v.bytes(t))
		if got := codeOf(t, err); got != want {
			t.Errorf("%s: %q, want %q", v.Name, got, want)

			continue
		}
		if err == nil {
			again, err := policy.Marshal()
			if err != nil || !bytes.Equal(again, v.bytes(t)) {
				t.Errorf("%s: encoded again %x, %v", v.Name, again, err)
			}
		}
	}
}

// Every input of the differential corpus, mutated vectors with the code of the Rust decoder,
// gets the same code here (KP2, FW-71): the two decoders agree byte by byte on which fault comes
// first, without cgo or WASM.
func TestEveryInputOfTheDifferentialCorpusHasTheCodeOfRust(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "testdata", "policy", "differential.json"))
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Cases []struct {
			Hex   string  `json:"hex"`
			Error *string `json:"error"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Cases) < 2000 {
		t.Fatalf("%d inputs", len(file.Cases))
	}

	for _, c := range file.Cases {
		input, err := hex.DecodeString(c.Hex)
		if err != nil {
			t.Fatal(err)
		}
		want := ""
		if c.Error != nil {
			want = *c.Error
		}
		_, err = CheckPolicy(input)
		if got := codeOf(t, err); got != want {
			t.Errorf("%s: %q, want %q", c.Hex, got, want)
		}
	}
}
