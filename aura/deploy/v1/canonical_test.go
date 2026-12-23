package deployv1

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
)

// vectors to testdata/deploy/canonical.json, wspólne z Rust.
type vectors struct {
	Vectors []struct {
		Name      string  `json:"name"`
		Input     string  `json:"input"`
		Canonical *string `json:"canonical"`
		Number    *string `json:"number"`
	} `json:"vectors"`
}

func decode(t *testing.T, text string) any {
	t.Helper()

	decoder := json.NewDecoder(strings.NewReader(text))
	decoder.UseNumber()

	var value any
	if err := decoder.Decode(&value); err != nil {
		t.Fatal(err)
	}

	return value
}

func TestTheFieldsAreWrittenAsTheVectorsSay(t *testing.T) {
	bytes, err := os.ReadFile("../../../testdata/deploy/canonical.json")
	if err != nil {
		t.Fatal(err)
	}

	var all vectors
	if err := json.Unmarshal(bytes, &all); err != nil {
		t.Fatal(err)
	}

	if len(all.Vectors) <= 10 {
		t.Fatalf("%d vectors", len(all.Vectors))
	}

	for _, vector := range all.Vectors {
		got, err := Canonical(decode(t, vector.Input))
		switch {
		case vector.Canonical != nil && vector.Number == nil:
			if err != nil || string(got) != *vector.Canonical {
				t.Errorf("%s: %s, %v, want %s", vector.Name, got, err, *vector.Canonical)
			}

			// Postać kanoniczna jest punktem stałym.
			if again, err := Canonical(decode(t, *vector.Canonical)); err != nil || string(again) != *vector.Canonical {
				t.Errorf("%s again: %s, %v", vector.Name, again, err)
			}
		case vector.Canonical == nil && vector.Number != nil:
			var number *NumberError
			if !errors.As(err, &number) || number.Pointer != *vector.Number {
				t.Errorf("%s: %v, want a number at %q", vector.Name, err, *vector.Number)
			}

			// Liczba jako float64 (bez UseNumber) to ta sama odmowa.
			var plain any
			if json.Unmarshal([]byte(vector.Input), &plain) == nil {
				if _, err := Canonical(plain); !errors.As(err, &number) || number.Pointer != *vector.Number {
					t.Errorf("%s as float64: %v", vector.Name, err)
				}
			}
		default:
			t.Errorf("%s: a vector has one of canonical and number", vector.Name)
		}
	}
}

func TestATextThatIsNotUTF8IsRefused(t *testing.T) {
	for _, value := range []any{"\xff", map[string]any{"\xff": "a"}, []any{"a", "\xc3"}} {
		if _, err := Canonical(value); err == nil {
			t.Errorf("%q passes", value)
		}
	}

	if _, err := Canonical(map[string]any{"a": 1}); err == nil || !strings.Contains(err.Error(), `"/a"`) {
		t.Errorf("an int: %v", err)
	}
}
