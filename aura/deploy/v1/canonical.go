package deployv1

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// NumberError to liczba pod wskaźnikiem JSON (RFC 6901) w polach zasobu; pusty wskaźnik to cała
// wartość. Pola zasobu liczb nie mają: u64 idą jako napisy dziesiętne.
type NumberError struct {
	Pointer string
}

func (e *NumberError) Error() string {
	return fmt.Sprintf("the value at %q is a number, and the fields of a resource have none", e.Pointer)
}

// Canonical zapisuje pola zasobu programu (`Resource.fields`) w postaci kanonicznej RFC 8785: bez
// spacji, klucze obiektów rosnąco według jednostek UTF-16, napisy z ucieczką tylko tam, gdzie
// wymaga jej JSON (U+2028, U+2029 i DEL zostają). Wartość to nil, bool, string, []any i
// map[string]any; liczba (float64, json.Number) to *NumberError. Te same reguły ma Rust
// (`aura_chain_sdk::deploy::canonical`), a obie strony czytają testdata/deploy/canonical.json.
func Canonical(value any) ([]byte, error) {
	var out bytes.Buffer
	if err := write(&out, value, ""); err != nil {
		return nil, err
	}

	return out.Bytes(), nil
}

func write(out *bytes.Buffer, value any, pointer string) error {
	switch value := value.(type) {
	case nil:
		out.WriteString("null")
	case bool:
		out.WriteString(strconv.FormatBool(value))
	case float64, json.Number:
		return &NumberError{Pointer: pointer}
	case string:
		return text(out, value)
	case []any:
		out.WriteByte('[')
		for index, item := range value {
			if index > 0 {
				out.WriteByte(',')
			}

			if err := write(out, item, pointer+"/"+strconv.Itoa(index)); err != nil {
				return err
			}
		}
		out.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(value))
		for key := range value {
			keys = append(keys, key)
		}

		slices.SortFunc(keys, func(a, b string) int { return slices.Compare(utf16.Encode([]rune(a)), utf16.Encode([]rune(b))) })
		out.WriteByte('{')
		for index, key := range keys {
			if index > 0 {
				out.WriteByte(',')
			}

			if err := text(out, key); err != nil {
				return err
			}

			out.WriteByte(':')
			place := pointer + "/" + strings.NewReplacer("~", "~0", "/", "~1").Replace(key)
			if err := write(out, value[key], place); err != nil {
				return err
			}
		}
		out.WriteByte('}')
	default:
		return fmt.Errorf("the value at %q is a %T, which the fields of a resource do not have", pointer, value)
	}

	return nil
}

// text zapisuje napis JSON jak ECMAScript JSON.stringify.
func text(out *bytes.Buffer, value string) error {
	if !utf8.ValidString(value) {
		return errors.New("a text that is not UTF-8")
	}

	out.WriteByte('"')
	for _, r := range value {
		switch r {
		case '"':
			out.WriteString(`\"`)
		case '\\':
			out.WriteString(`\\`)
		case '\b':
			out.WriteString(`\b`)
		case '\f':
			out.WriteString(`\f`)
		case '\n':
			out.WriteString(`\n`)
		case '\r':
			out.WriteString(`\r`)
		case '\t':
			out.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(out, `\u%04x`, r)
			} else {
				out.WriteRune(r)
			}
		}
	}
	out.WriteByte('"')

	return nil
}
