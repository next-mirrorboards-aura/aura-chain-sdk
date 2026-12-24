package catalogv1_test

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/descriptorpb"

	catalogv1 "github.com/next-mirrorboards-aura/aura-chain-sdk/aura/catalog/v1"
)

var update = flag.Bool("update", false, "zapisz testdata/catalog/vectors.json od nowa")

const vectorsPath = "../../../testdata/catalog/vectors.json"

// vectors to testdata/catalog/vectors.json: granice katalogu i przypadki wpisów, wspólne dla Go
// i Rust (FW-71).
type vectors struct {
	Description           string      `json:"description"`
	MaxDescriptorSetBytes int         `json:"max_descriptor_set_bytes"`
	MaxEntriesPerPage     int         `json:"max_entries_per_page"`
	MaxBindingsPerPage    int         `json:"max_bindings_per_page"`
	Entries               []entryCase `json:"entries"`
}

// entryCase to wpis i to, co mówi o nim łańcuch: error pusty, invalid_type albo
// invalid_descriptor_set, a reason to fragment komunikatu.
type entryCase struct {
	Name          string `json:"name"`
	Type          string `json:"type"`
	DescriptorSet string `json:"descriptor_set"`
	Error         string `json:"error"`
	Reason        string `json:"reason"`
}

func readVectors(t *testing.T) vectors {
	t.Helper()

	data, err := os.ReadFile(vectorsPath)
	if err != nil {
		t.Fatal(err)
	}

	var v vectors
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}

	return v
}

// cases buduje przypadki wpisów; -update zapisuje je do wektorów.
func cases(t *testing.T) []entryCase {
	t.Helper()

	good := encode(t, product())
	imported := &descriptorpb.FileDescriptorProto{
		Name:    proto.String("aura/kit/v1/options.proto"),
		Package: proto.String("aura.kit.v1"),
		Syntax:  proto.String("proto3"),
	}

	b64 := base64.StdEncoding.EncodeToString

	return []entryCase{
		{"an entry with its service", "xboards.sample.v1.Sample", b64(good), "", ""},
		{"an entry with its service and its import", "xboards.sample.v1.Sample", b64(encode(t, imported, product("aura/kit/v1/options.proto"))), "", ""},
		{"a type that is not a full service name", "Sample", b64(good), "invalid_type", "not a full service name"},
		{"a publisher other than xboards and aura", "acme.sample.v1.Sample", b64(good), "invalid_type", "not a full service name"},
		{"bytes that are not a FileDescriptorSet", "xboards.sample.v1.Sample", b64([]byte{0xff, 0xff}), "invalid_descriptor_set", "not a FileDescriptorSet"},
		{"an import missing from the set", "xboards.sample.v1.Sample", b64(encode(t, product("aura/kit/v1/options.proto"))), "invalid_descriptor_set", "do not resolve"},
		{"no service of the type", "xboards.sample.v1.Other", b64(good), "invalid_descriptor_set", "no service"},
		{"a message, not a service", "xboards.sample.v1.Note", b64(good), "invalid_descriptor_set", "not a service"},
	}
}

func TestTheConstantsMatchTheVectors(t *testing.T) {
	v := readVectors(t)

	if catalogv1.MaxDescriptorSetBytes != v.MaxDescriptorSetBytes || catalogv1.MaxEntriesPerPage != v.MaxEntriesPerPage ||
		catalogv1.MaxBindingsPerPage != v.MaxBindingsPerPage {
		t.Fatalf("constants %d, %d, %d; vectors %d, %d, %d", catalogv1.MaxDescriptorSetBytes, catalogv1.MaxEntriesPerPage, catalogv1.MaxBindingsPerPage,
			v.MaxDescriptorSetBytes, v.MaxEntriesPerPage, v.MaxBindingsPerPage)
	}
}

func TestTheVectorsAreTheCases(t *testing.T) {
	v := readVectors(t)
	want := cases(t)

	if *update {
		v.Entries = want
		data, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(vectorsPath, append(data, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}

		return
	}

	got, _ := json.Marshal(v.Entries)
	expected, _ := json.Marshal(want)
	if string(got) != string(expected) {
		t.Fatal("testdata/catalog/vectors.json is stale; run go test -run TestTheVectorsAreTheCases -update")
	}
}

func TestEntryVectors(t *testing.T) {
	errs := map[string]error{"invalid_type": catalogv1.ErrInvalidType, "invalid_descriptor_set": catalogv1.ErrInvalidDescriptorSet}

	for _, c := range readVectors(t).Entries {
		t.Run(c.Name, func(t *testing.T) {
			set, err := base64.StdEncoding.DecodeString(c.DescriptorSet)
			if err != nil {
				t.Fatal(err)
			}

			err = catalogv1.CheckEntry(c.Type, set)
			if c.Error == "" {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}

				return
			}

			if !errors.Is(err, errs[c.Error]) || !strings.Contains(err.Error(), c.Reason) {
				t.Fatalf("err = %v, want %s with %q", err, c.Error, c.Reason)
			}
		})
	}
}

// product to plik produktu xboards.sample.v1 z usługą Sample i wiadomością Note; importuje
// imports.
func product(imports ...string) *descriptorpb.FileDescriptorProto {
	return &descriptorpb.FileDescriptorProto{
		Name:       proto.String("xboards/sample/v1/sample.proto"),
		Package:    proto.String("xboards.sample.v1"),
		Syntax:     proto.String("proto3"),
		Dependency: imports,
		MessageType: []*descriptorpb.DescriptorProto{
			{Name: proto.String("Note")},
		},
		Service: []*descriptorpb.ServiceDescriptorProto{{
			Name: proto.String("Sample"),
			Method: []*descriptorpb.MethodDescriptorProto{{
				Name:       proto.String("Say"),
				InputType:  proto.String(".xboards.sample.v1.Note"),
				OutputType: proto.String(".xboards.sample.v1.Note"),
			}},
		}},
	}
}

func encode(t *testing.T, files ...*descriptorpb.FileDescriptorProto) []byte {
	t.Helper()

	data, err := proto.Marshal(&descriptorpb.FileDescriptorSet{File: files})
	if err != nil {
		t.Fatal(err)
	}

	return data
}

// sized zwraca wpis z usługą Sample, dopełniony komentarzem do dokładnie n bajtów.
func sized(t *testing.T, n int) []byte {
	t.Helper()

	file := product()
	file.SourceCodeInfo = &descriptorpb.SourceCodeInfo{Location: []*descriptorpb.SourceCodeInfo_Location{{
		Path:            []int32{6, 0},
		Span:            []int32{0, 0, 0},
		LeadingComments: proto.String(""),
	}}}

	// Długość komentarza zmienia też długości pól, które go niosą; kilka przybliżeń wystarcza.
	for range 8 {
		set := encode(t, file)
		missing := n - len(set)
		if missing == 0 {
			return set
		}

		comment := file.SourceCodeInfo.Location[0].GetLeadingComments()
		if len(comment)+missing < 0 {
			t.Fatalf("cannot shrink to %d bytes", n)
		}

		file.SourceCodeInfo.Location[0].LeadingComments = proto.String(strings.Repeat("x", len(comment)+missing))
	}

	t.Fatalf("no entry of exactly %d bytes", n)
	return nil
}

func TestTheLimitIsExactly256KiB(t *testing.T) {
	if err := catalogv1.CheckEntry("xboards.sample.v1.Sample", sized(t, catalogv1.MaxDescriptorSetBytes)); err != nil {
		t.Fatalf("an entry of exactly %d bytes: %v", catalogv1.MaxDescriptorSetBytes, err)
	}

	err := catalogv1.CheckEntry("xboards.sample.v1.Sample", sized(t, catalogv1.MaxDescriptorSetBytes+1))
	if !errors.Is(err, catalogv1.ErrInvalidDescriptorSet) || !strings.Contains(err.Error(), "at most 262144") {
		t.Fatalf("an entry of %d bytes: %v", catalogv1.MaxDescriptorSetBytes+1, err)
	}
}
