package catalogv1_test

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/descriptorpb"

	catalogv1 "github.com/next-mirrorboards-aura/aura-chain-sdk/aura/catalog/v1"
)

func TestTheLimitMatchesTheVectors(t *testing.T) {
	data, err := os.ReadFile("../../../testdata/catalog/vectors.json")
	if err != nil {
		t.Fatal(err)
	}

	var vectors struct {
		MaxDescriptorSetBytes int `json:"max_descriptor_set_bytes"`
	}
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}

	if catalogv1.MaxDescriptorSetBytes != vectors.MaxDescriptorSetBytes {
		t.Fatalf("constant %d, vectors %d", catalogv1.MaxDescriptorSetBytes, vectors.MaxDescriptorSetBytes)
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

func TestAnEntryWithItsServiceIsAccepted(t *testing.T) {
	if err := catalogv1.CheckEntry("xboards.sample.v1.Sample", encode(t, product())); err != nil {
		t.Fatal(err)
	}

	// Import razem z plikiem, który go importuje.
	imported := &descriptorpb.FileDescriptorProto{
		Name:    proto.String("aura/kit/v1/options.proto"),
		Package: proto.String("aura.kit.v1"),
		Syntax:  proto.String("proto3"),
	}
	if err := catalogv1.CheckEntry("xboards.sample.v1.Sample", encode(t, imported, product("aura/kit/v1/options.proto"))); err != nil {
		t.Fatal(err)
	}
}

func TestEntriesTheChainRefuses(t *testing.T) {
	good := encode(t, product())
	long := append(append([]byte{}, good...), make([]byte, catalogv1.MaxDescriptorSetBytes)...)

	for _, c := range []struct {
		name, typ string
		set       []byte
		err       error
		reason    string
	}{
		{"a type that is not a full service name", "Sample", good, catalogv1.ErrInvalidType, "not a full service name"},
		{"a publisher other than xboards and aura", "acme.sample.v1.Sample", good, catalogv1.ErrInvalidType, "not a full service name"},
		{"more than 256 KiB", "xboards.sample.v1.Sample", long, catalogv1.ErrInvalidDescriptorSet, "at most 262144"},
		{"bytes that are not a FileDescriptorSet", "xboards.sample.v1.Sample", []byte{0xff, 0xff}, catalogv1.ErrInvalidDescriptorSet, "not a FileDescriptorSet"},
		{"an import missing from the set", "xboards.sample.v1.Sample", encode(t, product("aura/kit/v1/options.proto")), catalogv1.ErrInvalidDescriptorSet, "do not resolve"},
		{"no service of the type", "xboards.sample.v1.Other", good, catalogv1.ErrInvalidDescriptorSet, "no service"},
		{"a message, not a service", "xboards.sample.v1.Note", good, catalogv1.ErrInvalidDescriptorSet, "not a service"},
	} {
		t.Run(c.name, func(t *testing.T) {
			err := catalogv1.CheckEntry(c.typ, c.set)
			if !errors.Is(err, c.err) || !strings.Contains(err.Error(), c.reason) {
				t.Fatalf("err = %v, want %v with %q", err, c.err, c.reason)
			}
		})
	}
}
