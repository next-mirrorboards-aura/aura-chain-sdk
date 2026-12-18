// Package k8sproto puts into the registry of cosmos-gogoproto the k8s proto files that types of
// pkg.akt.dev/go import, so that its merged registry resolves them. Import it, blank, in every
// package that links those types (the provider client, the provider's gateways and operators).
//
// Types of pkg.akt.dev/go v0.6.1 (inventory/v1, the provider client's status) import
// k8s.io/apimachinery/pkg/api/resource/generated.proto, which k8s 0.34 registers only with
// github.com/gogo/protobuf. sdkutil.MakeEncodingConfig builds the Amino JSON sign mode from
// proto.MergedRegistry(), which checks every import, so a binary with those types panicked in
// it with `could not resolve import "k8s.io/apimachinery/pkg/api/resource/generated.proto"`.
//
// Two steps fix it:
//   - the init of pkg.akt.dev/go/grpc/gogoreflection (fix_registration.go), imported here, copies
//     generated.proto and its Quantity types into the cosmos-gogoproto registry;
//   - that file imports "github.com/gogo/protobuf/gogoproto/gogo.proto", while cosmos-gogoproto
//     registers gogo.proto as "gogoproto/gogo.proto". The registry keeps the first registration
//     of a path, so the k8s descriptor cannot be rewritten; instead the init below registers a
//     file at the missing path whose only content is `import public "gogoproto/gogo.proto"`. It
//     declares no symbols of its own, so nothing is registered twice.
//
// The package goes away in one cut once the Akash types move into aura-chain-sdk (E6) or k8s
// goes to 0.35 or later, whose apimachinery has no gogo descriptors.
//
// Source: aura-provider utils/gogoimport (d684a6e), which had only the second step.
package k8sproto

import (
	"bytes"
	"compress/gzip"

	_ "github.com/cosmos/gogoproto/gogoproto" // registers gogoproto/gogo.proto first
	gogoproto "github.com/cosmos/gogoproto/proto"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/descriptorpb"

	_ "pkg.akt.dev/go/grpc/gogoreflection" // copies generated.proto of k8s into the registry
)

// Path is the import path of gogo.proto in the gogo-generated k8s descriptors.
const Path = "github.com/gogo/protobuf/gogoproto/gogo.proto"

// target is the path under which cosmos-gogoproto registers gogo.proto.
const target = "gogoproto/gogo.proto"

func init() {
	if len(gogoproto.FileDescriptor(Path)) != 0 {
		return
	}

	raw, err := proto.Marshal(&descriptorpb.FileDescriptorProto{
		Name:             proto.String(Path),
		Package:          proto.String("gogoproto"),
		Dependency:       []string{target},
		PublicDependency: []int32{0},
		Syntax:           proto.String("proto2"),
	})
	if err != nil {
		panic(err)
	}

	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	if _, err := writer.Write(raw); err != nil {
		panic(err)
	}
	if err := writer.Close(); err != nil {
		panic(err)
	}

	gogoproto.RegisterFile(Path, compressed.Bytes())
}
