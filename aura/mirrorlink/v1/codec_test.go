package mirrorlinkv1_test

import (
	"strings"
	"testing"

	"github.com/cosmos/cosmos-sdk/codec"
	gogoproto "github.com/cosmos/gogoproto/proto"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"cosmossdk.io/api/amino"

	mirrorlinkv1 "github.com/next-mirrorboards-aura/aura-chain-sdk/aura/mirrorlink/v1"
)

// Nazwy Amino wiadomości mirrorlink mają przedrostek modułu, aura/mirrorlink/ (FW-68), w kodeku
// i w opcji amino.name w tx.proto.
func TestAminoNamesCarryTheModule(t *testing.T) {
	cdc := codec.NewLegacyAmino()
	mirrorlinkv1.RegisterLegacyAminoCodec(cdc)

	const (
		full = protoreflect.FullName("aura.mirrorlink.v1.MsgUpdateParamsRequest")
		name = "aura/mirrorlink/MsgUpdateParams"
	)

	data, err := cdc.MarshalJSON(&mirrorlinkv1.MsgUpdateParamsRequest{})
	if err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(string(data), `"type":"`+name+`"`) {
		t.Fatalf("amino JSON %s, want type %s", data, name)
	}

	descriptor, err := gogoproto.HybridResolver.FindDescriptorByName(full)
	if err != nil {
		t.Fatal(err)
	}

	if option := proto.GetExtension(descriptor.(protoreflect.MessageDescriptor).Options(), amino.E_Name); option != name {
		t.Fatalf("amino.name %q, want %s", option, name)
	}
}
