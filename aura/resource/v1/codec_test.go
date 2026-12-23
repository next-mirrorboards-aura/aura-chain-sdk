package resourcev1_test

import (
	"strings"
	"testing"

	"github.com/cosmos/cosmos-sdk/codec"
	gogoproto "github.com/cosmos/gogoproto/proto"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"cosmossdk.io/api/amino"

	resourcev1 "github.com/next-mirrorboards-aura/aura-chain-sdk/aura/resource/v1"
)

// Nazwy Amino wiadomości rejestru zasobów mają przedrostek modułu, aura/resource/ (FW-68), w kodeku
// i w opcji amino.name w tx.proto.
func TestAminoNamesCarryTheModule(t *testing.T) {
	cdc := codec.NewLegacyAmino()
	resourcev1.RegisterLegacyAminoCodec(cdc)

	for _, c := range []struct {
		msg  any
		full protoreflect.FullName
		name string
	}{
		{&resourcev1.MsgWriteRequest{}, "aura.resource.v1.MsgWriteRequest", "aura/resource/MsgWrite"},
		{&resourcev1.MsgUpdateParamsRequest{}, "aura.resource.v1.MsgUpdateParamsRequest", "aura/resource/MsgUpdateParams"},
	} {
		data, err := cdc.MarshalJSON(c.msg)
		if err != nil {
			t.Fatal(err)
		}

		if !strings.Contains(string(data), `"type":"`+c.name+`"`) {
			t.Fatalf("%s: amino JSON %s, want type %s", c.full, data, c.name)
		}

		descriptor, err := gogoproto.HybridResolver.FindDescriptorByName(c.full)
		if err != nil {
			t.Fatal(err)
		}

		option := proto.GetExtension(descriptor.(protoreflect.MessageDescriptor).Options(), amino.E_Name)
		if option != c.name {
			t.Fatalf("%s: amino.name %q, want %s", c.full, option, c.name)
		}
	}
}
