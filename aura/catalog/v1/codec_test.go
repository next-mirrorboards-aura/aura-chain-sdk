package catalogv1_test

import (
	"strings"
	"testing"

	"github.com/cosmos/cosmos-sdk/codec"
	gogoproto "github.com/cosmos/gogoproto/proto"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"cosmossdk.io/api/amino"

	catalogv1 "github.com/next-mirrorboards-aura/aura-chain-sdk/aura/catalog/v1"
)

// Nazwy Amino wiadomości katalogu mają przedrostek modułu, aura/catalog/ (FW-68), w kodeku
// i w opcji amino.name w tx.proto.
func TestAminoNamesCarryTheModule(t *testing.T) {
	cdc := codec.NewLegacyAmino()
	catalogv1.RegisterLegacyAminoCodec(cdc)

	for _, c := range []struct {
		msg  any
		full protoreflect.FullName
		name string
	}{
		{&catalogv1.MsgPublishRequest{}, "aura.catalog.v1.MsgPublishRequest", "aura/catalog/MsgPublish"},
		{&catalogv1.MsgUpdateParamsRequest{}, "aura.catalog.v1.MsgUpdateParamsRequest", "aura/catalog/MsgUpdateParams"},
		{&catalogv1.MsgPinPolicyRequest{}, "aura.catalog.v1.MsgPinPolicyRequest", "aura/catalog/MsgPinPolicy"},
		{&catalogv1.MsgBindServiceRequest{}, "aura.catalog.v1.MsgBindServiceRequest", "aura/catalog/MsgBindService"},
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
