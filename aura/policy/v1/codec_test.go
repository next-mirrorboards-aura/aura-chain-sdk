package policyv1_test

import (
	"strings"
	"testing"

	"github.com/cosmos/cosmos-sdk/codec"
	gogoproto "github.com/cosmos/gogoproto/proto"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"cosmossdk.io/api/amino"

	policyv1 "github.com/next-mirrorboards-aura/aura-chain-sdk/aura/policy/v1"
)

// Nazwy Amino wiadomości polityk mają przedrostek modułu, aura/policy/ (FW-68), w kodeku
// i w opcji amino.name w tx.proto.
func TestAminoNamesCarryTheModule(t *testing.T) {
	cdc := codec.NewLegacyAmino()
	policyv1.RegisterLegacyAminoCodec(cdc)

	for _, c := range []struct {
		msg  any
		full protoreflect.FullName
		name string
	}{
		{&policyv1.MsgCreatePolicyRequest{}, "aura.policy.v1.MsgCreatePolicyRequest", "aura/policy/MsgCreatePolicy"},
		{&policyv1.MsgWritePolicyRequest{}, "aura.policy.v1.MsgWritePolicyRequest", "aura/policy/MsgWritePolicy"},
		{&policyv1.MsgOfferPolicyAdminRequest{}, "aura.policy.v1.MsgOfferPolicyAdminRequest", "aura/policy/MsgOfferPolicyAdmin"},
		{&policyv1.MsgAcceptPolicyAdminRequest{}, "aura.policy.v1.MsgAcceptPolicyAdminRequest", "aura/policy/MsgAcceptPolicyAdmin"},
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
