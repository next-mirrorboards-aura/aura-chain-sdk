package policyv1

import (
	"github.com/cosmos/cosmos-sdk/codec"
	"github.com/cosmos/cosmos-sdk/codec/legacy"
	codectypes "github.com/cosmos/cosmos-sdk/codec/types"
	sdk "github.com/cosmos/cosmos-sdk/types"
	"github.com/cosmos/cosmos-sdk/types/msgservice"
)

// RegisterInterfaces rejestruje wiadomości modułu w rejestrze typów aplikacji.
func RegisterInterfaces(registry codectypes.InterfaceRegistry) {
	registry.RegisterImplementations((*sdk.Msg)(nil),
		&MsgCreatePolicyRequest{},
		&MsgWritePolicyRequest{},
		&MsgOfferPolicyAdminRequest{},
		&MsgAcceptPolicyAdminRequest{},
	)
	msgservice.RegisterMsgServiceDesc(registry, &_Msg_serviceDesc)
}

// RegisterLegacyAminoCodec rejestruje nazwy Amino wiadomości z przedrostkiem aura/policy/ (FW-68);
// te same nazwy niesie opcja amino.name w tx.proto.
func RegisterLegacyAminoCodec(cdc *codec.LegacyAmino) {
	legacy.RegisterAminoMsg(cdc, &MsgCreatePolicyRequest{}, "aura/policy/MsgCreatePolicy")
	legacy.RegisterAminoMsg(cdc, &MsgWritePolicyRequest{}, "aura/policy/MsgWritePolicy")
	legacy.RegisterAminoMsg(cdc, &MsgOfferPolicyAdminRequest{}, "aura/policy/MsgOfferPolicyAdmin")
	legacy.RegisterAminoMsg(cdc, &MsgAcceptPolicyAdminRequest{}, "aura/policy/MsgAcceptPolicyAdmin")
}
