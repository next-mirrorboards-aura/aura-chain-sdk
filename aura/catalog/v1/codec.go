package catalogv1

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
		&MsgPublishRequest{},
		&MsgUpdateParamsRequest{},
		&MsgPinPolicyRequest{},
		&MsgBindServiceRequest{},
	)
	msgservice.RegisterMsgServiceDesc(registry, &_Msg_serviceDesc)
}

// RegisterLegacyAminoCodec rejestruje nazwy Amino wiadomości z przedrostkiem aura/catalog/ (FW-68);
// te same nazwy niesie opcja amino.name w tx.proto.
func RegisterLegacyAminoCodec(cdc *codec.LegacyAmino) {
	legacy.RegisterAminoMsg(cdc, &MsgPublishRequest{}, "aura/catalog/MsgPublish")
	legacy.RegisterAminoMsg(cdc, &MsgUpdateParamsRequest{}, "aura/catalog/MsgUpdateParams")
	legacy.RegisterAminoMsg(cdc, &MsgPinPolicyRequest{}, "aura/catalog/MsgPinPolicy")
	legacy.RegisterAminoMsg(cdc, &MsgBindServiceRequest{}, "aura/catalog/MsgBindService")
}
