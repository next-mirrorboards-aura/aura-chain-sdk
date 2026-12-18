package mirrorlinkv1

import (
	"google.golang.org/grpc/codes"

	errorsmod "cosmossdk.io/errors"
)

// Codespace to przestrzeń kodów błędów modułu mirrorlink.
const Codespace = "mirrorlink"

// Błędy modułu mirrorlink. Kody są stałe: klienci rozpoznają po nich odmowę.
var (
	ErrInvalidGenesis = errorsmod.Register(Codespace, 2, "invalid genesis state")
	ErrInvalidPin     = errorsmod.Register(Codespace, 3, "invalid pin of the Mirrorboards client")
	ErrNotPinned      = errorsmod.RegisterWithGRPCCode(Codespace, 4, codes.FailedPrecondition, "no Mirrorboards client is pinned")
	ErrInvalidClient  = errorsmod.RegisterWithGRPCCode(Codespace, 5, codes.FailedPrecondition, "the pinned client is not the Mirrorboards client")
	ErrNotFound       = errorsmod.RegisterWithGRPCCode(Codespace, 6, codes.NotFound, "no Mirrorboards header at this height")
	ErrStale          = errorsmod.RegisterWithGRPCCode(Codespace, 7, codes.FailedPrecondition, "the Mirrorboards header is older than the age limit")
	ErrInactive       = errorsmod.RegisterWithGRPCCode(Codespace, 8, codes.FailedPrecondition, "the pinned client is frozen or expired")
)
