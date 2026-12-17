package catalogv1

import (
	"google.golang.org/grpc/codes"

	errorsmod "cosmossdk.io/errors"
)

// Codespace to przestrzeń kodów błędów modułu katalogu.
const Codespace = "catalog"

// Błędy modułu katalogu. Kody są stałe: klienci rozpoznają po nich odmowę.
var (
	ErrInvalidType          = errorsmod.Register(Codespace, 2, "invalid type")
	ErrInvalidDescriptorSet = errorsmod.Register(Codespace, 3, "invalid descriptor set")
	ErrNotPublisher         = errorsmod.Register(Codespace, 4, "signer is not the catalog publisher")
	ErrNotFound             = errorsmod.RegisterWithGRPCCode(Codespace, 5, codes.NotFound, "catalog entry not found")
	ErrInvalidGenesis       = errorsmod.Register(Codespace, 6, "invalid genesis state")
)
