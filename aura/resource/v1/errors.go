package resourcev1

import (
	"google.golang.org/grpc/codes"

	errorsmod "cosmossdk.io/errors"
)

// Codespace to przestrzeń kodów błędów rejestru zasobów. Odmowy, które rejestr dzieli z wiadomościami
// katalogu (kształt, dowód tożsamości, podpis, łańcuchy, licznik, termin), mają kody katalogu
// (catalogv1).
const Codespace = "resource"

// Błędy rejestru zasobów. Kody są stałe: klienci rozpoznają po nich odmowę.
var (
	ErrInvalidGenesis     = errorsmod.Register(Codespace, 2, "invalid genesis state")
	ErrNotFound           = errorsmod.RegisterWithGRPCCode(Codespace, 3, codes.NotFound, "resource not found")
	ErrDisabled           = errorsmod.RegisterWithGRPCCode(Codespace, 4, codes.FailedPrecondition, "this chain keeps no resources")
	ErrOwnerNotTopLevel   = errorsmod.Register(Codespace, 5, "the owner of a resource is a top-level identity")
	ErrTooMany            = errorsmod.Register(Codespace, 6, "the owner has the most resources it may have")
	ErrFields             = errorsmod.Register(Codespace, 7, "the content is not an entry of a resource")
	ErrNotOwner           = errorsmod.Register(Codespace, 8, "the resource belongs to another owner")
	ErrFixed              = errorsmod.Register(Codespace, 9, "the payer, the type and the service of a resource never change")
	ErrDescriptionVersion = errorsmod.Register(Codespace, 10, "a new description has the next version, the same one keeps its version")
	ErrState              = errorsmod.Register(Codespace, 11, "the description of a resource changes only while the resource is open")
	ErrUnchanged          = errorsmod.Register(Codespace, 12, "the entry already says this")
	ErrDeleted            = errorsmod.Register(Codespace, 13, "the data of the resource may already be deleted, so its entry is final")
)
