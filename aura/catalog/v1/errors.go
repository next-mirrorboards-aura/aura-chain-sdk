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
	ErrInvalidMessage       = errorsmod.Register(Codespace, 7, "invalid message signed by an identity")
	ErrInvalidSignature     = errorsmod.Register(Codespace, 8, "invalid signature of an identity")
	ErrInvalidIdentityProof = errorsmod.Register(Codespace, 9, "invalid identity proof")
	ErrStaleIdentityProof   = errorsmod.RegisterWithGRPCCode(Codespace, 10, codes.Aborted, "the identity proof is not of a state the catalog takes: outside the window of the latest root of mirrorlink or below the state of the stored entry")
	ErrMismatch             = errorsmod.Register(Codespace, 11, "the content does not match the chains or the identity")
	ErrSequence             = errorsmod.Register(Codespace, 12, "the content does not follow the sequence of the identity")
	ErrExpired              = errorsmod.Register(Codespace, 13, "the content is expired or lives too long")
	ErrPolicyOfAnotherOwner = errorsmod.Register(Codespace, 14, "the policy belongs to another owner than the service")
	ErrNoMirrorlink         = errorsmod.RegisterWithGRPCCode(Codespace, 15, codes.FailedPrecondition, "mirrorlink has no usable root")
	ErrPolicyAdmin          = errorsmod.Register(Codespace, 16, "another account governs the policy than the pin was signed for")
	ErrBindingAccount       = errorsmod.Register(Codespace, 17, "the lease or the place of the binding belongs to another account than the signer")
	ErrNotTxSigner          = errorsmod.RegisterWithGRPCCode(Codespace, 18, codes.PermissionDenied, "the signer of the message did not sign its transaction")
)
