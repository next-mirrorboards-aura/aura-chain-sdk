package policyv1

import (
	"google.golang.org/grpc/codes"

	errorsmod "cosmossdk.io/errors"
)

// Codespace to przestrzeń kodów błędów modułu polityk.
const Codespace = "policy"

// Błędy modułu polityk. Kody są stałe: klienci rozpoznają po nich odmowę.
var (
	ErrInvalidPolicy   = errorsmod.Register(Codespace, 2, "invalid policy")
	ErrNotAdmin        = errorsmod.Register(Codespace, 3, "signer is not the admin of the policy")
	ErrNotFound        = errorsmod.RegisterWithGRPCCode(Codespace, 4, codes.NotFound, "policy not found")
	ErrVersionConflict = errorsmod.RegisterWithGRPCCode(Codespace, 5, codes.Aborted, "the expected version is not the version of the policy")
	ErrInvalidOwner    = errorsmod.Register(Codespace, 6, "invalid owner")
	ErrTooManyPolicies = errorsmod.Register(Codespace, 7, "too many policies of one admin")
	ErrHeadMismatch    = errorsmod.Register(Codespace, 8, "the policy does not repeat its head")
	ErrInvalidGenesis  = errorsmod.Register(Codespace, 9, "invalid genesis state")
	ErrNotLocalnet     = errorsmod.RegisterWithGRPCCode(Codespace, 10, codes.FailedPrecondition, "policies are open only on the localnet until sealed policies")
	ErrInvalidPage     = errorsmod.RegisterWithGRPCCode(Codespace, 11, codes.InvalidArgument, "invalid page")
	ErrLastVersion     = errorsmod.RegisterWithGRPCCode(Codespace, 12, codes.FailedPrecondition, "the policy has its last version")
	ErrNotOffered      = errorsmod.Register(Codespace, 13, "the policy is not offered to the signer")
)
