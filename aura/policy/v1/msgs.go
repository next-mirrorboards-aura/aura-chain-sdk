package policyv1

import (
	errorsmod "cosmossdk.io/errors"
)

// ValidateBasic odrzuca już w CheckTx zapis dłuższy niż MaxPolicyBytes i zapis do wpisu 0, zanim
// transakcja trafi do bloku. Resztę sprawdza keeper.
func (m *MsgWritePolicyRequest) ValidateBasic() error {
	if m.Id == 0 {
		return errorsmod.Wrap(ErrNotFound, "policy 0")
	}
	if len(m.Policy) > MaxPolicyBytes {
		return errorsmod.Wrapf(ErrInvalidPolicy, "%s: %d bytes, the most is %d", CodeTooLarge, len(m.Policy), MaxPolicyBytes)
	}

	return nil
}

// ValidateBasic odrzuca ofertę wpisu 0 już w CheckTx.
func (m *MsgOfferPolicyAdminRequest) ValidateBasic() error {
	if m.Id == 0 {
		return errorsmod.Wrap(ErrNotFound, "policy 0")
	}

	return nil
}

// ValidateBasic odrzuca przyjęcie wpisu 0 już w CheckTx.
func (m *MsgAcceptPolicyAdminRequest) ValidateBasic() error {
	if m.Id == 0 {
		return errorsmod.Wrap(ErrNotFound, "policy 0")
	}

	return nil
}

// ValidateBasic odrzuca wpis bez właściciela (owner 0) już w CheckTx.
func (m *MsgCreatePolicyRequest) ValidateBasic() error {
	if m.Owner == 0 {
		return errorsmod.Wrap(ErrInvalidOwner, "owner 0")
	}

	return nil
}
