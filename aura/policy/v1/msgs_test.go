package policyv1_test

import (
	"errors"
	"testing"

	policyv1 "github.com/next-mirrorboards-aura/aura-chain-sdk/aura/policy/v1"
)

// CheckTx odrzuca zapis dłuższy niż MaxPolicyBytes, zapis, ofertę i przyjęcie wpisu 0, i wpis bez
// właściciela.
func TestCheckTxRefusesWhatNoBlockWouldTake(t *testing.T) {
	for _, c := range []struct {
		name string
		msg  interface{ ValidateBasic() error }
		want error
	}{
		{"write within the size", &policyv1.MsgWritePolicyRequest{Id: 1, Policy: make([]byte, policyv1.MaxPolicyBytes)}, nil},
		{"write over the size", &policyv1.MsgWritePolicyRequest{Id: 1, Policy: make([]byte, policyv1.MaxPolicyBytes+1)}, policyv1.ErrInvalidPolicy},
		{"write to policy 0", &policyv1.MsgWritePolicyRequest{Policy: []byte{1}}, policyv1.ErrNotFound},
		{"offer of a policy", &policyv1.MsgOfferPolicyAdminRequest{Id: 1}, nil},
		{"offer of policy 0", &policyv1.MsgOfferPolicyAdminRequest{}, policyv1.ErrNotFound},
		{"acceptance of a policy", &policyv1.MsgAcceptPolicyAdminRequest{Id: 1}, nil},
		{"acceptance of policy 0", &policyv1.MsgAcceptPolicyAdminRequest{}, policyv1.ErrNotFound},
		{"create with an owner", &policyv1.MsgCreatePolicyRequest{Owner: 1}, nil},
		{"create without an owner", &policyv1.MsgCreatePolicyRequest{}, policyv1.ErrInvalidOwner},
	} {
		if err := c.msg.ValidateBasic(); !errors.Is(err, c.want) || (c.want == nil) != (err == nil) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
}
