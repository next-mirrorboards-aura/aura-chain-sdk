package v1alpha1_test

import (
	"errors"
	"testing"

	v1alpha1 "github.com/next-mirrorboards-aura/aura-chain-sdk/aura/cell/v1alpha1"
)

// The attribute of an order says that a service has a connector in one way: "true", or nothing.
func TestAnOrderSaysOneWayThatItHasAConnector(t *testing.T) {
	for _, c := range []struct {
		value     string
		present   bool
		connector bool
		refused   bool
	}{
		{"true", true, true, false}, {"", false, false, false}, {"false", true, false, true},
		{"", true, false, true}, {"True", true, false, true}, {"1", true, false, true},
	} {
		got, err := v1alpha1.OrdersConnector(c.value, c.present)
		if got != c.connector || errors.Is(err, v1alpha1.ErrConnectorOrder) != c.refused {
			t.Errorf("%q, there %v: %v %v", c.value, c.present, got, err)
		}
	}

	list := []v1alpha1.GuardVar{{Name: "AURA_GUARD_EPOCH", Value: "1"}}
	if v1alpha1.HasConnector(list) || !v1alpha1.HasConnector(append(list, v1alpha1.GuardVar{Name: "AURA_CONNECTOR_LIST"})) {
		t.Error("a service has a connector other than by its list of connections")
	}
}
