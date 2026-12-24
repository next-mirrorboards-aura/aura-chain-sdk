package v1alpha1_test

import (
	"errors"
	"testing"

	"github.com/next-mirrorboards-aura/aura-chain-sdk/aura/cell/v1alpha1"
)

// A container of a cell, with a guard or without, sets no variable of the GPU runtime, and any
// other.
func TestACellSetsNoVariableOfTheGPURuntime(t *testing.T) {
	for _, guarded := range []bool{true, false} {
		for _, name := range []string{"NVIDIA_VISIBLE_DEVICES", "NVIDIA_DRIVER_CAPABILITIES", "NVIDIA_"} {
			if err := v1alpha1.CheckEnv(name, guarded); !errors.Is(err, v1alpha1.ErrGPUEnv) {
				t.Errorf("%s with a guard %t: %v", name, guarded, err)
			}
		}

		for _, name := range []string{"PORT", "AKASH_OWNER", "nvidia_visible_devices", "MY_NVIDIA_VISIBLE_DEVICES", "CUDA_VISIBLE_DEVICES", "KOREA_SERVER_LISTEN", "KOREA_CALLER_OTHER", "AURA_GUARDS", "MY_AURA_CELL_PORT", "HOMEPAGE", "TMP"} {
			if err := v1alpha1.CheckEnv(name, guarded); err != nil {
				t.Errorf("%s with a guard %t: %v", name, guarded, err)
			}
		}
	}
}

// A container of a tenant, with a guard or without, sets no variable of aura-cell, the guard or the connector:
// the operator sets them.
func TestATenantSetsNoVariableOfTheOperator(t *testing.T) {
	for _, guarded := range []bool{true, false} {
		for _, name := range []string{"AURA_CELL_LEASE", "AURA_CELL_PORT", "AURA_CELL_", "AURA_GUARD_UPSTREAM", "AURA_GUARD_STATE_KEY", "AURA_CONNECTOR_LIST", "HOME", "TMPDIR"} {
			if err := v1alpha1.CheckEnv(name, guarded); !errors.Is(err, v1alpha1.ErrCellEnv) {
				t.Errorf("%s with a guard %t: %v", name, guarded, err)
			}
		}
	}
}

// Every variable the operator gives the program is one the program does not set, and points at the one volume it writes.
func TestTheProgramHasItsHomeInItsTemporaryVolume(t *testing.T) {
	given := v1alpha1.ProgramEnvironment()
	if len(given) != 2 {
		t.Errorf("%+v", given)
	}
	for _, variable := range given {
		if variable.Value != "/tmp" || variable.ValueFrom != nil || !errors.Is(v1alpha1.CheckEnv(variable.Name, false), v1alpha1.ErrCellEnv) {
			t.Errorf("%+v", variable)
		}
	}
}

// The token file of the guard is the operator's in a cell with a guard only: a cell without one
// has no guard and no token, and the tenant may point its service at a file of its own.
func TestTheTokenFileOfTheGuardIsTheOperatorsInACellWithAGuard(t *testing.T) {
	if err := v1alpha1.CheckEnv(v1alpha1.GuardTokenEnv, true); !errors.Is(err, v1alpha1.ErrCellEnv) {
		t.Errorf("with a guard: %v", err)
	}

	if err := v1alpha1.CheckEnv(v1alpha1.GuardTokenEnv, false); err != nil {
		t.Errorf("without a guard: %v", err)
	}
}

// A confidential cell has a guard, and another has none (the rule of CellSpec).
func TestAConfidentialCellHasAGuard(t *testing.T) {
	if !v1alpha1.Guarded(true) || v1alpha1.Guarded(false) {
		t.Error("Guarded is not the confidentiality of the cell")
	}
}
