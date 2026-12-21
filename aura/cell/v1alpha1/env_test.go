package v1alpha1_test

import (
	"errors"
	"testing"

	"github.com/next-mirrorboards-aura/aura-chain-sdk/aura/cell/v1alpha1"
)

// A container of a cell sets no variable of the GPU runtime, and any other.
func TestACellSetsNoVariableOfTheGPURuntime(t *testing.T) {
	for _, name := range []string{"NVIDIA_VISIBLE_DEVICES", "NVIDIA_DRIVER_CAPABILITIES", "NVIDIA_"} {
		if err := v1alpha1.CheckEnv(name); !errors.Is(err, v1alpha1.ErrGPUEnv) {
			t.Errorf("%s: %v", name, err)
		}
	}

	for _, name := range []string{"PORT", "AKASH_OWNER", "nvidia_visible_devices", "MY_NVIDIA_VISIBLE_DEVICES", "CUDA_VISIBLE_DEVICES", "KOREA_SERVER_LISTEN", "KOREA_CALLER_OTHER", "AURA_GUARDS", "MY_AURA_CELL_PORT"} {
		if err := v1alpha1.CheckEnv(name); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A container of a tenant sets no variable of aura-cell or the guard, and not the token file of
// the guard: the operator sets them.
func TestATenantSetsNoVariableOfTheOperator(t *testing.T) {
	for _, name := range []string{"AURA_CELL_LEASE", "AURA_CELL_PORT", "AURA_CELL_", "AURA_GUARD_SERVICE", "AURA_GUARD_STATE_KEY", "KOREA_CALLER_GUARD_TOKEN_FILE"} {
		if err := v1alpha1.CheckEnv(name); !errors.Is(err, v1alpha1.ErrCellEnv) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
