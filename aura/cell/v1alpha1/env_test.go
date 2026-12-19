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

	for _, name := range []string{"PORT", "AKASH_OWNER", "nvidia_visible_devices", "MY_NVIDIA_VISIBLE_DEVICES", "CUDA_VISIBLE_DEVICES"} {
		if err := v1alpha1.CheckEnv(name); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}
