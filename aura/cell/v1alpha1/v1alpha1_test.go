package v1alpha1_test

import (
	"os"
	"os/exec"
	"testing"

	"k8s.io/apimachinery/pkg/runtime"

	"github.com/next-mirrorboards-aura/aura-chain-sdk/aura/cell/v1alpha1"
)

// deepcopy to plik, który pisze generate, względem tego pakietu.
const deepcopy = "zz_generated.deepcopy.go"

// The deepcopy in the repository is what generate gives; the test puts the committed one back
// after it runs generate.
func TestTheDeepcopyIsCurrent(t *testing.T) {
	committed, err := os.ReadFile(deepcopy)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		if err := os.WriteFile(deepcopy, committed, 0o644); err != nil {
			t.Error(err)
		}
	})

	if out, err := exec.Command("../../../generate").CombinedOutput(); err != nil {
		t.Fatalf("generate: %v\n%s", err, out)
	}

	generated, err := os.ReadFile(deepcopy)
	if err != nil {
		t.Fatal(err)
	}

	if string(generated) != string(committed) {
		t.Errorf("%s is not what generate gives: run core/aura/aura-chain/aura-chain-sdk/generate", deepcopy)
	}
}

// A scheme knows a cell and a list of cells under the group of the API.
func TestASchemeKnowsCells(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}

	for kind, obj := range map[string]runtime.Object{"Cell": &v1alpha1.Cell{}, "CellList": &v1alpha1.CellList{}} {
		gvks, _, err := scheme.ObjectKinds(obj)
		if err != nil || len(gvks) != 1 || gvks[0] != v1alpha1.GroupVersion.WithKind(kind) {
			t.Errorf("%s: got %v, %v", kind, gvks, err)
		}
	}
}
