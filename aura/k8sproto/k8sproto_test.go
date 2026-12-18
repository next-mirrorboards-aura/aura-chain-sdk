package k8sproto_test

import (
	"testing"

	gogoproto "github.com/cosmos/gogoproto/proto"
	"pkg.akt.dev/go/sdkutil"

	_ "github.com/next-mirrorboards-aura/aura-chain-sdk/aura/k8sproto"
)

// With this package the merged registry resolves the k8s Quantity and the encoding config builds;
// without either of its steps both fail.
func TestTheMergedRegistryResolvesTheK8sQuantity(t *testing.T) {
	files, err := gogoproto.MergedRegistry()
	if err != nil {
		t.Fatal(err)
	}

	if _, err := files.FindDescriptorByName("k8s.io.apimachinery.pkg.api.resource.Quantity"); err != nil {
		t.Fatal(err)
	}

	if sdkutil.MakeEncodingConfig().Codec == nil {
		t.Fatal("no codec")
	}
}
