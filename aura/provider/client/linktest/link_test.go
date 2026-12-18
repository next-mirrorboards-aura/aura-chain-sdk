// Package linktest links the provider client and nothing else of the workspace, as a tool that
// uses it does.
package linktest

import (
	"testing"

	"pkg.akt.dev/go/sdkutil"

	_ "github.com/next-mirrorboards-aura/aura-chain-sdk/aura/provider/client"
)

// A binary with the provider client builds the encoding config: the client's types import k8s
// proto files, which the client puts into the registry itself (aura/k8sproto).
func TestABinaryWithTheProviderClientBuildsTheEncodingConfig(t *testing.T) {
	if sdkutil.MakeEncodingConfig().Codec == nil {
		t.Fatal("no codec")
	}
}
