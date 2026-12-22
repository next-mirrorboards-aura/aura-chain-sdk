package akash

import (
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	sdk "github.com/cosmos/cosmos-sdk/types"
	mani "pkg.akt.dev/go/manifest/v2beta3"
	dtypes "pkg.akt.dev/go/node/deployment/v1beta4"
	attrv1 "pkg.akt.dev/go/node/types/attributes/v1"
	rtypes "pkg.akt.dev/go/node/types/resources/v1beta4"

	cell "github.com/next-mirrorboards-aura/aura-chain-sdk/aura/cell/v1alpha1"
	"github.com/next-mirrorboards-aura/aura-chain-sdk/aura/class"
)

var update = flag.Bool("update", false, "zapisz testdata/manifest/vectors.json od nowa")

const manifestVectorsPath = "../../../testdata/manifest/vectors.json"

const manifestDescription = "The order of a lease of one confidential cell: its group on the chain and the manifest of " +
	"its provider. Go writes the file from the types of Akash (go test ./aura/class/akash -update) and checks that " +
	"Akash takes the manifest for the group; Rust composes the same bytes from the same order. manifest is the JSON a " +
	"provider takes, hash its SHA-256 in the deployment, group the encoded GroupSpec, both in hex. limits are what an " +
	"order may have before a provider or the chain refuses it, checked with the functions they refuse it with."

type manifestVectors struct {
	Description string         `json:"description"`
	Limits      manifestLimits `json:"limits"`
	Cases       []manifestCase `json:"cases"`
}

// manifestLimits to najwyższa cena za blok, nazwy zmiennych, które komórka może i nie może mieć,
// i nazwy atrybutów, które Akash przyjmuje i odrzuca u providera.
type manifestLimits struct {
	MostPrice         int64    `json:"most_per_block"`
	Variables         []string `json:"variables"`
	RefusedVariables  []string `json:"refused_variables"`
	Attributes        []string `json:"attributes"`
	RefusedAttributes []string `json:"refused_attributes"`
}

var limits = manifestLimits{
	MostPrice:         10_000_000,
	Variables:         []string{"PORT", "nvidia_visible_devices", "MY_NVIDIA_VISIBLE_DEVICES"},
	RefusedVariables:  []string{"NVIDIA_VISIBLE_DEVICES", "NVIDIA_"},
	Attributes:        []string{"ab", "region", "aura-guard/aura", "a.b_c-d/9", "a" + strings.Repeat("b", 126)},
	RefusedAttributes: []string{"", "a", "9a", "-a", "a b", "a:b", "aż", "a*", "a" + strings.Repeat("b", 127)},
}

// The limits are the ones of the chain, of Akash and of the provider of aura.
func TestTheLimitsAreWhereAnOrderIsRefused(t *testing.T) {
	order := manifestOrders[0].Order
	for price, taken := range map[int64]bool{limits.MostPrice: true, limits.MostPrice + 1: false} {
		order.MostPrice = price
		if err := groupOf(t, order).ValidateBasic(); (err == nil) != taken {
			t.Errorf("the price %d: %v", price, err)
		}
	}

	attribute := regexp.MustCompile(attrv1.AttributeNameRegexpString)
	for _, name := range limits.Attributes {
		if !attribute.MatchString(name) {
			t.Errorf("Akash refuses the attribute %q", name)
		}
	}
	for _, name := range limits.RefusedAttributes {
		if attribute.MatchString(name) {
			t.Errorf("Akash takes the attribute %q", name)
		}
	}
	for _, name := range limits.Variables {
		if err := cell.CheckEnv(name, cell.Guarded(true)); err != nil {
			t.Errorf("the provider refuses the variable %s: %v", name, err)
		}
	}
	for _, name := range limits.RefusedVariables {
		if err := cell.CheckEnv(name, cell.Guarded(true)); err == nil {
			t.Errorf("the provider takes the variable %s", name)
		}
	}
}

type manifestCase struct {
	Name  string        `json:"name"`
	Order manifestOrder `json:"order"`

	Manifest string `json:"manifest"`
	Hash     string `json:"hash"`
	Group    string `json:"group"`
}

type manifestOrder struct {
	Image       string            `json:"image"`
	Class       string            `json:"class"`
	Port        uint32            `json:"port"`
	Environment [][2]string       `json:"environment"`
	Auditor     string            `json:"auditor"`
	Attributes  map[string]string `json:"attributes"`
	MostPrice   int64             `json:"most_per_block"`
}

const (
	manifestImage   = "ghcr.io/mania/echo@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	manifestAuditor = "akash1365yvmc4s7awdyj3n2sav7xfx76adc6dnmlx63"
)

var manifestOrders = []manifestCase{
	{Name: "the smallest order", Order: manifestOrder{
		Image: manifestImage, Class: "s-0.25vcpu-256mb", Port: 1024, Environment: [][2]string{},
		Auditor: manifestAuditor, Attributes: map[string]string{}, MostPrice: 1,
	}},
	{Name: "an environment in its order, with characters Go escapes", Order: manifestOrder{
		Image: manifestImage, Class: "c-2vcpu-4gb", Port: 8091,
		Environment: [][2]string{{"Z_LAST", "first"}, {"A_1", `<a href="x">&\/'</a>`}, {"EMPTY", ""}, {"EQUALS", "a=b=c "}},
		Auditor:     manifestAuditor, Attributes: map[string]string{"region": "localnet"}, MostPrice: 10000,
	}},
	{Name: "attributes on both sides of the type of TEE", Order: manifestOrder{
		Image: manifestImage, Class: "m-16vcpu-128gb", Port: 65535, Environment: [][2]string{{"A", "1"}},
		Auditor:    manifestAuditor,
		Attributes: map[string]string{"zone": "a", "chain-rpc": "https://rpc.example:26657", "region": "eu"},
		MostPrice:  9_000_000,
	}},
}

// manifestOf to manifest zlecenia w typach Akasha.
func manifestOf(t *testing.T, order manifestOrder) mani.Manifest {
	t.Helper()

	env := make([]string, 0, len(order.Environment))
	for _, variable := range order.Environment {
		env = append(env, variable[0]+"="+variable[1])
	}

	return mani.Manifest{{Name: "aura", Services: mani.Services{{
		Name:      "service",
		Image:     order.Image,
		Env:       env,
		Resources: cellResources(t, order),
		Count:     1,
		Expose: mani.ServiceExposes{{
			Port: order.Port, ExternalPort: 80, Proto: mani.TCP, Global: true,
			HTTPOptions: mani.ServiceExposeHTTPOptions{
				MaxBodySize: 1048576, ReadTimeout: 60000, SendTimeout: 60000, NextTries: 3,
				NextCases: []string{"error", "timeout"},
			},
		}},
		Params: &mani.ServiceParams{TEE: &mani.TEEParams{Type: "cpu", Attestation: true}},
	}}}}
}

// groupOf to grupa zlecenia w typach Akasha.
func groupOf(t *testing.T, order manifestOrder) dtypes.GroupSpec {
	t.Helper()

	attributes := attrv1.Attributes{{Key: "tee/type", Value: "cpu"}}
	for key, value := range order.Attributes {
		attributes = append(attributes, attrv1.Attribute{Key: key, Value: value})
	}
	slices.SortFunc(attributes, func(a, b attrv1.Attribute) int { return strings.Compare(a.Key, b.Key) })

	return dtypes.GroupSpec{
		Name: "aura",
		Requirements: attrv1.PlacementRequirements{
			SignedBy: attrv1.SignedBy{AllOf: []string{order.Auditor}}, Attributes: attributes,
		},
		Resources: dtypes.ResourceUnits{{
			Resources: cellResources(t, order), Count: 1, Price: sdk.NewInt64DecCoin("uact", order.MostPrice),
		}},
	}
}

func cellResources(t *testing.T, order manifestOrder) rtypes.Resources {
	t.Helper()

	c, err := class.Parse(order.Class)
	if err != nil {
		t.Fatal(err)
	}

	r := ResourcesOf(c)
	r.ID = 1
	r.Endpoints = rtypes.Endpoints{{Kind: rtypes.Endpoint_SHARED_HTTP}}

	return r
}

// The vectors are what Akash makes of each order, and Akash itself takes every manifest for its
// group, as a provider checks when a tenant sends one.
func TestAkashTakesTheManifestOfEveryOrder(t *testing.T) {
	want := manifestVectors{Description: manifestDescription, Limits: limits}

	for _, tc := range manifestOrders {
		manifest, group := manifestOf(t, tc.Order), groupOf(t, tc.Order)

		if err := manifest.Validate(); err != nil {
			t.Errorf("%s: the manifest: %v", tc.Name, err)
		}
		if err := group.ValidateBasic(); err != nil {
			t.Errorf("%s: the group: %v", tc.Name, err)
		}
		if err := manifest.CheckAgainstGSpecs(dtypes.GroupSpecs{group}); err != nil {
			t.Errorf("%s: the manifest for the group: %v", tc.Name, err)
		}
		if c, err := Unit(group.Resources[0]); err != nil || c.Name != tc.Order.Class {
			t.Errorf("%s: the class of the group is %s, %v", tc.Name, c.Name, err)
		}

		data, err := json.Marshal(manifest)
		if err != nil {
			t.Fatal(err)
		}
		sorted, err := sdk.SortJSON(data)
		if err != nil {
			t.Fatal(err)
		}
		hash, err := manifest.Version()
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := group.Marshal()
		if err != nil {
			t.Fatal(err)
		}

		tc.Manifest, tc.Hash, tc.Group = string(sorted), hex.EncodeToString(hash), hex.EncodeToString(encoded)
		want.Cases = append(want.Cases, tc)
	}

	if *update {
		var out strings.Builder
		encoder := json.NewEncoder(&out)
		encoder.SetEscapeHTML(false)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(want); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(manifestVectorsPath, []byte(out.String()), 0o644); err != nil { //nolint:gosec
			t.Fatal(err)
		}
	}

	data, err := os.ReadFile(manifestVectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	var got manifestVectors
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("testdata/manifest/vectors.json is not what Akash makes of the orders, run with -update")
	}
}

// The JSON of a manifest comes back as the same manifest at the provider, which counts the hash
// again from what it read.
func TestTheHashOfAManifestSurvivesItsJSON(t *testing.T) {
	for _, tc := range manifestOrders {
		manifest := manifestOf(t, tc.Order)
		want, err := manifest.Version()
		if err != nil {
			t.Fatal(err)
		}

		data, err := json.Marshal(manifest)
		if err != nil {
			t.Fatal(err)
		}
		var read mani.Manifest
		if err := json.Unmarshal(data, &read); err != nil {
			t.Fatal(err)
		}

		if got, err := read.Version(); err != nil || hex.EncodeToString(got) != hex.EncodeToString(want) {
			t.Errorf("%s: %x, %v, want %x", tc.Name, got, err, want)
		}
	}
}

// Akash takes the order of every class a confidential cell can have, so none is refused only when
// the transaction is on its way.
func TestAkashTakesTheOrderOfEveryClassWithoutCards(t *testing.T) {
	checked := 0
	for _, c := range class.All() {
		if c.GPU != nil {
			continue
		}

		checked++
		order := manifestOrders[1].Order
		order.Class = c.Name
		manifest, group := manifestOf(t, order), groupOf(t, order)
		if err := group.ValidateBasic(); err != nil {
			t.Errorf("%s: the group: %v", c.Name, err)
		}
		if err := manifest.Validate(); err != nil {
			t.Errorf("%s: the manifest: %v", c.Name, err)
		}
		if err := manifest.CheckAgainstGSpecs(dtypes.GroupSpecs{group}); err != nil {
			t.Errorf("%s: the manifest for the group: %v", c.Name, err)
		}
	}
	if checked == 0 {
		t.Error("no class without cards")
	}
}
