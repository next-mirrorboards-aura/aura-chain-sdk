package akash

import (
	"bytes"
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
	"github.com/next-mirrorboards-aura/aura-chain-sdk/aura/cell/workload"
	"github.com/next-mirrorboards-aura/aura-chain-sdk/aura/class"
)

var update = flag.Bool("update", false, "zapisz testdata/manifest/vectors.json od nowa")

const manifestVectorsPath = "../../../testdata/manifest/vectors.json"

const manifestDescription = "The order of a lease of one confidential cell: its group on the chain and the manifest of " +
	"its provider. Go writes the file from the types of Akash (go test ./aura/class/akash -update) and checks that " +
	"Akash takes the manifest for the group; Rust composes the same bytes from the same order. manifest is the JSON a " +
	"provider takes, hash its SHA-256 in the deployment, group the encoded GroupSpec, both in hex; workload is the " +
	"SHA-256 of its one service without the variables of the guard envelope, in the same form (AURA_GUARD_WORKLOAD_DIGEST). " +
	"limits are what an " +
	"order may have before a provider or the chain refuses it, checked with the functions they refuse it with; " +
	"not_the_tenants are variables only the operator or the provider sets, which a manifest refuses; envelopes and " +
	"refused_envelopes change one variable of a whole envelope of a tenant (a value, or null to drop it); images " +
	"are pinned by digest and refused_images not, for x (manifest::is_pinned) and the provider (workload.PinnedImage)."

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
	NotTheTenants     []string `json:"not_the_tenants"`
	// Zmiany pełnej koperty najemcy: nazwa i nowa wartość, a bez wartości (null) usunięcie.
	Envelopes        []envelopeChange `json:"envelopes"`
	RefusedEnvelopes []envelopeChange `json:"refused_envelopes"`
	Images           []string         `json:"images"`
	RefusedImages    []string         `json:"refused_images"`
}

// envelopeChange to zmiana jednej zmiennej koperty najemcy: nowa wartość albo, bez niej, usunięcie.
type envelopeChange struct {
	Name  string  `json:"name"`
	Value *string `json:"value"`
}

// changed to koperta z jedną zmianą.
func (change envelopeChange) of(envelope []string) []string {
	var out []string
	found := false
	for _, entry := range envelope {
		if name, _, _ := strings.Cut(entry, "="); name == change.Name {
			found = true
			if change.Value == nil {
				continue
			}
			entry = name + "=" + *change.Value
		}
		out = append(out, entry)
	}
	if !found && change.Value != nil {
		out = append(out, change.Name+"="+*change.Value)
	}

	return out
}

// to to zmiana na wartość value.
func to(name, value string) envelopeChange { return envelopeChange{Name: name, Value: &value} }

// pinned to obraz repository przypięty skrótem digest.
func pinned(repository, digest string) string { return repository + "@sha256:" + digest }

var (
	digestA = strings.Repeat("a", 64)
	digest0 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)

var limits = manifestLimits{
	MostPrice:         10_000_000,
	Variables:         []string{"PORT", "nvidia_visible_devices", "MY_NVIDIA_VISIBLE_DEVICES"},
	RefusedVariables:  []string{"NVIDIA_VISIBLE_DEVICES", "NVIDIA_"},
	Attributes:        []string{"ab", "region", "aura-guard/aura", "a.b_c-d/9", "a" + strings.Repeat("b", 126)},
	RefusedAttributes: []string{"", "a", "9a", "-a", "a b", "a:b", "aż", "a*", "a" + strings.Repeat("b", 127)},
	Envelopes: []envelopeChange{
		to("AURA_GUARD_MAX_CALLS", "64"), to("AURA_GUARD_BODY_TIMEOUT", "30s"),
		to("AURA_GUARD_CHAIN_ID", strings.Repeat("x", 512)), to("AURA_GUARD_SERVICE_TYPE", "a b"),
		to("AURA_GUARD_WORKLOAD_DIGEST", strings.Repeat("0f", 32)), to("AURA_GUARD_MAX_CALLS", "8191"),
		to("AURA_GUARD_EPOCH", "0"), to("AURA_CONNECTOR_LIST", connectorList),
	},
	RefusedEnvelopes: []envelopeChange{
		{Name: "AURA_GUARD_CATALOG_VERSION"},
		{Name: "AURA_GUARD_CHAIN_ID"},
		{Name: "AURA_GUARD_CHECKPOINT_HASH"},
		{Name: "AURA_GUARD_CHECKPOINT_HEIGHT"},
		{Name: "AURA_GUARD_EPOCH"},
		{Name: "AURA_GUARD_INSTALLATION"},
		{Name: "AURA_GUARD_SENDER"},
		{Name: "AURA_GUARD_SERVICE_IDENTITY"},
		{Name: "AURA_GUARD_SERVICE_TYPE"},
		{Name: "AURA_GUARD_UPSTREAM"},
		{Name: "AURA_GUARD_WORKLOAD_DIGEST"},
		to("AURA_GUARD_MAX_CALLS", ""), to("AURA_GUARD_CHAIN_ID", strings.Repeat("x", 513)),
		to("AURA_GUARD_MAX_CALLS", "abc"), to("AURA_GUARD_MAX_CALLS", "8192"),
		to("AURA_GUARD_SERVICE_TYPE", " "), to("AURA_GUARD_SERVICE_TYPE", "aura.guard.v1.Guard"),
		to("AURA_GUARD_UPSTREAM", "[::1]:8091"), to("AURA_GUARD_UPSTREAM", "127.0.0.1:8090"),
		to("AURA_GUARD_UPSTREAM", "10.0.2.2:8091"),
		to("AURA_GUARD_CHAIN_ID", ""), to("AURA_GUARD_UPSTREAM", "127.0.0.1:08080"),
		to("AURA_GUARD_UPSTREAM", "localhost:8080"), to("AURA_GUARD_UPSTREAM", "127.0.0.1"),
		to("AURA_GUARD_UPSTREAM", "[2001:DB8::1]:9090"), to("AURA_GUARD_UPSTREAM", "127.0.0.1:0"),
		to("AURA_GUARD_WORKLOAD_DIGEST", strings.Repeat("AB", 32)), to("AURA_GUARD_WORKLOAD_DIGEST", strings.Repeat("ab", 31)),
		to("AURA_CONNECTOR_LIST", ""), to("AURA_CONNECTOR_LIST", "[]"), to("AURA_CONNECTOR_LIST", connectorList+" "),
		to("AURA_GUARD_WORKLOAD_DIGEST", strings.Repeat("ab", 33)), to("AURA_GUARD_WORKLOAD_DIGEST", strings.Repeat("ag", 32)),
	},
	NotTheTenants: []string{
		"AURA_GUARD_FOO", "AURA_GUARD_", "AURA_GUARD_STATE", "AURA_GUARD_AURA", "AURA_GUARD_CHAIN", "AURA_CELL_LEASE",
		"AURA_CELL_", "KOREA_CALLER_GUARD_TOKEN_FILE", "HOME", "TMPDIR", "AURA_CONNECTOR_", "AURA_CONNECTOR_OTHER",
	},
	Images: []string{
		pinned("localhost:5000/a", digestA), pinned("ghcr.io/a/b-c/d.e__f", digestA), pinned("localhost/a", digestA),
		pinned("r:80/a--b", digestA), pinned("r:65535/a", digest0), pinned("r-1.io/a_b", digest0),
		pinned("r.io/"+strings.Repeat("a", 250), digestA),
	},
	RefusedImages: []string{
		"", "ghcr.io/a", "ghcr.io/a:tag", "ghcr.io/a@sha256:", pinned("a", digestA), pinned("a/b", digestA),
		pinned("ghcr.io/", digestA), pinned("ghcr.io/A", digestA), pinned("ghcr.io/a:tag", digestA),
		pinned("ghcr.io//a", digestA), pinned("ghcr.io/a//b", digestA), pinned("ghcr.io/a/", digestA),
		pinned("ghcr.io/a_", digestA), pinned("ghcr.io/_a", digestA), pinned("ghcr.io/a..b", digestA),
		pinned("ghcr.io/a___b", digestA), pinned("ghcr.io/a.-b", digestA), pinned("ghcr.io/a b", digestA),
		pinned("ghcr.io/ż", digestA), pinned("https://ghcr.io/a", digestA), pinned("r:0/a", digestA),
		pinned("r:080/a", digestA), pinned("r:65536/a", digestA), pinned("r:/a", digestA), pinned("r:a/a", digestA),
		pinned("-r.io/a", digestA), pinned("r-.io/a", digestA), pinned("r..io/a", digestA), pinned(".r.io/a", digestA),
		pinned("R.io/a", digestA), pinned("r", digestA), pinned("", digestA),
		pinned("r.io/"+strings.Repeat("a", 251), digestA), pinned("ghcr.io/a", strings.Repeat("a", 63)),
		pinned("ghcr.io/a", strings.Repeat("a", 65)), pinned("ghcr.io/a", strings.Repeat("A", 64)),
		pinned("ghcr.io/a", strings.Repeat("g", 64)), pinned("ghcr.io/a", "sha256:"+digestA),
		pinned(pinned("ghcr.io/a", digestA), digestA), pinned("ghcr.io/a:tag", digestA) + " ",
	},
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
	// Zmienne, których najemca nie ustawia: spoza koperty provider odrzuca je w CheckEnv, a z jej
	// przedrostkiem w kopercie najemcy (CheckTenantGuard), także obok pełnej koperty.
	var envelope []string
	for _, variable := range (cell.ServiceGuard{
		ServiceIdentity: "mania/echo", ServiceType: "xboards.echo.v1.Echo", CatalogVersion: 1, Port: 8091,
		Installation: "aura-localnet", MirrorboardsChainID: "mirrorboards-localnet", Epoch: 1,
		CheckpointHeight: 7, Sender: [32]byte(bytes.Repeat([]byte{0xcd}, 32)),
	}).Envelope() {
		envelope = append(envelope, variable.Name+"="+variable.Value)
	}
	if _, tenant, err := cell.SplitGuard(envelope); err != nil || cell.CheckTenantGuard(tenant, 8091) != nil {
		t.Fatalf("the envelope of a tenant is refused: %v", err)
	}
	for _, name := range limits.NotTheTenants {
		if !cell.InGuardEnvelope(name) {
			if cell.CheckEnv(name, cell.Guarded(true)) == nil {
				t.Errorf("the provider takes the variable %s from a tenant", name)
			}

			continue
		}
		_, tenant, err := cell.SplitGuard(append(slices.Clone(envelope), name+"=192.0.2.7:9090"))
		if err == nil && cell.CheckTenantGuard(tenant, 8091) == nil {
			t.Errorf("the provider takes the variable %s in the envelope of a tenant", name)
		}
	}
	for _, change := range limits.Envelopes {
		_, tenant, err := cell.SplitGuard(change.of(envelope))
		if err == nil {
			err = cell.CheckTenantGuard(tenant, 8091)
		}
		if err != nil {
			t.Errorf("the provider refuses the envelope with %s: %v", change.Name, err)
		}
	}
	for _, change := range limits.RefusedEnvelopes {
		_, tenant, err := cell.SplitGuard(change.of(envelope))
		if err == nil && cell.CheckTenantGuard(tenant, 8091) == nil {
			t.Errorf("the provider takes the envelope with %s %v", change.Name, change.Value)
		}
	}
	for _, image := range limits.Images {
		if !workload.PinnedImage(image) {
			t.Errorf("the image %q is not pinned", image)
		}
	}
	for _, image := range limits.RefusedImages {
		if workload.PinnedImage(image) {
			t.Errorf("the image %q is pinned", image)
		}
	}
}

type manifestCase struct {
	Name  string        `json:"name"`
	Order manifestOrder `json:"order"`

	Manifest string `json:"manifest"`
	Hash     string `json:"hash"`
	Workload string `json:"workload"`
	Group    string `json:"group"`
}

type manifestOrder struct {
	Image       string            `json:"image"`
	Class       string            `json:"class"`
	Port        uint32            `json:"port"`
	Environment [][2]string       `json:"environment"`
	Auditor     string            `json:"auditor"`
	Connector   bool              `json:"connector"`
	Attributes  map[string]string `json:"attributes"`
	MostPrice   int64             `json:"most_per_block"`
}

const (
	manifestImage   = "ghcr.io/mania/echo@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	manifestAuditor = "akash1365yvmc4s7awdyj3n2sav7xfx76adc6dnmlx63"

	connectorList = `[{"methods":["/aura.xs3.v1.Bucket/GetObject"],"name":"files","resource":7,"service":12,"target":"aura/xs3"}]`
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
	// Ta sama usługa co wyżej z kopertą strażnika: skrót programu ten sam, skrót manifestu inny.
	{Name: "the envelope of a guard among the variables", Order: manifestOrder{
		Image: manifestImage, Class: "m-16vcpu-128gb", Port: 65535,
		Environment: [][2]string{
			{"AURA_GUARD_UPSTREAM", "127.0.0.1:65535"}, {"A", "1"}, {"AURA_GUARD_EPOCH", "1"},
			{"AURA_GUARD_CATALOG_VERSION", "1"}, {"AURA_GUARD_CHAIN_ID", "mirrorboards-localnet"},
			{"AURA_GUARD_CHECKPOINT_HASH", strings.Repeat("ab", 32)}, {"AURA_GUARD_CHECKPOINT_HEIGHT", "7"},
			{"AURA_GUARD_INSTALLATION", "aura-localnet"}, {"AURA_GUARD_SENDER", strings.Repeat("cd", 32)},
			{"AURA_GUARD_SERVICE_IDENTITY", "mania/echo"}, {"AURA_GUARD_SERVICE_TYPE", "xboards.echo.v1.Echo"},
			{"AURA_GUARD_WORKLOAD_DIGEST", strings.Repeat("5e", 32)},
		},
		Auditor:    manifestAuditor,
		Attributes: map[string]string{"zone": "a", "chain-rpc": "https://rpc.example:26657", "region": "eu"},
		MostPrice:  9_000_000,
	}},
	{Name: "a service with a connection", Order: manifestOrder{
		Image: manifestImage, Class: "s-0.25vcpu-256mb", Port: 8091,
		Environment: [][2]string{
			{"A", "1"}, {"AURA_CONNECTOR_LIST", connectorList},
			{"AURA_GUARD_UPSTREAM", "127.0.0.1:8091"}, {"AURA_GUARD_EPOCH", "1"},
			{"AURA_GUARD_CATALOG_VERSION", "1"}, {"AURA_GUARD_CHAIN_ID", "mirrorboards-localnet"},
			{"AURA_GUARD_CHECKPOINT_HASH", strings.Repeat("ab", 32)}, {"AURA_GUARD_CHECKPOINT_HEIGHT", "7"},
			{"AURA_GUARD_INSTALLATION", "aura-localnet"}, {"AURA_GUARD_SENDER", strings.Repeat("cd", 32)},
			{"AURA_GUARD_SERVICE_IDENTITY", "mania/echo"}, {"AURA_GUARD_SERVICE_TYPE", "xboards.echo.v1.Echo"},
			{"AURA_GUARD_WORKLOAD_DIGEST", strings.Repeat("5e", 32)},
		},
		Auditor: manifestAuditor, Connector: true, Attributes: map[string]string{"region": "localnet"}, MostPrice: 2114,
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
	if order.Connector {
		attributes = append(attributes, attrv1.Attribute{Key: cell.ConnectorAttribute, Value: cell.ConnectorOrdered})
	}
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

		digest, err := workload.Digest(manifest[0].Services[0])
		if err != nil {
			t.Fatal(err)
		}

		tc.Manifest, tc.Hash, tc.Group = string(sorted), hex.EncodeToString(hash), hex.EncodeToString(encoded)
		tc.Workload = hex.EncodeToString(digest[:])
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
