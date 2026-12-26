package v1alpha1_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/next-mirrorboards-aura/aura-chain-sdk/aura/cell/connections"
	"github.com/next-mirrorboards-aura/aura-chain-sdk/aura/cell/places"
	"github.com/next-mirrorboards-aura/aura-chain-sdk/aura/cell/v1alpha1"
)

// guardEnvironment to plik zmiennych strażnika, który przypina je też dla strażnika i aura-cell.
const guardEnvironment = "../../../testdata/cell/guard-environment.json"

// guardFile to plik zmiennych strażnika.
type guardFile struct {
	Envelope  []string `json:"envelope"`
	Required  []string `json:"required"`
	Addresses []string `json:"addresses"`
	Workload  string   `json:"workload"`
	Endpoints []struct {
		Name      string `json:"name"`
		Attribute string `json:"attribute"`
	} `json:"endpoints"`
	Operator       map[string]string `json:"operator"`
	Cell           map[string]string `json:"cell"`
	AddressVectors struct {
		Accept []string `json:"accept"`
		Refuse []string `json:"refuse"`
	} `json:"address_vectors"`
}

func readGuardFile(t *testing.T) guardFile {
	t.Helper()

	raw, err := os.ReadFile(guardEnvironment)
	if err != nil {
		t.Fatal(err)
	}

	var file guardFile
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}

	return file
}

// The variables of the guard in Go are the variables the file pins for the guard and aura-cell.
func TestTheGuardVariablesAreTheFileOfTheSDK(t *testing.T) {
	file := readGuardFile(t)

	for name, lists := range map[string][2][]string{
		"envelope":  {v1alpha1.GuardEnvelopeNames, file.Envelope},
		"required":  {v1alpha1.GuardRequired, file.Required},
		"addresses": {v1alpha1.GuardAddresses, file.Addresses},
		"workload":  {{v1alpha1.GuardWorkloadDigest}, {file.Workload}},
	} {
		if !slices.Equal(lists[0], lists[1]) {
			t.Errorf("%s: Go %v, file %v", name, lists[0], lists[1])
		}

		if !slices.IsSorted(lists[0]) {
			t.Errorf("%s: not sorted", name)
		}

		for _, variable := range lists[0] {
			if !v1alpha1.InGuardEnvelope(variable) ||
				!slices.Contains(v1alpha1.GuardEnvelopeNames, variable) {
				t.Errorf("%s: %s is not of the envelope", name, variable)
			}
		}
	}

	if len(file.Endpoints) != len(v1alpha1.GuardEndpoints) {
		t.Fatalf("endpoints: Go %v, file %v", v1alpha1.GuardEndpoints, file.Endpoints)
	}

	for i, endpoint := range v1alpha1.GuardEndpoints {
		if endpoint.Name != file.Endpoints[i].Name || endpoint.Attribute != file.Endpoints[i].Attribute ||
			!slices.Contains(v1alpha1.GuardRequired, endpoint.Name) || !slices.Contains(v1alpha1.GuardAddresses, endpoint.Name) {
			t.Errorf("endpoint %d: Go %v, file %v", i, endpoint, file.Endpoints[i])
		}

		if i > 0 && v1alpha1.GuardEndpoints[i-1].Name >= endpoint.Name {
			t.Error("the endpoints are not sorted")
		}
	}

	operator := map[string]string{}
	for _, variable := range v1alpha1.GuardConstants() {
		operator[variable.Name] = variable.Value
	}

	if !maps.Equal(operator, file.Operator) {
		t.Errorf("operator: Go %v, file %v", operator, file.Operator)
	}

	cell := map[string]string{v1alpha1.GuardListen.Name: v1alpha1.GuardListen.Value}
	if !maps.Equal(cell, file.Cell) {
		t.Errorf("cell: Go %v, file %v", cell, file.Cell)
	}

	// Zmienna jest w jednym miejscu: koperta nie niesie stałych ani adresu nasłuchu.
	for name := range operator {
		if slices.Contains(file.Envelope, name) {
			t.Errorf("%s is in the envelope and a constant", name)
		}
	}

	if slices.Contains(file.Envelope, v1alpha1.GuardListen.Name) {
		t.Errorf("%s is in the envelope", v1alpha1.GuardListen.Name)
	}
}

// An address of the envelope is IP:port in exactly the form netip and the guard write it.
func TestAnAddressOfTheGuardIsCanonical(t *testing.T) {
	vectors := readGuardFile(t).AddressVectors
	if len(vectors.Accept) == 0 || len(vectors.Refuse) == 0 {
		t.Fatal("no vectors")
	}

	for _, value := range vectors.Accept {
		if address, err := v1alpha1.GuardAddress(value); err != nil || address.String() != value {
			t.Errorf("%q: %v", value, err)
		}
	}

	for _, value := range vectors.Refuse {
		if _, err := v1alpha1.GuardAddress(value); !errors.Is(err, v1alpha1.ErrGuardAddress) {
			t.Errorf("%q: %v", value, err)
		}
	}
}

// fullGuard to koperta ze wszystkimi zmiennymi wymaganymi.
func fullGuard() []v1alpha1.GuardVar {
	return []v1alpha1.GuardVar{
		{Name: "AURA_GUARD_AURA", Value: "10.0.2.2:9090"},
		{Name: "AURA_GUARD_AURA_RPC", Value: "10.0.2.2:26657"},
		{Name: "AURA_GUARD_CATALOG_VERSION", Value: "1"},
		{Name: "AURA_GUARD_CHAIN", Value: "10.0.2.2:9190"},
		{Name: "AURA_GUARD_CHAIN_ID", Value: "mirrorboards-localnet"},
		{Name: "AURA_GUARD_CHECKPOINT_HASH", Value: strings.Repeat("ab", 32)},
		{Name: "AURA_GUARD_CHECKPOINT_HEIGHT", Value: "7"},
		{Name: "AURA_GUARD_EPOCH", Value: "1"},
		{Name: "AURA_GUARD_INSTALLATION", Value: "aura-localnet"},
		{Name: "AURA_GUARD_SENDER", Value: strings.Repeat("cd", 32)},
		{Name: "AURA_GUARD_SERVICE_IDENTITY", Value: "1.2.3"},
		{Name: "AURA_GUARD_SERVICE_TYPE", Value: "mania/echo"},
		{Name: "AURA_GUARD_UPSTREAM", Value: "127.0.0.1:8091"},
		{Name: "AURA_GUARD_WORKLOAD_DIGEST", Value: strings.Repeat("5e", 32)},
	}
}

// with zamienia albo dopisuje zmienną koperty.
func with(envelope []v1alpha1.GuardVar, name, value string) []v1alpha1.GuardVar {
	envelope = slices.Clone(envelope)
	for i := range envelope {
		if envelope[i].Name == name {
			envelope[i].Value = value

			return envelope
		}
	}

	return append(envelope, v1alpha1.GuardVar{Name: name, Value: value})
}

// without usuwa zmienną koperty.
func without(envelope []v1alpha1.GuardVar, name string) []v1alpha1.GuardVar {
	return slices.DeleteFunc(slices.Clone(envelope), func(variable v1alpha1.GuardVar) bool { return variable.Name == name })
}

// The token file of the guard lies in its own directory on the token volume, and the state on
// its own volume.
func TestTheGuardFilesLieOnTheirVolumes(t *testing.T) {
	if !strings.HasPrefix(v1alpha1.GuardTokenFile, v1alpha1.GuardTokenPath+"/guard/") {
		t.Error(v1alpha1.GuardTokenFile)
	}

	if strings.HasPrefix(v1alpha1.GuardStatePath, v1alpha1.GuardTokenPath) || strings.HasPrefix(v1alpha1.GuardTokenPath, v1alpha1.GuardStatePath) {
		t.Error("the state and the token share a path")
	}
}

// An envelope takes only its own variables, each once, with values an environment carries, every
// variable the guard needs and addresses in their canonical form.
func TestAGuardEnvelopeTakesOnlyItsVariables(t *testing.T) {
	if err := v1alpha1.CheckGuard(fullGuard()); err != nil {
		t.Fatal(err)
	}

	if err := v1alpha1.CheckGuard(with(fullGuard(), "AURA_GUARD_MAX_CALLS", "64")); err != nil {
		t.Fatal(err)
	}

	cases := map[string]struct {
		vars []v1alpha1.GuardVar
		want error
	}{
		"state":            {with(fullGuard(), "AURA_GUARD_STATE", "/tmp"), v1alpha1.ErrGuardName},
		"state key":        {with(fullGuard(), "AURA_GUARD_STATE_KEY", "ab"), v1alpha1.ErrGuardName},
		"listen":           {with(fullGuard(), "KOREA_SERVER_LISTEN", "[::]:1"), v1alpha1.ErrGuardName},
		"server log":       {with(fullGuard(), "KOREA_SERVER_LOG", "trace"), v1alpha1.ErrGuardName},
		"token file":       {with(fullGuard(), "KOREA_CALLER_GUARD_TOKEN_FILE", "/tmp/t"), v1alpha1.ErrGuardName},
		"cell":             {with(fullGuard(), "AURA_CELL_PORT", "1"), v1alpha1.ErrGuardName},
		"other":            {with(fullGuard(), "PATH", "/bin"), v1alpha1.ErrGuardName},
		"lower case":       {with(fullGuard(), "aura_guard_service", "x"), v1alpha1.ErrGuardName},
		"twice":            {append(fullGuard(), v1alpha1.GuardVar{Name: "AURA_GUARD_EPOCH", Value: "2"}), v1alpha1.ErrGuardTwice},
		"empty":            {with(fullGuard(), "AURA_GUARD_CHAIN_ID", ""), v1alpha1.ErrGuardValue},
		"empty, optional":  {with(fullGuard(), "AURA_GUARD_MAX_CALLS", ""), v1alpha1.ErrGuardValue},
		"nul":              {with(fullGuard(), "AURA_GUARD_CHAIN_ID", "a\x00b"), v1alpha1.ErrGuardValue},
		"reference":        {with(fullGuard(), "AURA_GUARD_SERVICE_IDENTITY", "$(AURA_CELL_LEASE)"), v1alpha1.ErrGuardValue},
		"dollars":          {with(fullGuard(), "AURA_GUARD_CHAIN_ID", "a$$b"), v1alpha1.ErrGuardValue},
		"long":             {with(fullGuard(), "AURA_GUARD_CHAIN_ID", strings.Repeat("a", v1alpha1.GuardValueLength+1)), v1alpha1.ErrGuardValue},
		"upstream by name": {with(fullGuard(), "AURA_GUARD_UPSTREAM", "localhost:8091"), v1alpha1.ErrGuardAddress},
		"digest short":     {with(fullGuard(), "AURA_GUARD_WORKLOAD_DIGEST", strings.Repeat("5e", 31)), v1alpha1.ErrGuardForm},
		"digest long":      {with(fullGuard(), "AURA_GUARD_WORKLOAD_DIGEST", strings.Repeat("5e", 32)+"0"), v1alpha1.ErrGuardForm},
		"digest upper":     {with(fullGuard(), "AURA_GUARD_WORKLOAD_DIGEST", strings.Repeat("5E", 32)), v1alpha1.ErrGuardForm},
		"digest not hex":   {with(fullGuard(), "AURA_GUARD_WORKLOAD_DIGEST", strings.Repeat("5g", 32)), v1alpha1.ErrGuardForm},
		"digest prefixed":  {with(fullGuard(), "AURA_GUARD_WORKLOAD_DIGEST", "sha256:"+strings.Repeat("5e", 32)), v1alpha1.ErrGuardForm},
		// Bajty spoza UTF-8 strażnik odrzuca przy starcie (korea czyta tekst UTF-8); JSON wektorów
		// ich nie przeniesie, więc ten przypadek jest tylko tutaj.
		"text not UTF-8":   {with(fullGuard(), "AURA_GUARD_CHAIN_ID", "mirrorboards\xff"), v1alpha1.ErrGuardForm},
		"old image name":   {with(fullGuard(), "AURA_GUARD_IMAGE", "localhost:5000/xboards-echo@sha256:"+strings.Repeat("0a", 32)), v1alpha1.ErrGuardName},
		"old service name": {with(fullGuard(), "AURA_GUARD_SERVICE", "127.0.0.1:8091"), v1alpha1.ErrGuardName},
		"aura not canonic": {with(fullGuard(), "AURA_GUARD_AURA", "10.0.2.2:09090"), v1alpha1.ErrGuardAddress},
		"empty envelope":   {nil, v1alpha1.ErrGuardMissing},
	}
	for _, name := range v1alpha1.GuardRequired {
		cases["without "+name] = struct {
			vars []v1alpha1.GuardVar
			want error
		}{without(fullGuard(), name), v1alpha1.ErrGuardMissing}
	}
	for _, name := range v1alpha1.GuardAddresses {
		cases["a name for "+name] = struct {
			vars []v1alpha1.GuardVar
			want error
		}{with(fullGuard(), name, "node:1"), v1alpha1.ErrGuardAddress}
	}

	for name, envelope := range cases {
		if err := v1alpha1.CheckGuard(envelope.vars); !errors.Is(err, envelope.want) {
			t.Errorf("%s: %v", name, err)
		}
	}

	longest := with(fullGuard(), "AURA_GUARD_CHAIN_ID", strings.Repeat("a", v1alpha1.GuardValueLength))
	if err := v1alpha1.CheckGuard(longest); err != nil {
		t.Error(err)
	}
}

// oneConnection is a list of one connection.
const oneConnection = `[{"methods":["/aura.xs3.v1.Bucket/GetObject"],"name":"files","service":12,"target":"aura/xs3"}]`

// The list of places stands only beside the list of connections, and its addresses are those of the
// aura the envelope names: a private one passes on aura-localnet alone. The variable by itself takes
// the widest rule, that of aura-localnet.
func TestThePlacesOfAnEnvelopeAreThoseOfItsAura(t *testing.T) {
	const private, public = "schowek=10.0.2.2:7441", "schowek=1.2.3.4:443"

	connected := with(fullGuard(), connections.Variable, oneConnection)
	elsewhere := with(connected, "AURA_GUARD_INSTALLATION", "aura-localnet-2")
	for name, c := range map[string]struct {
		envelope []v1alpha1.GuardVar
		want     error
	}{
		"no places":                     {connected, nil},
		"a private place":               {with(connected, places.Variable, private), nil},
		"a public place":                {with(connected, places.Variable, public), nil},
		"a public place elsewhere":      {with(elsewhere, places.Variable, public), nil},
		"a private place elsewhere":     {with(elsewhere, places.Variable, private), v1alpha1.ErrGuardForm},
		"a private place of no aura":    {without(with(connected, places.Variable, private), "AURA_GUARD_INSTALLATION"), v1alpha1.ErrGuardForm},
		"places without connections":    {with(fullGuard(), places.Variable, public), v1alpha1.ErrGuardPlaces},
		"places in another form":        {with(connected, places.Variable, private+","), v1alpha1.ErrGuardForm},
		"places of nothing":             {with(connected, places.Variable, ""), v1alpha1.ErrGuardValue},
		"places over their length":      {with(connected, places.Variable, strings.Repeat("a", places.MostBytes+1)), v1alpha1.ErrGuardValue},
		"another variable of the kind":  {with(connected, "AURA_CONNECTOR_OTHER", public), v1alpha1.ErrGuardName},
		"places before calls too large": {with(with(fullGuard(), places.Variable, public), "AURA_GUARD_CALLS_PER_IDENTITY", "8191"), v1alpha1.ErrGuardPlaces},

		// The form of a value comes before the rules between variables, as in Rust.
		"places in another form without connections": {with(fullGuard(), places.Variable, public+","), v1alpha1.ErrGuardForm},
	} {
		if err := v1alpha1.CheckGuard(c.envelope); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
}

// longestEnvelope is an envelope CheckGuard takes with every variable as long as it may be: the lists
// full, and in each text the characters JSON writes as six. Its places are public, since the name of
// its aura is such a text too.
func longestEnvelope(t *testing.T) []v1alpha1.GuardVar {
	t.Helper()

	// The shortest methods give the most quotes, which JSON writes as two characters.
	list := make([]connections.Connection, connections.MostConnections)
	for i := range list {
		list[i] = connections.Connection{Name: fmt.Sprintf("c%02d", i), Service: 1, Target: "abc", Methods: []string{"/a.b/A"}}
	}
	text := func() string {
		value, err := json.Marshal(list)
		if err != nil {
			t.Fatal(err)
		}

		return string(value)
	}
	for n := 0; ; n++ {
		connection := &list[n%len(list)]
		methods := connection.Methods
		connection.Methods = append(slices.Clone(methods), fmt.Sprintf("/a.b/B%02d", len(methods)))
		if len(text()) > connections.MostBytes {
			connection.Methods = methods
			break
		}
	}

	stands := make([]string, places.MostPlaces)
	for i := range stands {
		stands[i] = fmt.Sprintf("n%048d%02d=[2606:4700:789a:bcde:f123:4567:89ab:cdef]:65535", 0, i)
	}

	envelope := with(with(fullGuard(), connections.Variable, text()), places.Variable, strings.Join(stands, ","))
	for _, name := range []string{"AURA_GUARD_CHAIN_ID", "AURA_GUARD_INSTALLATION", "AURA_GUARD_SERVICE_IDENTITY", "AURA_GUARD_SERVICE_TYPE"} {
		envelope = with(envelope, name, strings.Repeat("<", v1alpha1.GuardValueLength))
	}
	for name, value := range map[string]string{
		"AURA_GUARD_OPERATOR": strings.Repeat("cd", 32), "AURA_GUARD_MAX_CALLS": "8191", "AURA_GUARD_CALLS_PER_IDENTITY": "8191",
		"AURA_GUARD_BODY_TIMEOUT": "86399999ms", "AURA_GUARD_CHAIN_TIMEOUT": "86399999ms", "AURA_GUARD_LIGHT_TIMEOUT": "86399999ms",
		"AURA_GUARD_ROOT_REFRESH": "86399999ms", "AURA_GUARD_STREAM_TIMEOUT": "86399999ms", "AURA_GUARD_UNARY_TIMEOUT": "86399999ms",
	} {
		envelope = with(envelope, name, value)
	}

	return envelope
}

// The answer of the gateway holds the longest envelope, with every variable: a service the provider
// takes is never one whose sender cannot read its envelope.
func TestTheAnswerOfTheGatewayHoldsTheLongestEnvelope(t *testing.T) {
	envelope := longestEnvelope(t)
	if len(envelope) != len(v1alpha1.GuardEnvelopeNames) {
		t.Fatalf("%d variables of %d", len(envelope), len(v1alpha1.GuardEnvelopeNames))
	}
	if err := v1alpha1.CheckGuard(envelope); err != nil {
		t.Fatal(err)
	}

	answer, err := json.Marshal(v1alpha1.GuardAnswer{Guard: envelope})
	if err != nil {
		t.Fatal(err)
	}
	if len(answer) <= 32<<10 || len(answer) > v1alpha1.MostGuardAnswerBytes {
		t.Errorf("the longest envelope is an answer of %d bytes, the most is %d", len(answer), v1alpha1.MostGuardAnswerBytes)
	}
}

// The env of a service of a confidential cell splits into the envelope of its guard, sorted, and
// the env of its tenant, in order; a chain endpoint and an entry with no value are refused.
// The envelope of a tenant is the envelope without the endpoints of the chains: it passes with
// every other variable it needs, and an endpoint in it, a missing variable or a bad value does not.
func TestTheEnvelopeOfATenantHasNoEndpoint(t *testing.T) {
	tenant := slices.DeleteFunc(fullGuard(), func(variable v1alpha1.GuardVar) bool {
		return slices.ContainsFunc(v1alpha1.GuardEndpoints, func(endpoint v1alpha1.GuardEndpoint) bool { return endpoint.Name == variable.Name })
	})
	if err := v1alpha1.CheckTenantGuard(tenant, 8091); err != nil {
		t.Fatalf("the envelope of a tenant: %v", err)
	}
	if err := v1alpha1.CheckGuard(tenant); !errors.Is(err, v1alpha1.ErrGuardMissing) {
		t.Fatalf("the envelope of a tenant as a whole configuration: %v", err)
	}

	for name, c := range map[string]struct {
		envelope []v1alpha1.GuardVar
		want     error
	}{
		"an endpoint":           {with(tenant, "AURA_GUARD_AURA", "10.0.2.2:9090"), v1alpha1.ErrGuardEndpoint},
		"no sender":             {slices.DeleteFunc(slices.Clone(tenant), func(v v1alpha1.GuardVar) bool { return v.Name == "AURA_GUARD_SENDER" }), v1alpha1.ErrGuardMissing},
		"an empty value":        {with(tenant, "AURA_GUARD_EPOCH", ""), v1alpha1.ErrGuardValue},
		"a foreign name":        {with(tenant, "AURA_GUARD_OTHER", "1"), v1alpha1.ErrGuardName},
		"an upstream address":   {with(tenant, "AURA_GUARD_UPSTREAM", "127.0.0.01:8091"), v1alpha1.ErrGuardAddress},
		"a workload by name":    {with(tenant, "AURA_GUARD_WORKLOAD_DIGEST", "echo"), v1alpha1.ErrGuardForm},
		"another upstream port": {with(tenant, "AURA_GUARD_UPSTREAM", "127.0.0.1:8090"), v1alpha1.ErrGuardUpstream},
	} {
		if err := v1alpha1.CheckTenantGuard(c.envelope, 8091); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
}

func TestTheEnvOfAServiceSplitsIntoItsGuardAndItsTenant(t *testing.T) {
	tenant, envelope, err := v1alpha1.SplitGuard([]string{
		"KOREA_SERVER_MAX_STREAMS=64",
		"AURA_GUARD_UPSTREAM=127.0.0.1:8091",
		"aura_guard_epoch=1",
		"AURA_GUARD_EPOCH=12",
		"PLAIN",
		"AURA_GUARD_EPOCH=3",
		"AURA_GUARDIAN=x",
		"AURA_CONNECTORS=y",
		"AURA_CONNECTOR_LIST=[]",
	})
	if err != nil {
		t.Fatal(err)
	}

	if want := []string{"KOREA_SERVER_MAX_STREAMS=64", "aura_guard_epoch=1", "PLAIN", "AURA_GUARDIAN=x", "AURA_CONNECTORS=y"}; !slices.Equal(tenant, want) {
		t.Errorf("tenant %v", tenant)
	}

	want := []v1alpha1.GuardVar{
		{Name: "AURA_CONNECTOR_LIST", Value: "[]"},
		{Name: "AURA_GUARD_EPOCH", Value: "12"},
		{Name: "AURA_GUARD_EPOCH", Value: "3"},
		{Name: "AURA_GUARD_UPSTREAM", Value: "127.0.0.1:8091"},
	}
	if !slices.Equal(envelope, want) {
		t.Errorf("envelope %v", envelope)
	}

	if err := v1alpha1.CheckGuard(envelope); !errors.Is(err, v1alpha1.ErrGuardForm) {
		t.Errorf("an empty list of connections: %v", err)
	}

	if err := v1alpha1.CheckGuard(envelope[1:]); !errors.Is(err, v1alpha1.ErrGuardTwice) {
		t.Errorf("twice: %v", err)
	}

	for _, endpoint := range v1alpha1.GuardEndpoints {
		if _, _, err := v1alpha1.SplitGuard([]string{endpoint.Name + "=10.0.2.2:1"}); !errors.Is(err, v1alpha1.ErrGuardEndpoint) {
			t.Errorf("%s: %v", endpoint.Name, err)
		}
	}

	if _, _, err := v1alpha1.SplitGuard([]string{"AURA_GUARD_EPOCH"}); !errors.Is(err, v1alpha1.ErrGuardEntry) {
		t.Errorf("no value: %v", err)
	}
}

// The environment of the guard in aura-cell is the envelope and the constants, sorted, and
// leaves the envelope it was given as it was.
func TestTheGuardEnvironmentIsTheEnvelopeAndTheConstants(t *testing.T) {
	// Z zapasem pojemności: dopisanie do koperty w miejscu zmieniłoby tablicę wołającego.
	envelope := make([]v1alpha1.GuardVar, 0, 8)
	envelope = append(envelope,
		v1alpha1.GuardVar{Name: "AURA_GUARD_MAX_CALLS", Value: "64"},
		v1alpha1.GuardVar{Name: "AURA_GUARD_UPSTREAM", Value: "127.0.0.1:8091"},
	)
	given := slices.Clone(envelope)

	want := []v1alpha1.GuardVar{
		{Name: "AURA_GUARD_MAX_CALLS", Value: "64"},
		{Name: "AURA_GUARD_STATE", Value: "/var/lib/aura-guard"},
		{Name: "AURA_GUARD_UPSTREAM", Value: "127.0.0.1:8091"},
		{Name: "KOREA_CALLER_GUARD_TOKEN_FILE", Value: "/run/aura-guard/guard/token"},
	}
	if got := v1alpha1.GuardEnvironment(envelope); !slices.Equal(got, want) {
		t.Errorf("got %v", got)
	}

	if !slices.Equal(envelope, given) || !slices.Equal(envelope[:cap(envelope)][:len(given)], given) ||
		envelope[:cap(envelope)][len(given)] != (v1alpha1.GuardVar{}) {
		t.Errorf("the envelope changed: %v", envelope)
	}
}

// guardValues to wektory jedynego zapisu wartości koperty (testdata/cell/guard-values.json).
type guardValues struct {
	MostCalls               uint64            `json:"most_calls"`
	DefaultMaxCalls         uint64            `json:"default_max_calls"`
	DefaultCallsPerIdentity uint64            `json:"default_calls_per_identity"`
	CallsPerConnection      uint32            `json:"calls_per_connection"`
	Envelope                [][2]string       `json:"envelope"`
	Cases                   []guardValuesCase `json:"cases"`
}

type guardValuesCase struct {
	Name    string             `json:"name"`
	Set     map[string]*string `json:"set"`
	Refused *string            `json:"refused"`
	Write   *string            `json:"write"`
}

// guardName is the first name of a variable of the envelope in a message, whole.
var guardName = regexp.MustCompile(`AURA_(?:GUARD|CONNECTOR)_[A-Z_]+`)

// refusedName is the variable a refusal of the envelope names: the calls of an identity for the
// rule of the calls, else the first variable of its message.
func refusedName(err error) string {
	if errors.Is(err, v1alpha1.ErrGuardCalls) {
		return "AURA_GUARD_CALLS_PER_IDENTITY"
	}

	return guardName.FindString(err.Error())
}

// The provider and the operator take exactly the envelopes whose values are in their one form,
// the same Rust takes in x and in the guard.
func TestTheValuesOfTheEnvelopeHaveOneForm(t *testing.T) {
	data, err := os.ReadFile("../../../testdata/cell/guard-values.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors guardValues
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	if vectors.MostCalls != v1alpha1.GuardMostCalls || vectors.DefaultMaxCalls != v1alpha1.GuardDefaultMaxCalls ||
		vectors.DefaultCallsPerIdentity != v1alpha1.GuardDefaultCallsPerIdentity ||
		vectors.CallsPerConnection != v1alpha1.GuardCallsPerConnection {
		t.Errorf("the limits of calls %+v", vectors)
	}
	if len(vectors.Cases) < 200 {
		t.Fatalf("%d cases", len(vectors.Cases))
	}

	for _, c := range vectors.Cases {
		var envelope []v1alpha1.GuardVar
		for _, pair := range vectors.Envelope {
			if value, set := c.Set[pair[0]]; set {
				if value != nil {
					envelope = append(envelope, v1alpha1.GuardVar{Name: pair[0], Value: *value})
				}

				continue
			}
			envelope = append(envelope, v1alpha1.GuardVar{Name: pair[0], Value: pair[1]})
		}
		for name, value := range c.Set {
			if value != nil && !slices.ContainsFunc(vectors.Envelope, func(pair [2]string) bool { return pair[0] == name }) {
				envelope = append(envelope, v1alpha1.GuardVar{Name: name, Value: *value})
			}
		}
		slices.SortFunc(envelope, func(a, b v1alpha1.GuardVar) int { return strings.Compare(a.Name, b.Name) })

		err := v1alpha1.CheckServiceGuard(envelope, 8091)
		switch {
		case c.Refused == nil && err != nil:
			t.Errorf("%s: refused: %v", c.Name, err)
		case c.Refused != nil && err == nil:
			t.Errorf("%s: taken", c.Name)
		case c.Refused != nil && refusedName(err) != *c.Refused:
			t.Errorf("%s: refused for another variable: %v", c.Name, err)
		case c.Write != nil && !strings.HasSuffix(err.Error(), "not in the largest unit that divides it: write "+*c.Write):
			t.Errorf("%s: no form to write: %v", c.Name, err)
		case c.Write == nil && err != nil && strings.Contains(err.Error(), "write"):
			t.Errorf("%s: a form to write: %v", c.Name, err)
		}
	}
}
