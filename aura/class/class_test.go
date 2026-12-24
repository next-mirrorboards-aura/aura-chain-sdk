package class_test

import (
	"encoding/json"
	"errors"
	"flag"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/next-mirrorboards-aura/aura-chain-sdk/aura/class"
)

var update = flag.Bool("update", false, "zapisz testdata/class/vectors.json od nowa")

const vectorsPath = "../../testdata/class/vectors.json"

// vectors to testdata/class/vectors.json: wszystkie klasy, najmniejsza klasa każdej rodziny
// i nazwy spoza listy, wspólne dla Go i Rust (FW-71).
type vectors struct {
	Description string                        `json:"description"`
	Overhead    byConnector[class.Overhead]   `json:"overhead"`
	Prices      map[string]byConnector[int64] `json:"localnet_prices"`
	Classes     []class.Class                 `json:"classes"`
	Smallest    map[string]string             `json:"smallest"`
	Refused     []string                      `json:"refused"`
	Matches     []matchCase                   `json:"matches"`
}

// byConnector to wartość dla komórki bez łącznika i z łącznikiem.
type byConnector[T any] struct {
	Without T `json:"without_connector"`
	With    T `json:"with_connector"`
}

// matchCase to zasoby najmu i nazwa klasy, którą one są, albo pusta nazwa.
type matchCase struct {
	Resources class.Resources `json:"resources"`
	Class     string          `json:"class"`
}

const description = "The classes of leases (FW-240...FW-243, AF-Q202, AF-Q217), a closed list in order: the CPU " +
	"families s, c, g, m, then the GPU models, each family from its smallest class up. Memory, ephemeral disk and " +
	"card memory are bytes; cpu is milli-vCPU; overhead is the resources of aura-cell and of its guard above the class of a cell, and those of the connector when the service has connections (FW-307, AF-Q335). localnet_prices is the most x pays for a class on a localnet, in uact a block, with that overhead; a GPU class has none. smallest is the class each family wakes in (FW-242); refused are " +
	"names outside the list; matches are the resources of a lease and the class they are exactly, or none. Go writes the file (go test ./aura/class -update) and checks it; Rust checks its " +
	"classes against it."

// refused to nazwy, których nie ma na liście: zgodne ze wzorem, ale spoza rozmiarów albo
// proporcji, w innych jednostkach i inaczej zapisane.
var refused = []string{
	"",
	"c-3vcpu-6gb",
	"c-2vcpu-8gb",
	"s-8vcpu-8gb",
	"s-0.25vcpu-0.25gb",
	"s-1vcpu-1024mb",
	"c-2vcpu-4GB",
	"C-2vcpu-4gb",
	"c-2.0vcpu-4gb",
	"c-02vcpu-4gb",
	"c-2vcpu-4gib",
	"c-2vcpu-4gb ",
	"x-2vcpu-4gb",
	"gpu-h100x3-240gb",
	"gpu-h100x1-24gb",
	"gpu-a100x1-80gb",
	"gpu-h100-x1-80gb",
	"gpu-H100x1-80gb",
}

func readVectors(t *testing.T) vectors {
	t.Helper()

	data, err := os.ReadFile(vectorsPath)
	if err != nil {
		t.Fatal(err)
	}

	var v vectors
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}

	return v
}

func want() vectors {
	smallest := map[string]string{}
	for _, c := range class.All() {
		if _, ok := smallest[c.Family]; !ok {
			s, _ := class.Smallest(c.Family)
			smallest[c.Family] = s.Name
		}
	}

	over := byConnector[class.Overhead]{Without: class.OverheadOf(false), With: class.OverheadOf(true)}
	prices := map[string]byConnector[int64]{}
	for _, c := range class.All() {
		if c.GPU == nil {
			prices[c.Name] = byConnector[int64]{Without: c.LocalnetPrice(false), With: c.LocalnetPrice(true)}
		}
	}

	return vectors{Description: description, Overhead: over, Prices: prices, Classes: class.All(), Smallest: smallest, Refused: refused, Matches: matches()}
}

func TestTheVectorsAreTheClasses(t *testing.T) {
	w := want()

	if *update {
		data, err := json.MarshalIndent(w, "", "  ")
		if err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(vectorsPath, append(data, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}

		return
	}

	got, _ := json.Marshal(readVectors(t))
	expected, _ := json.Marshal(w)
	if string(got) != string(expected) {
		t.Fatal("testdata/class/vectors.json is stale; run go test ./aura/class -update")
	}
}

// The list is exactly the sizes of AF-Q202 with the values of AF-Q217.
func TestTheListIsTheSizesOfTheStandard(t *testing.T) {
	names := []string{
		"s-0.25vcpu-256mb", "s-0.5vcpu-512mb", "s-1vcpu-1gb", "s-2vcpu-2gb", "s-4vcpu-4gb",
		"c-1vcpu-2gb", "c-2vcpu-4gb", "c-4vcpu-8gb", "c-8vcpu-16gb", "c-16vcpu-32gb",
		"g-1vcpu-4gb", "g-2vcpu-8gb", "g-4vcpu-16gb", "g-8vcpu-32gb", "g-16vcpu-64gb",
		"m-1vcpu-8gb", "m-2vcpu-16gb", "m-4vcpu-32gb", "m-8vcpu-64gb", "m-16vcpu-128gb",
		"gpu-l4x1-24gb", "gpu-l4x2-48gb", "gpu-l4x4-96gb", "gpu-l4x8-192gb",
		"gpu-h100x1-80gb", "gpu-h100x2-160gb", "gpu-h100x4-320gb", "gpu-h100x8-640gb",
	}

	all := class.All()
	if len(all) != len(names) {
		t.Fatalf("%d classes, want %d", len(all), len(names))
	}

	for i, c := range all {
		if c.Name != names[i] {
			t.Errorf("class %d is %s, want %s", i, c.Name, names[i])
		}
	}

	const gib = int64(1) << 30
	for _, tc := range []struct {
		name                     string
		milli, memory, ephemeral int64
		dedicated                bool
		model                    string
		cards, cardMemory        int64
	}{
		{"s-0.25vcpu-256mb", 250, gib / 4, gib, false, "", 0, 0},
		{"s-4vcpu-4gb", 4000, 4 * gib, 8 * gib, false, "", 0, 0},
		{"c-1vcpu-2gb", 1000, 2 * gib, 2 * gib, true, "", 0, 0},
		{"m-16vcpu-128gb", 16000, 128 * gib, 32 * gib, true, "", 0, 0},
		{"gpu-l4x1-24gb", 8000, 32 * gib, 200 * gib, true, "l4", 1, 24 * gib},
		{"gpu-h100x8-640gb", 160000, 1920 * gib, 5760 * gib, true, "h100", 8, 80 * gib},
	} {
		c, err := class.Parse(tc.name)
		if err != nil {
			t.Fatal(err)
		}

		if c.MilliCPU != tc.milli || c.Memory != tc.memory || c.Ephemeral != tc.ephemeral || c.DedicatedCPU != tc.dedicated {
			t.Errorf("%s: %+v", tc.name, c)
		}

		if (tc.model == "") != (c.GPU == nil) || c.GPU != nil && (c.GPU.Model != tc.model || c.GPU.Cards != tc.cards || c.GPU.CardMemory != tc.cardMemory) {
			t.Errorf("%s: gpu %+v", tc.name, c.GPU)
		}
	}
}

var cpuName = regexp.MustCompile(`^([scgm])-([0-9.]+)vcpu-([0-9]+)(mb|gb)$`)
var gpuName = regexp.MustCompile(`^gpu-([a-z0-9]+)x([0-9]+)-([0-9]+)gb$`)

// Each name says the resources of its class, in binary units, with the memory of its family per
// vCPU (FW-240); the families grow in order.
func TestEachNameSaysItsClass(t *testing.T) {
	const mib, gib = int64(1) << 20, int64(1) << 30
	perCPU := map[string]int64{"s": 1 * gib, "c": 2 * gib, "g": 4 * gib, "m": 8 * gib}

	var prev class.Class
	for _, c := range class.All() {
		if m := cpuName.FindStringSubmatch(c.Name); m != nil {
			cpus, _ := strconv.ParseFloat(m[2], 64)
			n, _ := strconv.ParseInt(m[3], 10, 64)
			unit := map[string]int64{"mb": mib, "gb": gib}[m[4]]
			if c.Family != m[1] || int64(cpus*1000) != c.MilliCPU || n*unit != c.Memory || c.Memory != c.MilliCPU*perCPU[c.Family]/1000 || c.GPU != nil {
				t.Errorf("%s: %+v", c.Name, c)
			}
			if c.DedicatedCPU != (c.Family != "s") {
				t.Errorf("%s: dedicated %v", c.Name, c.DedicatedCPU)
			}
		} else if m := gpuName.FindStringSubmatch(c.Name); m != nil {
			cards, _ := strconv.ParseInt(m[2], 10, 64)
			n, _ := strconv.ParseInt(m[3], 10, 64)
			if c.GPU == nil || c.Family != "gpu-"+m[1] || c.GPU.Model != m[1] || c.GPU.Cards != cards || n*gib != cards*c.GPU.CardMemory {
				t.Errorf("%s: %+v %+v", c.Name, c, c.GPU)
			}
		} else {
			t.Errorf("%s: not a class name", c.Name)
		}

		if prev.Family == c.Family && (c.MilliCPU <= prev.MilliCPU || c.Memory <= prev.Memory || c.Ephemeral < prev.Ephemeral) {
			t.Errorf("%s does not grow from %s", c.Name, prev.Name)
		}
		prev = c
	}
}

func TestParseRefusesNamesOutsideTheList(t *testing.T) {
	for _, name := range refused {
		if c, err := class.Parse(name); !errors.Is(err, class.ErrUnknownClass) {
			t.Errorf("%q: %+v %v", name, c, err)
		}
	}
}

func TestParseGivesEachClassOfTheList(t *testing.T) {
	for _, c := range class.All() {
		got, err := class.Parse(c.Name)
		if err != nil {
			t.Fatal(err)
		}

		a, _ := json.Marshal(got)
		b, _ := json.Marshal(c)
		if string(a) != string(b) {
			t.Errorf("%s: %s, want %s", c.Name, a, b)
		}
	}
}

// A class wakes in the smallest of its family and grows only up to its bound, in its family (FW-242).
func TestACellGrowsWithinItsFamilyUpToItsBound(t *testing.T) {
	for _, c := range class.All() {
		s, ok := class.Smallest(c.Family)
		if !ok || s.Family != c.Family || !class.Within(s, c) {
			t.Errorf("%s: smallest %+v %v", c.Name, s, ok)
		}

		for _, other := range class.All() {
			want := other.Family == c.Family && other.MilliCPU <= c.MilliCPU
			if class.Within(other, c) != want {
				t.Errorf("%s within %s: %v", other.Name, c.Name, !want)
			}
		}
	}

	if _, ok := class.Smallest("x"); ok {
		t.Error("a smallest class of an unknown family")
	}
}

// What Parse and All give is a copy: changing it does not change the list.
func TestTheListCannotBeChangedThroughWhatItGives(t *testing.T) {
	c, _ := class.Parse("gpu-h100x1-80gb")
	c.GPU.Cards = 99
	c.MilliCPU = 1

	all := class.All()
	all[0].Name = "changed"
	all[len(all)-1].GPU.Model = "changed"

	again, _ := class.Parse("gpu-h100x1-80gb")
	if again.GPU.Cards != 1 || again.MilliCPU != 20000 || class.All()[0].Name != "s-0.25vcpu-256mb" || class.All()[len(all)-1].GPU.Model != "h100" {
		t.Fatal("the list changed")
	}
}

// matches to zasoby każdej klasy i zasoby, które różnią się od klasy jedną wartością.
func matches() []matchCase {
	const gib = int64(1) << 30

	var out []matchCase
	for _, c := range class.All() {
		out = append(out, matchCase{c.Resources(), c.Name})
	}

	for _, r := range []class.Resources{
		{MilliCPU: 2000, Memory: 4 * gib, Ephemeral: 2 * gib},
		{MilliCPU: 2000, Memory: 4*gib + 1, Ephemeral: 4 * gib},
		{MilliCPU: 2001, Memory: 4 * gib, Ephemeral: 4 * gib},
		{MilliCPU: 2000, Memory: 4 * gib, Ephemeral: 4 * gib, GPUModel: "l4", GPUCards: 1},
		{MilliCPU: 8000, Memory: 32 * gib, Ephemeral: 200 * gib, GPUModel: "h100", GPUCards: 1},
		{MilliCPU: 8000, Memory: 32 * gib, Ephemeral: 200 * gib, GPUModel: "l4", GPUCards: 2},
		{MilliCPU: 8000, Memory: 32 * gib, Ephemeral: 200 * gib},
		{},
	} {
		out = append(out, matchCase{r, ""})
	}

	return out
}

func TestMatchGivesTheClassOfExactlyItsResources(t *testing.T) {
	for _, m := range matches() {
		c, err := class.Match(m.Resources)
		if m.Class == "" {
			if !errors.Is(err, class.ErrNoClass) {
				t.Errorf("%+v: %s %v", m.Resources, c.Name, err)
			}

			continue
		}

		if err != nil || c.Name != m.Class {
			t.Errorf("%+v: %s %v, want %s", m.Resources, c.Name, err, m.Class)
		}
	}
}

// No two classes have the same resources, so that a lease is at most one class.
func TestNoTwoClassesHaveTheSameResources(t *testing.T) {
	seen := map[class.Resources]string{}
	for _, c := range class.All() {
		if other, ok := seen[c.Resources()]; ok {
			t.Errorf("%s and %s have the same resources", c.Name, other)
		}
		seen[c.Resources()] = c.Name
	}
}

// The classes of GPUs are in the pool of jobs and all the others in the pool of agents (FW-239).
func TestEachClassIsInThePoolOfItsKind(t *testing.T) {
	for _, c := range class.All() {
		want := class.PoolAgents
		if strings.HasPrefix(c.Family, "gpu-") {
			want = class.PoolJobs
		}

		if got := c.Pool(); got != want {
			t.Errorf("%s is in the pool %s, want %s", c.Name, got, want)
		}
	}
}

// Resources with GPUs are in the pool of jobs and those without in the pool of agents, as the classes
// of each kind (FW-239): the provider knows the pool of an order by its GPUs alone.
func TestThePoolOfResourcesFollowsTheirGPUs(t *testing.T) {
	if got := class.PoolOf(true); got != class.PoolJobs {
		t.Errorf("resources with GPUs are in the pool %s", got)
	}
	if got := class.PoolOf(false); got != class.PoolAgents {
		t.Errorf("resources without GPUs are in the pool %s", got)
	}
	for _, c := range class.All() {
		if got := class.PoolOf(c.GPU != nil); got != c.Pool() {
			t.Errorf("%s is in the pool %s, its GPUs in %s", c.Name, c.Pool(), got)
		}
	}
}

// The smallest class costs 250 milli-vCPU, 256 MiB of memory and 1024 MiB of disk a block, every cell 150
// milli-vCPU and 128 MiB of each for aura-cell and its guard, and a connector 50 milli-vCPU and 64 MiB of each.
func TestTheConnectorIsInThePriceOnlyOfAServiceWithConnections(t *testing.T) {
	smallest, _ := class.Parse("s-0.25vcpu-256mb")
	if without, with := smallest.LocalnetPrice(false), smallest.LocalnetPrice(true); without != 1936 || with != 2114 {
		t.Errorf("the smallest class costs %d and %d", without, with)
	}

	card, _ := class.Parse("gpu-l4x1-24gb")
	if card.LocalnetPrice(false) != 0 || card.LocalnetPrice(true) != 0 {
		t.Error("a class with a card has a price on a localnet")
	}
}
