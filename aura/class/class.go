// Package class to klasy najmów (FW-240…FW-243): zamknięta lista klas standardu z nazwą, rodziną
// i zasobami. Te same klasy ma moduł class kratki Rust, a obie implementacje czytają wektory
// z testdata/class/vectors.json.
package class

import (
	"errors"
	"fmt"
	"strconv"
)

// ErrUnknownClass to nazwa spoza listy klas.
var ErrUnknownClass = errors.New("unknown class")

// ErrNoClass to zasoby, które nie są dokładnie zasobami żadnej klasy.
var ErrNoClass = errors.New("no class has these resources")

// Class to klasa najmu: granica zasobów jednej komórki (FW-242).
type Class struct {
	// Name to nazwa klasy, np. c-2vcpu-4gb albo gpu-h100x1-80gb.
	Name string `json:"name"`
	// Family to rodzina: s, c, g, m albo gpu-<model>. Komórka rośnie tylko w obrębie rodziny.
	Family string `json:"family"`
	// MilliCPU to vCPU w tysięcznych.
	MilliCPU int64 `json:"milli_cpu"`
	// Memory to pamięć w bajtach.
	Memory int64 `json:"memory"`
	// Ephemeral to dysk tymczasowy w bajtach (FW-241).
	Ephemeral int64 `json:"ephemeral"`
	// DedicatedCPU mówi, czy CPU jest dedykowany (fałsz tylko w rodzinie s).
	DedicatedCPU bool `json:"dedicated_cpu"`
	// GPU to karty klasy GPU, nil w klasie CPU.
	GPU *GPU `json:"gpu,omitempty"`
}

// GPU to karty klasy GPU.
type GPU struct {
	// Model to model kart, np. h100.
	Model string `json:"model"`
	// Cards to liczba kart.
	Cards int64 `json:"cards"`
	// CardMemory to pamięć jednej karty w bajtach.
	CardMemory int64 `json:"card_memory"`
}

// Zasoby kontenerów, które operator dokłada podowi komórki poufnej ponad jej klasę (FW-307): aura-cell
// i strażnika zawsze, a łącznika tylko przy usłudze z listą połączeń (AF-Q335). Każdy ma własne limity, więc
// wywołania z zewnątrz i wywołania programu nie zabierają pamięci ani procesora kontenerowi, który trzyma
// porty i podaje raport.
const (
	CellMilliCPU  int64 = 50
	CellMemory    int64 = 64 << 20
	CellEphemeral int64 = 64 << 20

	GuardMilliCPU  int64 = 100
	GuardMemory    int64 = 64 << 20
	GuardEphemeral int64 = 64 << 20

	ConnectorMilliCPU  int64 = 50
	ConnectorMemory    int64 = 64 << 20
	ConnectorEphemeral int64 = 64 << 20
)

// Overhead to narzut komórki ponad klasą: spis providera go rezerwuje, a cena najmu go liczy.
type Overhead struct {
	// MilliCPU to vCPU w tysięcznych.
	MilliCPU int64 `json:"milli_cpu"`
	// Memory to pamięć w bajtach.
	Memory int64 `json:"memory"`
	// Ephemeral to dysk tymczasowy w bajtach.
	Ephemeral int64 `json:"ephemeral"`
}

// OverheadOf to narzut komórki poufnej, czyli suma zasobów jej kontenerów od operatora. Czy jest wśród
// nich łącznik, provider poznaje z zamówienia (v1alpha1.ConnectorAttribute), zanim zobaczy manifest.
func OverheadOf(connector bool) Overhead {
	over := Overhead{
		MilliCPU:  CellMilliCPU + GuardMilliCPU,
		Memory:    CellMemory + GuardMemory,
		Ephemeral: CellEphemeral + GuardEphemeral,
	}
	if connector {
		over.MilliCPU += ConnectorMilliCPU
		over.Memory += ConnectorMemory
		over.Ephemeral += ConnectorEphemeral
	}

	return over
}

// LocalnetPrice to najwyższa cena najmu komórki poufnej klasy na localnecie, w uact za blok: tyle, ile bierze
// jego provider, razem z narzutem (OverheadOf). Provider localnetu bierze 1 uact za milicpu i za każdy MiB
// pamięci i dysku. Zero w klasie GPU, której localnet nie ma. Cennika innych sieci tu nie ma.
func (c Class) LocalnetPrice(connector bool) int64 {
	if c.GPU != nil {
		return 0
	}
	over := OverheadOf(connector)

	return c.MilliCPU + over.MilliCPU + (c.Memory+over.Memory+c.Ephemeral+over.Ephemeral)/mib
}

type cpuFamily struct {
	Family       string
	MemoryPerCPU int64
	DedicatedCPU bool
	MilliCPU     []int64
}

type gpuModel struct {
	Model            string
	CardMemory       int64
	MilliCPUPerCard  int64
	MemoryPerCard    int64
	EphemeralPerCard int64
}

// all to wszystkie klasy w kolejności: rodziny CPU, potem modele GPU, w rodzinie rosnąco.
var all = build()

var byName = func() map[string]Class {
	m := make(map[string]Class, len(all))
	for _, c := range all {
		if _, dup := m[c.Name]; dup {
			panic("two classes named " + c.Name)
		}
		m[c.Name] = c
	}

	return m
}()

func build() []Class {
	var classes []Class

	for _, f := range families {
		for _, milli := range f.MilliCPU {
			memory := milli * f.MemoryPerCPU / 1000
			ephemeral := max(milli*ephemeralPerCPU/1000, minEphemeral)
			classes = append(classes, Class{
				Name:         fmt.Sprintf("%s-%svcpu-%s", f.Family, cpus(milli), size(memory)),
				Family:       f.Family,
				MilliCPU:     milli,
				Memory:       memory,
				Ephemeral:    ephemeral,
				DedicatedCPU: f.DedicatedCPU,
			})
		}
	}

	for _, g := range gpuModels {
		for _, cards := range gpuCards {
			classes = append(classes, Class{
				Name:         fmt.Sprintf("gpu-%sx%d-%s", g.Model, cards, size(cards*g.CardMemory)),
				Family:       "gpu-" + g.Model,
				MilliCPU:     cards * g.MilliCPUPerCard,
				Memory:       cards * g.MemoryPerCard,
				Ephemeral:    cards * g.EphemeralPerCard,
				DedicatedCPU: true,
				GPU:          &GPU{Model: g.Model, Cards: cards, CardMemory: g.CardMemory},
			})
		}
	}

	return classes
}

// cpus to vCPU w nazwie: 0.25, 0.5, 1, 16.
func cpus(milli int64) string {
	return strconv.FormatFloat(float64(milli)/1000, 'f', -1, 64)
}

// size to pamięć w nazwie: pełne GiB jako <n>gb, mniej niż GiB jako <n>mb (FW-240, jednostki
// binarne).
func size(bytes int64) string {
	if bytes >= gib && bytes%gib == 0 {
		return strconv.FormatInt(bytes/gib, 10) + "gb"
	}

	if bytes%mib != 0 {
		panic(fmt.Sprintf("a class size of %d bytes is not whole MiB", bytes))
	}

	return strconv.FormatInt(bytes/mib, 10) + "mb"
}

// All zwraca wszystkie klasy: rodziny CPU s, c, g, m, potem modele GPU, w rodzinie rosnąco.
func All() []Class {
	out := make([]Class, len(all))
	for i, c := range all {
		out[i] = c.clone()
	}

	return out
}

// Parse zwraca klasę o tej nazwie albo ErrUnknownClass.
func Parse(name string) (Class, error) {
	c, ok := byName[name]
	if !ok {
		return Class{}, fmt.Errorf("%w: %q", ErrUnknownClass, name)
	}

	return c.clone(), nil
}

// Resources to zasoby jednej komórki tak, jak podaje je najem: vCPU w tysięcznych, pamięć i dysk
// tymczasowy w bajtach, a dla GPU model i liczba kart.
type Resources struct {
	MilliCPU  int64  `json:"milli_cpu"`
	Memory    int64  `json:"memory"`
	Ephemeral int64  `json:"ephemeral"`
	GPUModel  string `json:"gpu_model,omitempty"`
	GPUCards  int64  `json:"gpu_cards,omitempty"`
}

// Resources zwraca zasoby klasy.
func (c Class) Resources() Resources {
	r := Resources{MilliCPU: c.MilliCPU, Memory: c.Memory, Ephemeral: c.Ephemeral}
	if c.GPU != nil {
		r.GPUModel, r.GPUCards = c.GPU.Model, c.GPU.Cards
	}

	return r
}

// Match zwraca klasę, której zasoby są dokładnie r, albo ErrNoClass. Zasoby każdej klasy są inne,
// więc klasa jest co najwyżej jedna.
func Match(r Resources) (Class, error) {
	for _, c := range all {
		if c.Resources() == r {
			return c.clone(), nil
		}
	}

	return Class{}, fmt.Errorf("%w: %+v", ErrNoClass, r)
}

// Smallest zwraca najmniejszą klasę rodziny, w której budzi się komórka (FW-242), i fałsz dla
// nieznanej rodziny.
func Smallest(family string) (Class, bool) {
	for _, c := range all {
		if c.Family == family {
			return c.clone(), true
		}
	}

	return Class{}, false
}

// Pool to pula węzłów klastra providera, w której stoją komórki klasy (FW-238, FW-239).
type Pool string

// Etykiety węzłów klastra providera, które nadaje instalacja: po nich operator stawia komórkę klasy
// na węźle, a inventory i provider liczą węzły klasy.
const (
	// PoolLabel to etykieta i klucz taintu węzłów puli (FW-238): wartość to Pool.
	PoolLabel = "aura.mirrorboards.io/pool"
	// GPULabel to model kart GPU węzła, jak GPU.Model, np. l4.
	GPULabel = "aura.mirrorboards.io/gpu"
	// TEELabel to sprzęt TEE węzła: snp albo tdx.
	TEELabel = "aura.mirrorboards.io/tee"
)

const (
	// PoolAgents to pula agentów: komórki klas CPU (rodziny s, c, g, m).
	PoolAgents Pool = "agents"
	// PoolJobs to pula zadań: komórki klas GPU.
	PoolJobs Pool = "jobs"
)

// PoolOf zwraca pulę zasobów z kartami GPU albo bez nich: z kartami pula zadań, bez nich pula
// agentów (FW-239).
func PoolOf(gpu bool) Pool {
	if gpu {
		return PoolJobs
	}

	return PoolAgents
}

// Pool zwraca pulę klasy (PoolOf jej kart GPU).
func (c Class) Pool() Pool {
	return PoolOf(c.GPU != nil)
}

// Within mówi, czy komórka w klasie c mieści się w granicy bound: ta sama rodzina i nie więcej
// zasobów (FW-242).
func Within(c, bound Class) bool {
	return c.Family == bound.Family && c.MilliCPU <= bound.MilliCPU && c.Memory <= bound.Memory
}

func (c Class) clone() Class {
	if c.GPU != nil {
		g := *c.GPU
		c.GPU = &g
	}

	return c
}
