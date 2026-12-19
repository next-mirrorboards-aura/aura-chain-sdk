package class

// Tabela klas (FW-240, AF-Q202). Wartości dysku i klas GPU są robocze do odpowiedzi na AF-Q217:
// zmienia się je tylko tutaj, a testdata/class/vectors.json zapisuje się od nowa (go test -update).

const (
	mib = int64(1) << 20
	gib = int64(1) << 30
)

// families to rodziny CPU w kolejności rozmiarów: pamięć na vCPU i rozmiary w milli-vCPU.
var families = []cpuFamily{
	{Family: "s", MemoryPerCPU: 1 * gib, DedicatedCPU: false, MilliCPU: []int64{250, 500, 1000, 2000, 4000}},
	{Family: "c", MemoryPerCPU: 2 * gib, DedicatedCPU: true, MilliCPU: []int64{1000, 2000, 4000, 8000, 16000}},
	{Family: "g", MemoryPerCPU: 4 * gib, DedicatedCPU: true, MilliCPU: []int64{1000, 2000, 4000, 8000, 16000}},
	{Family: "m", MemoryPerCPU: 8 * gib, DedicatedCPU: true, MilliCPU: []int64{1000, 2000, 4000, 8000, 16000}},
}

// Dysk tymczasowy klasy CPU (FW-241): ephemeralPerCPU na vCPU, najmniej minEphemeral.
const (
	ephemeralPerCPU = 2 * gib
	minEphemeral    = 1 * gib
)

// gpuModels to modele GPU: pamięć karty i to, co klasa dostaje na każdą kartę.
var gpuModels = []gpuModel{
	{Model: "l4", CardMemory: 24 * gib, MilliCPUPerCard: 8000, MemoryPerCard: 32 * gib, EphemeralPerCard: 200 * gib},
	{Model: "h100", CardMemory: 80 * gib, MilliCPUPerCard: 20000, MemoryPerCard: 240 * gib, EphemeralPerCard: 720 * gib},
}

// gpuCards to liczby kart klas GPU, rosnąco.
var gpuCards = []int64{1, 2, 4, 8}
