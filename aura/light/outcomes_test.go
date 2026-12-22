package light_test

import (
	"math"
	"testing"

	"github.com/next-mirrorboards-aura/aura-chain-sdk/aura/light"
	resultsv1 "github.com/next-mirrorboards-aura/aura-chain-sdk/aura/results/v1"
)

// Odpowiedź Query/Outcomes bloku aury mieści się w OutcomesLimit przy każdym rozkładzie danych:
// BlockMaxTxs liści i wyników z polami o najdłuższych varintach, a dane bloku w jednym wyniku,
// równo we wszystkich albo po bajcie w każdym. Granica liczy każdemu wynikowi najdłuższe ramki,
// więc jej zapas to tylko ramki, których mniejszy wynik nie potrzebuje: najwyżej 8 bajtów na wynik.
func TestTheOutcomesOfABlockFitTheLimit(t *testing.T) {
	data := int(light.BlockMaxGas / light.ResponseGasPerByte)
	shapes := map[string]func(i int) int{
		"all in one": func(i int) int {
			if i == 0 {
				return data
			}
			return 0
		},
		"spread":         func(int) int { return data / light.BlockMaxTxs },
		"a byte in each": func(int) int { return 1 },
		"none":           func(int) int { return 0 },
	}
	for name, size := range shapes {
		response := resultsv1.QueryOutcomesResponse{Height: math.MaxUint64}
		for i := range light.BlockMaxTxs {
			response.ResultLeaves = append(response.ResultLeaves, make([]byte, 32))
			response.Outcomes = append(response.Outcomes, &resultsv1.Outcome{
				Code: math.MaxUint32, Data: make([]byte, size(i)), GasWanted: -1, GasUsed: -1,
			})
		}
		got := response.Size()
		if got > light.OutcomesLimit {
			t.Fatalf("%s: the outcomes take %d bytes, more than the limit %d", name, got, light.OutcomesLimit)
		}
		if name == "all in one" && light.OutcomesLimit-got > 8*light.BlockMaxTxs {
			t.Fatalf("%s: the limit %d leaves %d bytes unused", name, light.OutcomesLimit, light.OutcomesLimit-got)
		}
	}
	if light.OutcomesLimit != 10_720_011 {
		t.Fatalf("OutcomesLimit is %d", light.OutcomesLimit)
	}
}

// Dane wyniku płacą ResponseGasPerByte gazu za bajt, więc dane bloku są ograniczone gazem bloku,
// a nie jego bajtami: 10 MB danych przy 2 MiB bloku.
func TestTheDataOfABlockAreBoundByItsGas(t *testing.T) {
	if light.BlockMaxGas/light.ResponseGasPerByte != 10_000_000 {
		t.Fatalf("the data of a block take up to %d bytes", light.BlockMaxGas/light.ResponseGasPerByte)
	}
}
