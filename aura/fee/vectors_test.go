package fee_test

import (
	"encoding/json"
	"math"
	"math/big"
	"os"
	"strconv"
	"testing"

	sdkmath "cosmossdk.io/math"
)

const vectorsPath = "../../testdata/fee/vectors.json"

// vectors to testdata/fee/vectors.json: cena gazu w jednostkach atto, limit gazu i opłata,
// wspólne dla Go i Rust (FW-71). Liczby są napisami dziesiętnymi, bo nie mieszczą się w float64.
type vectors struct {
	Description string `json:"description"`
	Cases       []struct {
		Name         string  `json:"name"`
		GasPriceAtto string  `json:"gas_price_atto"`
		GasLimit     string  `json:"gas_limit"`
		Fee          *string `json:"fee"`
	} `json:"cases"`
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
	if len(v.Cases) == 0 {
		t.Fatal("wektory opłaty są puste")
	}
	return v
}

// maxFee to największa opłata, którą przyjmuje Rust (u128).
var maxFee = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 128), big.NewInt(1))

// anteFee liczy opłatę tak jak checkTxFeeWithValidatorMinGasPrices:
// gp.Amount.Mul(LegacyNewDec(int64(gas))).Ceil().RoundInt().
func anteFee(price sdkmath.LegacyDec, gas uint64) sdkmath.Int {
	glDec := sdkmath.LegacyNewDec(int64(gas))
	return price.Mul(glDec).Ceil().RoundInt()
}

func TestTheVectorsAreTheFeesOfTheAnteHandler(t *testing.T) {
	skipped := 0
	for _, c := range readVectors(t).Cases {
		atto, ok := new(big.Int).SetString(c.GasPriceAtto, 10)
		if !ok || atto.Sign() < 0 || atto.Cmp(maxFee) > 0 {
			t.Fatalf("%s: gas_price_atto %q nie jest liczbą u128", c.Name, c.GasPriceAtto)
		}
		gas, err := strconv.ParseUint(c.GasLimit, 10, 64)
		if err != nil {
			t.Fatalf("%s: gas_limit %q: %v", c.Name, c.GasLimit, err)
		}

		// Gaz ponad int64 ante zamienia na liczbę ujemną; Rust go odrzuca, więc tu tylko
		// sprawdzamy, że wektor nie ma opłaty.
		if gas > math.MaxInt64 {
			if c.Fee != nil {
				t.Errorf("%s: gaz ponad int64 ma opłatę %s, want null", c.Name, *c.Fee)
			}
			skipped++
			continue
		}

		price := sdkmath.LegacyNewDecFromBigIntWithPrec(atto, sdkmath.LegacyPrecision)
		got := anteFee(price, gas).BigInt()
		switch {
		case got.Cmp(maxFee) > 0:
			if c.Fee != nil {
				t.Errorf("%s: ante daje %s ponad u128, wektor %s", c.Name, got, *c.Fee)
			}
		case c.Fee == nil:
			t.Errorf("%s: ante daje %s, wektor null", c.Name, got)
		case got.String() != *c.Fee:
			t.Errorf("%s: ante daje %s, wektor %s", c.Name, got, *c.Fee)
		}
	}
	if skipped == 0 {
		t.Error("wektory nie mają przypadku z gazem ponad int64")
	}
}
