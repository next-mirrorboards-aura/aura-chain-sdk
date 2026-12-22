package light_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"testing"
	"time"

	abci "github.com/cometbft/cometbft/abci/types"
	"github.com/cometbft/cometbft/crypto/merkle"
	cmttypes "github.com/cometbft/cometbft/types"

	"github.com/next-mirrorboards-aura/aura-chain-sdk/aura/light"
)

// update przepisuje wektory testdata/light: go test -update.
var update = flag.Bool("update", false, "write testdata/light")

const (
	resultsPath   = "../../testdata/light/results.json"
	consensusPath = "../../testdata/light/consensus.json"
	leavesPath    = "../../testdata/light/leaves.json"
)

// Leaves to drzewa wyników bloków różnej wielkości: skróty liści i last_results_hash.
type Leaves struct {
	Description string     `json:"description"`
	Trees       []LeafTree `json:"trees"`
}

// LeafTree to wyniki count transakcji ze wzoru leafResult, skróty ich liści (tylko dla małych
// drzew) i last_results_hash.
type LeafTree struct {
	Count           int      `json:"count"`
	LeafHashes      []string `json:"leaf_hashes"`
	LastResultsHash string   `json:"last_results_hash"`
}

// leafResult to wynik transakcji i bloku drzewa liści; ten sam wzór odtwarza test Rust.
func leafResult(i int) *abci.ExecTxResult {
	return &abci.ExecTxResult{
		Code:      uint32(i % 3),
		Data:      bytes.Repeat([]byte{byte(i % 251)}, i%4),
		GasWanted: int64(1000 + i),
		GasUsed:   int64(500 + i),
		Log:       "log",
	}
}

// TestLeafVectors zapisuje drzewa wyników: po skrótach liści sprawdzający liczy korzeń sam
// (zwięzły dowód wyniku), a liczby liści obejmują drzewa pełne, niepełne i największy blok.
func TestLeafVectors(t *testing.T) {
	trees := []LeafTree{}
	for _, count := range []int{1, 2, 3, 5, 8, 9, light.BlockMaxTxs} {
		results := make([]*abci.ExecTxResult, count)
		for i := range count {
			results[i] = leafResult(i)
		}
		deterministic := cmttypes.NewResults(results)
		items := make([][]byte, count)
		for i, result := range deterministic {
			bz, err := result.Marshal()
			if err != nil {
				t.Fatal(err)
			}
			items[i] = bz
		}
		root, proofs := merkle.ProofsFromByteSlices(items)
		if !bytes.Equal(root, deterministic.Hash()) {
			t.Fatalf("%d leaves: the root of the proofs is not the results hash", count)
		}
		tree := LeafTree{Count: count, LeafHashes: []string{}, LastResultsHash: hex.EncodeToString(root)}
		if count < 10 {
			for _, proof := range proofs {
				tree.LeafHashes = append(tree.LeafHashes, hex.EncodeToString(proof.LeafHash))
			}
		}
		trees = append(trees, tree)
	}
	written(t, leavesPath, Leaves{
		Description: "Results trees of blocks of several sizes: the results of transaction i are code i%3, " +
			"data of i%4 bytes i%251, gas wanted 1000+i, gas used 500+i; the leaf hashes (for fewer than 10 " +
			"leaves) and last_results_hash as CometBFT computes them (merkle.ProofsFromByteSlices, " +
			"NewResults(...).Hash). Written by go test -run TestLeafVectors -update in aura/light.",
		Trees: trees,
	})
}

// Consensus to parametry bloku aury (FW-300), consensus_hash nagłówka z nimi i najdłuższy okres
// zaufania lekkiego klienta (FW-299).
type Consensus struct {
	Description           string `json:"description"`
	BlockMaxBytes         int64  `json:"block_max_bytes"`
	BlockMaxGas           int64  `json:"block_max_gas"`
	BlockMaxTxs           int    `json:"block_max_txs"`
	ConsensusHash         string `json:"consensus_hash"`
	MaxValidators         int    `json:"max_validators"`
	OutcomesLimit         int    `json:"outcomes_limit"`
	ResponseGasPerByte    int64  `json:"response_gas_per_byte"`
	TrustPeriodCapSeconds int64  `json:"trust_period_cap_seconds"`
}

// Results to bloki z transakcjami i wynikami oraz skróty, które z nich liczy CometBFT.
type Results struct {
	Description string  `json:"description"`
	Blocks      []Block `json:"blocks"`
}

// Block to transakcje bloku h, ich wyniki, data_hash nagłówka h i last_results_hash nagłówka
// h+1. Wyniki mają też pola niedeterministyczne (log, info, codespace), których skrót nie
// obejmuje.
type Block struct {
	Name            string   `json:"name"`
	Txs             []string `json:"txs"`
	TxHashes        []string `json:"tx_hashes"`
	Results         []Result `json:"results"`
	DataHash        string   `json:"data_hash"`
	LastResultsHash string   `json:"last_results_hash"`
}

// Result to wynik jednej transakcji, jak w /block_results.
type Result struct {
	Code      uint32 `json:"code"`
	Data      string `json:"data"`
	GasWanted int64  `json:"gas_wanted"`
	GasUsed   int64  `json:"gas_used"`
	Log       string `json:"log"`
	Info      string `json:"info"`
	Codespace string `json:"codespace"`
}

// transactions to count transakcji bloku name, bajty od seed, z wynikami, w tym z polami
// niedeterministycznymi (log, info, codespace), których skrót wyników nie obejmuje.
func transactions(name string, seed byte, count int) (cmttypes.Txs, []*abci.ExecTxResult) {
	txs := make(cmttypes.Txs, count)
	results := make([]*abci.ExecTxResult, count)
	for i := range count {
		txs[i] = bytes.Repeat([]byte{seed + byte(i)}, 40+7*i)
		results[i] = &abci.ExecTxResult{
			Code:      uint32(i % 2 * 5),
			Data:      bytes.Repeat([]byte{byte(0x10 + i)}, 3*i),
			GasWanted: int64(200_000 + i),
			GasUsed:   int64(90_000 + 13*i),
			Log:       "log of " + name,
			Info:      "info",
			Codespace: map[bool]string{true: "sdk", false: ""}[i%2 == 1],
		}
	}
	return txs, results
}

// encoded zapisuje transakcje, ich skróty i wyniki jak w wektorach (hex).
func encoded(txs cmttypes.Txs, results []*abci.ExecTxResult) (hexTxs, hashes []string, out []Result) {
	hexTxs, hashes, out = []string{}, []string{}, []Result{}
	for i, tx := range txs {
		sum := sha256.Sum256(tx)
		hexTxs = append(hexTxs, hex.EncodeToString(tx))
		hashes = append(hashes, hex.EncodeToString(sum[:]))
		out = append(out, Result{
			Code: results[i].Code, Data: hex.EncodeToString(results[i].Data), GasWanted: results[i].GasWanted,
			GasUsed: results[i].GasUsed, Log: results[i].Log, Info: results[i].Info, Codespace: results[i].Codespace,
		})
	}
	return hexTxs, hashes, out
}

func block(name string, count int) Block {
	txs, results := transactions(name, 0xa0, count)
	out := Block{Name: name}
	out.Txs, out.TxHashes, out.Results = encoded(txs, results)
	out.DataHash = hex.EncodeToString(txs.Hash())
	out.LastResultsHash = hex.EncodeToString(cmttypes.NewResults(results).Hash())

	return out
}

func build() Results {
	return Results{
		Description: "Transactions and results of blocks with data_hash and last_results_hash as CometBFT computes them " +
			"(Txs.Hash, NewResults(...).Hash). Written by go test -run TestResultVectors -update in aura/light.",
		Blocks: []Block{
			block("empty block", 0),
			block("one transaction", 1),
			// Niezrównoważone drzewo: trzeci liść jest o poziom wyżej niż dwa pierwsze (C2 planu).
			block("three transactions", 3),
			block("five transactions", 5),
			edges(),
		},
	}
}

// edges to blok z wynikami na granicach kodowania protobuf: gaz zerowy (pole pominięte)
// i ujemny (varint 10 bajtów), kod od 128 (varint 2 bajty) i największy, data od 128 bajtów
// (długość 2 bajty) oraz zdarzenia, które CometBFT usuwa przed skrótem (deterministicExecTxResult).
func edges() Block {
	const name = "results at the edges of the encoding"
	results := []*abci.ExecTxResult{
		{Code: 0, Data: nil, GasWanted: 0, GasUsed: 0},
		{Code: 128, Data: bytes.Repeat([]byte{0x5a}, 128), GasWanted: -1, GasUsed: -9_223_372_036_854_775_808},
		{Code: 4_294_967_295, Data: bytes.Repeat([]byte{0x6b}, 300), GasWanted: 9_223_372_036_854_775_807, GasUsed: 1},
		{
			Code: 3, Data: []byte{0}, GasWanted: 1, GasUsed: 0, Log: "log", Info: "info", Codespace: "sdk",
			Events: []abci.Event{{Type: "transfer", Attributes: []abci.EventAttribute{{Key: "amount", Value: "1uakt", Index: true}}}},
		},
	}
	txs := make(cmttypes.Txs, len(results))
	for i := range results {
		txs[i] = []byte{0xe0 + byte(i)}
	}
	out := Block{Name: name}
	out.Txs, out.TxHashes, out.Results = encoded(txs, results)
	out.DataHash = hex.EncodeToString(txs.Hash())
	out.LastResultsHash = hex.EncodeToString(cmttypes.NewResults(results).Hash())

	return out
}

// written porównuje wektor value z plikiem path (z -update najpierw go zapisuje).
func written(t *testing.T, path string, value any) {
	t.Helper()

	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, '\n')

	if *update {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	stored, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(stored, data) {
		t.Fatalf("%s differs from what CometBFT computes; run go test -update", path)
	}
}

func TestResultVectors(t *testing.T) {
	written(t, resultsPath, build())
}

func TestConsensusVector(t *testing.T) {
	written(t, consensusPath, Consensus{
		Description: "The block parameters of aura (FW-300), the most transactions of a block (FW-303), " +
			"the consensus_hash of a header with the block parameters, as CometBFT " +
			"computes it (ConsensusParams.Hash), and the most votes CometBFT takes in a commit (MaxVotesCount), " +
			"the bound of a validator set, and the longest trust period of a light client (FW-299), which is also the " +
			"shortest age to which aura takes evidence; the gas a message pays for each byte of its response (FW-323) and " +
			"the largest answer of aura.results.v1.Query/Outcomes it bounds. Written by go test -update in aura/light.",
		BlockMaxBytes:         light.BlockMaxBytes,
		BlockMaxGas:           light.BlockMaxGas,
		BlockMaxTxs:           light.BlockMaxTxs,
		ConsensusHash:         hex.EncodeToString(light.ConsensusHash()),
		MaxValidators:         cmttypes.MaxVotesCount,
		OutcomesLimit:         light.OutcomesLimit,
		ResponseGasPerByte:    light.ResponseGasPerByte,
		TrustPeriodCapSeconds: int64(light.TrustPeriodCap / time.Second),
	})
}

// Parametry konsensusu genezy aury są ważne dla CometBFT: blok mieści dowody (evidence.max_bytes
// 1 MiB) i nie przekracza górnej granicy CometBFT.
func TestBlockParametersAreValid(t *testing.T) {
	if err := light.GenesisConsensusParams().ValidateBasic(); err != nil {
		t.Fatal(err)
	}
}
