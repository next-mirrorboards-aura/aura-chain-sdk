package light_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	abci "github.com/cometbft/cometbft/abci/types"
	ctypes "github.com/cometbft/cometbft/rpc/core/types"
	rpctypes "github.com/cometbft/cometbft/rpc/jsonrpc/types"
	cmttypes "github.com/cometbft/cometbft/types"
)

const rpcPath = "../../testdata/light/rpc.json"

// RPC to odpowiedzi węzła CometBFT na łańcuchu wektorów nagłówków, bajt w bajt tak, jak pisze je
// serwer RPC (koperta NewRPCSuccessResponse z id -1 i json.Marshal, błąd RPCInternalError
// z HTTP 500).
type RPC struct {
	Description string            `json:"description"`
	ChainID     string            `json:"chain_id"`
	Answers     []Answer          `json:"answers"`
	Refusals    map[string]Answer `json:"refusals"`
}

// Answer to odpowiedź na jedno żądanie GET.
type Answer struct {
	Path   string `json:"path"`
	Status int    `json:"status"`
	Body   string `json:"body"`
}

// rpcPerPage to liczba walidatorów na stronę, o którą prosi lekki klient (maxPerPage CometBFT).
const rpcPerPage = 100

func success(t *testing.T, path string, result any) Answer {
	t.Helper()

	data, err := json.Marshal(rpctypes.NewRPCSuccessResponse(rpctypes.JSONRPCIntID(-1), result))
	if err != nil {
		t.Fatal(err)
	}
	return Answer{Path: path, Status: http.StatusOK, Body: string(data)}
}

func failure(t *testing.T, path string, err error) Answer {
	t.Helper()

	data, err := json.Marshal(rpctypes.RPCInternalError(rpctypes.JSONRPCIntID(-1), err))
	if err != nil {
		t.Fatal(err)
	}
	return Answer{Path: path, Status: http.StatusInternalServerError, Body: string(data)}
}

// eventful to wyniki z polami spoza skrótu (zdarzenia, log, info, codespace), które węzeł pokazuje,
// a lekki klient pomija. Blok bez transakcji węzeł z danych ABCI (proto) zwraca jako null.
func eventful(results []*abci.ExecTxResult) []*abci.ExecTxResult {
	if len(results) == 0 {
		return nil
	}
	out := make([]*abci.ExecTxResult, len(results))
	for i, result := range results {
		copied := *result
		copied.Info = fmt.Sprintf("info %d", i)
		if copied.Code != 0 {
			copied.Codespace = "sdk"
		}
		copied.Events = []abci.Event{{
			Type: "transfer",
			Attributes: []abci.EventAttribute{
				{Key: "recipient", Value: fmt.Sprintf("aura1recipient%d", i), Index: true},
				{Key: "amount", Value: "1uakt", Index: true},
			},
		}}
		out[i] = &copied
	}
	return out
}

func TestRPCVectors(t *testing.T) {
	blocks, sets := headerChain(t)

	vectors := RPC{
		Description: "Answers of a CometBFT node to the light client on the chain of headers.json, as its RPC server " +
			"writes them: /commit, /validators (per_page 100, also for height top+1), /header, /block and /block_results " +
			"(with events, info and codespace outside the results hash, and txs_results null for a block without " +
			"transactions). The refusals are the answers of a node without the data. Written by go test -update in aura/light.",
		ChainID: headersChain,
	}
	for h := int64(1); h <= headersTop; h++ {
		signed := blocks[h].signed
		vectors.Answers = append(vectors.Answers,
			success(t, fmt.Sprintf("/commit?height=%d", h), ctypes.NewResultCommit(signed.Header, signed.Commit, true)),
			success(t, fmt.Sprintf("/header?height=%d", h), &ctypes.ResultHeader{Header: signed.Header}),
		)

		var lastCommit *cmttypes.Commit
		if h > 1 {
			lastCommit = blocks[h-1].signed.Commit
		} else {
			lastCommit = &cmttypes.Commit{}
		}
		block := &cmttypes.Block{
			Header:     *signed.Header,
			Data:       cmttypes.Data{Txs: blocks[h].txs},
			Evidence:   cmttypes.EvidenceData{Evidence: cmttypes.EvidenceList{}},
			LastCommit: lastCommit,
		}
		// Blok 1 ma pusty last_commit, którego skrót nagłówek wektorów ma pusty (Block.Hash by go
		// przeliczył), więc zgodność bloku z nagłówkiem sprawdza się od bloku 2.
		if got := block.Hash(); h > 1 && got.String() != signed.Hash().String() {
			t.Fatalf("the block of height %d has the hash %v, not that of its header %v", h, got, signed.Hash())
		}
		vectors.Answers = append(vectors.Answers,
			success(t, fmt.Sprintf("/block?height=%d", h), &ctypes.ResultBlock{BlockID: signed.Commit.BlockID, Block: block}),
			success(t, fmt.Sprintf("/block_results?height=%d", h), &ctypes.ResultBlockResults{
				Height:     h,
				TxsResults: eventful(blocks[h].results),
				FinalizeBlockEvents: []abci.Event{{
					Type:       "mint",
					Attributes: []abci.EventAttribute{{Key: "amount", Value: "100uakt", Index: true}},
				}},
				AppHash: signed.AppHash,
			}),
		)
	}
	top := blocks[headersTop].signed
	vectors.Answers = append(vectors.Answers,
		success(t, "/header", &ctypes.ResultHeader{Header: top.Header}),
		// Commit najwyższego bloku węzeł ma tylko jako zobaczony (canonical false).
		success(t, "/commit", ctypes.NewResultCommit(top.Header, top.Commit, false)),
	)
	for h := int64(1); h <= headersTop+1; h++ {
		set := sets[h]
		vectors.Answers = append(vectors.Answers, success(t,
			fmt.Sprintf("/validators?height=%d&page=1&per_page=%d", h, rpcPerPage),
			&ctypes.ResultValidators{BlockHeight: h, Validators: set.Validators, Count: len(set.Validators), Total: len(set.Validators)},
		))
	}

	above := headersTop + 1
	vectors.Refusals = map[string]Answer{
		"future": failure(t, fmt.Sprintf("/block?height=%d", above),
			fmt.Errorf("height %d must be less than or equal to the current blockchain height %d", above, headersTop)),
		"pruned": failure(t, "/block_results?height=1",
			fmt.Errorf("height 1 is not available, lowest height is 3")),
		"no block":  success(t, "/block?height=2", &ctypes.ResultBlock{BlockID: cmttypes.BlockID{}, Block: nil}),
		"no header": success(t, "/header?height=2", &ctypes.ResultHeader{}),
	}
	written(t, rpcPath, vectors)
}
