package light_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	abci "github.com/cometbft/cometbft/abci/types"
	"github.com/cometbft/cometbft/crypto/tmhash"
	cmtmath "github.com/cometbft/cometbft/libs/math"
	cmtproto "github.com/cometbft/cometbft/proto/tendermint/types"
	cmtversion "github.com/cometbft/cometbft/proto/tendermint/version"
	ctypes "github.com/cometbft/cometbft/rpc/core/types"
	rpctypes "github.com/cometbft/cometbft/rpc/jsonrpc/types"
	cmttypes "github.com/cometbft/cometbft/types"
	"github.com/cometbft/cometbft/version"

	"github.com/next-mirrorboards-aura/aura-chain-sdk/aura/light"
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
	Pages       Pages             `json:"pages"`
}

// Pages to blok podpisany przez zbiór większy niż strona /validators, z odpowiedziami /commit
// i stronami pociętymi tak jak w Validators CometBFT (validators[skip:skip+perPage]).
type Pages struct {
	ChainID string   `json:"chain_id"`
	Height  int64    `json:"height"`
	Hash    string   `json:"hash"`
	Answers []Answer `json:"answers"`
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
			"writes them: /commit, /validators (per_page 100, also for height top+1; pages is a block of 150 validators on two pages), /header, /block and /block_results " +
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
	vectors.Pages = pages(t)
	written(t, rpcPath, vectors)
}

// pagesCount to liczba walidatorów bloku Pages: półtorej strony.
const pagesCount = rpcPerPage + rpcPerPage/2

func pages(t *testing.T) Pages {
	t.Helper()

	const chainID, height = "aura-light-pages", int64(7)
	keys := signers{}
	powers := map[string]int64{}
	for i := 0; i < pagesCount; i++ {
		powers[fmt.Sprintf("page validator %03d", i)] = int64(1 + i%7)
	}
	vals := keys.set(powers)
	header := &cmttypes.Header{
		Version:            cmtversion.Consensus{Block: version.BlockProtocol, App: 1},
		ChainID:            chainID,
		Height:             height,
		Time:               headersStart.Add(time.Duration(height) * 5 * time.Second),
		LastBlockID:        cmttypes.BlockID{Hash: tmhash.Sum([]byte("pages 6")), PartSetHeader: cmttypes.PartSetHeader{Total: 1, Hash: tmhash.Sum([]byte("parts 6"))}},
		LastCommitHash:     tmhash.Sum([]byte("pages last commit")),
		DataHash:           cmttypes.Txs{}.Hash(),
		ValidatorsHash:     vals.Hash(),
		NextValidatorsHash: vals.Hash(),
		ConsensusHash:      light.ConsensusHash(),
		AppHash:            tmhash.Sum([]byte("pages app")),
		LastResultsHash:    cmttypes.NewResults(nil).Hash(),
		EvidenceHash:       cmttypes.EvidenceList{}.Hash(),
		ProposerAddress:    vals.GetProposer().Address,
	}
	id := cmttypes.BlockID{Hash: header.Hash(), PartSetHeader: cmttypes.PartSetHeader{Total: 1, Hash: tmhash.Sum([]byte("pages parts 7"))}}
	votes := cmttypes.NewVoteSet(chainID, height, 0, cmtproto.PrecommitType, vals)
	for i, validator := range vals.Validators {
		vote := &cmttypes.Vote{
			Type:             cmtproto.PrecommitType,
			Height:           height,
			BlockID:          id,
			Timestamp:        header.Time.Add(time.Second + time.Duration(i)*time.Millisecond),
			ValidatorAddress: validator.Address,
			ValidatorIndex:   int32(i),
		}
		signed := vote.ToProto()
		if err := keys[string(validator.Address)].SignVote(chainID, signed); err != nil {
			t.Fatal(err)
		}
		vote.Signature = signed.Signature
		if _, err := votes.AddVote(vote); err != nil {
			t.Fatal(err)
		}
	}
	commit := votes.MakeExtendedCommit(cmttypes.ABCIParams{}).ToCommit()
	if err := vals.VerifyCommitLight(chainID, id, height, commit); err != nil {
		t.Fatal(err)
	}

	out := Pages{ChainID: chainID, Height: height, Hash: header.Hash().String()}
	out.Answers = append(out.Answers, success(t, fmt.Sprintf("/commit?height=%d", height),
		ctypes.NewResultCommit(header, commit, true)))
	total := len(vals.Validators)
	for page, skip := 1, 0; skip < total; page, skip = page+1, skip+rpcPerPage {
		v := vals.Validators[skip : skip+cmtmath.MinInt(rpcPerPage, total-skip)]
		out.Answers = append(out.Answers, success(t,
			fmt.Sprintf("/validators?height=%d&page=%d&per_page=%d", height, page, rpcPerPage),
			&ctypes.ResultValidators{BlockHeight: height, Validators: v, Count: len(v), Total: total}))
	}
	return out
}
