package light_test

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	abci "github.com/cometbft/cometbft/abci/types"
	"github.com/cometbft/cometbft/crypto/ed25519"
	"github.com/cometbft/cometbft/crypto/tmhash"
	cmtjson "github.com/cometbft/cometbft/libs/json"
	cmtmath "github.com/cometbft/cometbft/libs/math"
	cmtlight "github.com/cometbft/cometbft/light"
	cmtproto "github.com/cometbft/cometbft/proto/tendermint/types"
	cmtversion "github.com/cometbft/cometbft/proto/tendermint/version"
	cmttypes "github.com/cometbft/cometbft/types"
	"github.com/cometbft/cometbft/version"

	"github.com/next-mirrorboards-aura/aura-chain-sdk/aura/light"
)

const (
	headersPath  = "../../testdata/light/headers.json"
	headersChain = "aura-light-vectors"
	// headersTop to najwyższa wysokość łańcucha wektorów.
	headersTop = 8
	// headersSwitch to ostatnia wysokość podpisana zbiorem A; nagłówek tej wysokości zapowiada B.
	// Jego commit jest z rundy 1.
	headersSwitch = 4
	// headersNil to wysokość, na której najsłabszy walidator głosuje na nil.
	headersNil = 3
	// headersAbsent to wysokość, na której najsłabszy walidator nie głosuje.
	headersAbsent = 8
)

// headersStart to czas bloku 0; blok h ma czas start + 5h s, a głosy sekundę i kilka
// milisekund później. Nanosekundy są niezerowe, żeby bajty czasu w nagłówku i w głosie miały
// pole nanos, jak na żywej aurze.
var headersStart = time.Date(2027, 1, 1, 0, 0, 0, 123_456_789, time.UTC)

// Headers to łańcuch nagłówków aury podpisany przez CometBFT, w kształcie odpowiedzi RPC.
type Headers struct {
	Description string        `json:"description"`
	ChainID     string        `json:"chain_id"`
	Blocks      []HeaderBlock `json:"blocks"`
}

// HeaderBlock to blok h: skrót nagłówka policzony przez CometBFT, nagłówek z podpisami jak
// w /commit (result.signed_header), oba zbiory walidatorów jak w /validators
// (result.validators) wysokości h i h+1 oraz transakcje bloku z wynikami jak w /block_results;
// data_hash nagłówka h i last_results_hash nagłówka h+1 są z nich.
type HeaderBlock struct {
	Hash           string          `json:"hash"`
	SignedHeader   json.RawMessage `json:"signed_header"`
	Validators     json.RawMessage `json:"validators"`
	NextValidators json.RawMessage `json:"next_validators"`
	Txs            []string        `json:"txs"`
	TxHashes       []string        `json:"tx_hashes"`
	Results        []Result        `json:"results"`
}

// headersTxs to liczba transakcji bloku wysokości h; reszta bloków jest pusta.
var headersTxs = map[int64]int{2: 1, 3: 2, 5: 3, 7: 5}

// repeat to transakcja bloku powtórzona na końcu bloku z innym wynikiem: CometBFT tego nie
// zabrania. Skutkiem transakcji jest wystąpienie z kodem 0, a gdy go nie ma, pierwsze.
type repeat struct {
	index  int
	result *abci.ExecTxResult
}

// headersRepeated to powtórzenia w blokach:
//   - na wysokości 2 przechodzą oba wystąpienia (przy sekwencjach to niemożliwe; skutkiem jest
//     pierwsze);
//   - na wysokości 3 pierwsze wystąpienie przechodzi, a powtórka pada;
//   - na wysokości 5 oba padają (skutkiem jest pierwsze);
//   - na wysokości 7 pierwsze pada (kod 5), a powtórka przechodzi.
var headersRepeated = map[int64]repeat{
	2: {0, &abci.ExecTxResult{Code: 0, Data: []byte{0x0b}, GasWanted: 250_000, GasUsed: 77_000}},
	3: {0, &abci.ExecTxResult{Code: 19, GasWanted: 300_000, GasUsed: 21_000, Log: "tx already in cache"}},
	5: {1, &abci.ExecTxResult{Code: 13, GasWanted: 1, GasUsed: 1, Log: "insufficient fee"}},
	7: {1, &abci.ExecTxResult{Code: 0, Data: []byte{0x0a, 0x01}, GasWanted: 300_000, GasUsed: 88_000}},
}

// chainBlock to nagłówek wysokości h z transakcjami i wynikami bloku.
type chainBlock struct {
	signed  *cmttypes.SignedHeader
	txs     cmttypes.Txs
	results []*abci.ExecTxResult
}

// signers to walidatorzy wektorów: klucz z nazwy, więc wektory są deterministyczne.
type signers map[string]cmttypes.PrivValidator

// set składa zbiór walidatorów z nazw i mocy; CometBFT sam go sortuje (moc, potem adres).
func (s signers) set(powers map[string]int64) *cmttypes.ValidatorSet {
	validators := make([]*cmttypes.Validator, 0, len(powers))
	for name, power := range powers {
		key := ed25519.GenPrivKeyFromSecret([]byte("aura light vector " + name))
		pv := cmttypes.NewMockPVWithParams(key, false, false)
		s[string(key.PubKey().Address())] = pv
		validators = append(validators, cmttypes.NewValidator(key.PubKey(), power))
	}
	return cmttypes.NewValidatorSet(validators)
}

// headerChain buduje łańcuch wysokości 1..headersTop: do headersSwitch podpisuje zbiór A, potem
// zbiór B bez wspólnych walidatorów, więc skok z A do B wymaga bisekcji. Moce są różne, żeby
// porządek zbioru i jego skrót zależały od sortowania CometBFT. Commity mają głos na nil
// (headersNil), brak głosu (headersAbsent) i rundę 1 (headersSwitch), z +2/3 mocy za blokiem.
func headerChain(t *testing.T) ([]chainBlock, []*cmttypes.ValidatorSet) {
	t.Helper()

	keys := signers{}
	a := keys.set(map[string]int64{"a1": 10, "a2": 30, "a3": 20})
	b := keys.set(map[string]int64{"b1": 15, "b2": 5, "b3": 25, "b4": 15})
	sets := make([]*cmttypes.ValidatorSet, headersTop+2)
	for h := range sets {
		sets[h] = a
		if h > headersSwitch {
			sets[h] = b
		}
	}

	blocks := make([]chainBlock, headersTop+1)
	var lastID cmttypes.BlockID
	var lastCommit *cmttypes.Commit
	var lastResults []*abci.ExecTxResult
	for h := int64(1); h <= headersTop; h++ {
		vals, next := sets[h], sets[h+1]
		txs, results := transactions(fmt.Sprintf("height %d", h), byte(0x10*h), headersTxs[h])
		if repeated, ok := headersRepeated[h]; ok {
			txs = append(txs, txs[repeated.index])
			results = append(results, repeated.result)
		}
		app := sha256.Sum256([]byte(fmt.Sprintf("app state %d", h)))
		header := &cmttypes.Header{
			Version:            cmtversion.Consensus{Block: version.BlockProtocol, App: 1},
			ChainID:            headersChain,
			Height:             h,
			Time:               headersStart.Add(time.Duration(h) * 5 * time.Second),
			LastBlockID:        lastID,
			LastCommitHash:     lastCommit.Hash(),
			DataHash:           txs.Hash(),
			ValidatorsHash:     vals.Hash(),
			NextValidatorsHash: next.Hash(),
			ConsensusHash:      light.ConsensusHash(),
			AppHash:            app[:],
			LastResultsHash:    cmttypes.NewResults(lastResults).Hash(),
			EvidenceHash:       cmttypes.EvidenceList{}.Hash(),
			ProposerAddress:    vals.GetProposer().Address,
		}
		id := cmttypes.BlockID{
			Hash:          header.Hash(),
			PartSetHeader: cmttypes.PartSetHeader{Total: 1, Hash: tmhash.Sum([]byte(fmt.Sprintf("parts %d", h)))},
		}

		round := int32(0)
		if h == headersSwitch {
			round = 1
		}
		votes := cmttypes.NewVoteSet(headersChain, h, round, cmtproto.PrecommitType, vals)
		// Najsłabszy walidator jest ostatni w zbiorze posortowanym malejąco po mocy.
		weakest := len(vals.Validators) - 1
		for i, validator := range vals.Validators {
			if h == headersAbsent && i == weakest {
				continue
			}
			block := id
			if h == headersNil && i == weakest {
				block = cmttypes.BlockID{}
			}
			vote := &cmttypes.Vote{
				Type:             cmtproto.PrecommitType,
				Height:           h,
				Round:            round,
				BlockID:          block,
				Timestamp:        header.Time.Add(time.Second + time.Duration(i)*7*time.Millisecond),
				ValidatorAddress: validator.Address,
				ValidatorIndex:   int32(i),
			}
			signed := vote.ToProto()
			if err := keys[string(validator.Address)].SignVote(headersChain, signed); err != nil {
				t.Fatal(err)
			}
			vote.Signature = signed.Signature
			if _, err := votes.AddVote(vote); err != nil {
				t.Fatal(err)
			}
		}
		commit := votes.MakeExtendedCommit(cmttypes.ABCIParams{}).ToCommit()
		flags := map[int64]cmttypes.BlockIDFlag{headersNil: cmttypes.BlockIDFlagNil, headersAbsent: cmttypes.BlockIDFlagAbsent}
		if want, ok := flags[h]; ok && commit.Signatures[weakest].BlockIDFlag != want {
			t.Fatalf("the weakest vote of height %d has the flag %v, not %v", h, commit.Signatures[weakest].BlockIDFlag, want)
		}
		if commit.Round != round {
			t.Fatalf("the commit of height %d is from round %d, not %d", h, commit.Round, round)
		}

		signed := &cmttypes.SignedHeader{Header: header, Commit: commit}
		if err := signed.ValidateBasic(headersChain); err != nil {
			t.Fatal(err)
		}
		if err := vals.VerifyCommitLight(headersChain, id, h, commit); err != nil {
			t.Fatal(err)
		}
		blocks[h] = chainBlock{signed: signed, txs: txs, results: results}
		lastID, lastCommit, lastResults = id, commit, results
	}
	return blocks, sets
}

func raw(t *testing.T, value any) json.RawMessage {
	t.Helper()

	data, err := cmtjson.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestHeaderVectors(t *testing.T) {
	blocks, sets := headerChain(t)

	vectors := Headers{
		Description: "A chain of aura headers signed by CometBFT, in the shape of the RPC answers /commit and /validators, " +
			"for the light client: blocks[i] is height i+1, a validator set A signs heights 1 to 4 and an unrelated set B " +
			"heights 5 to 8; the weakest validator votes nil at height 3 and is absent at height 8, the commit of height 4 " +
			"is from round 1, and every time has nanoseconds. Heights 2, 3, 5 and 7 have transactions (heights 2, 3, 5 and 7 one of them twice: two successes, the success first, no success, the success last), whose hashes give " +
			"the data_hash of their header and whose results give the last_results_hash of the next one. Written by go " +
			"test -update in aura/light.",
		ChainID: headersChain,
	}
	for h := int64(1); h <= headersTop; h++ {
		txs, hashes, results := encoded(blocks[h].txs, blocks[h].results)
		vectors.Blocks = append(vectors.Blocks, HeaderBlock{
			Hash:           blocks[h].signed.Hash().String(),
			SignedHeader:   raw(t, blocks[h].signed),
			Validators:     raw(t, sets[h].Validators),
			NextValidators: raw(t, sets[h+1].Validators),
			Txs:            txs,
			TxHashes:       hashes,
			Results:        results,
		})
	}
	written(t, headersPath, vectors)
}

// Lekki klient CometBFT ocenia łańcuch wektorów tak, jak oczekują tego testy Rust: sąsiedni blok
// i skok w obrębie A przechodzą, skok z A wprost do B nie ma zaufania, a przez nagłówek
// headersSwitch (zapowiada B) przechodzi.
func TestTheCometBFTLightClientAgreesWithTheHeaderVectors(t *testing.T) {
	blocks, sets := headerChain(t)
	headers := make([]*cmttypes.SignedHeader, len(blocks))
	for h, block := range blocks {
		headers[h] = block.signed
	}
	period := light.TrustPeriodCap
	now := headersStart.Add(time.Minute)
	drift := 10 * time.Second
	third := cmtmath.Fraction{Numerator: 1, Denominator: 3}

	if err := cmtlight.VerifyAdjacent(headers[1], headers[2], sets[2], period, now, drift); err != nil {
		t.Fatal(err)
	}
	if err := cmtlight.VerifyNonAdjacent(headers[1], sets[2], headers[3], sets[3], period, now, drift, third); err != nil {
		t.Fatal(err)
	}
	err := cmtlight.VerifyNonAdjacent(headers[1], sets[2], headers[headersTop], sets[headersTop], period, now, drift, third)
	if _, ok := err.(cmtlight.ErrNewValSetCantBeTrusted); !ok {
		t.Fatalf("a skip from A to B: %v", err)
	}
	if err := cmtlight.VerifyNonAdjacent(headers[1], sets[2], headers[headersSwitch], sets[headersSwitch], period, now, drift, third); err != nil {
		t.Fatal(err)
	}
	if err := cmtlight.VerifyNonAdjacent(headers[headersSwitch], sets[headersSwitch+1], headers[headersTop], sets[headersTop], period, now, drift, third); err != nil {
		t.Fatal(err)
	}
}
