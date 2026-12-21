package light_test

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"testing"
	"time"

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
	headersSwitch = 4
)

// headersStart to czas bloku 0; blok h ma czas start + 5h s, a głosy sekundę później.
var headersStart = time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)

// Headers to łańcuch nagłówków aury podpisany przez CometBFT, w kształcie odpowiedzi RPC.
type Headers struct {
	Description string        `json:"description"`
	ChainID     string        `json:"chain_id"`
	Blocks      []HeaderBlock `json:"blocks"`
}

// HeaderBlock to blok h: skrót nagłówka policzony przez CometBFT, nagłówek z podpisami jak
// w /commit (result.signed_header) i oba zbiory walidatorów jak w /validators
// (result.validators) wysokości h i h+1.
type HeaderBlock struct {
	Hash           string          `json:"hash"`
	SignedHeader   json.RawMessage `json:"signed_header"`
	Validators     json.RawMessage `json:"validators"`
	NextValidators json.RawMessage `json:"next_validators"`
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
// porządek zbioru i jego skrót zależały od sortowania CometBFT.
func headerChain(t *testing.T) ([]*cmttypes.SignedHeader, []*cmttypes.ValidatorSet) {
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

	headers := make([]*cmttypes.SignedHeader, headersTop+1)
	var lastID cmttypes.BlockID
	var lastCommit *cmttypes.Commit
	for h := int64(1); h <= headersTop; h++ {
		vals, next := sets[h], sets[h+1]
		app := sha256.Sum256([]byte(fmt.Sprintf("app state %d", h)))
		header := &cmttypes.Header{
			Version:            cmtversion.Consensus{Block: version.BlockProtocol, App: 1},
			ChainID:            headersChain,
			Height:             h,
			Time:               headersStart.Add(time.Duration(h) * 5 * time.Second),
			LastBlockID:        lastID,
			LastCommitHash:     lastCommit.Hash(),
			DataHash:           cmttypes.Txs{}.Hash(),
			ValidatorsHash:     vals.Hash(),
			NextValidatorsHash: next.Hash(),
			ConsensusHash:      light.ConsensusHash(),
			AppHash:            app[:],
			LastResultsHash:    cmttypes.NewResults(nil).Hash(),
			EvidenceHash:       cmttypes.EvidenceList{}.Hash(),
			ProposerAddress:    vals.GetProposer().Address,
		}
		id := cmttypes.BlockID{
			Hash:          header.Hash(),
			PartSetHeader: cmttypes.PartSetHeader{Total: 1, Hash: tmhash.Sum([]byte(fmt.Sprintf("parts %d", h)))},
		}

		votes := cmttypes.NewVoteSet(headersChain, h, 0, cmtproto.PrecommitType, vals)
		for i, validator := range vals.Validators {
			vote := &cmttypes.Vote{
				Type:             cmtproto.PrecommitType,
				Height:           h,
				Round:            0,
				BlockID:          id,
				Timestamp:        header.Time.Add(time.Second),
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

		signed := &cmttypes.SignedHeader{Header: header, Commit: commit}
		if err := signed.ValidateBasic(headersChain); err != nil {
			t.Fatal(err)
		}
		if err := vals.VerifyCommitLight(headersChain, id, h, commit); err != nil {
			t.Fatal(err)
		}
		headers[h] = signed
		lastID, lastCommit = id, commit
	}
	return headers, sets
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
	headers, sets := headerChain(t)

	vectors := Headers{
		Description: "A chain of aura headers signed by CometBFT, in the shape of the RPC answers /commit and /validators, " +
			"for the light client: blocks[i] is height i+1, a validator set A signs heights 1 to 4 and an unrelated set B " +
			"heights 5 to 8. Written by go test -update in aura/light.",
		ChainID: headersChain,
	}
	for h := int64(1); h <= headersTop; h++ {
		vectors.Blocks = append(vectors.Blocks, HeaderBlock{
			Hash:           headers[h].Hash().String(),
			SignedHeader:   raw(t, headers[h]),
			Validators:     raw(t, sets[h].Validators),
			NextValidators: raw(t, sets[h+1].Validators),
		})
	}
	written(t, headersPath, vectors)
}

// Lekki klient CometBFT ocenia łańcuch wektorów tak, jak oczekują tego testy Rust: sąsiedni blok
// i skok w obrębie A przechodzą, skok z A wprost do B nie ma zaufania, a przez nagłówek
// headersSwitch (zapowiada B) przechodzi.
func TestTheCometBFTLightClientAgreesWithTheHeaderVectors(t *testing.T) {
	headers, sets := headerChain(t)
	period := 14 * 24 * time.Hour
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
