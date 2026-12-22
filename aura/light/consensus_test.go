package light_test

import (
	"strings"
	"testing"
	"time"

	cmtproto "github.com/cometbft/cometbft/proto/tendermint/types"

	"github.com/next-mirrorboards-aura/aura-chain-sdk/aura/light"
)

// auraParams to parametry konsensusu genezy aury.
func auraParams() *cmtproto.ConsensusParams {
	params := light.GenesisConsensusParams().ToProto()

	return &params
}

// Parametry genezy aury przechodzą, także z dowodami przyjmowanymi dłużej; każde inne pole to
// odmowa, która nazywa je ścieżką w genezie i podaje wartość, którą ma mieć.
func TestOnlyTheConsensusParametersOfAuraPass(t *testing.T) {
	if err := light.CheckConsensusParams(auraParams()); err != nil {
		t.Fatal(err)
	}
	longer := auraParams()
	longer.Evidence.MaxAgeDuration = 30 * 24 * time.Hour
	longer.Evidence.MaxAgeNumBlocks *= 2
	if err := light.CheckConsensusParams(longer); err != nil {
		t.Errorf("evidence kept longer than the trust period: %v", err)
	}

	cases := map[string]struct {
		change func(*cmtproto.ConsensusParams)
		names  string
	}{
		"block bytes":     {func(p *cmtproto.ConsensusParams) { p.Block.MaxBytes = 22020096 }, `consensus.params.block.max_bytes is "22020096", must be "2097152"`},
		"block gas":       {func(p *cmtproto.ConsensusParams) { p.Block.MaxGas = -1 }, `consensus.params.block.max_gas is "-1", must be "100000000"`},
		"evidence blocks": {func(p *cmtproto.ConsensusParams) { p.Evidence.MaxAgeNumBlocks-- }, `consensus.params.evidence.max_age_num_blocks is "1209599", must be at least "1209600"`},
		"evidence age": {func(p *cmtproto.ConsensusParams) { p.Evidence.MaxAgeDuration = light.TrustPeriodCap - time.Second },
			`consensus.params.evidence.max_age_duration is "1209599000000000" (335h59m59s), must be at least "1209600000000000" (336h0m0s)`},
		"no evidence in blocks": {func(p *cmtproto.ConsensusParams) { p.Evidence.MaxBytes = 0 }, `consensus.params.evidence.max_bytes is "0", must be "1048576"`},
		"key types": {func(p *cmtproto.ConsensusParams) {
			p.Validator.PubKeyTypes = append(p.Validator.PubKeyTypes, "secp256k1")
		}, `consensus.params.validator.pub_key_types is ["ed25519" "secp256k1"], must be ["ed25519"]`},
		"duplicate keys": {func(p *cmtproto.ConsensusParams) {
			p.Validator.PubKeyTypes = append(p.Validator.PubKeyTypes, "ed25519")
		}, "consensus.params.validator.pub_key_types"},
		"other key":       {func(p *cmtproto.ConsensusParams) { p.Validator.PubKeyTypes = []string{"secp256k1"} }, "consensus.params.validator.pub_key_types"},
		"no key":          {func(p *cmtproto.ConsensusParams) { p.Validator = nil }, `consensus.params.validator.pub_key_types is [], must be ["ed25519"]`},
		"app version":     {func(p *cmtproto.ConsensusParams) { p.Version = &cmtproto.VersionParams{App: 1} }, `consensus.params.version.app is "1", must be "0"`},
		"vote extensions": {func(p *cmtproto.ConsensusParams) { p.Abci = &cmtproto.ABCIParams{VoteExtensionsEnableHeight: 2} }, `consensus.params.abci.vote_extensions_enable_height is "2", must be "0"`},
	}
	for name, c := range cases {
		params := auraParams()
		c.change(params)
		err := light.CheckConsensusParams(params)
		if err == nil || !strings.Contains(err.Error(), c.names) || strings.Count(err.Error(), "consensus.params.") != 1 {
			t.Errorf("%s: %v", name, err)
		}
	}

	// Bez parametrów odmowa wymienia każde pole, które nie może być zerem.
	err := light.CheckConsensusParams(nil)
	for _, path := range []string{"block.max_bytes", "block.max_gas", "evidence.max_age_num_blocks", "evidence.max_age_duration", "evidence.max_bytes", "validator.pub_key_types"} {
		if err == nil || !strings.Contains(err.Error(), "consensus.params."+path+" is") {
			t.Errorf("no parameters, %s: %v", path, err)
		}
	}
}

// Wiek dowodów w blokach obejmuje cały wiek w czasie przy najkrótszym bloku aury: przycinanie
// z min-retain-blocks nie zabiera bloków, z których sprawdza się dowód jeszcze ważny.
func TestTheEvidenceAgeInBlocksCoversItsDurationAtTheShortestBlock(t *testing.T) {
	params := light.GenesisConsensusParams()
	if got := time.Duration(params.Evidence.MaxAgeNumBlocks) * light.ShortestBlockTime; got < params.Evidence.MaxAgeDuration {
		t.Fatalf("%d blocks of %s are %s, less than the %s evidence lives", params.Evidence.MaxAgeNumBlocks, light.ShortestBlockTime, got, params.Evidence.MaxAgeDuration)
	}
	if params.Evidence.MaxAgeNumBlocks != 1_209_600 {
		t.Fatalf("max_age_num_blocks %d, want 14 days of 1 s blocks", params.Evidence.MaxAgeNumBlocks)
	}
}
