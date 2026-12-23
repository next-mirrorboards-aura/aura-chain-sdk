package light

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	cmtproto "github.com/cometbft/cometbft/proto/tendermint/types"
	cmttypes "github.com/cometbft/cometbft/types"
)

// Parametry konsensusu aury są stałymi protokołu, wspólnymi dla każdej aury (FW-300): geneza ma je
// jawnie, węzeł nie startuje z innymi ([CheckConsensusParams]) i nie ma trasy do ich zmiany, więc
// zmienia je tylko nowe wydanie węzła, nigdy głosowanie. Parametry bloku lekki klient sprawdza
// też w consensus_hash każdego nagłówka; pozostałych consensus_hash nie obejmuje.
const (
	// BlockMaxBytes to największy blok aury w bajtach (2 MiB).
	BlockMaxBytes int64 = 2_097_152
	// BlockMaxGas to największy gaz bloku aury.
	BlockMaxGas int64 = 100_000_000
)

// ValidatorPubKeyType to jedyny typ klucza walidatora aury: lekki klient x i demona skarbca zna
// tylko jego.
const ValidatorPubKeyType = cmttypes.ABCIPubKeyTypeEd25519

// TrustPeriodCap to najdłuższy okres zaufania lekkiego klienta (FW-299): krótszy z niego i 2/3
// okresu odwiązania aury.
const TrustPeriodCap = 14 * 24 * time.Hour

// EvidenceMaxAgeDuration to wiek, do którego CometBFT przyjmuje dowód nadużycia walidatora: nie
// krótszy niż okres zaufania, bo dowód podwójnego podpisu wobec lekkiego klienta musi zdążyć
// w oknie, w którym klient ufa zbiorowi walidatorów.
const EvidenceMaxAgeDuration = TrustPeriodCap

// ShortestBlockTime to najkrótszy czas bloku, jaki aura przyjmuje w rachunku wieku dowodów.
const ShortestBlockTime = time.Second

// EvidenceMaxAgeBlocks to wiek dowodu nadużycia w blokach: EvidenceMaxAgeDuration przy blokach
// co ShortestBlockTime. CometBFT odrzuca dowód dopiero, gdy przekracza oba wieki, więc dowody
// i tak żyją EvidenceMaxAgeDuration (14 dni); ta stała pilnuje czegoś innego: BaseApp liczy z niej
// wysokość, poniżej której węzeł z min-retain-blocks wolno przycinać, a przycięty blok nie
// pozwala sprawdzić dowodu, który jest jeszcze ważny.
const EvidenceMaxAgeBlocks = int64(EvidenceMaxAgeDuration / ShortestBlockTime)

// MaxValidators to najwięcej walidatorów aury. Lekki klient odrzuca większy zbiór, żeby wielkość
// tego, co trzyma i sprawdza, była znana; węzeł aury nie przyjmuje więc w parametrach stakingu
// większego max_validators, ani w genezie, ani z głosowania. Podnosi ją tylko nowe wydanie klientów,
// a po nim węzła.
const MaxValidators = 1000

// BlockMaxTxs to największa liczba transakcji w bloku aury (FW-303): węzeł nie proponuje
// i nie przyjmuje większego bloku. Nie jest parametrem konsensusu CometBFT, więc nie wchodzi
// do consensus_hash; pilnuje go handler propozycji węzła aury.
const BlockMaxTxs = 10_000

// GenesisConsensusParams to nowa kopia parametrów konsensusu genezy aury: domyślne CometBFT z parametrami bloku
// BlockMaxBytes i BlockMaxGas, kluczami walidatorów ValidatorPubKeyType i dowodami nadużyć do
// EvidenceMaxAgeDuration i EvidenceMaxAgeBlocks. Przechodzą CheckConsensusParams, a ich skrót to ConsensusHash.
func GenesisConsensusParams() *cmttypes.ConsensusParams {
	params := cmttypes.DefaultConsensusParams()
	params.Block.MaxBytes = BlockMaxBytes
	params.Block.MaxGas = BlockMaxGas
	params.Evidence.MaxAgeDuration = EvidenceMaxAgeDuration
	params.Evidence.MaxAgeNumBlocks = EvidenceMaxAgeBlocks
	params.Validator.PubKeyTypes = []string{ValidatorPubKeyType}

	return params
}

// ConsensusHash to consensus_hash nagłówka aury z parametrami BlockMaxBytes i BlockMaxGas:
// skrót, który CometBFT liczy z samych parametrów bloku (ConsensusParams.Hash).
func ConsensusHash() []byte {
	return GenesisConsensusParams().Hash()
}

// CheckConsensusParams sprawdza wszystkie parametry konsensusu genezy aury: każdy taki jak
// w GenesisConsensusParams, a wiek dowodów nadużyć (w blokach i w czasie) nie krótszy. Węzeł nie
// startuje z innymi (AF-Q305). Błąd wymienia każde inne pole ścieżką w genezie z wartością, którą
// ma mieć.
func CheckConsensusParams(params *cmtproto.ConsensusParams) error {
	aura := GenesisConsensusParams().ToProto()
	if params == nil {
		params = &cmtproto.ConsensusParams{}
	}
	var wrong []string
	field := func(path string, ok bool, got, want string) {
		if !ok {
			wrong = append(wrong, fmt.Sprintf("consensus.params.%s is %s, must be %s", path, got, want))
		}
	}
	number := func(n int64) string { return strconv.Quote(strconv.FormatInt(n, 10)) }
	duration := func(d time.Duration) string { return fmt.Sprintf("%s (%v)", number(d.Nanoseconds()), d) }

	block, evidence := params.GetBlock(), params.GetEvidence()
	field("block.max_bytes", block.GetMaxBytes() == aura.Block.MaxBytes, number(block.GetMaxBytes()), number(aura.Block.MaxBytes))
	field("block.max_gas", block.GetMaxGas() == aura.Block.MaxGas, number(block.GetMaxGas()), number(aura.Block.MaxGas))
	field("evidence.max_age_num_blocks", evidence.GetMaxAgeNumBlocks() >= aura.Evidence.MaxAgeNumBlocks,
		number(evidence.GetMaxAgeNumBlocks()), "at least "+number(aura.Evidence.MaxAgeNumBlocks))
	field("evidence.max_age_duration", evidence.GetMaxAgeDuration() >= aura.Evidence.MaxAgeDuration,
		duration(evidence.GetMaxAgeDuration()), "at least "+duration(aura.Evidence.MaxAgeDuration)+", the longest trust period (FW-299)")
	field("evidence.max_bytes", evidence.GetMaxBytes() == aura.Evidence.MaxBytes, number(evidence.GetMaxBytes()), number(aura.Evidence.MaxBytes))
	keys := params.GetValidator().GetPubKeyTypes()
	field("validator.pub_key_types", slices.Equal(keys, aura.Validator.PubKeyTypes), fmt.Sprintf("%q", keys), fmt.Sprintf("%q", aura.Validator.PubKeyTypes))
	app := params.GetVersion().GetApp()
	field("version.app", app == aura.Version.App, strconv.Quote(strconv.FormatUint(app, 10)), strconv.Quote(strconv.FormatUint(aura.Version.App, 10)))
	extensions := params.GetAbci().GetVoteExtensionsEnableHeight()
	field("abci.vote_extensions_enable_height", extensions == aura.Abci.VoteExtensionsEnableHeight, number(extensions), number(aura.Abci.VoteExtensionsEnableHeight))

	if len(wrong) > 0 {
		return fmt.Errorf("consensus parameters other than those of every aura (FW-300): %s", strings.Join(wrong, "; "))
	}

	return nil
}
