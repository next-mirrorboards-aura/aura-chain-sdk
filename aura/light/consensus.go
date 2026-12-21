package light

import (
	cmttypes "github.com/cometbft/cometbft/types"
)

// Parametry bloku aury są stałymi protokołu, wspólnymi dla każdej aury (FW-300): geneza ma je
// jawnie, a lekki klient sprawdza je w consensus_hash każdego nagłówka. Zmiana wymaga nowego
// wydania x i demona skarbca, nie samego głosowania.
const (
	// BlockMaxBytes to największy blok aury w bajtach (2 MiB).
	BlockMaxBytes int64 = 2_097_152
	// BlockMaxGas to największy gaz bloku aury.
	BlockMaxGas int64 = 100_000_000
)

// BlockMaxTxs to największa liczba transakcji w bloku aury (FW-303): węzeł nie proponuje
// i nie przyjmuje większego bloku. Nie jest parametrem konsensusu CometBFT, więc nie wchodzi
// do consensus_hash; pilnuje go handler propozycji węzła aury.
const BlockMaxTxs = 10_000

// ConsensusHash to consensus_hash nagłówka aury z parametrami BlockMaxBytes i BlockMaxGas:
// skrót, który CometBFT liczy z samych parametrów bloku (ConsensusParams.Hash).
func ConsensusHash() []byte {
	params := cmttypes.DefaultConsensusParams()
	params.Block.MaxBytes = BlockMaxBytes
	params.Block.MaxGas = BlockMaxGas

	return params.Hash()
}
