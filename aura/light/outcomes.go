package light

// ResponseGasPerByte to gaz za każdy bajt odpowiedzi wiadomości (FW-323): odpowiedź wchodzi do
// pola data wyniku transakcji, więc dane wyniku mają najwyżej gas_used/ResponseGasPerByte bajtów,
// a dane wszystkich wyników bloku najwyżej BlockMaxGas/ResponseGasPerByte. Węzeł pobiera ten gaz,
// a klient liczy z niego OutcomesLimit.
const ResponseGasPerByte = 10

// Najwięcej bajtów pól odpowiedzi aura.results.v1.Query/Outcomes poza danymi wyników: ramka pola
// z numerem poniżej 16 to bajt znacznika, varint uint64 i int64 ma do 10 bajtów, uint32 do 5.
const (
	// outcomesHeightBytes to pole height: znacznik i varint uint64.
	outcomesHeightBytes = 1 + 10
	// resultLeafBytes to jeden liść: znacznik, długość 32 i 32 bajty skrótu.
	resultLeafBytes = 1 + 1 + 32
	// outcomeBytes to jeden wynik bez bajtów danych: znacznik pola, długość wyniku (do 4 bajtów,
	// wynik ma mniej niż 2^28 bajtów), a w nim code (1 + 5), ramka data (1 + do 4 bajtów
	// długości), gas_wanted i gas_used (po 1 + 10).
	outcomeBytes = 1 + 4 + (1 + 5) + (1 + 4) + (1 + 10) + (1 + 10)
)

// OutcomesLimit to największa odpowiedź Query/Outcomes uczciwego węzła w bajtach protobufu:
// liście BlockMaxTxs wyników, pełne wyniki na najwyżej BlockMaxTxs pozycjach i dane wyników,
// które razem nie przekraczają BlockMaxGas/ResponseGasPerByte (FW-300, FW-303, FW-323). Klient
// nie czyta większej odpowiedzi, a węzeł większej nie wysyła.
const OutcomesLimit = outcomesHeightBytes + BlockMaxTxs*(resultLeafBytes+outcomeBytes) +
	int(BlockMaxGas/ResponseGasPerByte)
