package catalogv1

// Gaz wiadomości podpisanych kluczem tożsamości. Keeper zużywa GasOf przed dowodem i podpisem: stałą
// i opłatę za każdy bajt treści, tożsamości, podpisu i dowodu, bo weryfikacja dowodu ICS23
// i podpisu nie idzie przez licznik gazu. Wartości sprawdza na aplikacji aury test gazu
// w aura-node.
const (
	// Gas to gaz stały wiadomości.
	Gas = 30_000
	// GasPerByte to gaz za bajt treści, tożsamości, podpisu i danych dowodu.
	GasPerByte = 10
	// PinGasAdjustment mnoży gaz z symulacji przypięcia.
	PinGasAdjustment = 1.5
	// PinMaxGas to limit gazu jednej transakcji przypięcia. Przypięcie z prawdziwym dowodem bierze
	// około 98 tys. gazu, największe (treść 1 KiB, najdłuższa tożsamość, dwie operacje dowodu po
	// 16 KiB) około 774 tys., z zapasem PinGasAdjustment około 1,16 mln.
	PinMaxGas = 2_000_000
)

// GasOf to gaz wiadomości m, który keeper zużywa przed dowodem i podpisem.
func GasOf(m Signed) uint64 {
	bytes := len(m.GetContent()) + len(m.GetIdentity()) + len(m.GetSignature())
	for _, op := range m.GetProof() {
		if op != nil {
			bytes += len(op.Type) + len(op.Key) + len(op.Data)
		}
	}

	return Gas + GasPerByte*uint64(bytes)
}
