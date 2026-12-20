package catalogv1

// Gaz przypięcia. Keeper zużywa PinGasOf przed dowodem i podpisem: stałą i opłatę za każdy bajt
// treści, tożsamości i dowodu, bo weryfikacja dowodu ICS23 i podpisu nie idzie przez licznik
// gazu. PinMaxGas to limit gazu transakcji przypięcia w narzędziu. Wartości sprawdza na
// aplikacji aury test gazu w aura-node.
const (
	// PinGas to gaz stały przypięcia.
	PinGas = 30_000
	// PinGasPerByte to gaz za bajt treści, tożsamości i danych dowodu.
	PinGasPerByte = 10
	// PinGasAdjustment mnoży gaz z symulacji przypięcia.
	PinGasAdjustment = 1.5
	// PinMaxGas to limit gazu jednej transakcji przypięcia. Przypięcie z prawdziwym dowodem bierze
	// około 98 tys. gazu, największe (treść 1 KiB, najdłuższa tożsamość, dwie operacje dowodu po
	// 16 KiB) około 774 tys., z zapasem PinGasAdjustment około 1,16 mln.
	PinMaxGas = 2_000_000
)

// PinGasOf to gaz przypięcia m, który keeper zużywa przed dowodem i podpisem.
func PinGasOf(m *MsgPinPolicyRequest) uint64 {
	bytes := len(m.Content) + len(m.Identity) + len(m.Signature)
	for _, op := range m.Proof {
		if op != nil {
			bytes += len(op.Type) + len(op.Key) + len(op.Data)
		}
	}

	return PinGas + PinGasPerByte*uint64(bytes)
}
