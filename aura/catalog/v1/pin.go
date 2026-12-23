package catalogv1

// PinDomain to domena podpisu przypięcia: klucz tożsamości usługi podpisuje SHA-256(PinDomain ||
// bajty PinContent).
const PinDomain = "aura/catalog/pin/v2"

// ValidateBasic sprawdza kształt przypięcia (ValidateSigned).
func (m *MsgPinPolicyRequest) ValidateBasic() error {
	return ValidateSigned(m.GetService(), m)
}
