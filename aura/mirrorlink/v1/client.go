package mirrorlinkv1

import "time"

// Klient Mirrorboards w aurze to klient IBC 07-tendermint o tych parametrach (E5). Moduł
// mirrorlink przypina tylko klienta, który ma je dokładnie, a updater zakłada klienta z nimi.
const (
	// ClientType to typ klienta IBC.
	ClientType = "07-tendermint"
	// TrustLevelNumerator i TrustLevelDenominator to próg zaufania: 1/3 mocy walidatorów.
	TrustLevelNumerator   = 1
	TrustLevelDenominator = 3
	// TrustingPeriod to czas, przez który zaufany zbiór walidatorów wystarcza do aktualizacji.
	TrustingPeriod = 14 * 24 * time.Hour
	// UnbondingPeriod to okres odblokowania stawki Mirrorboards.
	UnbondingPeriod = 21 * 24 * time.Hour
	// MaxClockDrift to największe przesunięcie zegara nagłówka względem czasu bloku aury.
	MaxClockDrift = 20 * time.Second
	// DefaultMaxAge to domyślny limit wieku korzenia (FW-11).
	DefaultMaxAge = 60 * time.Second
)
