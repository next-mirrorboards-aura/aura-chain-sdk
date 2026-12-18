package mirrorlinkv1

import "time"

// Transakcje procesu aura-mirrorlink: gaz z symulacji na węźle aury z zapasem, górny limit
// gazu jednej transakcji i budżet gazu aktualizacji na godzinę. Wartości domyślne sprawdza na
// aplikacji aury test gazu w aura-node (150 walidatorów Mirrorboards).
const (
	// GasAdjustment mnoży gaz z symulacji.
	GasAdjustment = 1.5
	// DefaultMaxGas to domyślny limit gazu jednej transakcji. Misbehaviour przy 150
	// walidatorach bierze około 760 tys. gazu, z zapasem GasAdjustment około 1,14 mln.
	DefaultMaxGas = 4_000_000
	// DefaultUpdateInterval to domyślny odstęp kroków updatera.
	DefaultUpdateInterval = 5 * time.Second
	// DefaultGasPerHour to domyślny budżet gazu aktualizacji klienta na godzinę. Aktualizacja
	// przy 150 walidatorach bierze około 430 tys. gazu: 720 aktualizacji na godzinę z zapasem
	// GasAdjustment to około 470 mln. Misbehaviour nie liczy się do budżetu.
	DefaultGasPerHour = 1_000_000_000
)
