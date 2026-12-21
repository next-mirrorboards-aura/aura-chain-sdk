package v1alpha1

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// gpuEnvPrefix to przedrostek zmiennych, którymi runtime NVIDIA daje kontenerowi karty węzła
// (NVIDIA_VISIBLE_DEVICES).
const gpuEnvPrefix = "NVIDIA_"

// cellEnvPrefixes to przedrostki zmiennych aura-cell i strażnika: ustawia je tylko operator
// w aura-cell.
var cellEnvPrefixes = []string{"AURA_CELL_", "AURA_GUARD_"}

// ErrGPUEnv to zmienna runtime'u GPU w kontenerze komórki.
var ErrGPUEnv = errors.New("a variable of the GPU runtime")

// ErrCellEnv to zmienna aura-cell, strażnika albo ścieżka tokenu strażnika w kontenerze najemcy.
var ErrCellEnv = errors.New("a variable the operator sets")

// CheckEnv mówi, czy kontener komórki może ustawić zmienną name. Zmienne runtime'u GPU (NVIDIA_*)
// dałyby mu karty węzła, a komórka dostaje karty tylko jako zasoby swojej klasy. Izolację kart
// i tak zapewnia węzeł (CDI, bez zmiennej w kontenerach nieuprzywilejowanych), bo zmienną może
// ustawić też obraz; sprawdzenie mówi najemcy od razu, że jej nie dostanie. Zmienne aura-cell
// i strażnika (AURA_CELL_*, AURA_GUARD_*) oraz ścieżkę tokenu strażnika (GuardTokenEnv) ustawia
// tylko operator: koperta strażnika idzie w Cell.spec.guard, a nie w env najemcy. Sprawdza je
// operator w szablonie komórki i provider w manifeście, zanim cokolwiek zapisze.
func CheckEnv(name string) error {
	if strings.HasPrefix(name, gpuEnvPrefix) {
		return fmt.Errorf("%w: %s", ErrGPUEnv, name)
	}

	if name == GuardTokenEnv || slices.ContainsFunc(cellEnvPrefixes, func(prefix string) bool { return strings.HasPrefix(name, prefix) }) {
		return fmt.Errorf("%w: %s", ErrCellEnv, name)
	}

	return nil
}
