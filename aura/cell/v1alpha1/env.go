package v1alpha1

import (
	"errors"
	"fmt"
	"strings"
)

// gpuEnvPrefix to przedrostek zmiennych, którymi runtime NVIDIA daje kontenerowi karty węzła
// (NVIDIA_VISIBLE_DEVICES).
const gpuEnvPrefix = "NVIDIA_"

// ErrGPUEnv to zmienna runtime'u GPU w kontenerze komórki.
var ErrGPUEnv = errors.New("a variable of the GPU runtime")

// CheckEnv mówi, czy kontener komórki może ustawić zmienną name. Zmienne runtime'u GPU (NVIDIA_*)
// dałyby mu karty węzła, a komórka dostaje karty tylko jako zasoby swojej klasy. Izolację kart
// i tak zapewnia węzeł (CDI, bez zmiennej w kontenerach nieuprzywilejowanych), bo zmienną może
// ustawić też obraz; sprawdzenie mówi najemcy od razu, że jej nie dostanie. Sprawdza je operator
// w szablonie komórki i provider w manifeście, zanim cokolwiek zapisze.
func CheckEnv(name string) error {
	if strings.HasPrefix(name, gpuEnvPrefix) {
		return fmt.Errorf("%w: %s", ErrGPUEnv, name)
	}

	return nil
}
