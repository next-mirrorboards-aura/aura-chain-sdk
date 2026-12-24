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

// cellEnvPrefixes to przedrostki zmiennych aura-cell, strażnika i łącznika: ustawia je tylko operator
// w aura-cell.
var cellEnvPrefixes = append([]string{"AURA_CELL_"}, guardEnvelopePrefixes...)

// ErrGPUEnv to zmienna runtime'u GPU w kontenerze komórki.
var ErrGPUEnv = errors.New("a variable of the GPU runtime")

// ErrCellEnv to zmienna aura-cell, strażnika albo łącznika w kontenerze najemcy, zmienna z
// ProgramEnvironment albo ścieżka tokenu strażnika w kontenerze najemcy komórki ze strażnikiem.
var ErrCellEnv = errors.New("a variable the operator sets")

// Guarded mówi, czy komórka ma strażnika: aura-cell z kopertą strażnika, wolumen tokenu i ścieżkę
// tokenu (GuardTokenEnv) w kontenerze najemcy, które daje jej operator. Z niego biorą warunek
// wstrzyknięcie w operatorze, podział env usługi na kopertę i env najemcy w providerze i CheckEnv,
// żeby się nie rozeszły. Dziś strażnika ma komórka poufna (FW-241), a na poufności stoją jeszcze
// reguła CEL CellSpec, usługa portu strażnika i polityki sieci providera; zwykłe komórki
// z aura-cell (S5.7) przeprowadzą i je przez tę funkcję.
func Guarded(confidential bool) bool {
	return confidential
}

// CheckEnv mówi, czy kontener komórki może ustawić zmienną name; guarded to Guarded komórki.
// Zmienne runtime'u GPU (NVIDIA_*) dałyby mu karty węzła, a komórka dostaje karty tylko jako zasoby
// swojej klasy. Izolację kart i tak zapewnia węzeł (CDI, bez zmiennej w kontenerach
// nieuprzywilejowanych), bo zmienną może ustawić też obraz; sprawdzenie mówi najemcy od razu, że
// jej nie dostanie. Zmienne aura-cell, strażnika i łącznika (AURA_CELL_*, AURA_GUARD_*, AURA_CONNECTOR_*) ustawia tylko
// operator, w każdej komórce: koperta strażnika idzie w Cell.spec.guard, a nie w env najemcy.
// Ścieżkę tokenu strażnika (GuardTokenEnv) operator ustawia tylko w komórce ze strażnikiem, więc
// tylko tam najemca jej nie ustawia; w komórce bez strażnika wskazuje plik w kontenerze samego
// najemcy, który ten wybiera sam, i nie sięga niczego poza nim. Nagłówkom dzwoniącego w takiej
// usłudze ufa tylko najemca, na własne ryzyko: bez strażnika nikt ich nie usuwa. Katalog domowy
// i tymczasowy (ProgramEnvironment) operator daje w każdej komórce. Sprawdza je
// operator w szablonie komórki i provider w manifeście, zanim cokolwiek zapisze.
func CheckEnv(name string, guarded bool) error {
	if strings.HasPrefix(name, gpuEnvPrefix) {
		return fmt.Errorf("%w: %s", ErrGPUEnv, name)
	}

	if (guarded && name == GuardTokenEnv) || slices.Contains(programTempEnv, name) || slices.ContainsFunc(cellEnvPrefixes, func(prefix string) bool { return strings.HasPrefix(name, prefix) }) {
		return fmt.Errorf("%w: %s", ErrCellEnv, name)
	}

	return nil
}
