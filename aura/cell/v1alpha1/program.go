package v1alpha1

import corev1 "k8s.io/api/core/v1"

// Kontener programu w każdej komórce (AF-Q337): użytkownik i katalog tymczasowy są zawsze te same, bez
// względu na obraz. Nadaje je operator.
const (
	// ProgramUser to użytkownik i grupa programu (stała PROGRAM_USER aura-cell): USER z obrazu nie
	// obowiązuje, a łącznik przyjmuje wywołania tylko od niego.
	ProgramUser int64 = 64793

	// ProgramTempVolume i ProgramTempPath to jedyny wolumen, w którym program pisze, i jego ścieżka: emptyDir
	// w pamięci z limitem ProgramTempSize, bo zwykły leżałby w Kata na dysku hosta. Zajęte miejsce liczy
	// się do pamięci klasy programu.
	ProgramTempVolume       = "aura-program-tmp"
	ProgramTempPath         = "/tmp"
	ProgramTempSize   int64 = 64 << 20
)

// programTempEnv to zmienne, które wskazują programowi ProgramTempPath: użytkownik ProgramUser nie ma
// wpisu w /etc/passwd obrazu, więc bez nich katalogiem domowym byłby `/`.
var programTempEnv = []string{"HOME", "TMPDIR"}

// ProgramEnvironment to zmienne, które operator dokłada programowi w każdej komórce. Program ich nie
// ustawia (CheckEnv), a wartości przykrywają ENV z jego obrazu. Każde wywołanie zwraca nową wartość.
func ProgramEnvironment() []corev1.EnvVar {
	out := make([]corev1.EnvVar, 0, len(programTempEnv))
	for _, name := range programTempEnv {
		out = append(out, corev1.EnvVar{Name: name, Value: ProgramTempPath})
	}

	return out
}
