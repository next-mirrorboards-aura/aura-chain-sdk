package class

import "testing"

// A size of whole GiB is named in gb, any other in mb, so that a size added to the table later is
// never rounded in its name.
func TestASizeIsNamedInGbOnlyWhenWholeGiB(t *testing.T) {
	for bytes, want := range map[int64]string{256 * mib: "256mb", gib: "1gb", 1536 * mib: "1536mb", 640 * gib: "640gb"} {
		if got := size(bytes); got != want {
			t.Errorf("%d: %s, want %s", bytes, got, want)
		}
	}

	for milli, want := range map[int64]string{250: "0.25", 500: "0.5", 1000: "1", 1500: "1.5", 16000: "16"} {
		if got := cpus(milli); got != want {
			t.Errorf("%d: %s, want %s", milli, got, want)
		}
	}
}
