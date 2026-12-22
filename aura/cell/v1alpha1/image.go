package v1alpha1

import (
	"strconv"
	"strings"
)

// maxRepositoryBytes to najdłuższe repozytorium obrazu przed `@sha256:`, jak w Ruście
// (aura-chain-sdk, manifest::MAX_REPOSITORY_BYTES).
const maxRepositoryBytes = 255

// PinnedImage mówi, czy image to `<rejestr>/<repozytorium>@sha256:<64 cyfry szesnastkowe>` bez
// tagu, tą samą regułą co Rust (aura-chain-sdk, manifest::is_pinned): rejestr z kropką, portem
// albo `localhost`, składniki repozytorium z małych liter i cyfr, a między nimi `.`, `_`, `__`
// albo myślniki.
func PinnedImage(image string) bool {
	repository, digest, found := strings.Cut(image, "@sha256:")
	if !found || len(digest) != 64 || len(repository) > maxRepositoryBytes {
		return false
	}

	for i := range len(digest) {
		if !isDigit(digest[i]) && (digest[i] < 'a' || digest[i] > 'f') {
			return false
		}
	}

	registry, path, found := strings.Cut(repository, "/")
	if !found || !isRegistry(registry) {
		return false
	}

	for component := range strings.SplitSeq(path, "/") {
		if !isComponent(component) {
			return false
		}
	}

	return true
}

// isRegistry to host rejestru z opcjonalnym portem: ma kropkę, port albo jest `localhost`.
func isRegistry(registry string) bool {
	host, port, hasPort := strings.Cut(registry, ":")
	for label := range strings.SplitSeq(host, ".") {
		if label == "" || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}

		for i := range len(label) {
			if !isLower(label[i]) && !isDigit(label[i]) && label[i] != '-' {
				return false
			}
		}
	}

	if hasPort {
		number, err := strconv.ParseUint(port, 10, 16)
		if err != nil || number == 0 || strconv.FormatUint(number, 10) != port {
			return false
		}
	}

	return host == "localhost" || strings.Contains(host, ".") || hasPort
}

// isComponent to składnik nazwy repozytorium: małe litery i cyfry, a między nimi `.`, `_`, `__`
// albo myślniki.
func isComponent(component string) bool {
	if component == "" || !isWord(component[0]) || !isWord(component[len(component)-1]) {
		return false
	}

	for between := range strings.FieldsFuncSeq(component, func(r rune) bool { return r < 0x80 && isWord(byte(r)) }) {
		if between != "." && between != "_" && between != "__" && strings.Trim(between, "-") != "" {
			return false
		}
	}

	return true
}

func isWord(b byte) bool { return isLower(b) || isDigit(b) }

func isLower(b byte) bool { return b >= 'a' && b <= 'z' }

func isDigit(b byte) bool { return b >= '0' && b <= '9' }
