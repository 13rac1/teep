package tlsct

import (
	"strings"
	"testing"
)

// The logged content type is the parsed media type only: parameters and
// values that do not parse or are long are not logged as sent.
func TestMediaTypeForLog(t *testing.T) {
	for in, want := range map[string]string{
		"":                                 "",
		"application/json":                 "application/json",
		"Text/Event-Stream; charset=utf-8": "text/event-stream",
		"application/json; secret=words":   "application/json",
		"secret words in a header":         "other",
		"a/" + strings.Repeat("b", 64):     "other",
	} {
		if got := mediaTypeForLog(in); got != want {
			t.Errorf("mediaTypeForLog(%q) = %q, want %q", in, got, want)
		}
	}
}
