package attestation

import (
	"errors"
	"strings"
	"testing"
)

func TestSEVCertURLErrorUnwrapsCause(t *testing.T) {
	cause := errors.New("unexpected host")
	err := error(&SEVCertURLError{URL: "https://example.invalid/vcek", Err: cause})
	if !errors.Is(err, cause) {
		t.Errorf("errors.Is(err, cause) = false, want true")
	}
	if !strings.Contains(err.Error(), "https://example.invalid/vcek") {
		t.Errorf("error text %q does not name the refused URL", err.Error())
	}
}
