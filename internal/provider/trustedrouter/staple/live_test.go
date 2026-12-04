package staple

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/13rac1/teep/internal/config"
)

// Re-check previously captured hardware evidence with current endorsements.
// Only the hardware layer is under test; this is not a fresh inference.
func TestLiveCapturedProviderEvidence(t *testing.T) {
	if os.Getenv("TEEP_LIVE_TESTS") == "" {
		t.Skip("set TEEP_LIVE_TESTS and the path to a saved staple")
	}
	for _, provider := range []string{"tinfoil", "chutes"} {
		t.Run(provider, func(t *testing.T) {
			path := os.Getenv("TEEP_" + strings.ToUpper(provider) + "_STAPLE")
			if path == "" {
				t.Skip("no saved staple supplied")
			}
			f, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			capture, err := io.ReadAll(io.LimitReader(f, int64(rawURL.EncodedLen(maxEvidence))+2))
			if err != nil {
				t.Fatal(err)
			}
			b, err := decode(strings.TrimSpace(string(capture)), maxEvidence)
			if err != nil {
				t.Fatal(err)
			}
			client := config.NewAttestationClient(false)
			defer client.CloseIdleConnections()
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
			defer cancel()
			verify := verifyTinfoil
			if provider == "chutes" {
				verify = verifyChutes
			}
			result, err := verify(ctx, b, client)
			if err != nil {
				t.Fatal(err)
			}
			t.Log(result)
			// Change a field inside the staple, after the receipt layer. The
			// provider checks must reject it even with no outer digest to help.
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(b, &fields); err != nil {
				t.Fatal(err)
			}
			if provider == "tinfoil" {
				fields["tls_spki_sha256"] = json.RawMessage(`"` + strings.Repeat("0", 64) + `"`)
			} else {
				fields["nonce"] = json.RawMessage(`"` + strings.Repeat("0", 64) + `"`)
			}
			if _, err := verify(ctx, marshal(t, fields), client); err == nil {
				t.Fatal("accepted evidence with substituted provider binding")
			}
		})
	}
}
