package venice_test

import (
	"context"
	"testing"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/jsonstrict/aliastest"
	"github.com/13rac1/teep/internal/provider/venice"
)

// A dstack attestation with a member that differs from a defined one only
// in letter case is refused (the CaseFoldError of github.com/13rac1/jsonstrict).
func TestParseAttestationResponseRefusesFoldedAlias(t *testing.T) {
	body := aliastest.Read(t, "../../integration/testdata/current/venice_dstack/responses/0001_api.venice.ai_api_v1_tee_attestation.body")
	route := config.VeniceRoute{Model: "e2ee-qwen3-8-27b", Upstream: "Qwen/Qwen3.8-27B", Protocol: "v1", Format: attestation.FormatDstack}
	_, err := venice.ParseAttestationResponse(context.Background(), aliastest.Append(t, body, "Nonce", `"00"`), route, attestation.NewNonce())
	aliastest.Refused(t, err)
}
