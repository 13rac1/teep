package proxy

import (
	"context"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/provider"
)

// The gateway compose binding of teep serve accepts an MRConfigID of
// version 3 that binds the launch document of a CVM without GPUs, and
// refuses it for another app_compose. The vector is that of
// TestVerifyGatewayComposeBinding in the attestation package.
func TestVerifyGatewayTDX_MRConfigIDVersion3(t *testing.T) {
	const compose = `{"manifest_version":"3","name":"t","runner":"docker-compose","docker_compose_file":"services: {}","init_script":["echo a","echo b"],"key_provider":"kms","key_provider_id":"3333333333333333333333333333333333333333333333333333333333333333"}`
	id, err := hex.DecodeString("03632c63f4a8cf7024f05b0d374be9abc4138a55a108e94b3ebd260d14ddd14723000000000000000000000000000000")
	if err != nil {
		t.Fatal(err)
	}
	event := func(name, payload string) attestation.EventLogEntry {
		return attestation.EventLogEntry{IMR: 3, EventType: attestation.DstackRuntimeEventType, Event: name, EventPayload: payload}
	}
	s := newMinimalServer()
	s.cfg = &config.Config{Offline: true}
	s.verifyQuote = func(context.Context, string) *attestation.TDXVerifyResult {
		return &attestation.TDXVerifyResult{MRConfigID: id}
	}
	prov := &provider.Provider{Name: "phalacloud"}
	for _, tc := range []struct {
		name    string
		compose string
		pass    bool
	}{
		{"bound compose", compose, true},
		{"other compose", strings.Replace(compose, `"name":"t"`, `"name":"u"`, 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := &attestation.RawAttestation{
				GatewayIntelQuote: "fakequote",
				GatewayAppCompose: tc.compose,
				GatewayEventLog:   []attestation.EventLogEntry{event("app-id", strings.Repeat("11", 20)), event("instance-id", strings.Repeat("44", 20))},
			}
			_, compose, _ := s.verifyGatewayTDX(context.Background(), raw, attestation.Nonce{}, prov)
			if compose == nil || !compose.Checked || (compose.Err == nil) != tc.pass {
				t.Fatalf("compose binding = %+v, want pass=%v", compose, tc.pass)
			}
		})
	}
}
