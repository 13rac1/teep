package provider_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/e2ee"
	"github.com/13rac1/teep/internal/provider"
	"github.com/13rac1/teep/internal/provider/nearcloud"
	"github.com/13rac1/teep/internal/provider/neardirect"
	"github.com/13rac1/teep/internal/provider/phalacloud"
	"github.com/13rac1/teep/internal/provider/venice"
)

func TestPrepareInferenceDeadlinePrecedesEncryption(t *testing.T) {
	route, err := provider.NewResolvedRoute("https://cloud-api.near.ai", "")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	prov := &provider.Provider{E2EE: true, Encryptor: neardirect.NewE2EE()}
	req, _, err := provider.PrepareInference(ctx, prov, route, &provider.InferenceInput{SigningKey: "invalid"})
	if req != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expired attempt: request=%v error=%v", req, err)
	}
}

func TestPrepareInferenceMissingMaterial(t *testing.T) {
	route, err := provider.NewResolvedRoute("https://cloud-api.near.ai", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, prov := range []*provider.Provider{{E2EE: true}, {E2EE: true, Encryptor: neardirect.NewE2EE()}} {
		req, encrypted, err := provider.PrepareInference(t.Context(), prov, route, &provider.InferenceInput{})
		if err == nil || req != nil || encrypted.Session != nil || encrypted.EHBP != nil {
			t.Fatal("missing encryption material accepted")
		}
	}
}

func TestTLSOnlyForwardedHash(t *testing.T) {
	route, err := provider.NewResolvedRoute("https://tee.redpill.ai", "")
	if err != nil {
		t.Fatal(err)
	}
	prov := &provider.Provider{ACISessions: true, Preparer: phalacloud.NewPreparer("test")}
	req, prepared, err := provider.PrepareInference(t.Context(), prov, route, &provider.InferenceInput{
		Body: []byte(`{"model":"m","messages":[]}`), ACISessionIDs: []string{strings.Repeat("ab", 32)}, Path: "/v1/chat/completions", ContentType: "application/json",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer req.Body.Close()
	want := sha256.Sum256([]byte(`{"messages":[],"model":"m"}`))
	received := provider.ReceiptRequestHash(&prepared)
	if prepared.ACIForwardedHash == nil || received == nil || subtle.ConstantTimeCompare(prepared.ACIForwardedHash[:], want[:]) != 1 || subtle.ConstantTimeCompare(received[:], want[:]) == 1 {
		t.Error("expected distinct received and forwarded bodies for the pinned request")
	}
}

func TestPrepareInferenceRefusesNearV4EncryptorMismatch(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clear(priv)
	nearKey, err := e2ee.ParseNearModelKey(hex.EncodeToString(pub))
	if err != nil {
		t.Fatal(err)
	}
	veniceSess, err := e2ee.NewVeniceSession()
	if err != nil {
		t.Fatal(err)
	}
	defer veniceSess.Zero()

	nearRoute, err := provider.NewResolvedRoute("https://cloud-api.near.ai", "")
	if err != nil {
		t.Fatal(err)
	}
	veniceRoute, err := provider.NewResolvedRoute("https://api.venice.ai", "")
	if err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"model":"selected","messages":[{"role":"user","content":"secret"}]}`)

	t.Run("near_v4_selected_with_v3_only_encryptor", func(t *testing.T) {
		prov := &provider.Provider{
			E2EE:             true,
			StaticRoute:      nearRoute,
			AuthorizationKey: provider.AuthorizationKeyNearModel,
			NearV4Selected:   func(m string) bool { return m == "selected" },
			Encryptor:        neardirect.NewE2EE(),
			Preparer:         nearcloud.NewPreparer("test"),
		}
		req, enc, err := provider.PrepareInference(t.Context(), prov, nearRoute, &provider.InferenceInput{
			Model: "selected", Body: body, ModelKey: nearKey,
			Path: "/v1/chat/completions", ContentType: "application/json", Endpoint: e2ee.EndpointChat,
		})
		if err == nil || req != nil || enc.Session != nil || enc.NearV4 != nil {
			t.Fatalf("expected protocol mismatch failure, got req=%v enc=%+v err=%v", req, enc, err)
		}
	})

	t.Run("venice_near_v4_relay_with_v1_only_encryptor", func(t *testing.T) {
		prov := &provider.Provider{
			E2EE:                 true,
			StaticRoute:          veniceRoute,
			KeyOnlyAuthorization: true,
			NearV4RelayModel:     func(m string) string { return "org/upstream" },
			Encryptor:            venice.NewE2EE(),
			Preparer:             venice.NewPreparer("test"),
		}
		req, enc, err := provider.PrepareInference(t.Context(), prov, veniceRoute, &provider.InferenceInput{
			Model: "selected", Body: body, SigningKey: veniceSess.ClientPubKeyHex(),
			ModelKey: nearKey, BackendFormat: attestation.FormatNear,
			Path: "/api/v1/chat/completions", ContentType: "application/json", Endpoint: e2ee.EndpointChat,
		})
		if err == nil || req != nil || enc.Session != nil || enc.NearV4 != nil {
			t.Fatalf("expected protocol mismatch failure, got req=%v enc=%+v err=%v", req, enc, err)
		}
	})

	t.Run("non_near_v4_route_with_near_v4_encryptor", func(t *testing.T) {
		prov := &provider.Provider{
			E2EE:             true,
			StaticRoute:      nearRoute,
			AuthorizationKey: provider.AuthorizationKeyNearModel,
			Encryptor:        nearcloud.NewE2EE(func(m string) bool { return m == "selected" }),
			Preparer:         nearcloud.NewPreparer("test"),
		}
		req, enc, err := provider.PrepareInference(t.Context(), prov, nearRoute, &provider.InferenceInput{
			Model: "selected", Body: body, ModelKey: nearKey,
			Path: "/v1/chat/completions", ContentType: "application/json", Endpoint: e2ee.EndpointChat,
		})
		if err == nil || req != nil || enc.Session != nil || enc.NearV4 != nil {
			t.Fatalf("expected protocol mismatch failure, got req=%v enc=%+v err=%v", req, enc, err)
		}
	})
}

type conflictingSessionEncryptor struct {
	sess e2ee.Decryptor
}

func (e *conflictingSessionEncryptor) CoversE2EE(e2ee.EndpointType) bool { return true }

func (e *conflictingSessionEncryptor) EncryptRequest([]byte, *attestation.RawAttestation, e2ee.EndpointType) (e2ee.EncryptResult, error) {
	return e2ee.EncryptResult{
		Body:    []byte(`{}`),
		Session: e.sess,
		EHBP:    &e2ee.EHBPSession{},
	}, nil
}

func TestPrepareInferenceRejectsConflictingSessions(t *testing.T) {
	route, err := provider.NewResolvedRoute("https://api.venice.ai", "")
	if err != nil {
		t.Fatal(err)
	}
	sess, err := e2ee.NewVeniceSession()
	if err != nil {
		t.Fatal(err)
	}
	prov := &provider.Provider{
		E2EE:      true,
		Encryptor: &conflictingSessionEncryptor{sess: sess},
	}
	req, enc, err := provider.PrepareInference(t.Context(), prov, route, &provider.InferenceInput{
		Model: "m", Body: []byte(`{}`), Path: "/api/v1/chat/completions",
		ContentType: "application/json", Endpoint: e2ee.EndpointChat,
	})
	if err == nil || req != nil || enc.Session != nil || enc.EHBP != nil {
		t.Fatalf("expected conflicting sessions error, got req=%v enc=%+v err=%v", req, enc, err)
	}
	if !strings.Contains(err.Error(), "conflicting encryption sessions") {
		t.Fatalf("unexpected error: %v", err)
	}
}
