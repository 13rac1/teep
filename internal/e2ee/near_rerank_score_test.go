package e2ee

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// NEAR E2EE version 3 encrypts results[].relevance_score of a rerank
// response. Teep decrypts it to the number, and refuses a plaintext score.
func TestNearRerankRelevanceScoreDecrypted(t *testing.T) {
	session, err := NewNearCloudSession()
	if err != nil {
		t.Fatal(err)
	}
	defer session.Zero()
	encrypt := func(plaintext string) string {
		ct, err := EncryptXChaCha20([]byte(plaintext), session.x25519Priv.PublicKey())
		if err != nil {
			t.Fatal(err)
		}
		return ct
	}
	body, err := json.Marshal(map[string]any{"results": []map[string]any{{
		"index":           0,
		"relevance_score": encrypt("0.875"),
		"document":        map[string]any{"text": encrypt("first")},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	out, err := DecryptNonStreamResponseForEndpoint(body, session, EndpointRerank)
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		Results []struct {
			RelevanceScore float64 `json:"relevance_score"`
			Document       struct {
				Text string `json:"text"`
			} `json:"document"`
		} `json:"results"`
	}
	if err := json.Unmarshal(out, &parsed); err != nil || len(parsed.Results) != 1 {
		t.Fatalf("unmarshal %s: %v", out, err)
	}
	if parsed.Results[0].RelevanceScore != 0.875 || parsed.Results[0].Document.Text != "first" {
		t.Fatalf("decrypted results = %+v", parsed.Results)
	}

	plain, err := json.Marshal(map[string]any{"results": []map[string]any{{
		"index":           0,
		"relevance_score": 0.875,
		"document":        map[string]any{"text": encrypt("first")},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecryptNonStreamResponseForEndpoint(plain, session, EndpointRerank); err == nil || !strings.Contains(err.Error(), "results[0].relevance_score") || !errors.Is(err, ErrDecryptionFailed) {
		t.Fatalf("plaintext score: error %v; want a results[0].relevance_score error that wraps ErrDecryptionFailed", err)
	}
}

// A rerank result must carry a relevance_score that decrypts to a JSON
// number. An encrypted null, an encrypted string, a plaintext null and a
// missing score fail, and each error wraps ErrDecryptionFailed.
func TestNearRerankRelevanceScoreRequired(t *testing.T) {
	session, err := NewNearCloudSession()
	if err != nil {
		t.Fatal(err)
	}
	defer session.Zero()
	encrypt := func(plaintext string) string {
		ct, err := EncryptXChaCha20([]byte(plaintext), session.x25519Priv.PublicKey())
		if err != nil {
			t.Fatal(err)
		}
		return ct
	}
	for _, tc := range []struct {
		name  string
		score any
		omit  bool
	}{
		{name: "encrypted null", score: encrypt("null")},
		{name: "encrypted string", score: encrypt(`"0.5"`)},
		{name: "plaintext null", score: nil},
		{name: "missing", omit: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			item := map[string]any{"index": 0, "document": map[string]any{"text": encrypt("first")}}
			if !tc.omit {
				item["relevance_score"] = tc.score
			}
			body, err := json.Marshal(map[string]any{"results": []map[string]any{item}})
			if err != nil {
				t.Fatal(err)
			}
			out, err := DecryptNonStreamResponseForEndpoint(body, session, EndpointRerank)
			if err == nil || !strings.Contains(err.Error(), "results[0].relevance_score") || !errors.Is(err, ErrDecryptionFailed) {
				t.Fatalf("error %v (output %s); want a results[0].relevance_score error that wraps ErrDecryptionFailed", err, out)
			}
		})
	}
}
