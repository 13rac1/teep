package e2ee

import (
	"encoding/json"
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
	if _, err := DecryptNonStreamResponseForEndpoint(plain, session, EndpointRerank); err == nil || !strings.Contains(err.Error(), "results[0].relevance_score") {
		t.Fatalf("plaintext score: error %v; want a results[0].relevance_score error", err)
	}
}
