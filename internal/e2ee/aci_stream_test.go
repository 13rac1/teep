package e2ee

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestACIv21StreamFraming(t *testing.T) {
	for _, tc := range []struct {
		name, prefix string
		bad, crypto  bool
	}{
		{"comment", ": private-comment\n\n", false, false},
		{"id", "id: 1\n", true, true}, {"other", "event: message\n", true, true},
		{"malformed", "data\n", true, false}, {"empty", "data: \n", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := tc.prefix + "data: " + v21VectorFirst + "\n\ndata: " + v21VectorEnd + "\n\ndata: [DONE]\n\n"
			rec := httptest.NewRecorder()
			stats, err := RelayStream(t.Context(), rec, strings.NewReader(input), vectorSessionV21(t, true), EndpointChat)
			body := rec.Body.String()
			if strings.Contains(body, "private-comment") || strings.Contains(body, "e2ee_mac") {
				t.Error("unauthorized metadata relayed")
			}
			if tc.bad {
				if err == nil || errors.Is(err, ErrDecryptionFailed) != tc.crypto || stats.Forwarded != 0 || strings.Contains(body, "[DONE]") {
					t.Error("invalid event reached the client")
				}
			} else if err != nil || stats.Chunks != 2 || !strings.Contains(body, "[DONE]") {
				t.Errorf("valid stream failed: %v", err)
			}
			data, _, err := ReassembleNonStream(strings.NewReader(input), vectorSessionV21(t, true), EndpointChat)
			if tc.bad {
				if err == nil || errors.Is(err, ErrDecryptionFailed) != tc.crypto || data != nil {
					t.Error("invalid stream produced a response")
				}
			} else if err != nil || len(data) == 0 {
				t.Errorf("reassembly failed: %v", err)
			}
		})
	}
}

func TestRelayStreamDefersHeadersUntilFirstAuthenticatedChunk(t *testing.T) {
	badMAC := `{"id":"chat","choices":[{"index":0,"delta":{"content":"x"}}],"e2ee_mac":"` + strings.Repeat("0", 64) + `"}`
	for _, tc := range []struct {
		name  string
		input string
	}{
		{"bad MAC on first event", "data: " + badMAC + "\n\n"},
		{"leading blank line then bad MAC", "\ndata: " + badMAC + "\n\n"},
		{"malformed JSON on first event", "data: {not-json}\n\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			stats, err := RelayStream(t.Context(), rec, strings.NewReader(tc.input), vectorSessionV21(t, true), EndpointChat)
			if err == nil {
				t.Fatal("expected error for invalid first event")
			}
			if stats.Forwarded != 0 || stats.Chunks != 0 {
				t.Fatalf("stats = %+v, want zero forwarded/chunks", stats)
			}
			if rec.Flushed || rec.Body.Len() != 0 {
				t.Fatalf("headers/body were committed before authenticating first event: flushed=%t body=%q", rec.Flushed, rec.Body.String())
			}
			var re *relayError
			if !errors.As(err, &re) || re.status != http.StatusBadGateway {
				t.Fatalf("expected pre-header 502 relayError, got %v", err)
			}
		})
	}
}
