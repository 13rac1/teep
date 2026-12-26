package provider_test

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/13rac1/teep/internal/provider"
)

func TestUpstreamErrorMessage(t *testing.T) {
	for _, tc := range []struct {
		name, body, want string
	}{
		{"JSON error message",
			`{"error":{"message":"This API key's organization is not allowed to use this endpoint.","type":"forbidden","param":null,"code":null}}`,
			"This API key's organization is not allowed to use this endpoint."},
		{"text body", "upstream connect error", "upstream connect error"},
		{"JSON without a message", `{"detail":"Not Found"}`, `{"detail":"Not Found"}`},
		{"control characters", "\x1b[31mforbidden\x1b[0m\x00 now\r\nretry", "[31mforbidden[0m now retry"},
		{"other spaces", "  a\u00a0b\u2003\tc  ", "a b c"},
		{"control characters in the JSON message", `{"error":{"message":"bad\u001b]0;title\u0007 key"}}`, "bad]0;title key"},
		{"invalid UTF-8", "ok\xff\xfeend", "okend"},
		{"empty body", "", ""},
		{"only control characters", "\x00\x01\x1b", ""},
		{"oversize body over 64 KiB without apiKey fails closed", strings.Repeat("x", (64<<10)+1), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := provider.UpstreamErrorMessage([]byte(tc.body), "", ""); got != tc.want {
				t.Errorf("message = %q, want %q", got, tc.want)
			}
		})
	}
}

// A long body, as JSON message or as text, yields at most 200 runes, also
// when the provider quotes request text in its error.
func TestUpstreamErrorMessageBounded(t *testing.T) {
	quoted := strings.Repeat("the user prompt that the provider quotes back ", 100)
	for _, body := range []string{
		`{"error":{"message":"invalid value: ` + quoted + `"}}`,
		"invalid value: " + quoted,
		strings.Repeat("é", 1000),
	} {
		got := provider.UpstreamErrorMessage([]byte(body), "", "")
		if n := utf8.RuneCountInString(got); n == 0 || n > 200 {
			t.Errorf("message has %d runes, want 1 to 200", n)
		}
		if !utf8.ValidString(got) {
			t.Errorf("message is not valid UTF-8: %q", got)
		}
		if strings.TrimSpace(got) != got {
			t.Errorf("message has leading or trailing space: %q", got)
		}
	}
}

func TestUpstreamErrorMessageRedactsAPIKey(t *testing.T) {
	straddlePrefix := strings.Repeat("a", 190) + " "
	utf8Prefix := strings.Repeat("é", 195) + " "
	for _, tc := range []struct {
		name     string
		body     string
		apiKey   string
		redacted string
		want     string
		forbid   string
	}{
		{
			name:     "JSON-escaped key straddling 200-rune bound",
			body:     `{"error":{"message":"` + straddlePrefix + `sk-probe\u0026key-0123456789"}}`,
			apiKey:   "sk-probe&key-0123456789",
			redacted: "sk-p****",
			want:     straddlePrefix + "sk-p****",
			forbid:   "probe&key",
		},
		{
			name:     "JSON detail field with JSON-escaped key",
			body:     `{"detail":"Invalid key: sk-probe\u0026key-0123456789"}`,
			apiKey:   "sk-probe&key-0123456789",
			redacted: "sk-p****",
			want:     "Invalid key: sk-p****",
			forbid:   "probe&key",
		},
		{
			name:     "JSON flat error string with JSON-escaped key",
			body:     `{"error":"Invalid key: sk-probe\u0026key-0123456789"}`,
			apiKey:   "sk-probe&key-0123456789",
			redacted: "sk-p****",
			want:     "Invalid key: sk-p****",
			forbid:   "probe&key",
		},
		{
			name:     "unrecognized JSON object with escaped key fails closed",
			body:     `{"reason":"Invalid key: sk-probe\u0026key-0123456789"}`,
			apiKey:   "sk-probe&key-0123456789",
			redacted: "sk-p****",
			want:     "",
			forbid:   "sk-probe",
		},
		{
			name:     "malformed JSON with leading control byte fails closed",
			body:     "\x00{\"detail\":\"sk-probe\\u0026key-0123456789",
			apiKey:   "sk-probe&key-0123456789",
			redacted: "sk-p****",
			want:     "",
			forbid:   "sk-probe",
		},
		{
			name:     "plain text wrapping embedded JSON with escaped key fails closed",
			body:     `upstream failed: {"detail":"sk-probe\u0026key-0123456789"}`,
			apiKey:   "sk-probe&key-0123456789",
			redacted: "sk-p****",
			want:     "",
			forbid:   "sk-probe",
		},
		{
			name:     "plain text with raw JSON unicode escape fails closed",
			body:     `upstream failed: sk-probe\u0026key-0123456789`,
			apiKey:   "sk-probe&key-0123456789",
			redacted: "sk-p****",
			want:     "",
			forbid:   "sk-probe",
		},
		{
			name:     "re-encoded JSON escape inside decoded error.message fails closed",
			body:     `{"error":{"message":"upstream failed: {\"detail\":\"sk-probe\\u0026key-0123456789\"}"}}`,
			apiKey:   "sk-probe&key-0123456789",
			redacted: "sk-p****",
			want:     "",
			forbid:   "sk-probe",
		},
		{
			name:     "decoded error.message with brackets but no escapes is preserved",
			body:     `{"error":{"message":"messages[0]: invalid key sk-probe&key-0123456789"}}`,
			apiKey:   "sk-probe&key-0123456789",
			redacted: "sk-p****",
			want:     "messages[0]: invalid key sk-p****",
			forbid:   "probe&key",
		},
		{
			name:     "control-char interleaved JSON key straddling 200-rune bound",
			body:     `{"error":{"message":"` + straddlePrefix + `sk-probe\u0000-test-key-0123456789"}}`,
			apiKey:   "sk-probe-test-key-0123456789",
			redacted: "sk-p****",
			want:     straddlePrefix + "sk-p****",
			forbid:   "probe-test",
		},
		{
			name:     "JSON newline-split key straddling 200-rune bound",
			body:     `{"error":{"message":"` + straddlePrefix + `sk-probe\n-test\r\n\t-key-0123456789"}}`,
			apiKey:   "sk-probe-test-key-0123456789",
			redacted: "sk-p****",
			want:     straddlePrefix + "sk-p****",
			forbid:   "probe",
		},
		{
			name:     "plain-text tab and newline split key",
			body:     "auth failed for sk-probe\r\n-test\t-key-0123456789 please retry",
			apiKey:   "sk-probe-test-key-0123456789",
			redacted: "sk-p****",
			want:     "auth failed for sk-p**** please retry",
			forbid:   "probe",
		},
		{
			name:     "control-char interleaved raw text body beyond 800 bytes",
			body:     strings.Repeat("\x00", 900) + straddlePrefix + "sk-probe\x00-test-key-0123456789",
			apiKey:   "sk-probe-test-key-0123456789",
			redacted: "sk-p****",
			want:     straddlePrefix + "sk-p****",
			forbid:   "probe-test",
		},
		{
			name:     "oversize body over 64 KiB straddling boundary fails closed",
			body:     strings.Repeat("\x00", 65520) + "sk-probe-test-key-0123456789",
			apiKey:   "sk-probe-test-key-0123456789",
			redacted: "sk-p****",
			want:     "",
			forbid:   "sk-probe",
		},
		{
			name:     "multi-byte UTF-8 truncation after redaction",
			body:     `{"error":{"message":"` + utf8Prefix + `sk-probe-test-key-0123456789"}}`,
			apiKey:   "sk-probe-test-key-0123456789",
			redacted: "sk-p****",
			want:     utf8Prefix + "sk-p",
			forbid:   "probe-test",
		},
		{
			name:     "default replacement when redacted is empty",
			body:     `{"error":{"message":"bad key sk-secret-1234567890"}}`,
			apiKey:   "sk-secret-1234567890",
			redacted: "",
			want:     "bad key ****",
			forbid:   "secret-123",
		},
		{
			name:     "default replacement when redacted contains only control chars",
			body:     `{"error":{"message":"bad key sk-secret-1234567890"}}`,
			apiKey:   "sk-secret-1234567890",
			redacted: "\x00\x1b\n",
			want:     "bad key ****",
			forbid:   "secret-123",
		},
		{
			name:     "trailing space trimmed after redaction truncation",
			body:     `{"error":{"message":"` + strings.Repeat("a", 199) + ` sk-secret-1234567890"}}`,
			apiKey:   "sk-secret-1234567890",
			redacted: "sk-s****",
			want:     strings.Repeat("a", 199),
			forbid:   "secret-123",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := provider.UpstreamErrorMessage([]byte(tc.body), tc.apiKey, tc.redacted)
			if got != tc.want {
				t.Errorf("message = %q, want %q", got, tc.want)
			}
			if strings.Contains(got, tc.forbid) {
				t.Errorf("message = %q, must not contain %q", got, tc.forbid)
			}
			if n := utf8.RuneCountInString(got); n > 200 {
				t.Errorf("message has %d runes, want <= 200", n)
			}
			if !utf8.ValidString(got) {
				t.Errorf("message is not valid UTF-8: %q", got)
			}
			if strings.TrimSpace(got) != got {
				t.Errorf("message has leading or trailing space: %q", got)
			}
		})
	}
}
