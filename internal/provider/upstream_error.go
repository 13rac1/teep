package provider

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/13rac1/teep/internal/jsonstrict"
)

// maxUpstreamMessage bounds the upstream error text, in runes, that
// UpstreamErrorMessage returns.
const maxUpstreamMessage = 200

// maxUpstreamRedactionBody bounds raw non-JSON bytes scanned when redacting
// an API key, matching the 64 KiB diagnostic error body cap.
const maxUpstreamRedactionBody = 64 << 10

// UpstreamErrorMessage returns a bounded, printable diagnostic string from an
// upstream error body (at most maxUpstreamMessage runes, with control and
// non-printable runes stripped). Bodies larger than maxUpstreamRedactionBody
// (64 KiB) always return "" rather than truncating.
//
// Two modes are selected by apiKey:
//   - Plain mode (apiKey == ""): extracts JSON error.message when present,
//     otherwise sanitizes the raw body text (redacted is unused).
//   - Redacting mode (apiKey != ""): extracts JSON error.message, detail,
//     message, or string error, fails closed on undecoded JSON, embedded JSON
//     syntax, or JSON backslash escapes, and replaces every occurrence of apiKey
//     with redacted (defaulting to "****") both before and after sanitization
//     and across whitespace-split keys before applying the 200-rune bound.
//
// The body is untrusted provider text and can quote the request; callers use it
// only where the request carries no user inference content.
func UpstreamErrorMessage(body []byte, apiKey, redacted string) string {
	if len(body) > maxUpstreamRedactionBody {
		return ""
	}
	if apiKey == "" {
		return upstreamErrorMessagePlain(body)
	}
	return upstreamErrorMessageRedacted(body, apiKey, redacted)
}

func upstreamErrorMessagePlain(body []byte) string {
	if msg, ok := extractJSONErrorCandidate(body, false); ok {
		return sanitizeUpstreamText(msg, maxUpstreamMessage)
	}
	// Bound the input before the rune scan: 4 bytes per rune at most.
	if len(body) > 4*maxUpstreamMessage {
		body = body[:4*maxUpstreamMessage]
	}
	return sanitizeUpstreamText(string(body), maxUpstreamMessage)
}

func upstreamErrorMessageRedacted(body []byte, apiKey, redacted string) string {
	text, ok := extractRedactedUpstreamText(body)
	if !ok {
		return ""
	}
	replacement := sanitizeUpstreamText(redacted, 0)
	if replacement == "" {
		replacement = "****"
	}
	text = strings.ReplaceAll(text, apiKey, replacement)
	sanitized := sanitizeUpstreamText(text, 0)
	if sanitizedKey := sanitizeUpstreamText(apiKey, 0); sanitizedKey != "" {
		sanitized = strings.ReplaceAll(sanitized, sanitizedKey, replacement)
		sanitized = redactKeyIgnoringSpaces(sanitized, sanitizedKey, replacement)
	}
	return truncateRunes(sanitized, maxUpstreamMessage)
}

// redactKeyIgnoringSpaces replaces every span in sanitized whose non-space
// bytes match key (with spaces removed), catching keys split by whitespace
// control characters (\n, \r, \t) that sanitizeUpstreamText normalized to ' '.
func redactKeyIgnoringSpaces(sanitized, key, replacement string) string {
	compactKey := strings.ReplaceAll(key, " ", "")
	if compactKey == "" {
		return sanitized
	}
	compact := make([]byte, 0, len(sanitized))
	origPos := make([]int, 0, len(sanitized))
	for i := range len(sanitized) {
		if sanitized[i] == ' ' {
			continue
		}
		compact = append(compact, sanitized[i])
		origPos = append(origPos, i)
	}
	compactStr := string(compact)
	pos := 0
	lastCopied := 0
	matched := false
	var b strings.Builder
	for {
		idx := strings.Index(compactStr[pos:], compactKey)
		if idx < 0 {
			break
		}
		matched = true
		matchStart := pos + idx
		matchEnd := matchStart + len(compactKey)
		b.WriteString(sanitized[lastCopied:origPos[matchStart]])
		b.WriteString(replacement)
		lastCopied = origPos[matchEnd-1] + 1
		pos = matchEnd
	}
	if !matched {
		return sanitized
	}
	b.WriteString(sanitized[lastCopied:])
	return b.String()
}

func extractRedactedUpstreamText(body []byte) (string, bool) {
	if msg, ok := extractJSONErrorCandidate(body, true); ok {
		if hasJSONEscape([]byte(msg)) {
			return "", false
		}
		return msg, true
	}
	if hasUndecodedJSONOrEscape(body) {
		return "", false
	}
	return string(body), true
}

// extractJSONErrorCandidate returns the first non-empty decoded JSON error
// string from body. When includeFlat is false, only error.message is checked;
// when true, detail, message, and string error are also checked.
func extractJSONErrorCandidate(body []byte, includeFlat bool) (string, bool) {
	var nested struct {
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	// The unknown and missing member lists are not used: the body is a
	// diagnostic, and a body without error.message falls back below.
	if _, _, err := jsonstrict.Unmarshal(body, &nested); err == nil && nested.Error.Message != "" {
		return nested.Error.Message, true
	}
	if !includeFlat {
		return "", false
	}
	var flat struct {
		Detail  string `json:"detail"`
		Message string `json:"message"`
	}
	if _, _, err := jsonstrict.Unmarshal(body, &flat); err == nil {
		for _, candidate := range []string{flat.Detail, flat.Message} {
			if candidate != "" {
				return candidate, true
			}
		}
	}
	var strErr struct {
		Error string `json:"error"`
	}
	if _, _, err := jsonstrict.Unmarshal(body, &strErr); err == nil && strErr.Error != "" {
		return strErr.Error, true
	}
	return "", false
}

// hasUndecodedJSONOrEscape reports whether a plain-text body contains JSON
// syntax or escape sequences that could hide an encoded API key from literal
// redaction. It intentionally fails closed on any '{', '[', or JSON backslash
// escape sequence (for example "see [docs]" or "C:\new"), returning a
// status-only error rather than risking an unredacted key leak.
func hasUndecodedJSONOrEscape(body []byte) bool {
	if looksLikeJSON(body) || hasJSONEscape(body) {
		return true
	}
	for _, b := range body {
		if b == '{' || b == '[' {
			return true
		}
	}
	return false
}

func hasJSONEscape(body []byte) bool {
	for i := range body {
		if body[i] == '\\' && i+1 < len(body) {
			switch body[i+1] {
			case 'u', 'U', '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
				return true
			}
		}
	}
	return false
}

func looksLikeJSON(body []byte) bool {
	for _, r := range string(body) {
		if unicode.IsSpace(r) || r == utf8.RuneError || !unicode.IsPrint(r) {
			continue
		}
		return r == '{' || r == '[' || r == '"'
	}
	return false
}

func sanitizeUpstreamText(text string, maxRunes int) string {
	var b strings.Builder
	n := 0
	space := false
	for _, r := range text {
		if maxRunes > 0 && n == maxRunes {
			break
		}
		switch {
		case unicode.IsSpace(r):
			// Every space, line break or tab becomes one space.
			space = true
			continue
		case r == utf8.RuneError || !unicode.IsPrint(r):
			// Invalid bytes (and U+FFFD itself), control and format
			// characters are dropped.
			continue
		}
		if space && b.Len() > 0 {
			if maxRunes > 0 && n+1 == maxRunes {
				break
			}
			b.WriteByte(' ')
			n++
		}
		space = false
		b.WriteRune(r)
		n++
	}
	return b.String()
}

func truncateRunes(s string, maxRunes int) string {
	n := 0
	for i := range s {
		if n == maxRunes {
			return strings.TrimRight(s[:i], " ")
		}
		n++
	}
	return s
}
