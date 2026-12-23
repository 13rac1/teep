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

// UpstreamErrorMessage returns the error message of an upstream error body
// for a diagnostic: the error.message member of a JSON body (or detail,
// message, or string error when redacting an API key), else the start of a
// plain-text body. When apiKey is non-empty, bodies larger than
// maxUpstreamRedactionBody and undecoded JSON bodies, embedded JSON syntax, or
// JSON backslash escape sequences return "" instead of truncating or echoing
// undecoded escapes; otherwise occurrences of apiKey are replaced with redacted (defaulting to
// "****") both before and after sanitization and before applying the
// 200-rune bound, so JSON-escaped, control-character-interleaved, or
// boundary-straddling keys are redacted. It drops control and other
// non-printable runes and returns at most maxUpstreamMessage runes, so the
// body cannot change the terminal or the report layout. The body is untrusted
// provider text and can quote the request; callers use it only where the
// request is teep's own.
func UpstreamErrorMessage(body []byte, apiKey, redacted string) string {
	text, ok := extractUpstreamText(body, apiKey)
	if !ok {
		return ""
	}
	if apiKey == "" {
		return sanitizeUpstreamText(text, maxUpstreamMessage)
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

func extractUpstreamText(body []byte, apiKey string) (string, bool) {
	if apiKey != "" && len(body) > maxUpstreamRedactionBody {
		return "", false
	}
	var nested struct {
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	// The unknown and missing member lists are not used: the body is a
	// diagnostic, and a body without error.message falls back below.
	if _, _, err := jsonstrict.Unmarshal(body, &nested); err == nil && nested.Error.Message != "" {
		if apiKey != "" && hasJSONEscape([]byte(nested.Error.Message)) {
			return "", false
		}
		return nested.Error.Message, true
	}
	if apiKey != "" {
		var flat struct {
			Detail  string `json:"detail"`
			Message string `json:"message"`
		}
		if _, _, err := jsonstrict.Unmarshal(body, &flat); err == nil {
			if flat.Detail != "" {
				if hasJSONEscape([]byte(flat.Detail)) {
					return "", false
				}
				return flat.Detail, true
			}
			if flat.Message != "" {
				if hasJSONEscape([]byte(flat.Message)) {
					return "", false
				}
				return flat.Message, true
			}
		}
		var strErr struct {
			Error string `json:"error"`
		}
		if _, _, err := jsonstrict.Unmarshal(body, &strErr); err == nil && strErr.Error != "" {
			if hasJSONEscape([]byte(strErr.Error)) {
				return "", false
			}
			return strErr.Error, true
		}
		if hasUndecodedJSONOrEscape(body) {
			return "", false
		}
		return string(body), true
	}
	// Bound the input before the rune scan: 4 bytes per rune at most.
	if len(body) > 4*maxUpstreamMessage {
		body = body[:4*maxUpstreamMessage]
	}
	return string(body), true
}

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
