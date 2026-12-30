package aci

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"
	"time"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/e2ee"
)

// E2EE encrypts each chat request to the gateway key that the quote
// binds. Both suites use an upstream stream for all chat requests.
type E2EE struct {
	now func() time.Time
}

// NewE2EE returns the ACI request encryptor.
func NewE2EE() *E2EE { return &E2EE{now: time.Now} }

// StrictChatSchema reports that ACI E2EE validates chat requests against a
// closed field schema and rejects injected proxy extension fields.
func (*E2EE) StrictChatSchema() bool { return true }

// EncryptRequest selects the suite from the authenticated keyset. Both
// versions bind the model in each field's associated data.
func (a *E2EE) EncryptRequest(body []byte, raw *attestation.RawAttestation, endpoint e2ee.EndpointType) (e2ee.EncryptResult, error) {
	return a.encryptRequest(body, nil, false, raw, endpoint)
}

// EncryptPinnedRequest validates body once, pins sessionIDs into
// provider.aci_session_ids in place, encrypts the chat fields, seals the
// request (for v2.1), and computes the received and forwarded receipt hashes
// without re-encoding or re-validating intermediate JSON.
func (a *E2EE) EncryptPinnedRequest(body []byte, sessionIDs []string, raw *attestation.RawAttestation, endpoint e2ee.EndpointType) (e2ee.EncryptResult, error) {
	return a.encryptRequest(body, sessionIDs, true, raw, endpoint)
}

// CoversE2EE reports whether this E2EE covers endpoint. E2EE v2 is defined for chat completions only.
func (a *E2EE) CoversE2EE(endpoint e2ee.EndpointType) bool {
	switch endpoint {
	case e2ee.EndpointChat:
		return true
	default:
		return false
	}
}

func (a *E2EE) encryptRequest(body []byte, sessionIDs []string, pinSessions bool, raw *attestation.RawAttestation, endpoint e2ee.EndpointType) (e2ee.EncryptResult, error) {
	if pinSessions {
		if err := validateSessionIDs(sessionIDs); err != nil {
			return e2ee.EncryptResult{}, err
		}
	}
	if !a.CoversE2EE(endpoint) {
		return e2ee.EncryptResult{}, fmt.Errorf("E2EE v2: endpoint %q: %w", endpoint, e2ee.ErrEndpointNotCovered)
	}
	if raw == nil || raw.BackendFormat != attestation.FormatACI1 {
		return e2ee.EncryptResult{}, errors.New("E2EE v2 requires an ACI/1 attestation")
	}
	v21, err := useV21(raw)
	if err != nil {
		return e2ee.EncryptResult{}, err
	}
	if v21 {
		if err := e2ee.ValidateACIJSON(body); err != nil {
			return e2ee.EncryptResult{}, errors.New("invalid ACI v2.1 request JSON")
		}
	}
	if err := validateChatRequest(body, v21, pinSessions); err != nil {
		return e2ee.EncryptResult{}, err
	}
	var full map[string]json.RawMessage
	if err := json.Unmarshal(body, &full); err != nil {
		return e2ee.EncryptResult{}, fmt.Errorf("parse body for E2EE v2: %w", err)
	}
	if pinSessions {
		if err := pinSessionsInMap(full, sessionIDs); err != nil {
			return e2ee.EncryptResult{}, err
		}
	}
	var model string
	if err := json.Unmarshal(full["model"], &model); err != nil || model == "" {
		return e2ee.EncryptResult{}, errors.New("E2EE v2 requires a string model in the request body")
	}
	if raw, ok := full["n"]; ok && !e2ee.IsJSONNull(raw) && string(bytes.TrimSpace(raw)) != "1" {
		return e2ee.EncryptResult{}, errors.New("E2EE v2 supports only n=1: the response relay reads one choice")
	}
	var session *e2ee.ACIv2Session
	if v21 {
		session, err = e2ee.NewACIv21Session(raw.ACIV21Key, model, a.now())
	} else {
		session, err = e2ee.NewACIv2Session(raw.SigningKey, model, a.now())
	}
	if err != nil {
		return e2ee.EncryptResult{}, err
	}
	result, err := encryptChat(full, session, raw.ACICanonicalReport)
	if err != nil {
		session.Zero()
		return e2ee.EncryptResult{}, err
	}
	return result, nil
}

// A compatibility quote binds only the secp256k1 key. Only the canonical
// statement can authorize a v2.1 key and its identifier.
func useV21(raw *attestation.RawAttestation) (bool, error) {
	if raw.ACIV21Key != "" || raw.ACIV21KeyID != "" {
		if !raw.ACICanonicalReport || raw.ACIV2Permitted || raw.ACIV21Key == "" || raw.ACIV21KeyID == "" || raw.SigningKey == "" {
			return false, errors.New("inconsistent ACI v2.1 key selection")
		}
		return true, nil
	}
	if raw.ACICanonicalReport && !raw.ACIV2Permitted {
		return false, errors.New("canonical ACI keyset does not permit v2 and lacks a verified v2.1 key")
	}
	return false, nil
}

func encryptChat(full map[string]json.RawMessage, session *e2ee.ACIv2Session, canonical bool) (e2ee.EncryptResult, error) {
	out, restored, err := encryptMessages(full, session)
	if err != nil {
		return e2ee.EncryptResult{}, err
	}
	hash, err := RestoredRequestHash(restored)
	if err != nil {
		return e2ee.EncryptResult{}, fmt.Errorf("restored ACI request: %w", err)
	}
	if session.IsV21() {
		if hash == nil {
			return e2ee.EncryptResult{}, errors.New("cannot reproduce the ACI v2.1 restored request hash")
		}
		// This digest covers the complete encrypted wire body, including
		// the session pin and forced stream flag. The receipt covers the
		// restored plaintext instead.
		if err := session.SealValidatedRequest(out, true); err != nil {
			return e2ee.EncryptResult{}, err
		}
	}
	session.SetRestoredRequestHash(hash)
	result := e2ee.EncryptResult{Body: out, Session: session}
	// PrepareInference adds provider.aci_session_ids for every pinned
	// request. A standalone keyset diagnostic carries no constraints.
	if _, constrained := full["provider"]; canonical && constrained {
		result.ACIForwardedHash, err = ForwardedRequestHash(restored)
		if err != nil {
			return e2ee.EncryptResult{}, err
		}
	}
	return result, nil
}

// hasValue reports whether raw is present and not null, "", [] or {}.
func hasValue(raw json.RawMessage) bool {
	if raw == nil || e2ee.IsJSONNull(raw) {
		return false
	}
	switch string(bytes.TrimSpace(raw)) {
	case `""`, "[]", "{}":
		return false
	}
	return true
}

func unencryptableFieldError(field string) error {
	return fmt.Errorf("E2EE v2 request refused: %s holds free text, and E2EE v2 of the gateway defines no field path for it", field)
}

// encryptMessages encrypts every message content in place under the field
// path messages.{m}.content and returns the request body with stream=true.
// It also returns the restored body: the same members in the same order
// with the plaintext in place of each ciphertext, which the gateway hashes
// for the receipt (E2EE v2 §8). Version 2.1 also encrypts reasoning
// and tool call arguments.
func encryptMessages(full map[string]json.RawMessage, session *e2ee.ACIv2Session) (wire, restored []byte, err error) {
	var messages []map[string]json.RawMessage
	if err := json.Unmarshal(full["messages"], &messages); err != nil {
		return nil, nil, fmt.Errorf("parse messages for E2EE v2: %w", err)
	}
	plain := make([]map[string]json.RawMessage, len(messages))
	encrypted := 0
	for i, msg := range messages {
		if msg == nil {
			return nil, nil, fmt.Errorf("message %d is null", i)
		}
		plain[i] = maps.Clone(msg)
		if session.IsV21() {
			count, err := encryptV21Fields(session, i, msg, plain[i])
			if err != nil {
				return nil, nil, err
			}
			encrypted += count
		}
		raw, ok := msg["content"]
		if !ok || e2ee.IsJSONNull(raw) {
			continue
		}
		plaintext, restoredContent, err := contentPlaintext(raw, i, session.IsV21())
		if err != nil {
			return nil, nil, err
		}
		plain[i]["content"] = restoredContent
		ct, err := session.EncryptRequestField(fmt.Sprintf("messages.%d.content", i), plaintext)
		if err != nil {
			return nil, nil, fmt.Errorf("encrypt message %d: %w", i, err)
		}
		msg["content"], _ = json.Marshal(ct) //nolint:errchkjson // strings always marshal
		encrypted++
	}
	if encrypted == 0 {
		return nil, nil, errors.New("ACI request has no field to encrypt")
	}
	full["stream"] = json.RawMessage("true")
	if wire, err = marshalWithMessages(full, messages); err != nil {
		return nil, nil, fmt.Errorf("marshal encrypted messages: %w", err)
	}
	if restored, err = marshalWithMessages(full, plain); err != nil {
		return nil, nil, fmt.Errorf("marshal restored messages: %w", err)
	}
	return wire, restored, nil
}

// marshalWithMessages returns full with messages as its messages member.
// json.Marshal writes the members of a map in sorted order, so the wire
// body and the restored body have the same member order.
func marshalWithMessages(full map[string]json.RawMessage, messages []map[string]json.RawMessage) ([]byte, error) {
	messagesJSON, err := json.Marshal(messages)
	if err != nil {
		return nil, err
	}
	body := maps.Clone(full)
	body["messages"] = messagesJSON
	return json.Marshal(body)
}

// contentPlaintext returns the plaintext of a message content and the
// content that the gateway restores from it: the string itself, or the
// compact JSON of a structured content array, which the gateway restores as
// structured content (spec §5).
//
// Under v2 the gateway restores every plaintext that parses as a JSON array as
// structured content, also the text of a string. A string whose text is a
// JSON array is therefore sent as one text part,
// [{"type":"text","text":<string>}], so that the model receives the string
// as text and the restored request is the one that teep hashes.
func contentPlaintext(raw json.RawMessage, idx int, v21 bool) (plaintext []byte, restored json.RawMessage, err error) {
	trimmed := bytes.TrimSpace(raw)
	// Version 2.1 restores content by parsing a JSON string or array.
	if v21 && len(trimmed) > 0 && trimmed[0] == '"' {
		return trimmed, trimmed, nil
	}
	switch {
	case len(trimmed) > 0 && trimmed[0] == '"':
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return nil, nil, fmt.Errorf("message %d: parse string content: %w", idx, err)
		}
		if !parsesAsJSONArray(s) {
			return []byte(s), trimmed, nil
		}
		part, err := json.Marshal([]textPart{{Type: "text", Text: s}})
		if err != nil {
			return nil, nil, fmt.Errorf("message %d: text part: %w", idx, err)
		}
		return part, part, nil
	case len(trimmed) > 0 && trimmed[0] == '[':
		var compact bytes.Buffer
		if err := json.Compact(&compact, trimmed); err != nil {
			return nil, nil, fmt.Errorf("message %d: compact content array: %w", idx, err)
		}
		return compact.Bytes(), trimmed, nil
	default:
		return nil, nil, fmt.Errorf("message %d: unsupported content type", idx)
	}
}

// textPart is one text part of structured message content.
type textPart struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// parsesAsJSONArray reports whether s is one JSON value that is an array,
// after leading JSON whitespace, as the gateway's parser reads it.
func parsesAsJSONArray(s string) bool {
	t := strings.TrimLeft(s, " \t\r\n")
	return strings.HasPrefix(t, "[") && json.Valid([]byte(t))
}
