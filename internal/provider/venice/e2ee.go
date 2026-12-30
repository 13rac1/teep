package venice

import (
	"encoding/json"
	"fmt"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/e2ee"
	"github.com/13rac1/teep/internal/provider"
)

// chatPath is the Venice API path for chat completions.
const chatPath = "/api/v1/chat/completions"

// E2EE implements provider.RequestEncryptor and provider.InferenceEncryptor
// for Venice E2EE (secp256k1 ECDH + AES-256-GCM for v1 routes, and relayed
// NEAR v4 sealing for configured near-v4 routes).
type E2EE struct {
	relayModel func(string) string
}

// NewE2EE returns a Venice RequestEncryptor for v1 secp256k1 routes.
func NewE2EE() *E2EE { return &E2EE{} }

// NewE2EEWithRelay returns a Venice RequestEncryptor that seals configured
// NEAR v4 relay routes and encrypts v1 routes with secp256k1 E2EE.
func NewE2EEWithRelay(relayModel func(string) string) *E2EE {
	return &E2EE{relayModel: relayModel}
}

// EncryptInference selects relayed NEAR v4 sealing for configured near-v4
// routes and Venice v1 secp256k1 encryption for all other routes.
func (v *E2EE) EncryptInference(in *provider.InferenceInput) (e2ee.EncryptResult, error) {
	if v.relayModel != nil {
		if upstream := v.relayModel(in.Model); upstream != "" {
			if in.Endpoint != e2ee.EndpointChat || in.Path != chatPath || in.BackendFormat != attestation.FormatNear {
				return e2ee.EncryptResult{}, e2ee.ErrEndpointNotCovered
			}
			return e2ee.SealRelayedNearChat(in.Body, in.ModelKey, in.Model, upstream, in.Stream)
		}
	}
	return v.EncryptRequest(in.Body, &attestation.RawAttestation{
		SigningKey:    in.SigningKey,
		BackendFormat: in.BackendFormat,
	}, in.Endpoint)
}

// EncryptRequest encrypts the request body for Venice E2EE
// (secp256k1 ECDH + AES-256-GCM), encrypting each message content and forcing
// stream=true.
// The raw.SigningKey must be a 130-char hex secp256k1 public key.
// The endpoint must be EndpointChat; Venice E2EE is only defined for
// /api/v1/chat/completions.
func (v *E2EE) EncryptRequest(body []byte, raw *attestation.RawAttestation, endpoint e2ee.EndpointType) (e2ee.EncryptResult, error) {
	if !v.CoversE2EE(endpoint) {
		return e2ee.EncryptResult{}, fmt.Errorf("venice E2EE: endpoint %q: %w", endpoint, e2ee.ErrEndpointNotCovered)
	}

	if err := e2ee.CheckSingleChatRequest(body); err != nil {
		return e2ee.EncryptResult{}, err
	}
	session, err := e2ee.NewVeniceSession()
	if err != nil {
		return e2ee.EncryptResult{}, fmt.Errorf("create venice E2EE session: %w", err)
	}
	if err := session.SetModelKey(raw.SigningKey); err != nil {
		session.Zero()
		return e2ee.EncryptResult{}, fmt.Errorf("set model key: %w", err)
	}

	// Single unmarshal: extract messages for encryption, preserve all other fields.
	var full map[string]json.RawMessage
	if err := json.Unmarshal(body, &full); err != nil {
		session.Zero()
		return e2ee.EncryptResult{}, fmt.Errorf("parse body for venice E2EE: %w", err)
	}

	// Parse messages preserving ALL fields — each message is a raw JSON map.
	// Only the content field is encrypted in-place; all other fields
	// (tool_calls, tool_call_id, name, reasoning_content, etc.) pass through.
	var messages []map[string]json.RawMessage
	if err := json.Unmarshal(full["messages"], &messages); err != nil {
		session.Zero()
		return e2ee.EncryptResult{}, fmt.Errorf("parse messages for venice E2EE: %w", err)
	}

	for i, msg := range messages {
		if err := encryptVeniceMessageContent(msg, i, session); err != nil {
			session.Zero()
			return e2ee.EncryptResult{}, err
		}
	}

	messagesJSON, err := json.Marshal(messages)
	if err != nil {
		session.Zero()
		return e2ee.EncryptResult{}, fmt.Errorf("marshal encrypted messages: %w", err)
	}
	full["messages"] = messagesJSON
	full["stream"] = json.RawMessage("true")

	out, err := json.Marshal(full)
	if err != nil {
		session.Zero()
		return e2ee.EncryptResult{}, fmt.Errorf("marshal venice E2EE request body: %w", err)
	}
	return e2ee.EncryptResult{Body: out, Session: session}, nil
}

// encryptVeniceMessageContent encrypts the content field of a single chat
// message in-place using Venice E2EE (secp256k1 ECDH + AES-256-GCM).
// Messages with null or absent content (e.g. assistant tool-call messages)
// are left unchanged.
func encryptVeniceMessageContent(msg map[string]json.RawMessage, idx int, session *e2ee.VeniceSession) error {
	contentRaw, ok := msg["content"]
	if !ok {
		return nil // no content field at all (valid for some message types)
	}

	// Null content: standard format for assistant tool-call messages.
	if e2ee.IsJSONNull(contentRaw) {
		return nil
	}

	// Content may be a JSON string or an array (OpenAI multimodal/VL format).
	plaintext, err := veniceContentPlaintext(contentRaw, idx)
	if err != nil {
		return err
	}

	ciphertext, err := e2ee.EncryptVenice(plaintext, session.ModelPubKey())
	if err != nil {
		return fmt.Errorf("encrypt venice message %d: %w", idx, err)
	}

	ctJSON, err := json.Marshal(ciphertext)
	if err != nil {
		return fmt.Errorf("marshal encrypted content %d: %w", idx, err)
	}
	msg["content"] = ctJSON
	return nil
}

// veniceContentPlaintext extracts the plaintext bytes from a message content
// field. String content is unwrapped; array content (OpenAI multimodal/VL
// format) is serialized as-is, matching NearCloud's approach.
func veniceContentPlaintext(raw json.RawMessage, idx int) ([]byte, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("message %d: empty content", idx)
	}
	if raw[0] == '"' {
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return nil, fmt.Errorf("message %d: parse string content: %w", idx, err)
		}
		return []byte(s), nil
	}
	if raw[0] == '[' {
		return []byte(raw), nil
	}
	return nil, fmt.Errorf("message %d: unsupported content type (starts with %q)", idx, raw[0])
}

// CoversE2EE reports whether this E2EE covers endpoint. Venice E2EE covers chat only.
func (v *E2EE) CoversE2EE(endpoint e2ee.EndpointType) bool {
	switch endpoint {
	case e2ee.EndpointChat:
		return true
	default:
		return false
	}
}
