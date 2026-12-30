package e2ee

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync/atomic"

	"filippo.io/edwards25519"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"

	"github.com/13rac1/teep/internal/jsonstrict"
)

// NearCloudSession holds ephemeral Ed25519/X25519 key material for one
// NearCloud E2EE request/response cycle.
type NearCloudSession struct {
	// ed25519PubHex is the client's Ed25519 public key (64 hex chars),
	// sent in the X-Client-Pub-Key header.
	ed25519PubHex string
	// ed25519Pub is the same key as bytes. E2EE v3 binds it to each
	// encrypted request field.
	ed25519Pub ed25519.PublicKey
	// encryptedFields counts the request fields that carry the binding.
	encryptedFields int
	// modelKey retains the validated model key for encryption and routing headers.
	modelKey NearModelKey
	// x25519Priv is the client's X25519 private key (derived from Ed25519
	// seed) used for decrypting incoming response chunks.
	x25519Priv *ecdh.PrivateKey
	// decrypted counts the response fields that Decrypt authenticated and
	// decrypted.
	decrypted atomic.Int64
}

// NewNearCloudSession generates a fresh Ed25519 key pair and derives the X25519
// private key.
func NewNearCloudSession() (*NearCloudSession, error) {
	return newNearCloudSession(ed25519.GenerateKey, ed25519SeedToX25519)
}

// newNearCloudSession is the unexported implementation of NewNearCloudSession;
// genKey and deriveX25519 are injected for unit-test failure injection and
// key-zeroing checks.
func newNearCloudSession(
	genKey func(io.Reader) (ed25519.PublicKey, ed25519.PrivateKey, error),
	deriveX25519 func([]byte) (*ecdh.PrivateKey, error),
) (*NearCloudSession, error) {
	pub, priv, err := genKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ed25519 key: %w", err)
	}
	defer clear(priv)
	x25519Priv, err := deriveX25519(priv[:ed25519.SeedSize])
	if err != nil {
		return nil, fmt.Errorf("derive x25519 private key: %w", err)
	}
	return &NearCloudSession{
		ed25519PubHex: hex.EncodeToString(pub),
		ed25519Pub:    pub,
		x25519Priv:    x25519Priv,
	}, nil
}

// ClientEd25519PubHex returns the client's Ed25519 public key as 64 hex chars.
func (s *NearCloudSession) ClientEd25519PubHex() string { return s.ed25519PubHex }

// Headers returns the NEAR E2EE v3 request headers for this session.
func (s *NearCloudSession) Headers() map[string]string {
	return map[string]string{
		"X-Signing-Algo":       "ed25519",
		"X-Client-Pub-Key":     s.ClientEd25519PubHex(),
		"X-Encryption-Version": "3",
		"X-Encrypt-All-Fields": "true",
	}
}

// SetModelKeyEd25519 parses and validates the model's Ed25519 public key (64 hex
// chars) and converts it to an X25519 public key for encryption.
func (s *NearCloudSession) SetModelKeyEd25519(ed25519PubHex string) error {
	key, err := ParseNearModelKey(ed25519PubHex)
	if err != nil {
		return err
	}
	return s.SetModelKey(key)
}

// SetModelKey retains an immutable validated key without repeating curve conversion.
func (s *NearCloudSession) SetModelKey(key NearModelKey) error {
	if key.x25519 == nil {
		return errors.New("NEAR session requires a validated model key")
	}
	s.modelKey = key
	return nil
}

// ModelKeyEd25519 returns the immutable key already validated for this session.
func (s *NearCloudSession) ModelKeyEd25519() NearModelKey { return s.modelKey }

// ModelX25519Pub returns the model's X25519 public key.
func (s *NearCloudSession) ModelX25519Pub() *ecdh.PublicKey { return s.modelKey.x25519 }

// IsEncryptedChunk returns true if val looks like a NearCloud E2EE encrypted chunk.
func (s *NearCloudSession) IsEncryptedChunk(val string) bool {
	return IsEncryptedChunkXChaCha20(val)
}

// Decrypt decrypts a hex-encoded NearCloud ciphertext using the session's X25519 key.
func (s *NearCloudSession) Decrypt(ciphertextHex string) ([]byte, error) {
	plaintext, err := DecryptXChaCha20(ciphertextHex, s.x25519Priv)
	if err == nil {
		s.decrypted.Add(1)
	}
	return plaintext, err
}

// DecryptedFields returns the number of response fields that the session
// authenticated and decrypted.
func (s *NearCloudSession) DecryptedFields() int64 { return s.decrypted.Load() }

// Zero nils key references so the GC can collect the key material.
// Unlike VeniceSession, crypto/ecdh does not expose a method to overwrite
// key bytes in place. The actual key material persists until GC reclaims it.
func (s *NearCloudSession) Zero() {
	s.x25519Priv = nil
	s.modelKey = NearModelKey{}
}

// IsResponseFieldEncrypted reports whether a response field is encrypted in
// NearCloud E2EE responses under X-Encrypt-All-Fields mode.
// Per api_support.md, encrypted fields include: content, refusal, tool_calls.*,
// audio.data, logprobs.*.{token,bytes}, etc.
// Plaintext fields are structural: role, finish_reason, index, usage.*, object,
// created, id, system_fingerprint.
// SPECIAL CASE: score endpoint data[].score is plaintext due to known upstream limitation.
// Actual upstream paths: /v1/chat/completions (chat), /v1/embeddings, etc.
func (s *NearCloudSession) IsResponseFieldEncrypted(fieldPath string, endpoint EndpointType) bool {
	if fieldPath == "usage" || strings.HasPrefix(fieldPath, "usage.") {
		return false
	}

	// Plaintext structural/metadata fields and container paths.
	// Container paths (arrays and objects) are listed here so callers traversing
	// the response tree can distinguish structural nodes from encrypted leaves;
	// the fail-closed default at the end of this function applies only to unknown
	// leaf candidates, not to these known structural containers.
	switch fieldPath {
	case "role", "finish_reason", "index", "object", "created", "id", "system_fingerprint",
		"tool_call_id", "tool_calls[].id", "tool_calls[].type", "tool_calls[].index",
		// Structural container paths (arrays / objects — not encrypted leaves).
		"tool_calls", "tool_calls[]", "tool_calls[].function",
		"audio", "function_call",
		// content[] is the structural element container for multimodal content-part
		// arrays; the encrypted leaf is content[].text, not the container itself.
		"content[]",
		"logprobs", "logprobs.content", "logprobs.content[]",
		"logprobs.refusal", "logprobs.refusal[]",
		"logprobs.content[].top_logprobs", "logprobs.content[].top_logprobs[]",
		"logprobs.refusal[].top_logprobs", "logprobs.refusal[].top_logprobs[]":
		return false
	}

	// Known encrypted chat response leaves under X-Encrypt-All-Fields.
	switch fieldPath {
	case EncFieldContent, EncFieldContentText,
		EncFieldRefusal, EncFieldReasoning, EncFieldReasoningContent, EncFieldName,
		EncFieldAudioData,
		EncFieldFuncCallName, EncFieldFuncCallArgs,
		EncFieldToolCallsFuncName, EncFieldToolCallsFuncArgs,
		EncFieldLogprobsContentToken, EncFieldLogprobsContentBytes,
		EncFieldLogprobsRefusalToken, EncFieldLogprobsRefusalBytes,
		EncFieldB64JSON, EncFieldRevisedPrompt,
		EncFieldEmbedding, EncFieldRerankDocumentText, EncFieldRerankRelevanceScore, EncFieldCompletionText:
		return true
	}

	// Special case: score endpoint response data[].score is plaintext per api_support.md
	// "Score: data[].score plaintext numeric response (known upstream NearAI limitation)"
	// Upstream path: /v1/score
	if endpoint == EndpointScore && fieldPath == EncFieldScoreData {
		return false
	}

	// Fail closed for full-field mode: unknown leaves are expected encrypted.
	return true
}

// hkdfInfoEd25519 is the HKDF info string for the NearCloud Ed25519/XChaCha20
// E2EE protocol.
const hkdfInfoEd25519 = "ed25519_encryption"

// EncryptXChaCha20 encrypts plaintext for the recipient's X25519 public key
// using per-message ephemeral X25519 ECDH + HKDF-SHA256 + XChaCha20-Poly1305.
//
// Wire format (hex-encoded):
//
//	ephemeral_x25519_pub (32 bytes) || nonce (24 bytes) || ciphertext+tag
//
// HKDF info = "ed25519_encryption", no salt. Matches the NEAR AI protocol.
// It uses no associated data, as for a response field. A request field uses
// the E2EE v3 associated data of NearRequestAAD.
func EncryptXChaCha20(plaintext []byte, recipientX25519Pub *ecdh.PublicKey) (string, error) {
	return EncryptXChaCha20WithAAD(plaintext, recipientX25519Pub, nil)
}

// NearRequestAADPrefix starts the associated data of each E2EE v3 request
// field. The Ed25519 suite byte, the client's reply public key, a zero byte
// and the field label follow it.
const NearRequestAADPrefix = "nearai-e2ee-request-v3"

// nearSuiteEd25519 is the E2EE v3 suite byte for Ed25519 reply keys.
const nearSuiteEd25519 = 2

// NearRequestAAD returns the E2EE v3 associated data for one request field.
// The model decrypts the field with the reply key that it received, so a
// request whose reply key was replaced in transit does not decrypt.
func NearRequestAAD(replyPub ed25519.PublicKey, field string) []byte {
	aad := make([]byte, 0, len(NearRequestAADPrefix)+1+len(replyPub)+1+len(field))
	aad = append(aad, NearRequestAADPrefix...)
	aad = append(aad, nearSuiteEd25519)
	aad = append(aad, replyPub...)
	aad = append(aad, 0)
	return append(aad, field...)
}

// ErrNoEncryptedField marks an E2EE request in which no field is encrypted.
// Such a request carries no binding of the reply key, so it is not sent.
var ErrNoEncryptedField = errors.New("E2EE request has no field to encrypt, so the reply key is not bound")

// encryptField encrypts one request field for the model key, with the E2EE
// v3 associated data for label.
func (s *NearCloudSession) encryptField(label string, plaintext []byte) (json.RawMessage, error) {
	ct, err := EncryptXChaCha20WithAAD(plaintext, s.ModelX25519Pub(), NearRequestAAD(s.ed25519Pub, label))
	if err != nil {
		return nil, err
	}
	s.encryptedFields++
	out, _ := json.Marshal(ct) //nolint:errchkjson // strings always marshal
	return out, nil
}

// boundBody marshals the encrypted request body. It fails and zeroes the
// session when no field was encrypted.
func boundBody(full map[string]json.RawMessage, session *NearCloudSession) ([]byte, *NearCloudSession, error) {
	if session.encryptedFields == 0 {
		session.Zero()
		return nil, nil, ErrNoEncryptedField
	}
	out, _ := json.Marshal(full) //nolint:errchkjson // re-marshaling previously-unmarshaled JSON
	return out, session, nil
}

// EncryptXChaCha20WithAAD is EncryptXChaCha20 with associated data, such as
// the NearRequestAAD of an E2EE v3 request field.
func EncryptXChaCha20WithAAD(plaintext []byte, recipientX25519Pub *ecdh.PublicKey, aad []byte) (string, error) {
	wire, secret, err := sealNearRequest(plaintext, recipientX25519Pub, aad)
	clear(secret)
	return wire, err
}

// The caller clears the secret after deriving all response keys.
func sealNearRequest(plaintext []byte, recipientX25519Pub *ecdh.PublicKey, aad []byte) (ciphertext string, secret []byte, err error) {
	ephPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", nil, fmt.Errorf("generate ephemeral x25519 key: %w", err)
	}

	shared, err := ephPriv.ECDH(recipientX25519Pub)
	if err != nil {
		return "", nil, fmt.Errorf("x25519 ecdh: %w", err)
	}

	defer func() {
		if err != nil {
			clear(shared)
		}
	}()
	key := deriveKeyEd25519(shared)
	defer clear(key)

	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return "", nil, fmt.Errorf("create xchacha20: %w", err)
	}

	nonce := make([]byte, chacha20poly1305.NonceSizeX) // 24 bytes
	if _, err = io.ReadFull(rand.Reader, nonce); err != nil {
		return "", nil, fmt.Errorf("generate nonce: %w", err)
	}

	ct := aead.Seal(nil, nonce, plaintext, aad)

	// Wire: ephemeral_pub(32) + nonce(24) + ciphertext+tag
	wire := make([]byte, 0, 32+24+len(ct))
	wire = append(wire, ephPriv.PublicKey().Bytes()...)
	wire = append(wire, nonce...)
	wire = append(wire, ct...)

	return hex.EncodeToString(wire), shared, nil
}

// DecryptXChaCha20 decrypts a hex-encoded NearCloud E2EE ciphertext using the
// session's X25519 private key. Returns an error if decryption fails.
func DecryptXChaCha20(ciphertextHex string, x25519Priv *ecdh.PrivateKey) ([]byte, error) {
	return DecryptXChaCha20WithAAD(ciphertextHex, x25519Priv, nil)
}

// DecryptXChaCha20WithAAD is DecryptXChaCha20 with associated data, such as
// the NearRequestAAD of an E2EE v3 request field.
func DecryptXChaCha20WithAAD(ciphertextHex string, x25519Priv *ecdh.PrivateKey, aad []byte) ([]byte, error) {
	raw, err := hex.DecodeString(ciphertextHex)
	if err != nil {
		return nil, fmt.Errorf("decode hex: %w", err)
	}

	// Minimum: 32 (ephemeral pub) + 24 (nonce) + 16 (poly1305 tag) = 72 bytes
	if len(raw) < 72 {
		return nil, fmt.Errorf("ciphertext too short: %d bytes (minimum 72)", len(raw))
	}

	ephPubBytes := raw[:32]
	nonce := raw[32:56]
	ciphertext := raw[56:]

	ephPub, err := ecdh.X25519().NewPublicKey(ephPubBytes)
	if err != nil {
		return nil, fmt.Errorf("parse ephemeral public key: %w", err)
	}

	shared, err := x25519Priv.ECDH(ephPub)
	if err != nil {
		return nil, fmt.Errorf("x25519 ecdh: %w", err)
	}

	defer clear(shared)
	key := deriveKeyEd25519(shared)
	defer clear(key)

	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("create xchacha20: %w", err)
	}

	plaintext, err := aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, errors.New("authentication failed")
	}
	return plaintext, nil
}

// IsEncryptedChunkXChaCha20 returns true if s looks like a hex-encoded NearCloud
// E2EE payload. Minimum 144 hex chars (72 bytes: 32 ephemeral pub + 24 nonce +
// 16 tag), and all characters are valid hex.
func IsEncryptedChunkXChaCha20(s string) bool {
	if len(s) < 144 {
		return false
	}
	for _, c := range s {
		if !isHexRune(c) {
			return false
		}
	}
	return true
}

// EncryptChatMessagesNearCloud creates a NearCloud E2EE session, encrypts chat
// request fields supported by inference-proxy's X-Encrypt-All-Fields mode, and
// forces stream=true. The model key must come from verified attestation.
//
// Encrypted message fields: content, reasoning_content, reasoning, refusal,
// name, audio.data, tool_calls[].function.{name,arguments}, and
// function_call.{name,arguments}. Encrypted top-level fields: tools[].function
// name/description/parameters, tool_choice.function.name,
// function_call.name (object form only). Other fields are preserved unchanged.
func EncryptChatMessagesNearCloud(body []byte, modelKey NearModelKey) ([]byte, *NearCloudSession, error) {
	if err := CheckSingleChatRequest(body); err != nil {
		return nil, nil, err
	}
	session, err := NewNearCloudSession()
	if err != nil {
		return nil, nil, fmt.Errorf("create NearCloud E2EE session: %w", err)
	}
	if err := session.SetModelKey(modelKey); err != nil {
		session.Zero()
		return nil, nil, fmt.Errorf("set model key ed25519: %w", err)
	}

	// Parse top-level body, preserving all fields (tools, model, etc.).
	var full map[string]json.RawMessage
	if err := json.Unmarshal(body, &full); err != nil {
		session.Zero()
		return nil, nil, fmt.Errorf("parse body for NearCloud E2EE: %w", err)
	}

	// Parse messages preserving ALL fields — each message is a raw JSON map.
	var messages []map[string]json.RawMessage
	if err := json.Unmarshal(full["messages"], &messages); err != nil {
		session.Zero()
		return nil, nil, fmt.Errorf("parse messages for NearCloud E2EE: %w", err)
	}

	for i, msg := range messages {
		if err := encryptMessageFields(msg, i, session); err != nil {
			session.Zero()
			return nil, nil, err
		}
	}

	if err := encryptTopLevelFields(full, session); err != nil {
		session.Zero()
		return nil, nil, err
	}

	messagesJSON, _ := json.Marshal(messages) //nolint:errchkjson // re-marshaling previously-unmarshaled JSON
	full["messages"] = messagesJSON
	full["stream"] = json.RawMessage("true")
	return boundBody(full, session)
}

// encryptMessageFields encrypts all supported fields of a single chat message.
func encryptMessageFields(msg map[string]json.RawMessage, idx int, session *NearCloudSession) error {
	if err := encryptMessageContent(msg, idx, session); err != nil {
		return err
	}
	if err := encryptOptionalStringField(msg, "reasoning_content", "messages[].reasoning_content", session); err != nil {
		return fmt.Errorf("message %d reasoning_content: %w", idx, err)
	}
	if err := encryptOptionalStringField(msg, "reasoning", "messages[].reasoning", session); err != nil {
		return fmt.Errorf("message %d reasoning: %w", idx, err)
	}
	if err := encryptOptionalStringField(msg, "refusal", "messages[].refusal", session); err != nil {
		return fmt.Errorf("message %d refusal: %w", idx, err)
	}
	if err := encryptOptionalStringField(msg, "name", "messages[].name", session); err != nil {
		return fmt.Errorf("message %d name: %w", idx, err)
	}
	if err := encryptAudioDataField(msg, idx, session); err != nil {
		return err
	}
	if err := encryptToolCallsField(msg, idx, session); err != nil {
		return err
	}
	if err := encryptFunctionCallField(msg, idx, session); err != nil {
		return err
	}
	return nil
}

// encryptMessageContent encrypts the content field of a single chat message
// in-place. Messages with null or absent content (e.g. assistant tool-call
// messages) are left unchanged.
func encryptMessageContent(msg map[string]json.RawMessage, idx int, session *NearCloudSession) error {
	contentRaw, ok := msg["content"]
	if !ok {
		return nil // no content field at all (valid for some message types)
	}

	// Null content: standard format for assistant tool-call messages.
	// Pass through unchanged — the inference-proxy handles null content.
	if IsJSONNull(contentRaw) {
		return nil
	}

	plaintext, err := contentPlaintext(contentRaw)
	if err != nil {
		return fmt.Errorf("message %d content: %w", idx, err)
	}
	ctJSON, err := session.encryptField("messages[].content", plaintext)
	if err != nil {
		return fmt.Errorf("encrypt NearCloud message %d: %w", idx, err)
	}
	msg["content"] = ctJSON
	return nil
}

func encryptTopLevelFields(full map[string]json.RawMessage, session *NearCloudSession) error {
	if err := encryptToolsDefinitions(full, session); err != nil {
		return err
	}
	if err := encryptToolChoiceFunctionName(full, session); err != nil {
		return err
	}
	if err := encryptTopLevelFunctionCallName(full, session); err != nil {
		return err
	}
	return nil
}

func encryptToolsDefinitions(full map[string]json.RawMessage, session *NearCloudSession) error {
	toolsRaw, ok := full["tools"]
	if !ok || IsJSONNull(toolsRaw) {
		return nil
	}
	var tools []map[string]json.RawMessage
	if err := json.Unmarshal(toolsRaw, &tools); err != nil {
		return fmt.Errorf("parse tools: %w", err)
	}
	for i := range tools {
		fnRaw, ok := tools[i]["function"]
		if !ok || IsJSONNull(fnRaw) {
			continue
		}
		var fn map[string]json.RawMessage
		if err := json.Unmarshal(fnRaw, &fn); err != nil {
			return fmt.Errorf("parse tools[%d].function: %w", i, err)
		}
		if err := encryptOptionalStringField(fn, "name", "tools[].function.name", session); err != nil {
			return fmt.Errorf("tools[%d].function.name: %w", i, err)
		}
		if err := encryptOptionalStringField(fn, "description", "tools[].function.description", session); err != nil {
			return fmt.Errorf("tools[%d].function.description: %w", i, err)
		}
		if err := encryptParametersField(fn, session); err != nil {
			return fmt.Errorf("tools[%d].function.parameters: %w", i, err)
		}
		fnOut, _ := json.Marshal(fn) //nolint:errchkjson // re-marshaling previously-unmarshaled JSON
		tools[i]["function"] = fnOut
	}
	toolsOut, _ := json.Marshal(tools) //nolint:errchkjson // re-marshaling previously-unmarshaled JSON
	full["tools"] = toolsOut
	return nil
}

func encryptToolChoiceFunctionName(full map[string]json.RawMessage, session *NearCloudSession) error {
	tcRaw, ok := full["tool_choice"]
	if !ok || IsJSONNull(tcRaw) {
		return nil
	}
	if !jsonRawStartsWithToken(tcRaw, '{') {
		// tool_choice can be a string ("auto", "none", "required").
		return nil
	}
	var tc map[string]json.RawMessage
	if err := json.Unmarshal(tcRaw, &tc); err != nil {
		return fmt.Errorf("parse tool_choice: %w", err)
	}
	fnRaw, ok := tc["function"]
	if !ok || IsJSONNull(fnRaw) {
		return nil
	}
	var fn map[string]json.RawMessage
	if err := json.Unmarshal(fnRaw, &fn); err != nil {
		return fmt.Errorf("parse tool_choice.function: %w", err)
	}
	if err := encryptOptionalStringField(fn, "name", "tool_choice.function.name", session); err != nil {
		return fmt.Errorf("tool_choice.function.name: %w", err)
	}
	fnOut, _ := json.Marshal(fn) //nolint:errchkjson // re-marshaling previously-unmarshaled JSON
	tc["function"] = fnOut
	tcOut, _ := json.Marshal(tc) //nolint:errchkjson // re-marshaling previously-unmarshaled JSON
	full["tool_choice"] = tcOut
	return nil
}

func encryptTopLevelFunctionCallName(full map[string]json.RawMessage, session *NearCloudSession) error {
	fcRaw, ok := full["function_call"]
	if !ok || IsJSONNull(fcRaw) {
		return nil
	}
	if !jsonRawStartsWithToken(fcRaw, '{') {
		// function_call can be a string ("auto"/"none"). Keep unchanged.
		return nil
	}
	var fc map[string]json.RawMessage
	if err := json.Unmarshal(fcRaw, &fc); err != nil {
		return fmt.Errorf("parse function_call: %w", err)
	}
	if err := encryptOptionalStringField(fc, "name", "function_call.name", session); err != nil {
		return fmt.Errorf("function_call.name: %w", err)
	}
	fcOut, _ := json.Marshal(fc) //nolint:errchkjson // re-marshaling previously-unmarshaled JSON
	full["function_call"] = fcOut
	return nil
}

func encryptAudioDataField(msg map[string]json.RawMessage, idx int, session *NearCloudSession) error {
	audioRaw, ok := msg["audio"]
	if !ok || IsJSONNull(audioRaw) {
		return nil
	}
	var audio map[string]json.RawMessage
	if err := json.Unmarshal(audioRaw, &audio); err != nil {
		return fmt.Errorf("message %d audio: %w", idx, err)
	}
	if err := encryptOptionalStringField(audio, "data", "messages[].audio.data", session); err != nil {
		return fmt.Errorf("message %d audio.data: %w", idx, err)
	}
	audioOut, _ := json.Marshal(audio) //nolint:errchkjson // re-marshaling previously-unmarshaled JSON
	msg["audio"] = audioOut
	return nil
}

func encryptToolCallsField(msg map[string]json.RawMessage, idx int, session *NearCloudSession) error {
	toolCallsRaw, ok := msg["tool_calls"]
	if !ok || IsJSONNull(toolCallsRaw) {
		return nil
	}
	var toolCalls []map[string]json.RawMessage
	if err := json.Unmarshal(toolCallsRaw, &toolCalls); err != nil {
		return fmt.Errorf("message %d tool_calls: %w", idx, err)
	}
	for j := range toolCalls {
		fnRaw, ok := toolCalls[j]["function"]
		if !ok || IsJSONNull(fnRaw) {
			continue
		}
		var fn map[string]json.RawMessage
		if err := json.Unmarshal(fnRaw, &fn); err != nil {
			return fmt.Errorf("message %d tool_calls[%d].function: %w", idx, j, err)
		}
		for _, field := range functionObjectFields {
			if err := encryptOptionalStringField(fn, field, "messages[].tool_calls[].function."+field, session); err != nil {
				return fmt.Errorf("message %d tool_calls[%d].function.%s: %w", idx, j, field, err)
			}
		}
		fnOut, _ := json.Marshal(fn) //nolint:errchkjson // re-marshaling previously-unmarshaled JSON
		toolCalls[j]["function"] = fnOut
	}
	toolCallsOut, _ := json.Marshal(toolCalls) //nolint:errchkjson // re-marshaling previously-unmarshaled JSON
	msg["tool_calls"] = toolCallsOut
	return nil
}

func encryptFunctionCallField(msg map[string]json.RawMessage, idx int, session *NearCloudSession) error {
	fcRaw, ok := msg["function_call"]
	if !ok || IsJSONNull(fcRaw) {
		return nil
	}
	if !jsonRawStartsWithToken(fcRaw, '{') {
		// Deprecated function_call can be a string ("auto"/"none"). Keep unchanged.
		return nil
	}
	var fc map[string]json.RawMessage
	if err := json.Unmarshal(fcRaw, &fc); err != nil {
		return fmt.Errorf("message %d function_call: %w", idx, err)
	}
	for _, field := range functionObjectFields {
		if err := encryptOptionalStringField(fc, field, "messages[].function_call."+field, session); err != nil {
			return fmt.Errorf("message %d function_call.%s: %w", idx, field, err)
		}
	}
	fcOut, _ := json.Marshal(fc) //nolint:errchkjson // re-marshaling previously-unmarshaled JSON
	msg["function_call"] = fcOut
	return nil
}

// encryptOptionalStringField encrypts obj[key] when it is present and not
// null. label is the field's E2EE v3 label.
func encryptOptionalStringField(obj map[string]json.RawMessage, key, label string, session *NearCloudSession) error {
	raw, ok := obj[key]
	if !ok || IsJSONNull(raw) {
		return nil
	}
	var plaintext string
	if err := json.Unmarshal(raw, &plaintext); err != nil {
		return fmt.Errorf("parse string field %q: %w", key, err)
	}
	ctJSON, err := session.encryptField(label, []byte(plaintext))
	if err != nil {
		return fmt.Errorf("encrypt field %q: %w", key, err)
	}
	obj[key] = ctJSON
	return nil
}

func encryptParametersField(fn map[string]json.RawMessage, session *NearCloudSession) error {
	paramsRaw, ok := fn["parameters"]
	if !ok || IsJSONNull(paramsRaw) {
		return nil
	}
	var plaintext []byte
	trimmed := bytes.TrimSpace(paramsRaw)
	if len(trimmed) > 0 && trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return fmt.Errorf("parse string parameters: %w", err)
		}
		plaintext = []byte(s)
	} else {
		plaintext = trimmed
	}
	ctJSON, err := session.encryptField("tools[].function.parameters", plaintext)
	if err != nil {
		return fmt.Errorf("encrypt parameters: %w", err)
	}
	fn["parameters"] = ctJSON
	return nil
}

// IsJSONNull returns true if raw represents a JSON null value.
// Leading and trailing whitespace is trimmed before comparison.
func IsJSONNull(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) == 0 || string(trimmed) == "null"
}

// contentPlaintext extracts the plaintext bytes to encrypt from a message's
// content field. For string content, returns the string bytes directly. For VL
// structured content arrays (e.g. [{"type":"text",...},{"type":"image_url",...}]),
// serializes the array to a JSON string — the inference-proxy's decrypt_chat_message_fields
// detects the JSON array after decryption and restores the structured content.
func contentPlaintext(raw json.RawMessage) ([]byte, error) {
	if len(raw) == 0 {
		return nil, errors.New("empty content")
	}
	// String content: unmarshal to get the decoded string value.
	if raw[0] == '"' {
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return nil, fmt.Errorf("parse string content: %w", err)
		}
		return []byte(s), nil
	}
	// Array content (VL): serialize the raw JSON array as the plaintext.
	// The inference-proxy decrypts it, detects the JSON array, and restores
	// the structured content.
	if raw[0] == '[' {
		return []byte(raw), nil
	}
	return nil, fmt.Errorf("unsupported content type (starts with %q)", raw[0])
}

// newNearCloudSessionAndBody creates a NearCloud E2EE session with its validated model key,
// and parses the request body. On any error, the session is zeroed and error is returned.
// This eliminates repeated boilerplate across endpoint-specific encryptors.
func newNearCloudSessionAndBody(body []byte, modelKey NearModelKey, contextName string) (*NearCloudSession, map[string]json.RawMessage, error) {
	session, err := NewNearCloudSession()
	if err != nil {
		return nil, nil, fmt.Errorf("create NearCloud E2EE session: %w", err)
	}
	if err := session.SetModelKey(modelKey); err != nil {
		session.Zero()
		return nil, nil, fmt.Errorf("set model key ed25519: %w", err)
	}

	full, err := jsonstrict.RawFields(body)
	if err != nil {
		session.Zero()
		return nil, nil, fmt.Errorf("parse body for %s E2EE: %w", contextName, err)
	}

	return session, full, nil
}

// EncryptImagePromptNearCloud creates a NearCloud E2EE session and encrypts
// the "prompt" field in an image generation request. The model key must come from verified attestation.
func EncryptImagePromptNearCloud(body []byte, modelKey NearModelKey) ([]byte, *NearCloudSession, error) {
	session, full, err := newNearCloudSessionAndBody(body, modelKey, "image")
	if err != nil {
		return nil, nil, err
	}
	if err := checkCaseFold(body, "prompt"); err != nil {
		session.Zero()
		return nil, nil, err
	}

	promptRaw, ok := full["prompt"]
	if !ok {
		session.Zero()
		return nil, nil, errors.New("image generation body missing 'prompt' field")
	}
	var prompt string
	if err := json.Unmarshal(promptRaw, &prompt); err != nil {
		session.Zero()
		return nil, nil, fmt.Errorf("parse prompt for NearCloud image E2EE: %w", err)
	}

	encPrompt, err := session.encryptField("prompt", []byte(prompt))
	if err != nil {
		session.Zero()
		return nil, nil, fmt.Errorf("encrypt NearCloud image prompt: %w", err)
	}
	full["prompt"] = encPrompt
	return boundBody(full, session)
}

// EncryptEmbeddingsNearCloud creates a NearCloud E2EE session and encrypts the
// "input" field of an embeddings request. The model key must come from
// verified attestation.
//
// Encrypted field: input when present and non-null. Supported shapes are a JSON
// string or an array of JSON strings.
// The pinned handler sets the X-Encrypt-All-Fields header; this helper only
// rewrites the request body and returns the session for response decryption.
func EncryptEmbeddingsNearCloud(body []byte, modelKey NearModelKey) ([]byte, *NearCloudSession, error) {
	session, full, err := newNearCloudSessionAndBody(body, modelKey, "embeddings")
	if err != nil {
		return nil, nil, err
	}
	if err := checkCaseFold(body, "input"); err != nil {
		session.Zero()
		return nil, nil, err
	}

	inputRaw, ok := full["input"]
	if ok && !IsJSONNull(inputRaw) {
		// Input can be either a single string or an array of strings.
		// Unsupported element types fail closed.
		trimmed := bytes.TrimSpace(inputRaw)
		switch {
		case len(trimmed) > 0 && trimmed[0] == '"':
			// Single string: encrypt it directly.
			var s string
			if err := json.Unmarshal(inputRaw, &s); err != nil {
				session.Zero()
				return nil, nil, fmt.Errorf("parse input string: %w", err)
			}
			ctJSON, err := session.encryptField("input", []byte(s))
			if err != nil {
				session.Zero()
				return nil, nil, fmt.Errorf("encrypt input: %w", err)
			}
			full["input"] = ctJSON
		case len(trimmed) > 0 && trimmed[0] == '[':
			// Array: every element must be a string.
			var arr []json.RawMessage
			if err := json.Unmarshal(inputRaw, &arr); err != nil {
				session.Zero()
				return nil, nil, fmt.Errorf("parse input array: %w", err)
			}
			for i, item := range arr {
				itemTrimmed := bytes.TrimSpace(item)
				if len(itemTrimmed) == 0 || itemTrimmed[0] != '"' {
					session.Zero()
					return nil, nil, fmt.Errorf("input[%d]: unsupported embeddings input element type for E2EE", i)
				}
				var s string
				if err := json.Unmarshal(item, &s); err != nil {
					session.Zero()
					return nil, nil, fmt.Errorf("parse input[%d]: %w", i, err)
				}
				ctJSON, err := session.encryptField("input", []byte(s))
				if err != nil {
					session.Zero()
					return nil, nil, fmt.Errorf("encrypt input[%d]: %w", i, err)
				}
				arr[i] = ctJSON
			}
			arrOut, _ := json.Marshal(arr) //nolint:errchkjson // re-marshaling previously-unmarshaled JSON
			full["input"] = arrOut
		default:
			session.Zero()
			return nil, nil, errors.New("unsupported embeddings input type for E2EE")
		}
	}
	return boundBody(full, session)
}

// ErrCompletionsShape marks a completions request that NEAR's E2EE cannot
// carry; the request is not sent.
var ErrCompletionsShape = errors.New("completions request shape not supported with E2EE")

// completionsAllowedFields are the completions request fields that carry no
// user text and make no response field carry prompt or completion content.
// Any other field fails with ErrCompletionsShape, so a new upstream field
// fails closed.
var completionsAllowedFields = map[string]bool{
	"model": true, "prompt": true, "max_tokens": true, "min_tokens": true, "temperature": true,
	"top_p": true, "top_k": true, "min_p": true, "n": true, "best_of": true, "stream": true,
	"stream_options": true, "stop": true, "seed": true, "presence_penalty": true,
	"frequency_penalty": true, "repetition_penalty": true, "logit_bias": true, "user": true,
}

// completionsOffFields are request fields that would send user text in
// plaintext, or make the response carry prompt or completion tokens outside
// choices[].text. They are accepted only with the listed "off" values: an
// integer 0 still turns logprobs on.
var completionsOffFields = map[string][]string{
	"suffix":           {"null"},
	"logprobs":         {"null"},
	"prompt_logprobs":  {"null"},
	"echo":             {"null", "false"},
	"return_token_ids": {"null", "false"},
}

// EncryptCompletionsNearCloud creates a NearCloud E2EE session and encrypts
// the "prompt" field of a completions request, a JSON string or an array of
// JSON strings. The model key must come from verified attestation. A prompt
// of token ids, an empty prompt array, a field outside
// completionsAllowedFields, and a field of completionsOffFields with a value
// that is not "off", fail with ErrCompletionsShape.
func EncryptCompletionsNearCloud(body []byte, modelKey NearModelKey) (out []byte, _ *NearCloudSession, err error) {
	// A map keeps only the last of duplicate members, and the upstream can
	// read another one: "logprobs":5,"logprobs":null would pass the check
	// below as null. Duplicates at any depth are refused.
	if err := jsonstrict.ValidateUniqueFields(body); err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrCompletionsShape, err)
	}
	session, full, err := newNearCloudSessionAndBody(body, modelKey, "completions")
	if err != nil {
		return nil, nil, err
	}
	// Every error return below zeroes the session; the returns set the
	// named results to nil, so the local session is the one zeroed.
	defer func() {
		if err != nil {
			session.Zero()
		}
	}()
	for key, raw := range full {
		if completionsAllowedFields[key] {
			continue
		}
		off, known := completionsOffFields[key]
		if !known {
			return nil, nil, fmt.Errorf("%w: unsupported field", ErrCompletionsShape)
		}
		if !slices.Contains(off, string(bytes.TrimSpace(raw))) {
			return nil, nil, fmt.Errorf("%w: %s", ErrCompletionsShape, key)
		}
	}
	promptRaw, ok := full["prompt"]
	if !ok || IsJSONNull(promptRaw) {
		return nil, nil, fmt.Errorf("%w: missing prompt", ErrCompletionsShape)
	}
	encrypt := func(item json.RawMessage, what string) (json.RawMessage, error) {
		if IsJSONNull(item) {
			return nil, fmt.Errorf("%w: %s is null", ErrCompletionsShape, what)
		}
		var s string
		if err := json.Unmarshal(item, &s); err != nil {
			return nil, fmt.Errorf("%w: %s is not a string", ErrCompletionsShape, what)
		}
		enc, err := session.encryptField("prompt", []byte(s))
		if err != nil {
			return nil, fmt.Errorf("encrypt %s: %w", what, err)
		}
		return enc, nil
	}
	if trimmed := bytes.TrimSpace(promptRaw); len(trimmed) > 0 && trimmed[0] == '[' {
		var arr []json.RawMessage
		if err := json.Unmarshal(promptRaw, &arr); err != nil {
			return nil, nil, fmt.Errorf("parse prompt array: %w", err)
		}
		if len(arr) == 0 {
			return nil, nil, fmt.Errorf("%w: empty prompt array", ErrCompletionsShape)
		}
		for i := range arr {
			if arr[i], err = encrypt(arr[i], fmt.Sprintf("prompt[%d]", i)); err != nil {
				return nil, nil, err
			}
		}
		full["prompt"], _ = json.Marshal(arr) //nolint:errchkjson // re-marshaling previously-unmarshaled JSON
	} else {
		enc, err := encrypt(promptRaw, "prompt")
		if err != nil {
			return nil, nil, err
		}
		full["prompt"] = enc
	}
	return boundBody(full, session)
}

// EncryptRerankNearCloud creates a NearCloud E2EE session and encrypts the
// "query" and "documents" fields of a rerank request. The model key must come from verified attestation.
//
// Encrypted fields: query (string); documents as either strings or objects with
// a text field. Object-form documents keep non-text metadata plaintext to match
// NearAI's actual field-level encryption behavior.
func EncryptRerankNearCloud(body []byte, modelKey NearModelKey) ([]byte, *NearCloudSession, error) {
	session, full, err := newNearCloudSessionAndBody(body, modelKey, "rerank")
	if err != nil {
		return nil, nil, err
	}

	// Encrypt query field.
	if err := checkCaseFold(body, "query", "documents"); err != nil {
		session.Zero()
		return nil, nil, err
	}
	if err := encryptOptionalStringField(full, "query", "query", session); err != nil {
		session.Zero()
		return nil, nil, fmt.Errorf("query: %w", err)
	}

	// Encrypt documents array.
	if docsRaw, ok := full["documents"]; ok && !IsJSONNull(docsRaw) {
		var docs []json.RawMessage
		if err := json.Unmarshal(docsRaw, &docs); err != nil {
			session.Zero()
			return nil, nil, fmt.Errorf("parse documents: %w", err)
		}
		for i, doc := range docs {
			encryptedDoc, err := encryptRerankDocument(doc, i, session)
			if err != nil {
				session.Zero()
				return nil, nil, err
			}
			docs[i] = encryptedDoc
		}
		docsOut, _ := json.Marshal(docs) //nolint:errchkjson // re-marshaling previously-unmarshaled JSON
		full["documents"] = docsOut
	}
	return boundBody(full, session)
}

func encryptRerankDocument(docRaw json.RawMessage, idx int, session *NearCloudSession) (json.RawMessage, error) {
	trimmed := bytes.TrimSpace(docRaw)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return docRaw, nil
	}

	switch trimmed[0] {
	case '"':
		var doc string
		if err := json.Unmarshal(docRaw, &doc); err != nil {
			return nil, fmt.Errorf("parse document %d string: %w", idx, err)
		}
		out, err := session.encryptField("documents[]", []byte(doc))
		if err != nil {
			return nil, fmt.Errorf("encrypt document %d: %w", idx, err)
		}
		return out, nil
	case '{':
		doc, err := jsonstrict.RawFields(docRaw)
		if err != nil {
			return nil, fmt.Errorf("parse document %d object: %w", idx, err)
		}
		if err := checkCaseFold(docRaw, "text"); err != nil {
			return nil, err
		}
		if err := encryptOptionalStringField(doc, "text", "documents[].text", session); err != nil {
			return nil, fmt.Errorf("encrypt document %d text: %w", idx, err)
		}
		out, _ := json.Marshal(doc) //nolint:errchkjson // re-marshaling previously-unmarshaled JSON
		return out, nil
	default:
		return nil, fmt.Errorf("documents[%d]: unsupported rerank document type for E2EE", idx)
	}
}

// EncryptScoreNearCloud creates a NearCloud E2EE session and encrypts the
// "text_1" and "text_2" fields of a score request. The model key must come from verified attestation.
//
// Encrypted fields: text_1 (string), text_2 (string).
func EncryptScoreNearCloud(body []byte, modelKey NearModelKey) ([]byte, *NearCloudSession, error) {
	session, full, err := newNearCloudSessionAndBody(body, modelKey, "score")
	if err != nil {
		return nil, nil, err
	}
	if err := checkCaseFold(body, "text_1", "text_2"); err != nil {
		session.Zero()
		return nil, nil, err
	}

	// Encrypt text_1 and text_2 fields.
	for _, key := range []string{"text_1", "text_2"} {
		if err := encryptOptionalStringField(full, key, key, session); err != nil {
			session.Zero()
			return nil, nil, fmt.Errorf("%s: %w", key, err)
		}
	}
	return boundBody(full, session)
}

// ValidateModelKeyEd25519 checks if the given hex string is a valid Ed25519
// public key suitable for NearCloud E2EE.
func ValidateModelKeyEd25519(ed25519PubHex string) error {
	_, err := ParseNearModelKey(ed25519PubHex)
	return err
}

// deriveKeyEd25519 derives a 32-byte encryption key from a shared secret using
// HKDF-SHA256 with info="ed25519_encryption" and no salt.
func deriveKeyEd25519(sharedSecret []byte) []byte {
	r := hkdf.New(sha256.New, sharedSecret, nil, []byte(hkdfInfoEd25519))
	key := make([]byte, 32)
	if _, err := io.ReadFull(r, key); err != nil {
		panic(fmt.Sprintf("BUG: hkdf expand: %v", err))
	}
	return key
}

// ed25519SeedToX25519 derives an X25519 private key from an Ed25519 seed
// (32 bytes). This matches the standard conversion: SHA-512 the seed, clamp
// the first 32 bytes.
func ed25519SeedToX25519(seed []byte) (*ecdh.PrivateKey, error) {
	return ed25519SeedToX25519WithHash(seed, func(b []byte) *[sha512.Size]byte {
		h := sha512.Sum512(b)
		return &h
	})
}

// ed25519SeedToX25519WithHash is the unexported implementation of
// ed25519SeedToX25519; sum512 is injected for unit-test seed-digest zeroing
// checks.
func ed25519SeedToX25519WithHash(seed []byte, sum512 func([]byte) *[sha512.Size]byte) (*ecdh.PrivateKey, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("ed25519 seed must be %d bytes, got %d", ed25519.SeedSize, len(seed))
	}
	h := sum512(seed)
	defer clear(h[:])
	// Clamp per RFC 7748.
	h[0] &= 248
	h[31] &= 127
	h[31] |= 64
	return ecdh.X25519().NewPrivateKey(h[:32])
}

// Ed25519PubToX25519 converts an Ed25519 public key (32 bytes) to an X25519
// public key using the birational map from the Edwards to Montgomery form:
// u = (1 + y) / (1 - y) mod p.
func Ed25519PubToX25519(edPub []byte) (*ecdh.PublicKey, error) {
	if len(edPub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("ed25519 public key must be %d bytes, got %d", ed25519.PublicKeySize, len(edPub))
	}
	p, err := new(edwards25519.Point).SetBytes(edPub)
	if err != nil {
		return nil, fmt.Errorf("invalid ed25519 point: %w", err)
	}
	montgomeryBytes := p.BytesMontgomery()
	return ecdh.X25519().NewPublicKey(montgomeryBytes)
}
