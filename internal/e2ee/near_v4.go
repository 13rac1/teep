package e2ee

import (
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"math/bits"
	"time"

	"github.com/13rac1/teep/internal/jsonstrict"
	"golang.org/x/crypto/chacha20poly1305"
)

const nearChatPath = "/v1/chat/completions"

// NearV4 authenticates a single reply to one sealed chat request.
// Only the attempt that created the session may consume its response.
type NearV4 struct {
	reply         ed25519.PublicKey
	nonce         [16]byte
	secret        []byte
	stream        bool
	salt          []byte
	sequence      uint64
	id            string
	choice, ended bool
}

// Zero releases the request secret on all attempt exits.
func (v *NearV4) Zero() {
	if v != nil {
		clear(v.secret)
		v.secret = nil
	}
}

// ReplyKey returns the public key bound to the sealed request.
func (v *NearV4) ReplyKey() string { return hex.EncodeToString(v.reply) }

// Headers returns the standard NEAR E2EE v4 request headers for this session.
func (v *NearV4) Headers() map[string]string {
	return map[string]string{
		"X-Encryption-Version": "4",
		"X-Client-Pub-Key":     v.ReplyKey(),
		"X-Signing-Algo":       "ed25519",
		"X-No-Aliasing":        "true",
	}
}

// NEAR rounds the Padmé length up to the frame's block size.
func nearPadded(n, block int) int {
	exponent := bits.Len(uint(n)) - 1
	shift := max(0, exponent-bits.Len(uint(exponent)))
	mask := (1 << shift) - 1
	return max(block, ((n+mask)&^mask+block-1)&^(block-1))
}

func (v *NearV4) domain(label string) []byte {
	b := append([]byte(label), nearSuiteEd25519)
	return append(append(b, v.reply...), 0)
}

func (v *NearV4) streamByte() byte {
	if v.stream {
		return 1
	}
	return 0
}

func (v *NearV4) requestAAD(model string) []byte {
	b := append(v.domain("nearai-e2ee-request-v4"), nearChatPath...)
	b = append(append(b, 0), model...)
	return append(b, 0, v.streamByte())
}

type nearV4ChatRequest struct {
	Model        json.RawMessage      `json:"model"`
	Stream       json.RawMessage      `json:"stream,omitempty"`
	N            json.RawMessage      `json:"n,omitempty"`
	Messages     []chatRequestMessage `json:"messages,omitempty"`
	Tools        []chatTool           `json:"tools,omitempty"`
	ToolChoice   json.RawMessage      `json:"tool_choice,omitempty"`
	FunctionCall json.RawMessage      `json:"function_call,omitempty"`
}

func validateNearV4ChatRequest(body []byte, wantModel string, wantStream bool) error {
	var req nearV4ChatRequest
	if _, missing, err := jsonstrict.Unmarshal(body, &req); err != nil || len(missing) != 0 {
		return errors.New("invalid NEAR v4 chat request")
	}
	var gotModel string
	if len(req.Model) == 0 || req.Model[0] != '"' || json.Unmarshal(req.Model, &gotModel) != nil || gotModel != wantModel {
		return errors.New("NEAR v4 request does not match route")
	}
	var gotStream bool
	if len(req.Stream) > 0 {
		if IsJSONNull(req.Stream) || json.Unmarshal(req.Stream, &gotStream) != nil {
			return errors.New("NEAR v4 request does not match route")
		}
	}
	if gotStream != wantStream {
		return errors.New("NEAR v4 request does not match route")
	}
	return checkSingleChatFields(req.N, req.Messages, req.ToolChoice, req.FunctionCall)
}

// SealNearChat binds the resolved route and the exact normalized request.
func SealNearChat(body []byte, key NearModelKey, path, model string, stream bool) (EncryptResult, error) {
	if key.x25519 == nil || path != nearChatPath || model == "" {
		return EncryptResult{}, errors.New("invalid NEAR v4 chat route")
	}
	if err := validateNearV4ChatRequest(body, model, stream); err != nil {
		return EncryptResult{}, err
	}
	return sealNearChatFrame(body, key, model, stream)
}

// SealRelayedNearChat validates a chat request addressed to publicModel,
// rewrites the sealed model field to upstreamModel in one pass, and seals the
// frame against nearChatPath and upstreamModel.
func SealRelayedNearChat(body []byte, key NearModelKey, publicModel, upstreamModel string, stream bool) (EncryptResult, error) {
	if key.x25519 == nil || publicModel == "" || upstreamModel == "" {
		return EncryptResult{}, errors.New("invalid relayed NEAR v4 chat route")
	}
	if err := validateNearV4ChatRequest(body, publicModel, stream); err != nil {
		return EncryptResult{}, err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil || fields == nil {
		return EncryptResult{}, errors.New("invalid sealed chat request")
	}
	modelJSON, err := json.Marshal(upstreamModel)
	if err != nil {
		return EncryptResult{}, err
	}
	fields["model"] = modelJSON
	rewritten, err := json.Marshal(fields)
	if err != nil {
		return EncryptResult{}, errors.New("cannot encode sealed chat request")
	}
	defer clear(rewritten)
	return sealNearChatFrame(rewritten, key, upstreamModel, stream)
}

func sealNearChatFrame(body []byte, key NearModelKey, model string, stream bool) (EncryptResult, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return EncryptResult{}, err
	}
	clear(priv)
	v := &NearV4{reply: pub, stream: stream}
	if _, err = rand.Read(v.nonce[:]); err != nil {
		return EncryptResult{}, err
	}
	now := time.Now().Unix()
	length := uint64(len(body))
	if length > math.MaxUint32 {
		return EncryptResult{}, errors.New("NEAR v4 request exceeds the frame length field")
	}
	if now < 0 {
		return EncryptResult{}, errors.New("invalid NEAR v4 timestamp")
	}
	frame := make([]byte, nearPadded(29+len(body), 256))
	defer clear(frame)
	frame[0] = 4
	binary.BigEndian.PutUint64(frame[1:], uint64(now))
	copy(frame[9:], v.nonce[:])
	binary.BigEndian.PutUint32(frame[25:], uint32(length))
	copy(frame[29:], body)
	ct, secret, err := sealNearRequest(frame, key.x25519, v.requestAAD(model))
	if err != nil {
		return EncryptResult{}, err
	}
	v.secret = secret
	outer, err := json.Marshal(map[string]any{"model": model, "stream": stream, "encrypted_request": ct})
	if err != nil {
		v.Zero()
		return EncryptResult{}, err
	}
	return EncryptResult{Body: outer, NearV4: v}, nil
}

func (v *NearV4) responseAAD(salt []byte, kind byte) []byte {
	b := append(v.domain("nearai-e2ee-response-v4"), v.nonce[:]...)
	b = append(append(b, 0), salt...)
	b = append(append(b, 0), nearChatPath...)
	b = append(b, 0, v.streamByte(), 0, kind, 0)
	b = binary.BigEndian.AppendUint64(b, v.sequence)
	if kind == nearEvent {
		return append(b, 0)
	}
	return append(b, 1)
}

func (v *NearV4) open(ct string, kind byte) ([]byte, error) {
	const header = 16 + chacha20poly1305.NonceSizeX
	b, err := hex.DecodeString(ct)
	if err != nil || len(b) < header+chacha20poly1305.Overhead+64 || len(v.secret) != 32 {
		return nil, ErrDecryptionFailed
	}
	salt := b[:16]
	if v.salt != nil && subtle.ConstantTimeCompare(v.salt, salt) != 1 {
		return nil, ErrDecryptionFailed
	}
	info := append(v.domain("nearai-e2ee-response-key-v4"), v.nonce[:]...)
	k, err := hkdf.Key(sha256.New, v.secret, salt, string(info), 32)
	if err != nil {
		return nil, ErrDecryptionFailed
	}
	defer clear(k)
	aead, err := chacha20poly1305.NewX(k)
	if err != nil {
		return nil, ErrDecryptionFailed
	}
	frame, err := aead.Open(nil, b[16:header], b[header:], v.responseAAD(salt, kind))
	if err != nil {
		return nil, ErrDecryptionFailed
	}
	if v.salt == nil {
		v.salt = append([]byte(nil), salt...)
	}
	return nearPayload(frame)
}

func nearPayload(frame []byte) ([]byte, error) {
	if len(frame) < 4 {
		return nil, ErrDecryptionFailed
	}
	n := binary.BigEndian.Uint32(frame)
	if n == 0 || uint64(n)+4 > uint64(len(frame)) || nearPadded(4+int(n), 64) != len(frame) {
		return nil, ErrDecryptionFailed
	}
	var pad byte
	for _, b := range frame[4+int(n):] {
		pad |= b
	}
	if pad != 0 {
		return nil, ErrDecryptionFailed
	}
	return frame[4 : 4+int(n)], nil
}
