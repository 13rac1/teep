package e2ee

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strconv"
	"unicode/utf8"

	"github.com/13rac1/teep/internal/jsonstrict"
	"github.com/cyberphone/json-canonicalization/go/src/webpki.org/jsoncanonicalizer"
)

// DecryptResponseObject checks the original bytes of one v2.1 chat object
// before changing any fields. Only a fully authenticated object and the
// fields decrypted from it can reach a client (§10.6).
func (s *ACIv2Session) DecryptResponseObject(raw []byte, stream bool) (map[string]json.RawMessage, error) {
	if !s.IsV21() {
		return nil, fmt.Errorf("%w: expected ACI v2.1", ErrDecryptionFailed)
	}
	event, err := s.decodeEvent(raw, stream)
	if err != nil {
		return nil, err
	}
	return event.fields, nil
}

func (s *ACIv2Session) authenticateV21Event(raw []byte, stream bool, full map[string]json.RawMessage) error {
	if s.v21.sealed == "" || stream != s.v21.stream {
		return fmt.Errorf("%w: unexpected E2EE v2.1 response kind", ErrDecryptionFailed)
	}
	if !s.verifyV21MAC(full) {
		return fmt.Errorf("%w: invalid E2EE v2.1 response MAC", ErrDecryptionFailed)
	}
	if err := validateACIValues(raw); err != nil {
		return errors.New("invalid ACI v2.1 JSON value")
	}
	return nil
}

func (s *ACIv2Session) verifyV21MAC(full map[string]json.RawMessage) bool {
	var tag string
	if json.Unmarshal(full["e2ee_mac"], &tag) != nil || len(tag) != 64 {
		return false
	}
	delete(full, "e2ee_mac")
	payload, err := json.Marshal(full)
	if err != nil {
		return false
	}
	canonical, err := jsoncanonicalizer.Transform(payload)
	if err != nil {
		return false
	}
	key, err := hkdf.Key(sha256.New, s.v21.secret, nil, v21MACInfo, 32)
	if err != nil {
		return false
	}
	defer clear(key)
	mac := hmac.New(sha256.New, key)
	mac.Write(canonical)
	expected := hex.AppendEncode(nil, mac.Sum(nil))
	return subtle.ConstantTimeCompare(expected, []byte(tag)) == 1
}

func (s *ACIv2Session) decryptV21Chat(full, choice map[string]json.RawMessage, schemaErr error) error {
	// The only supported endpoint is chat. Do not pass through embedding
	// data as a chat response, even if it has a valid MAC.
	if raw, ok := full["data"]; ok {
		var data []json.RawMessage
		if json.Unmarshal(raw, &data) != nil || data == nil || len(data) != 0 {
			return fmt.Errorf("%w: unexpected chat response data", ErrDecryptionFailed)
		}
	}
	var id string
	idOK := json.Unmarshal(full["id"], &id) == nil && id != ""
	if !idOK {
		if s.responseID != nil {
			if full["id"] != nil {
				return fmt.Errorf("%w: changed stream response id", ErrDecryptionFailed)
			}
			return fmt.Errorf("%w: missing chat response id", ErrDecryptionFailed)
		}
		if choice != nil {
			index := ACIv21Index(choice["index"], 0)
			if s.v21.choiceIndex != nil && *s.v21.choiceIndex != index {
				return fmt.Errorf("%w: changed stream choice index", ErrDecryptionFailed)
			}
			if err := s.decryptV21Choice(choice, "", index, make(map[uint64]v21ToolIdentity)); errors.Is(err, ErrDecryptionFailed) {
				return err
			}
		}
		if schemaErr != nil {
			return schemaErr
		}
		return fmt.Errorf("%w: missing chat response id", ErrDecryptionFailed)
	}
	if s.responseID != nil && *s.responseID != id {
		return fmt.Errorf("%w: changed stream response id", ErrDecryptionFailed)
	}
	if choice != nil {
		index := ACIv21Index(choice["index"], 0)
		if s.v21.choiceIndex != nil && *s.v21.choiceIndex != index {
			return fmt.Errorf("%w: changed stream choice index", ErrDecryptionFailed)
		}
		updates := make(map[uint64]v21ToolIdentity)
		if err := s.decryptV21Choice(choice, id, index, updates); err != nil {
			return err
		}
		if schemaErr != nil {
			return schemaErr
		}
		out, err := json.Marshal([]map[string]json.RawMessage{choice})
		if err != nil {
			return errors.New("cannot encode decrypted choices")
		}
		full["choices"] = out
		// Publish the identities only after every field in this event passed.
		if s.v21.stream {
			size, err := s.v21.toolIdentitySize(updates, MaxNonStreamResponseBytes)
			if err != nil {
				return err
			}
			s.v21.toolBytes = size
			s.v21.choiceIndex = &index
			if s.v21.tools == nil {
				s.v21.tools = updates
			} else {
				maps.Copy(s.v21.tools, updates)
			}
		}
	}
	if s.responseID == nil {
		s.responseID = &id
	}
	return nil
}

func (s *ACIv2Session) decryptV21Choice(choice map[string]json.RawMessage, id string, index uint64, updates map[uint64]v21ToolIdentity) error {
	part, other := "message", "delta"
	if s.v21.stream {
		part, other = other, part
	}
	if choice["text"] != nil || choice[other] != nil {
		return fmt.Errorf("%w: unexpected chat field", ErrDecryptionFailed)
	}
	choice["index"] = strconv.AppendUint(nil, index, 10)
	prefix := fmt.Sprintf("choices.%d.", index)
	if err := s.decryptV21Value(choice, "logprobs", prefix+"logprobs", id); err != nil {
		return err
	}
	raw := choice[part]
	if raw == nil || IsJSONNull(raw) {
		return nil
	}
	var message map[string]json.RawMessage
	if json.Unmarshal(raw, &message) != nil {
		return errors.New("invalid chat message")
	}
	prefix += part + "."
	// Map iteration order must not decide whether to invalidate an
	// authorization. Check independent fields even after a schema error.
	var schemaErr error
	for key, value := range message {
		if IsJSONNull(value) {
			continue
		}
		var err error
		switch {
		case aciv2ResponseField(key) || key == "refusal":
			err = s.decryptV21Value(message, key, prefix+key, id)
		case key == "role":
			var role string
			if json.Unmarshal(value, &role) != nil {
				err = errors.New("invalid role")
			}
		case key == "tool_calls":
			message[key], err = s.decryptV21Tools(value, prefix, id, updates)
		case key == "audio" && !s.v21.stream:
			message[key], err = s.decryptV21Audio(value, prefix+"audio.data", id)
		default:
			return fmt.Errorf("%w: unsupported chat message field", ErrDecryptionFailed)
		}
		if errors.Is(err, ErrDecryptionFailed) {
			return err
		}
		if err != nil {
			schemaErr = err
		}
	}
	if schemaErr != nil {
		return schemaErr
	}
	out, err := json.Marshal(message)
	if err != nil {
		return errors.New("cannot encode decrypted message")
	}
	choice[part] = out
	return nil
}

type v21ToolIdentity struct {
	id, name              string
	hasType, hasArguments bool
}

// A missing protected value violates encryption policy. Missing clear
// metadata instead makes the response structurally incomplete.
func (identity v21ToolIdentity) checkComplete() error {
	if !identity.hasArguments {
		return fmt.Errorf("%w: missing encrypted tool arguments", ErrDecryptionFailed)
	}
	if !identity.hasType || identity.name == "" || identity.id == "" {
		return errors.New("incomplete ACI v2.1 tool metadata")
	}
	return nil
}

func (k *aciV21Keys) checkCompletedTools() error {
	var schemaErr error
	for _, identity := range k.tools {
		if err := identity.checkComplete(); err != nil {
			// A metadata error in another call must not mask missing ciphertext.
			if errors.Is(err, ErrDecryptionFailed) {
				return err
			}
			schemaErr = err
		}
	}
	return schemaErr
}

// Streaming keeps tool identities across events to detect conflicting
// fragments. Limit this buffered part of the response, independently of
// the total stream length. Count each uint64 index once, even for calls
// that have supplied only argument fragments.
func (k *aciV21Keys) toolIdentitySize(updates map[uint64]v21ToolIdentity, limit int) (int, error) {
	size := k.toolBytes
	for index, next := range updates {
		previous, exists := k.tools[index]
		if !exists {
			size += 8
		}
		size += len(next.id) + len(next.name) - len(previous.id) - len(previous.name)
		if size > limit {
			return 0, errors.New("buffered tool identities exceed response limit")
		}
	}
	return size, nil
}

// A streaming delta can supply each member separately. Only function
// arguments have an encryption path in §10.5.
type v21ResponseCall struct {
	Function *struct {
		Name      json.RawMessage `json:"name,omitempty"`
		Arguments json.RawMessage `json:"arguments,omitempty"`
	} `json:"function,omitempty"`
	ID    json.RawMessage `json:"id,omitempty"`
	Type  json.RawMessage `json:"type,omitempty"`
	Index json.RawMessage `json:"index,omitempty"`
}

// Decode each clear field independently. Its type cannot change the
// encryption path of arguments, which uses the tool index.
func (call *v21ResponseCall) identity(previous v21ToolIdentity, stream bool) (v21ToolIdentity, error) {
	var schemaErr error
	read := func(raw json.RawMessage) string {
		var value string
		if raw != nil && json.Unmarshal(raw, &value) != nil {
			schemaErr = errors.New("invalid tool metadata")
		}
		return value
	}
	id, kind := read(call.ID), read(call.Type)
	if jsonRawStartsWithToken(call.Type, '"') && kind != "function" {
		return previous, fmt.Errorf("%w: unsupported tool call type", ErrDecryptionFailed)
	}
	var name string
	var arguments bool
	if call.Function != nil {
		name = read(call.Function.Name)
		arguments = len(call.Function.Arguments) > 0 && !IsJSONNull(call.Function.Arguments)
	}
	if !arguments && name == "" && id == "" && kind == "" {
		return previous, errors.New("empty tool call")
	}
	if id != "" {
		if previous.id != "" && previous.id != id {
			return previous, fmt.Errorf("%w: changed tool call id", ErrDecryptionFailed)
		}
		previous.id = id
	}
	if name != "" {
		if previous.name != "" && previous.name != name {
			return previous, fmt.Errorf("%w: changed tool function name", ErrDecryptionFailed)
		}
		previous.name = name
	}
	previous.hasType = previous.hasType || kind == "function"
	previous.hasArguments = previous.hasArguments || arguments
	if !stream {
		if err := previous.checkComplete(); err != nil {
			return previous, err
		}
	}
	return previous, schemaErr
}

func (s *ACIv2Session) decryptV21Tools(raw json.RawMessage, prefix, id string, updates map[uint64]v21ToolIdentity) (json.RawMessage, error) {
	var calls []json.RawMessage
	if json.Unmarshal(raw, &calls) != nil {
		return nil, errors.New("invalid tool calls")
	}
	var schemaErr error
	for i, rawCall := range calls {
		var call v21ResponseCall
		unknown, _, err := jsonstrict.Unmarshal(rawCall, &call)
		if _, badType := errors.AsType[*json.UnmarshalTypeError](err); badType || IsJSONNull(rawCall) {
			// A partial decode cannot establish an argument path.
			schemaErr = errors.New("invalid function call structure")
			continue
		}
		if err != nil || len(unknown) > 0 {
			return nil, fmt.Errorf("%w: ambiguous or unsupported function call", ErrDecryptionFailed)
		}
		index := ACIv21Index(call.Index, i)
		if _, dup := updates[index]; dup {
			return nil, fmt.Errorf("%w: duplicate tool call index", ErrDecryptionFailed)
		}
		identity, err := call.identity(s.v21.tools[index], s.v21.stream)
		if errors.Is(err, ErrDecryptionFailed) {
			return nil, err
		}
		// Missing metadata does not prevent checking this index and
		// any supplied ciphertext. Updates stay local until success.
		if err != nil {
			schemaErr = err
		}
		updates[index] = identity
		if s.v21.stream || len(call.Index) > 0 {
			call.Index = strconv.AppendUint(nil, index, 10)
		}
		if call.Function != nil && len(call.Function.Arguments) > 0 {
			field := fmt.Sprintf("%stool_calls.%d.function.arguments", prefix, index)
			args := map[string]json.RawMessage{"arguments": call.Function.Arguments}
			if err := s.decryptV21Value(args, "arguments", field, id); err != nil {
				return nil, err
			}
			call.Function.Arguments = args["arguments"]
		}
		if schemaErr != nil {
			continue
		}
		calls[i], err = json.Marshal(call)
		if err != nil {
			return nil, errors.New("cannot encode decrypted function call")
		}
	}
	if schemaErr != nil {
		return nil, schemaErr
	}
	return json.Marshal(calls)
}

func (s *ACIv2Session) decryptV21Audio(raw json.RawMessage, field, id string) (json.RawMessage, error) {
	var audio struct {
		Data json.RawMessage `json:"data,omitempty"`
	}
	unknown, _, err := jsonstrict.Unmarshal(raw, &audio)
	if err != nil {
		return nil, classifyStrictUnmarshalErr(raw, err, "ambiguous chat audio field", "invalid nested audio field", "ambiguous chat audio field")
	}
	if len(unknown) != 0 {
		return nil, fmt.Errorf("%w: unsupported chat audio field", ErrDecryptionFailed)
	}
	if len(audio.Data) == 0 || IsJSONNull(audio.Data) {
		return raw, nil
	}
	obj := map[string]json.RawMessage{"data": audio.Data}
	if err := s.decryptV21Value(obj, "data", field, id); err != nil {
		return nil, err
	}
	return json.Marshal(obj)
}

func (s *ACIv2Session) decryptV21Value(obj map[string]json.RawMessage, key, field, id string) error {
	raw := obj[key]
	if raw == nil || IsJSONNull(raw) {
		return nil
	}
	var ciphertext string
	if json.Unmarshal(raw, &ciphertext) != nil {
		return fmt.Errorf("%w: expected encrypted string", ErrDecryptionFailed)
	}
	plain, err := s.openV21(ciphertext, field, id)
	if err != nil {
		return fmt.Errorf("%w: cannot decrypt %s", ErrDecryptionFailed, field)
	}
	defer clear(plain)
	if key == "logprobs" {
		if err := ValidateACIJSON(plain); err != nil || !validV21Logprobs(plain) {
			return fmt.Errorf("%w: invalid encrypted log probabilities", ErrDecryptionFailed)
		}
		obj[key] = append(json.RawMessage(nil), plain...)
	} else {
		if !utf8.Valid(plain) {
			return fmt.Errorf("%w: invalid UTF-8 in response field", ErrDecryptionFailed)
		}
		out, err := json.Marshal(string(plain))
		if err != nil {
			return errors.New("cannot encode decrypted string")
		}
		obj[key] = out
	}
	s.decrypted++
	return nil
}

// Reassembly concatenates the token arrays in the chat logprobs object.
// Validate the same shape before delivering a streaming event.
func validV21Logprobs(raw []byte) bool {
	var fields map[string][]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || fields == nil {
		return false
	}
	for name, entries := range fields {
		if name != "content" && name != "refusal" {
			return false
		}
		for _, entry := range entries {
			if !validV21Token(entry, true) {
				return false
			}
		}
	}
	return true
}

func validV21Token(entry json.RawMessage, allowTop bool) bool {
	var token struct {
		Token       *string           `json:"token"`
		Probability float64           `json:"logprob,omitempty"`
		Bytes       []*int            `json:"bytes,omitempty"`
		Top         []json.RawMessage `json:"top_logprobs,omitempty"`
	}
	unknown, _, err := jsonstrict.Unmarshal(entry, &token)
	if err != nil || len(unknown) > 0 || token.Token == nil || (!allowTop && token.Top != nil) {
		return false
	}
	for _, b := range token.Bytes {
		if b == nil || *b < 0 || *b > 255 {
			return false
		}
	}
	for _, top := range token.Top {
		if !validV21Token(top, false) {
			return false
		}
	}
	return true
}
