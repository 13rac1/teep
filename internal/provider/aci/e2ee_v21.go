package aci

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"

	"github.com/13rac1/teep/internal/e2ee"
	"github.com/13rac1/teep/internal/jsonstrict"
)

// Version 2.1 encrypts the UTF-8 bytes of reasoning and function arguments,
// including empty strings. Only whole message content uses a JSON plaintext.
func encryptV21Fields(session *e2ee.ACIv2Session, index int, wire, restored map[string]json.RawMessage) (int, error) {
	n := 0
	for _, name := range []string{"reasoning", "reasoning_content"} {
		raw, ok := wire[name]
		if !ok || e2ee.IsJSONNull(raw) {
			continue
		}
		path := fmt.Sprintf("messages.%d.%s", index, name)
		var value string
		if err := json.Unmarshal(raw, &value); err != nil {
			return 0, fmt.Errorf("ACI v2.1 requires a string at %s", path)
		}
		ciphertext, err := session.EncryptRequestField(path, []byte(value))
		if err != nil {
			return 0, err
		}
		wire[name], err = json.Marshal(ciphertext)
		if err != nil {
			return 0, err
		}
		n++
	}
	raw, ok := wire["tool_calls"]
	if !ok || e2ee.IsJSONNull(raw) {
		return n, nil
	}
	var calls []json.RawMessage
	if err := json.Unmarshal(raw, &calls); err != nil {
		return 0, errors.New("ACI v2.1 requires an array of tool calls")
	}
	plain := make([]json.RawMessage, len(calls))
	seen := make(map[uint64]bool, len(calls))
	for i, call := range calls {
		encrypted, original, err := encryptToolCall(session, index, i, call, seen)
		if err != nil {
			return 0, err
		}
		calls[i], plain[i] = encrypted, original
	}
	encoded, err := json.Marshal(calls)
	if err != nil {
		return 0, err
	}
	original, err := json.Marshal(plain)
	if err != nil {
		return 0, err
	}
	wire["tool_calls"], restored["tool_calls"] = encoded, original
	return n + len(calls), nil
}

// Only function calls have an argument encryption path. Unknown members
// can contain free text, so refuse them before producing a wire body.
type requestToolCall struct {
	Function struct {
		Arguments *string         `json:"arguments"`
		Name      json.RawMessage `json:"name,omitempty"`
	} `json:"function"`
	ID    json.RawMessage `json:"id,omitempty"`
	Index json.RawMessage `json:"index,omitempty"`
	Type  json.RawMessage `json:"type,omitempty"`
}

func encryptToolCall(session *e2ee.ACIv2Session, message, position int, raw json.RawMessage, seen map[uint64]bool) (wire, restored json.RawMessage, err error) {
	var call requestToolCall
	unknown, missing, err := jsonstrict.Unmarshal(raw, &call)
	if err != nil || len(unknown) != 0 || len(missing) != 0 || call.Function.Arguments == nil {
		return nil, nil, errors.New("ACI v2.1 requires a function call with string arguments")
	}
	if len(call.Type) != 0 {
		var kind string
		if err := json.Unmarshal(call.Type, &kind); err != nil || kind != "function" {
			return nil, nil, errors.New("ACI v2.1 encrypts only function calls")
		}
	}
	for _, id := range []json.RawMessage{call.ID, call.Function.Name} {
		if len(id) > 0 && id[0] != '"' {
			return nil, nil, errors.New("invalid ACI v2.1 tool call identifier")
		}
	}
	if len(call.Index) > 0 {
		var number float64
		if err := json.Unmarshal(call.Index, &number); err != nil || e2ee.IsJSONNull(call.Index) || number < 0 || math.Trunc(number) != number {
			return nil, nil, errors.New("invalid ACI v2.1 tool call index")
		}
	}
	index := e2ee.ACIv21Index(call.Index, position)
	if seen[index] {
		return nil, nil, errors.New("duplicate ACI v2.1 tool call index")
	}
	seen[index] = true
	path := fmt.Sprintf("messages.%d.tool_calls.%d.function.arguments", message, index)
	ciphertext, err := session.EncryptRequestField(path, []byte(*call.Function.Arguments))
	if err != nil {
		return nil, nil, err
	}
	// Use the same member order in both bodies. The gateway replaces
	// each ciphertext in place before serializing the receipt input.
	restored, err = json.Marshal(call)
	if err != nil {
		return nil, nil, err
	}
	call.Function.Arguments = &ciphertext
	wire, err = json.Marshal(call)
	return wire, restored, err
}
