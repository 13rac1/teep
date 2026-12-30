package e2ee

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/13rac1/teep/internal/jsonstrict"
)

// Declare every protected path, including its containers. Keep values
// encrypted as a unit opaque so user-defined names inside a tool schema
// or content array cannot collide with protocol names.
type chatFunction struct {
	Name        json.RawMessage `json:"name,omitempty"`
	Arguments   json.RawMessage `json:"arguments,omitempty"`
	Description json.RawMessage `json:"description,omitempty"`
	Parameters  json.RawMessage `json:"parameters,omitempty"`
}

type chatTool struct {
	Function *chatFunction `json:"function,omitempty"`
}

type chatRequestMessage struct {
	Content          json.RawMessage `json:"content,omitempty"`
	Reasoning        json.RawMessage `json:"reasoning,omitempty"`
	ReasoningContent json.RawMessage `json:"reasoning_content,omitempty"`
	Refusal          json.RawMessage `json:"refusal,omitempty"`
	Name             json.RawMessage `json:"name,omitempty"`
	Audio            *struct {
		Data json.RawMessage `json:"data,omitempty"`
	} `json:"audio,omitempty"`
	ToolCalls    []chatTool      `json:"tool_calls,omitempty"`
	FunctionCall json.RawMessage `json:"function_call,omitempty"`
}

// Selectors can also be strings. Only objects have nested protocol keys.
func checkChatSelector(raw json.RawMessage, target any) error {
	if raw == nil || IsJSONNull(raw) || jsonRawStartsWithToken(raw, '"') {
		return nil
	}
	if _, _, err := jsonstrict.Unmarshal(raw, target); err != nil {
		return errors.New("invalid encrypted chat selector")
	}
	return nil
}

// CheckSingleChatRequest checks the original request before a model
// rewrite can collapse duplicate members or a case variant can pass
// through field encryption as an extension. An omitted n means one.
func CheckSingleChatRequest(body []byte) error {
	var request struct {
		N            json.RawMessage      `json:"n,omitempty"`
		Messages     []chatRequestMessage `json:"messages,omitempty"`
		Tools        []chatTool           `json:"tools,omitempty"`
		ToolChoice   json.RawMessage      `json:"tool_choice,omitempty"`
		FunctionCall json.RawMessage      `json:"function_call,omitempty"`
	}
	if _, _, err := jsonstrict.Unmarshal(body, &request); err != nil {
		return errors.New("invalid encrypted chat request")
	}
	return checkSingleChatFields(request.N, request.Messages, request.ToolChoice, request.FunctionCall)
}

func checkSingleChatFields(n json.RawMessage, messages []chatRequestMessage, toolChoice, functionCall json.RawMessage) error {
	if n != nil && string(n) != "1" {
		return errors.New("encrypted chat requires n=1")
	}
	if err := checkChatSelector(toolChoice, &chatTool{}); err != nil {
		return err
	}
	for i := range messages {
		if err := checkChatSelector(messages[i].FunctionCall, &chatFunction{}); err != nil {
			return err
		}
	}
	return checkChatSelector(functionCall, &chatFunction{})
}

type chatEvent struct {
	full, choice, delta      map[string]json.RawMessage
	changed, logprobsChanged bool
	deltaFields              int
}

// Keep one failure per event. Only a decryption failure can supersede
// a schema error. A rejected event never contributes output.
type chatChecks struct {
	err     error
	changed bool
}

func (c *chatChecks) record(changed bool, err error) {
	c.changed = c.changed || changed
	if c.err == nil || !errors.Is(c.err, ErrDecryptionFailed) && errors.Is(err, ErrDecryptionFailed) {
		c.err = err
	}
}

// classifyStrictUnmarshalErr classifies a non-nil jsonstrict.Unmarshal error
// into a schema error or ErrDecryptionFailed (ambiguous document: duplicate
// members, case-folded aliases, or invalid UTF-8).
func classifyStrictUnmarshalErr(raw []byte, err error, syntaxMsg, typeMsg, ambiguousMsg string) error {
	if !json.Valid(raw) {
		return errors.New(syntaxMsg)
	}
	if _, badType := errors.AsType[*json.UnmarshalTypeError](err); badType && jsonstrict.ValidateUniqueFields(raw) == nil {
		return errors.New(typeMsg)
	}
	return fmt.Errorf("%w: %s", ErrDecryptionFailed, ambiguousMsg)
}

// unmarshalStrictEnvelope decodes raw into target via jsonstrict.Unmarshal and
// classifies errors into schema errors vs ErrDecryptionFailed.
func unmarshalStrictEnvelope(raw []byte, target any, syntaxMsg, typeMsg, ambiguousMsg string) error {
	if _, _, err := jsonstrict.Unmarshal(raw, target); err != nil {
		return classifyStrictUnmarshalErr(raw, err, syntaxMsg, typeMsg, ambiguousMsg)
	}
	return nil
}

func checkCaseFold(raw []byte, names ...string) error {
	if err := jsonstrict.CheckCaseFold(raw, names...); err != nil {
		return fmt.Errorf("%w: ambiguous field name", ErrDecryptionFailed)
	}
	return nil
}

// The strict envelope decoder has already checked uniqueness and UTF-8
// throughout the document. Check exact names on objects held as raw JSON
// using jsonstrict's case-fold check so a case-insensitive reader cannot see
// an unchecked protected value.
func chatObject(raw json.RawMessage, names ...string) (map[string]json.RawMessage, error) {
	var obj map[string]json.RawMessage
	if json.Unmarshal(raw, &obj) != nil || obj == nil {
		return nil, errors.New("expected chat object")
	}
	if err := checkCaseFold(raw, names...); err != nil {
		return nil, err
	}
	return obj, nil
}

// decryptObjectArray decodes a JSON array of objects, runs visit on every
// element (keeping ErrDecryptionFailed priority over schema errors), and
// re-marshals the array only if at least one element changed.
// When strictArray is true, elements are parsed via jsonstrict.RawArray.
func decryptObjectArray(raw json.RawMessage, parseContext string, strictArray bool, canonicalKeys []string, visit func(i int, item map[string]json.RawMessage) (bool, error)) (out json.RawMessage, changed bool, err error) {
	var entries []json.RawMessage
	if strictArray {
		entries, err = jsonstrict.RawArray(raw)
		if err != nil {
			return nil, false, fmt.Errorf("%s: %w", parseContext, err)
		}
	} else if json.Unmarshal(raw, &entries) != nil {
		return nil, false, fmt.Errorf("%s: expected array", parseContext)
	}
	var checks chatChecks
	for i, entry := range entries {
		item, itemErr := chatObject(entry, canonicalKeys...)
		if itemErr != nil {
			if errors.Is(itemErr, ErrDecryptionFailed) {
				return nil, false, itemErr
			}
			if strictArray {
				return nil, false, fmt.Errorf("%s[%d]: %w", parseContext, i, itemErr)
			}
			checks.record(false, fmt.Errorf("%s[%d]: expected object, got %s", parseContext, i, rawTypeDescription(entry)))
			continue
		}
		itemChanged, visitErr := visit(i, item)
		checks.record(itemChanged, visitErr)
		if errors.Is(visitErr, ErrDecryptionFailed) {
			return nil, false, visitErr
		}
		if itemChanged && checks.err == nil {
			entries[i], err = json.Marshal(item)
			if err != nil {
				return nil, false, fmt.Errorf("%s: marshal entry: %w", parseContext, err)
			}
		}
	}
	if checks.err != nil || !checks.changed {
		return nil, false, checks.err
	}
	out, err = json.Marshal(entries)
	if err != nil {
		return nil, false, fmt.Errorf("%s: marshal: %w", parseContext, err)
	}
	return out, true, nil
}

// checkChatArray validates and mutates a nullable array field in obj in place.
func checkChatArray(obj map[string]json.RawMessage, key, fieldPath string, canonicalKeys []string, visit func(i int, item map[string]json.RawMessage) (bool, error)) (bool, error) {
	raw := obj[key]
	if raw == nil || IsJSONNull(raw) {
		return false, nil
	}
	out, changed, err := decryptObjectArray(raw, fieldPath, false, canonicalKeys, visit)
	if err != nil || !changed {
		return false, err
	}
	obj[key] = out
	return true, nil
}

// Count raw elements before decoding a choice. A malformed sibling
// cannot hide a second choice. Only ACI v2.1 authenticates and tracks
// its own choice index across events.
func singleChatChoice(raw json.RawMessage, signedIndex bool) (choice map[string]json.RawMessage, present bool, err error) {
	if raw == nil {
		return nil, false, nil
	}
	var choices []json.RawMessage
	if json.Unmarshal(raw, &choices) != nil || choices == nil {
		return nil, false, errors.New("parse choices array")
	}
	if len(choices) == 0 {
		return nil, false, nil
	}
	if len(choices) != 1 {
		return nil, false, fmt.Errorf("%w: expected one chat choice", ErrDecryptionFailed)
	}
	choice, err = chatObject(choices[0], "index", "delta", "message", "text", "logprobs", "finish_reason")
	if err != nil {
		return nil, false, err
	}
	if index := choice["index"]; !signedIndex && index != nil && string(index) != "0" {
		return nil, false, fmt.Errorf("%w: expected chat choice zero", ErrDecryptionFailed)
	}
	return choice, true, nil
}

// Each encrypted chat request has one accumulator. Require choice zero
// on every event, including events that contain only finish metadata.
func readChatEvent(data string, session Decryptor) (*chatEvent, error) {
	raw := []byte(data)
	var envelope struct {
		Choices json.RawMessage `json:"choices,omitempty"`
		Error   json.RawMessage `json:"error,omitempty"`
	}
	if err := unmarshalStrictEnvelope(raw, &envelope, "parse SSE chunk JSON", "expected chat object", "ambiguous chat event"); err != nil {
		return nil, err
	}
	var event chatEvent
	if json.Unmarshal(raw, &event.full) != nil || event.full == nil {
		return nil, errors.New("parse SSE chunk JSON")
	}
	var checks chatChecks
	if envelope.Error != nil {
		checks.record(false, errors.New("upstream SSE error event"))
	}
	choice, present, err := singleChatChoice(envelope.Choices, false)
	if err != nil {
		return nil, err
	}
	if !present {
		return &event, checks.err
	}
	if choice["message"] != nil || choice["text"] != nil {
		return nil, fmt.Errorf("%w: unexpected encrypted chat choice", ErrDecryptionFailed)
	}
	event.choice = choice
	if raw := choice["finish_reason"]; raw != nil && !IsJSONNull(raw) && !jsonRawStartsWithToken(raw, '"') {
		checks.record(false, errors.New("invalid finish reason"))
	}
	if value := choice["delta"]; value != nil && !IsJSONNull(value) {
		event.delta, err = chatObject(value, "role", "content", "reasoning", "reasoning_content", "refusal", "function_call", "tool_calls", "audio", "logprobs", "name")
		if err != nil {
			checks.record(false, fmt.Errorf("parse delta object: %w", err))
		} else {
			counter := deltaDecryptor{Decryptor: session}
			event.changed, err = decryptChatObject(event.delta, &counter, "delta", EndpointChat)
			event.deltaFields = counter.count
			checks.record(event.changed, err)
		}
	}
	if anyLogprobsLeafEncrypted(session, EndpointChat) {
		event.logprobsChanged, err = decryptChoiceLogprobs(choice, session, "choice[0]", EndpointChat)
		checks.record(event.logprobsChanged, err)
	}
	if checks.err != nil {
		return nil, checks.err
	}
	return &event, checks.err
}

// A probe counts only fields decrypted by a complete checked event.
type deltaDecryptor struct {
	Decryptor
	count int
}

func (p *deltaDecryptor) Decrypt(value string) ([]byte, error) {
	out, err := p.Decryptor.Decrypt(value)
	if err == nil {
		p.count++
	}
	return out, err
}

// CheckChatStreamEvent checks the same fields as both delivery modes.
// Report whether the protocol checks supplied log probabilities.
func CheckChatStreamEvent(data string, session Decryptor) (count int, checkedLogprobs bool, err error) {
	event, err := readChatEvent(data, session)
	if err != nil {
		return 0, false, err
	}
	return event.deltaFields, anyLogprobsLeafEncrypted(session, EndpointChat), nil
}
