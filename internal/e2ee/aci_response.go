package e2ee

import (
	"encoding/json"
	"errors"
	"fmt"
)

// The maps used for MAC verification and decryption are case sensitive.
// Reject aliases before a client or the reassembler can interpret them
// as protocol fields. The suite checks each value after authentication.
type aciChatObject struct {
	ID      string          `json:"id,omitempty"`
	Model   string          `json:"model,omitempty"`
	Created int64           `json:"created,omitempty"`
	Object  json.RawMessage `json:"object,omitempty"`
	Usage   *struct {
		CompletionTokens *int `json:"completion_tokens,omitempty"`
	} `json:"usage,omitempty"`
	Data    json.RawMessage `json:"data,omitempty"`
	Error   json.RawMessage `json:"error,omitempty"`
	MAC     json.RawMessage `json:"e2ee_mac,omitempty"`
	Choices []*struct {
		Index    json.RawMessage    `json:"index,omitempty"`
		Delta    *chatMessageFields `json:"delta,omitempty"`
		Message  *chatMessageFields `json:"message,omitempty"`
		Text     json.RawMessage    `json:"text,omitempty"`
		Finish   string             `json:"finish_reason,omitempty"`
		Logprobs json.RawMessage    `json:"logprobs,omitempty"`
	} `json:"choices,omitempty"`
}

type chatMessageFields struct {
	Role             string          `json:"role,omitempty"`
	Content          json.RawMessage `json:"content,omitempty"`
	Reasoning        json.RawMessage `json:"reasoning,omitempty"`
	ReasoningContent json.RawMessage `json:"reasoning_content,omitempty"`
	Refusal          json.RawMessage `json:"refusal,omitempty"`
	FunctionCall     json.RawMessage `json:"function_call,omitempty"`
	ToolCalls        json.RawMessage `json:"tool_calls,omitempty"`
	Audio            *struct {
		Data json.RawMessage `json:"data,omitempty"`
	} `json:"audio,omitempty"`
}

// aciEvent keeps the checked metadata with the decrypted fields. The
// original object, including extensions, is needed for the v2.1 MAC.
type aciEvent struct {
	fields   map[string]json.RawMessage
	metadata aciMetadata
}

type responseMetadata struct {
	ID      string `json:"id"`
	Model   string `json:"model"`
	Created int64  `json:"created"`
}

type aciMetadata struct {
	responseMetadata
	tokens *int
	finish string
}

// readACIMetadata returns a schema error separately from an ambiguous
// document. A schema error prevents delivery but independent protected
// fields in a unique object still need authentication.
func readACIMetadata(raw []byte, meta *aciMetadata) error {
	var envelope aciChatObject
	if err := unmarshalStrictEnvelope(raw, &envelope, "invalid ACI chat event", "invalid ACI chat event", "ambiguous ACI chat event"); err != nil {
		return err
	}
	for _, choice := range envelope.Choices {
		if choice == nil {
			return errors.New("invalid null ACI choice")
		}
	}
	meta.responseMetadata = responseMetadata{ID: envelope.ID, Model: envelope.Model, Created: envelope.Created}
	if envelope.Usage != nil {
		meta.tokens = envelope.Usage.CompletionTokens
		if meta.tokens != nil && *meta.tokens < 0 {
			return errors.New("invalid ACI completion token count")
		}
	}
	if len(envelope.Choices) == 1 {
		meta.finish = envelope.Choices[0].Finish
	}
	return nil
}

func (s *ACIv2Session) decodeEvent(raw []byte, stream bool) (*aciEvent, error) {
	var event aciEvent
	schemaErr := readACIMetadata(raw, &event.metadata)
	if errors.Is(schemaErr, ErrDecryptionFailed) {
		return nil, schemaErr
	}
	if json.Unmarshal(raw, &event.fields) != nil || event.fields == nil {
		return nil, errors.New("expected an ACI chat object")
	}
	if s.IsV21() {
		if err := s.authenticateV21Event(raw, stream, event.fields); err != nil {
			if errors.Is(err, ErrDecryptionFailed) {
				return nil, err
			}
			if schemaErr == nil {
				schemaErr = err
			}
		}
	}
	if _, failed := event.fields["error"]; failed {
		schemaErr = errors.New("upstream SSE error event")
	}
	// Stage response identity and field counts until every check passes.
	next := *s
	if err := next.decryptChatFields(event.fields, schemaErr); err != nil {
		return nil, err
	}
	s.responseID, s.decrypted = next.responseID, next.decrypted
	if s.responseID != nil {
		event.metadata.ID = *s.responseID
	}
	return &event, nil
}

// A malformed choice does not prevent checking the response identity
// or a signed non-chat payload. Preserve the schema failure until all
// independent encryption checks have run.
func (s *ACIv2Session) decryptChatFields(fields map[string]json.RawMessage, schemaErr error) error {
	choice, _, err := singleChatChoice(fields["choices"], s.IsV21())
	if errors.Is(err, ErrDecryptionFailed) {
		return err
	}
	if err != nil {
		schemaErr = err
	}
	if s.IsV21() {
		if err := s.decryptV21Chat(fields, choice, schemaErr); err != nil {
			return fmt.Errorf("E2EE v2.1: %w", err)
		}
	} else if err := s.decryptV2Chat(fields, choice, schemaErr); err != nil {
		return err
	}
	return schemaErr
}
