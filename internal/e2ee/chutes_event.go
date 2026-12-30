package e2ee

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/13rac1/teep/internal/jsonstrict"
)

// ChutesEvent contains exactly one recognized stream member. Retain the
// raw server error so the relay can report its size without its text.
type ChutesEvent struct {
	Init        json.RawMessage `json:"e2e_init,omitempty"`
	Chunk       json.RawMessage `json:"e2e,omitempty"`
	ServerError json.RawMessage `json:"e2e_error,omitempty"`
	Usage       json.RawMessage `json:"usage,omitempty"`
	Tokens      int             `json:"-"`
}

// errChutesUsageSchema distinguishes malformed usage metadata from
// cryptographic or event-envelope authentication failures.
var errChutesUsageSchema = errors.New("invalid Chutes usage")

// ParseChutesEvent rejects conflicting members before either caller
// derives a key, delivers a chunk or records usage.
func ParseChutesEvent(data string) (event ChutesEvent, unknown []string, err error) {
	unknown, _, err = jsonstrict.Unmarshal([]byte(data), &event)
	if err != nil {
		return ChutesEvent{}, unknown, errors.New("invalid Chutes event")
	}
	members := 0
	for _, raw := range []json.RawMessage{event.Init, event.Chunk, event.ServerError} {
		if raw != nil {
			if !jsonRawStartsWithToken(raw, '"') {
				return ChutesEvent{}, unknown, errors.New("invalid Chutes event string")
			}
			members++
		}
	}
	if event.Usage != nil {
		members++
	}
	if members != 1 {
		return ChutesEvent{}, unknown, errors.New("expected one Chutes stream event")
	}
	if event.Usage != nil {
		var usage struct {
			CompletionTokens json.RawMessage `json:"completion_tokens,omitempty"`
		}
		fields, _, parseErr := jsonstrict.Unmarshal(event.Usage, &usage)
		for _, name := range fields {
			unknown = append(unknown, "usage."+name)
		}
		if parseErr != nil || IsJSONNull(event.Usage) {
			return ChutesEvent{}, unknown, errChutesUsageSchema
		}
		if tokens := usage.CompletionTokens; tokens != nil && (IsJSONNull(tokens) || json.Unmarshal(tokens, &event.Tokens) != nil || event.Tokens < 0) {
			return ChutesEvent{}, unknown, fmt.Errorf("%w: completion token count", errChutesUsageSchema)
		}
	}
	return event, unknown, nil
}
