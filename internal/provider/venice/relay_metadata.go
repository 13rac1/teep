package venice

import (
	"errors"

	"github.com/13rac1/teep/internal/jsonstrict"
)

// relayMetadata checks the required protocol field in Venice's advisory
// server_verification object. Teep ignores provider-asserted verification
// claims and derives all verification results from cryptographic evidence.
type relayMetadata struct {
	Protocol string `json:"protocol"`
}

func (m *relayMetadata) UnmarshalJSON(data []byte) error {
	if err := jsonstrict.ValidateUniqueFields(data); err != nil {
		return errors.New("venice: invalid sealed verification metadata")
	}
	var out struct {
		Protocol string `json:"protocol"`
	}
	if _, missing, err := jsonstrict.Unmarshal(data, &out); err != nil || len(missing) != 0 || out.Protocol != "near-v4" {
		return errors.New("venice: invalid sealed verification metadata")
	}
	m.Protocol = out.Protocol
	return nil
}
