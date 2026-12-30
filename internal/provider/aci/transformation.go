package aci

import (
	"encoding/json"
	"errors"

	"github.com/13rac1/teep/internal/jsonstrict"
)

// ForwardedRequestHash computes one approved request form from the pinned
// plaintext. The gateway consumes the session constraint. Preserve every
// other field and use the same compact serialization as the restored body.
// A nil result means teep cannot reproduce this form.
func ForwardedRequestHash(body []byte) (*[32]byte, error) {
	if err := jsonstrict.ValidateUniqueFields(body); err != nil {
		return nil, errors.New("invalid ACI request for transformation check")
	}
	var top, constraints map[string]json.RawMessage
	if err := json.Unmarshal(body, &top); err != nil || top == nil {
		return nil, errors.New("expected ACI request object")
	}
	if err := json.Unmarshal(top["provider"], &constraints); err != nil {
		return nil, errors.New("invalid ACI provider constraints")
	}
	var pins []string
	if err := json.Unmarshal(constraints["aci_session_ids"], &pins); err != nil || len(pins) == 0 {
		return nil, errors.New("missing ACI session pins")
	}
	delete(constraints, "aci_session_ids")
	if len(constraints) == 0 {
		delete(top, "provider")
	} else {
		remaining, err := json.Marshal(constraints)
		if err != nil {
			return nil, errors.New("cannot serialize ACI provider constraints")
		}
		top["provider"] = remaining
	}
	b, err := json.Marshal(top)
	if err != nil {
		return nil, errors.New("cannot serialize expected forwarded request")
	}
	return RestoredRequestHash(b)
}

// TransformationVerified compares the final signed hash after VerifyReceipt
// has verified the received request and the rest of the receipt. An unknown
// rewrite cannot establish that the gateway preserved the request.
func (r *Receipt) TransformationVerified(check *ReceiptCheck) bool {
	return check.RequestHash != nil && check.ForwardedHash != nil &&
		hashEquals(r.RequestForwarded, *check.ForwardedHash)
}
