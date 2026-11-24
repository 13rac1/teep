package nearparse

import (
	"bytes"
	"errors"
	"fmt"
)

// MaxComposeManagerActions caps the actions array in compose_manager_attestation.
const MaxComposeManagerActions = 10_000

// OHTTP holds the supported auxiliary key-attestation fields. Its presence does
// not authenticate a model key or enable OHTTP inference in Teep.
type OHTTP struct {
	SigningAlgo string `json:"signing_algo"`
	SigningKey  string `json:"signing_key"`
	KeyConfig   string `json:"key_config"`
	Signature   string `json:"signature"`
	unknown     []string
}

// UnmarshalJSON validates the auxiliary object before assigning its fields.
func (o *OHTTP) UnmarshalJSON(data []byte) error {
	type fields OHTTP
	var out fields
	unknown, err := Object(data, &out, "ohttp_attestation")
	if err != nil {
		return err
	}
	out.unknown = unknown
	*o = OHTTP(out)
	return nil
}

// UnknownFields returns diagnostics without changing their policy.
func (o *OHTTP) UnknownFields(parent string) []string {
	if o == nil {
		return nil
	}
	return Prefix(parent, o.unknown)
}

// ComposeManagerAttestation holds the optional auxiliary compose-manager
// attestation object reported on NEAR model and direct responses.
type ComposeManagerAttestation struct {
	Actions     []ComposeAction `json:"actions"`
	ActionsHash string          `json:"actions_hash"`
	Nonce       string          `json:"nonce"`
	NonceSource string          `json:"nonce_source"`
	Quote       string          `json:"quote"`
	EventLog    string          `json:"event_log"`
	ReportData  string          `json:"report_data"`
	VMConfig    string          `json:"vm_config"`
	unknown     []string
	served      []byte
}

// UnmarshalJSON validates the compose-manager attestation object and its bounded actions.
func (m *ComposeManagerAttestation) UnmarshalJSON(data []byte) error {
	type fields ComposeManagerAttestation
	var out fields
	unknown, err := Object(data, &out, "compose_manager_attestation")
	if err != nil {
		return err
	}
	if len(out.Actions) > MaxComposeManagerActions {
		return errors.New("compose-manager actions exceed limit")
	}
	for i := range out.Actions {
		action := &out.Actions[i]
		unknown = append(unknown, Prefix(fmt.Sprintf("compose_manager_attestation.actions[%d]", i), action.unknown)...)
	}
	out.unknown, out.served = unknown, bytes.Clone(data)
	*m = ComposeManagerAttestation(out)
	return nil
}

// UnknownFields returns diagnostics without changing their policy.
func (m *ComposeManagerAttestation) UnknownFields(parent string) []string {
	if m == nil {
		return nil
	}
	return Prefix(parent, m.unknown)
}

// Bytes returns the object as served, nil when absent.
// attestation.VerifyComposeManager verifies these bytes.
func (m *ComposeManagerAttestation) Bytes() []byte {
	if m == nil {
		return nil
	}
	return m.served
}

// ComposeAction holds one entry in compose_manager_attestation.actions.
type ComposeAction struct {
	Timestamp  string    `json:"timestamp"`
	Action     string    `json:"action"`
	Container  string    `json:"container,omitempty"`
	Image      string    `json:"image,omitempty"`
	Tag        string    `json:"tag,omitempty"`
	Commit     string    `json:"commit,omitempty"`
	File       string    `json:"file,omitempty"`
	FileSHA256 string    `json:"file_sha256,omitempty"`
	Services   []*string `json:"services,omitempty"`
	unknown    []string
}

// UnmarshalJSON validates one compose-manager action entry.
func (a *ComposeAction) UnmarshalJSON(data []byte) error {
	type fields ComposeAction
	var out fields
	unknown, err := Object(data, &out, "action")
	if err != nil {
		return err
	}
	for i, service := range out.Services {
		if service == nil {
			return fmt.Errorf("action.services[%d]: null is not permitted", i)
		}
	}
	out.unknown = unknown
	*a = ComposeAction(out)
	return nil
}
