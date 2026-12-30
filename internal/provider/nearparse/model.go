package nearparse

import (
	"bytes"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/jsonstrict"
)

// ModelEvidence is common to direct and relayed NEAR reports.
type ModelEvidence struct {
	ModelName        string `json:"model_name"`
	IntelQuote       string `json:"intel_quote"`
	NvidiaPayload    string `json:"nvidia_payload"`
	SigningPublicKey string `json:"signing_public_key"`
	SigningAddress   string `json:"signing_address"`
	SigningAlgo      string `json:"signing_algo"`

	RequestNonce string      `json:"request_nonce"`
	EventLog     EventLog    `json:"event_log"`
	Info         DecodedInfo `json:"info"`
}

// ModelFields requires the certificate fingerprint for native NEAR.
type ModelFields struct {
	ModelEvidence
	TLSCertFingerprint string `json:"tls_cert_fingerprint"`
}

// RelayEvidence contains the model fields that a relay supplies without TLS binding.
type RelayEvidence struct {
	ModelEvidence
	ComposeManagerAttestation *ComposeManagerAttestation `json:"compose_manager_attestation,omitempty"`
	OHTTPAttestation          *OHTTP                     `json:"ohttp_attestation,omitempty"`
	OHTTPKeyConfig            *string                    `json:"ohttp_key_config,omitempty"`
}

// Model builds the common verification inputs without a transport identity.
func (r *RelayEvidence) Model() Model {
	return Model{Fields: ModelFields{ModelEvidence: r.ModelEvidence}, composeManager: r.ComposeManagerAttestation, ohttp: r.OHTTPAttestation, ohttpKeyConfig: r.OHTTPKeyConfig}
}

// Model retains every supported model field after nested validation.
type Model struct {
	Fields         ModelFields
	unknown        []string
	composeManager *ComposeManagerAttestation
	ohttp          *OHTTP
	// ohttpKeyConfig is nil when the member is null or missing. Select
	// compares it across instances of one model without verifying the key.
	ohttpKeyConfig *string
}

// UnmarshalJSON validates the report and its typed nested evidence.
func (m *Model) UnmarshalJSON(data []byte) error {
	var wire struct {
		ModelFields
		ComposeManagerAttestation *ComposeManagerAttestation `json:"compose_manager_attestation,omitempty"`
		OHTTPAttestation          *OHTTP                     `json:"ohttp_attestation,omitempty"`
		OHTTPKeyConfig            *string                    `json:"ohttp_key_config,omitempty"`
	}
	unknown, err := Object(data, &wire, "model", "ohttp_key_config")
	if err != nil {
		return err
	}
	*m = Model{
		Fields:         wire.ModelFields,
		unknown:        unknown,
		composeManager: wire.ComposeManagerAttestation,
		ohttp:          wire.OHTTPAttestation,
		ohttpKeyConfig: wire.OHTTPKeyConfig,
	}
	return nil
}

// UnknownFields returns fully qualified diagnostics for every nested value.
func (m *Model) UnknownFields(path string) []string {
	out := make([]string, 0, len(m.unknown))
	for _, field := range m.unknown {
		out = append(out, path+"."+strings.TrimPrefix(field, "model."))
	}
	out = append(out, m.Fields.Info.UnknownFields(path)...)
	out = append(out, m.Fields.EventLog.UnknownFields(path+".event_log")...)
	out = append(out, m.composeManager.UnknownFields(path)...)
	return append(out, m.ohttp.UnknownFields(path)...)
}

// Models validates the bounded array before model selection.
type Models []Model

// UnmarshalJSON rejects null and validates every array entry.
func (m *Models) UnmarshalJSON(data []byte) error {
	data = bytes.TrimSpace(data)
	if len(data) == 0 || data[0] != '[' || len(data) > MaxGatewayBytes {
		return errors.New("model_attestations: expected bounded array")
	}
	var wrapped struct {
		Value []json.RawMessage `json:"value"`
	}
	if _, _, err := jsonstrict.Unmarshal(append(append([]byte(`{"value":`), data...), '}'), &wrapped); err != nil {
		return err
	}
	if len(wrapped.Value) == 0 || len(wrapped.Value) > 256 {
		return errors.New("model_attestations: expected 1 to 256 reports")
	}
	out := make(Models, len(wrapped.Value))
	for i, raw := range wrapped.Value {
		if err := out[i].UnmarshalJSON(raw); err != nil {
			return fmt.Errorf("model_attestations[%d]: %w", i, err)
		}
	}
	*m = out
	return nil
}

// MaxModelInstances bounds the entries of one model name: teep verifies
// every entry, and each entry costs a quote, GPU and supply chain check.
const MaxModelInstances = 8

// Select rejects empty model names and invalid groups after complete
// decoding, and selects the entries of the requested model: the entries
// with the exact name; else the entries of the one name that contains, or
// is contained in, the requested name; else the entries of the only name
// in the array. Any other array has no entry that teep can attribute to
// the request, and fails.
//
// One VM can register several proxies for the same model. Keep each
// report for verification because the gateway selects the serving proxy.
func (m Models) Select(requested, path string) ([]Model, ModelNameMatch, []string, error) {
	if requested == "" {
		return nil, "", nil, errors.New("requested model name is empty")
	}
	var unknown []string
	var names []string
	byName := make(map[string][]int, len(m))
	for i := range m {
		entry := &m[i]
		unknown = append(unknown, entry.UnknownFields(fmt.Sprintf("%s[%d]", path, i))...)
		name := entry.Fields.ModelName
		if name == "" {
			return nil, "", unknown, errors.New("empty attestation model")
		}
		if _, ok := byName[name]; !ok {
			names = append(names, name)
		}
		byName[name] = append(byName[name], i)
	}
	for _, name := range names {
		if err := m.checkInstances(byName[name]); err != nil {
			return nil, "", unknown, fmt.Errorf("attestation model %q: %w", name, err)
		}
	}
	chosen, match, err := selectName(requested, names)
	if err != nil {
		return nil, "", unknown, err
	}
	out := make([]Model, 0, len(byName[chosen]))
	for _, i := range byName[chosen] {
		out = append(out, m[i])
	}
	return out, match, unknown, nil
}

// selectName applies the name rules of Select to the distinct names.
func selectName(requested string, names []string) (string, ModelNameMatch, error) {
	exact, contains := "", []string(nil)
	for _, name := range names {
		match, err := MatchModelName(requested, name)
		if err != nil {
			return "", "", err
		}
		switch match {
		case ModelNameExact:
			exact = name
		case ModelNameContains:
			contains = append(contains, name)
		case ModelNameDiffers:
		}
	}
	switch {
	case exact != "":
		return exact, ModelNameExact, nil
	case len(contains) == 1:
		return contains[0], ModelNameContains, nil
	case len(contains) == 0 && len(names) == 1:
		return names[0], ModelNameDiffers, nil
	default:
		return "", "", errors.New("no attestation entry can be attributed to the requested model")
	}
}

// checkInstances checks the ID binding of each entry and requires a
// common signing key and OHTTP key configuration for the model.
func (m Models) checkInstances(idx []int) error {
	if len(idx) == 1 {
		return nil
	}
	if len(idx) > MaxModelInstances {
		return fmt.Errorf("%d entries, more than %d", len(idx), MaxModelInstances)
	}
	first := &m[idx[0]]
	for _, i := range idx {
		entry := &m[i]
		if err := checkInstanceID(entry); err != nil {
			return err
		}
		if !equalHex(entry.Fields.SigningPublicKey, first.Fields.SigningPublicKey) ||
			!equalHex(entry.Fields.SigningAddress, first.Fields.SigningAddress) ||
			!equalText(entry.Fields.SigningAlgo, first.Fields.SigningAlgo) {
			return errors.New("instances hold different signing keys")
		}
		if !equalOptionalText(entry.ohttpKeyConfig, first.ohttpKeyConfig) {
			return errors.New("instances hold different OHTTP key configurations")
		}
	}
	return nil
}

func equalOptionalText(a, b *string) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return equalText(*a, *b)
}

// maxInstanceIDBytes bounds a decoded instance id. A dstack instance id is
// 20 bytes.
const maxInstanceIDBytes = 32

// checkInstanceID requires info.instance_id to be hex of at most
// maxInstanceIDBytes bytes and equal to the payload of the entry's one
// RTMR3 dstack runtime "instance-id" event. The event log replay of the
// event_log_integrity factor recomputes that event's digest from its
// payload, so an instance that passes the factor has a quote-bound id.
func checkInstanceID(m *Model) error {
	id := m.Fields.Info.Info.InstanceID
	raw, err := hex.DecodeString(id)
	if err != nil || len(raw) == 0 || len(raw) > maxInstanceIDBytes {
		return fmt.Errorf("instance id must be hex of 1 to %d bytes", maxInstanceIDBytes)
	}
	var event []byte
	for _, e := range m.Fields.EventLog.Values() {
		if e.IMR != 3 || e.Event != "instance-id" || e.EventType != attestation.DstackRuntimeEventType {
			continue
		}
		if event != nil {
			return errors.New("multiple instance-id events in the event log")
		}
		if event, err = hex.DecodeString(e.EventPayload); err != nil || len(event) == 0 {
			return errors.New("instance-id event payload is not hex")
		}
	}
	if event == nil {
		return errors.New("event log has no instance-id event")
	}
	if subtle.ConstantTimeCompare(raw, event) != 1 {
		return errors.New("instance id differs from the instance-id event of the event log")
	}
	return nil
}

// Raw builds verification inputs only from supported validated fields.
func (m *Model) Raw(body []byte) *attestation.RawAttestation {
	f, info := m.Fields, m.Fields.Info.Info
	return &attestation.RawAttestation{
		BackendFormat: attestation.FormatNear, Model: f.ModelName,
		TEEProvider: "TDX+NVIDIA", TEEHardware: "intel-tdx", Nonce: f.RequestNonce,
		SigningKey: f.SigningPublicKey, SigningAddress: f.SigningAddress, SigningAlgo: f.SigningAlgo,
		TLSFingerprint: f.TLSCertFingerprint, IntelQuote: f.IntelQuote, NvidiaPayload: f.NvidiaPayload,
		AppCompose: info.TCBInfo.AppCompose, AppName: info.AppName, ComposeHash: info.ComposeHash,
		OSImageHash: info.OSImageHash, DeviceID: info.DeviceID,
		EventLog: f.EventLog.Values(), EventLogCount: len(f.EventLog), RawBody: body,
		ComposeManagerAttestation: m.composeManager.Bytes(),
	}
}

func equalText(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

func equalHex(a, b string) bool {
	x, err := hex.DecodeString(strings.TrimPrefix(a, "0x"))
	if err != nil {
		return false
	}
	y, err := hex.DecodeString(strings.TrimPrefix(b, "0x"))
	return err == nil && subtle.ConstantTimeCompare(x, y) == 1
}

// Equal compares every typed field, with byte comparison for supported hex
// encodings. Unknown fields are excluded from authenticated inputs.
func (m *Model) Equal(other *Model) bool {
	a, b := m.Fields, other.Fields
	return equalText(a.ModelName, b.ModelName) && equalText(a.SigningAlgo, b.SigningAlgo) &&
		equalText(a.IntelQuote, b.IntelQuote) && equalText(a.NvidiaPayload, b.NvidiaPayload) &&
		equalHex(a.SigningPublicKey, b.SigningPublicKey) && equalHex(a.SigningAddress, b.SigningAddress) &&
		equalHex(a.TLSCertFingerprint, b.TLSCertFingerprint) && equalHex(a.RequestNonce, b.RequestNonce) &&
		equalInfo(&a.Info, &b.Info) && equalEvents(a.EventLog, b.EventLog)
}

func equalInfo(a, b *DecodedInfo) bool {
	x, y := a.Info, b.Info
	return equalText(x.AppName, y.AppName) && equalText(x.AppCert, y.AppCert) &&
		equalText(x.KeyProviderInfo, y.KeyProviderInfo) && equalText(x.VMConfig, y.VMConfig) &&
		equalHex(x.ComposeHash, y.ComposeHash) && equalHex(x.OSImageHash, y.OSImageHash) &&
		equalHex(x.DeviceID, y.DeviceID) && equalHex(x.AppID, y.AppID) &&
		equalHex(x.InstanceID, y.InstanceID) && equalHex(x.MRAggregated, y.MRAggregated) &&
		equalTCB(&a.Info.TCBInfo, &b.Info.TCBInfo) && equalEvents(a.Info.TCBInfo.EventLog, b.Info.TCBInfo.EventLog)
}

func equalTCB(a, b *TCB) bool {
	return equalText(a.AppCompose, b.AppCompose) && equalHex(a.ComposeHash, b.ComposeHash) &&
		equalHex(a.DeviceID, b.DeviceID) && equalHex(a.OSImageHash, b.OSImageHash) &&
		equalHex(a.MRTD, b.MRTD) && equalHex(a.RTMR0, b.RTMR0) && equalHex(a.RTMR1, b.RTMR1) &&
		equalHex(a.RTMR2, b.RTMR2) && equalHex(a.RTMR3, b.RTMR3)
}

func equalEvents(a, b EventLog) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		x, y := a[i].Value, b[i].Value
		if x.IMR != y.IMR || x.EventType != y.EventType || !equalText(x.Event, y.Event) ||
			!equalHex(x.Digest, y.Digest) || !equalHex(x.EventPayload, y.EventPayload) {
			return false
		}
	}
	return true
}
