package attestation

import (
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

const (
	v3Compose     = `{"manifest_version":"3","name":"t","runner":"docker-compose","docker_compose_file":"services: {}","init_script":["echo a","echo b"],"key_provider":"kms","key_provider_id":"3333333333333333333333333333333333333333333333333333333333333333"}`
	v3ComposeHash = "8e2286d236325cb24b388d4711996c97a1a35becfe7c87c667920c2be9d7af68"
	// v3InitHashes are sha256("echo a") and sha256("echo b").
	v3InitHashes = `["ce6da0ed618aea14dd79690cf984f60e5c01e7d44cd7f3fa8c77a39f6818bb43","1860ea0a80f43dde9b4f3894150fd75ecf248d90317d7741831b697b0c70eff4"]`
	v3MRConfigID = "0332cc37defe9c467910c6a61ce46a94cba2c51ac39920f468830b1a1e88dc7e52000000000000000000000000000000"
)

func v3Events(appID, instanceID, gpuPolicyHash string) []EventLogEntry {
	event := func(name, payload string) EventLogEntry {
		return EventLogEntry{IMR: 3, EventType: DstackRuntimeEventType, Event: name, EventPayload: payload}
	}
	return []EventLogEntry{event("app-id", appID), event("instance-id", instanceID), event("gpu-policy-hash", gpuPolicyHash)}
}

func v3GoodEvents() []EventLogEntry {
	return v3Events(strings.Repeat("11", 20), strings.Repeat("44", 20), strings.Repeat("55", 32))
}

// The document has the exact bytes of dstack's RFC 8785 form, and its
// MRConfigID (computed outside teep) verifies.
func TestMRConfigV3DocumentBytes(t *testing.T) {
	tail := `"instance_id":"` + strings.Repeat("44", 20) + `","key_provider":"kms","key_provider_id":"` + strings.Repeat("33", 32) + `","version":3}`
	want := `{"app_id":"` + strings.Repeat("11", 20) + `","compose_hash":"` + v3ComposeHash + `","gpu_policy_hash":"` + strings.Repeat("55", 32) + `","init_script_hashes":` + v3InitHashes + `,` + tail
	doc, err := mrConfigV3Document(v3Compose, v3GoodEvents(), true)
	if err != nil {
		t.Fatal(err)
	}
	if string(doc) != want {
		t.Errorf("document\n got %s\nwant %s", doc, want)
	}
	// The test vector of mr_config_v3_generates_jcs_but_hashes_document_bytes
	// in dstack-types src/mr_config.rs (dstack c5df598f).
	vector := mrConfigV3{AppID: strings.Repeat("11", 20), ComposeHash: strings.Repeat("22", 32), GPUPolicyHash: strings.Repeat("55", 32), InstanceID: strings.Repeat("44", 20), KeyProvider: "kms", KeyProviderID: strings.Repeat("33", 32), Version: 3}
	got, err := json.Marshal(vector)
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"app_id":"` + strings.Repeat("11", 20) + `","compose_hash":"` + strings.Repeat("22", 32) + `","gpu_policy_hash":"` + strings.Repeat("55", 32) + `","instance_id":"` + strings.Repeat("44", 20) + `","key_provider":"kms","key_provider_id":"` + strings.Repeat("33", 32) + `","version":3}`; string(got) != want {
		t.Errorf("dstack vector\n got %s\nwant %s", got, want)
	}
	id, _ := hex.DecodeString(v3MRConfigID)
	if err := VerifyModelCVMComposeBinding(v3Compose, v3GoodEvents(), id); err != nil {
		t.Fatal(err)
	}
}

// Before manifest version 3 the document has no init_script_hashes; from
// version 3 a compose without init_script has an empty list. An uppercase
// key_provider_id is written in lowercase hex, the form of every hex member
// of the document.
func TestMRConfigV3DocumentMembers(t *testing.T) {
	for _, tc := range []struct {
		name, compose, want, absent string
	}{
		{"manifest 2 with init_script", strings.Replace(v3Compose, `"manifest_version":"3"`, `"manifest_version":"2"`, 1), "", `"init_script_hashes"`},
		{"manifest 3 without init_script", strings.Replace(v3Compose, `"init_script":["echo a","echo b"],`, "", 1), `"init_script_hashes":[],`, ""},
		{"uppercase key_provider_id", strings.Replace(v3Compose, strings.Repeat("33", 32), "AB"+strings.Repeat("33", 31), 1), `"key_provider_id":"ab` + strings.Repeat("33", 31) + `"`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := mrConfigV3Document(tc.compose, v3GoodEvents(), true)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(doc), tc.want) || (tc.absent != "" && strings.Contains(string(doc), tc.absent)) {
				t.Errorf("document %s: want %q, without %q", doc, tc.want, tc.absent)
			}
		})
	}
}

// Each app_compose that dstack would not turn into this document, and each
// runtime event payload of another length than dstack writes, is refused
// by name.
func TestMRConfigV3DocumentRefuses(t *testing.T) {
	compose := func(from, to string) string {
		if !strings.Contains(v3Compose, from) {
			t.Fatalf("compose has no %q", from)
		}
		return strings.Replace(v3Compose, from, to, 1)
	}
	keyProviderID := `,"key_provider_id":"` + strings.Repeat("33", 32) + `"`
	for _, tc := range []struct {
		name, compose string
		events        []EventLogEntry
		want          string
	}{
		{"absent key_provider_id", compose(keyProviderID, ""), v3GoodEvents(), "missing members"},
		{"empty key_provider_id", compose(keyProviderID, `,"key_provider_id":""`), v3GoodEvents(), "key_provider_id is empty"},
		{"key_provider_id not hex", compose(keyProviderID, `,"key_provider_id":"zz"`), v3GoodEvents(), "key_provider_id"},
		{"unknown key_provider", compose(`"key_provider":"kms"`, `"key_provider":"k<ms"`), v3GoodEvents(), "is not none, kms, local or tpm"},
		{"absent key_provider", compose(`,"key_provider":"kms"`, ""), v3GoodEvents(), "missing members"},
		{"numeric manifest_version", compose(`"manifest_version":"3"`, `"manifest_version":3`), v3GoodEvents(), "manifest_version"},
		{"manifest_version 03", compose(`"manifest_version":"3"`, `"manifest_version":"03"`), v3GoodEvents(), "not a canonical positive integer"},
		{"manifest_version 0", compose(`"manifest_version":"3"`, `"manifest_version":"0"`), v3GoodEvents(), "not a canonical positive integer"},
		{"init_script string", compose(`["echo a","echo b"]`, `"echo a"`), v3GoodEvents(), "init_script"},
		{"duplicate key_provider", compose(`"key_provider":"kms"`, `"key_provider":"kms","key_provider":"tpm"`), v3GoodEvents(), "duplicate"},
		{"duplicate name", compose(`"name":"t"`, `"name":"t","name":"u"`), v3GoodEvents(), "duplicate"},
		{"app-id 19 bytes", v3Compose, v3Events(strings.Repeat("11", 19), strings.Repeat("44", 20), strings.Repeat("55", 32)), "app-id event payload has 19 bytes, want 20"},
		{"empty app-id", v3Compose, v3Events("", strings.Repeat("44", 20), strings.Repeat("55", 32)), "app-id event payload has 0 bytes, want 20"},
		{"empty instance-id", v3Compose, v3Events(strings.Repeat("11", 20), "", strings.Repeat("55", 32)), "instance-id event payload has 0 bytes, want 20"},
		{"instance-id 32 bytes", v3Compose, v3Events(strings.Repeat("11", 20), strings.Repeat("44", 32), strings.Repeat("55", 32)), "instance-id event payload has 32 bytes, want 20"},
		{"empty gpu-policy-hash", v3Compose, v3Events(strings.Repeat("11", 20), strings.Repeat("44", 20), ""), "gpu-policy-hash event payload has 0 bytes, want 32"},
		{"gpu-policy-hash 48 bytes", v3Compose, v3Events(strings.Repeat("11", 20), strings.Repeat("44", 20), strings.Repeat("55", 48)), "gpu-policy-hash event payload has 48 bytes, want 32"},
		{"no gpu-policy-hash", v3Compose, v3GoodEvents()[:2], "0 gpu-policy-hash events"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := mrConfigV3Document(tc.compose, tc.events, true)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

// v3GatewayMRConfigID is the MRConfigID of v3Compose and v3GoodEvents for a
// launch without GPUs (computed outside teep): the document has no
// gpu_policy_hash.
const v3GatewayMRConfigID = "03632c63f4a8cf7024f05b0d374be9abc4138a55a108e94b3ebd260d14ddd14723000000000000000000000000000000"

// A model CVM runs with GPUs: its binding refuses the MRConfigID of the
// document without gpu_policy_hash.
func TestVerifyModelCVMComposeBindingRefusesDocumentWithoutGPUs(t *testing.T) {
	id, _ := hex.DecodeString(v3GatewayMRConfigID)
	if err := VerifyModelCVMComposeBinding(v3Compose, v3GoodEvents(), id); err == nil || !strings.Contains(err.Error(), "does not bind the MrConfigV3 document") {
		t.Errorf("err = %v, want a refusal", err)
	}
}

// A gateway CVM runs without GPUs. Its MRConfigID of version 3 binds the
// document without gpu_policy_hash, and of version 1 the compose hash. The
// document of a launch with GPUs, and every other version, fail.
func TestVerifyGatewayComposeBinding(t *testing.T) {
	doc, err := mrConfigV3Document(v3Compose, v3GoodEvents(), false)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"app_id":"` + strings.Repeat("11", 20) + `","compose_hash":"` + v3ComposeHash + `","init_script_hashes":` + v3InitHashes + `,"instance_id":"` + strings.Repeat("44", 20) + `","key_provider":"kms","key_provider_id":"` + strings.Repeat("33", 32) + `","version":3}`
	if string(doc) != want {
		t.Errorf("document\n got %s\nwant %s", doc, want)
	}
	// The guest writes the gpu-policy-hash event for each launch, but the
	// document of a launch without GPUs does not read it.
	if _, err := mrConfigV3Document(v3Compose, v3GoodEvents()[:2], false); err != nil {
		t.Errorf("document without the gpu-policy-hash event: %v", err)
	}

	hexID := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	v1 := hexID("01" + v3ComposeHash + strings.Repeat("00", 15))
	v2 := append([]byte{2}, hexID(v3GatewayMRConfigID)[1:]...)
	for _, tc := range []struct {
		name    string
		id      []byte
		compose string
		want    string
	}{
		{"version 3 without GPUs", hexID(v3GatewayMRConfigID), v3Compose, ""},
		{"version 1", v1, v3Compose, ""},
		{"version 3 of a launch with GPUs", hexID(v3MRConfigID), v3Compose, "does not bind the MrConfigV3 document"},
		{"version 3 of another compose", hexID(v3GatewayMRConfigID), strings.Replace(v3Compose, `"name":"t"`, `"name":"u"`, 1), "does not bind the MrConfigV3 document"},
		{"version 2", v2, v3Compose, "MRConfigID version 2 is not supported"},
		{"zero bytes", make([]byte, 48), v3Compose, "MRConfigID version 0 is not supported"},
		{"empty", nil, v3Compose, "MRConfigID is empty"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := VerifyGatewayComposeBinding(tc.compose, v3GoodEvents(), tc.id)
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

// The detail of a passed gateway compose binding names the MRConfigID
// version that it checked.
func TestGatewayComposeBindingDetail(t *testing.T) {
	for _, tc := range []struct {
		id   string
		want string
	}{
		{v3GatewayMRConfigID, "gateway MRConfigID (version 3) binds the dstack launch document with sha256(app_compose)"},
		{"01" + v3ComposeHash + strings.Repeat("00", 15), "gateway sha256(app_compose) matches MRConfigID"},
	} {
		id, _ := hex.DecodeString(tc.id)
		if got := gatewayComposeBindingDetail(&TDXVerifyResult{MRConfigID: id}); got != tc.want {
			t.Errorf("version %d: detail %q, want %q", id[0], got, tc.want)
		}
	}
}
