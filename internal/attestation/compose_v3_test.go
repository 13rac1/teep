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
	for _, tc := range []struct {
		name, compose string
		gpu           bool
		want          string
	}{
		{"GPU launch", v3Compose, true, `{"app_id":"` + strings.Repeat("11", 20) + `","compose_hash":"` + v3ComposeHash + `","gpu_policy_hash":"` + strings.Repeat("55", 32) + `","init_script_hashes":` + v3InitHashes + `,` + tail},
		{"no GPU", v3Compose, false, `{"app_id":"` + strings.Repeat("11", 20) + `","compose_hash":"` + v3ComposeHash + `","init_script_hashes":` + v3InitHashes + `,` + tail},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := mrConfigV3Document(tc.compose, v3GoodEvents(), tc.gpu)
			if err != nil {
				t.Fatal(err)
			}
			if string(doc) != tc.want {
				t.Errorf("document\n got %s\nwant %s", doc, tc.want)
			}
		})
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
	if err := VerifyComposeBindingV3(v3Compose, v3GoodEvents(), true, id); err != nil {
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
