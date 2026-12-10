package aci

import (
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

// custodyRefusalCase describes one change to a valid keysetFixture and the
// error that verifyKeyCustody returns for it.
type custodyRefusalCase struct {
	name   string
	mutate func(t *testing.T, fx *aciTestFixture)
	want   string
}

// verifyFixtureCustody runs verifyKeyCustody with the fixture's own
// KMS root and app id as the one accepted pair.
func verifyFixtureCustody(fx *aciTestFixture) (string, error) {
	return verifyKeyCustody(fx.custody, fx.signingKey, fx.appID, []GatewayIdentity{{KMSRoot: fx.rootHex, AppID: fx.appIDHex}})
}

// TestVerifyKeyCustodyAcceptsValidChain checks that the unmodified fixture
// passes and that the detail names the accepted root and app.
func TestVerifyKeyCustodyAcceptsValidChain(t *testing.T) {
	fx := keysetFixture(t)
	detail, err := verifyFixtureCustody(&fx)
	if err != nil {
		t.Fatalf("valid chain refused: %v", err)
	}
	if !strings.Contains(detail, "custody chain verified to accepted KMS root ("+fx.rootHex[:16]) || !strings.Contains(detail, fx.appIDHex[:16]) {
		t.Fatalf("detail = %q", detail)
	}
}

// TestVerifyKeyCustodyRefusesBadChain checks each refusal of the custody
// chain verification, with the error that names the cause.
func TestVerifyKeyCustodyRefusesBadChain(t *testing.T) {
	otherKey := func(t *testing.T) *secp256k1.PrivateKey {
		t.Helper()
		k, err := secp256k1.GeneratePrivateKey()
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	for _, tc := range []custodyRefusalCase{
		{"provider is not dstack-kms", func(_ *testing.T, fx *aciTestFixture) { fx.custody.Provider = "other" }, `unsupported key custody provider "other"`},
		{"app id is empty", func(_ *testing.T, fx *aciTestFixture) { fx.appID = nil }, "no app-id event"},
		{"app id is not accepted", func(_ *testing.T, fx *aciTestFixture) { fx.appIDHex = "00" }, "is not an accepted private-ai-gateway app id"},
		{"custody entry is duplicated", func(_ *testing.T, fx *aciTestFixture) {
			fx.custody.Keys = append(fx.custody.Keys, fx.custody.Keys[0])
		}, "multiple key custody entries"},
		{"custody entry is missing", func(_ *testing.T, fx *aciTestFixture) { fx.custody.Keys = nil }, "no key custody entry with purpose"},
		{"custody public key is not hex", func(_ *testing.T, fx *aciTestFixture) { fx.custody.Keys[0].PublicKey = "zz" }, "decode custody public_key"},
		{"signing key is empty", func(_ *testing.T, fx *aciTestFixture) { fx.signingKey = "" }, "signing key is empty or not valid hex"},
		{"signing key is not hex", func(_ *testing.T, fx *aciTestFixture) { fx.signingKey = "zz" }, "signing key is empty or not valid hex"},
		{"custody public key differs from the signing key", func(t *testing.T, fx *aciTestFixture) {
			t.Helper()
			fx.custody.Keys[0].PublicKey = hex.EncodeToString(otherKey(t).PubKey().SerializeUncompressed())
		}, "custody e2ee public_key does not match the signing key"},
		{"kms public key is not hex", func(_ *testing.T, fx *aciTestFixture) { fx.custody.Keys[0].KMSPublicKey = "zz" }, "kms_public_key: not valid hex"},
		{"kms public key is not a point", func(_ *testing.T, fx *aciTestFixture) {
			fx.custody.Keys[0].KMSPublicKey = "02" + strings.Repeat("00", 32)
		}, "kms_public_key: not a valid secp256k1 public key"},
		{"kms public key is another key", func(t *testing.T, fx *aciTestFixture) {
			t.Helper()
			fx.custody.Keys[0].KMSPublicKey = hex.EncodeToString(otherKey(t).PubKey().SerializeCompressed())
		}, "custody kms_public_key does not match the signing key"},
		{"signing key is not a point", func(_ *testing.T, fx *aciTestFixture) {
			fx.signingKey = "04aabb"
			fx.custody.Keys[0].PublicKey = "04aabb"
		}, "signing key: not a valid secp256k1 public key"},
		{"chain has one signature", func(_ *testing.T, fx *aciTestFixture) {
			fx.custody.Keys[0].SignatureChain = fx.custody.Keys[0].SignatureChain[:1]
		}, "signature_chain must contain 2 signatures, got 1"},
		{"purpose signature is not hex", func(_ *testing.T, fx *aciTestFixture) { fx.custody.Keys[0].SignatureChain[0] = "zz" }, "decode signature_chain[0]"},
		{"purpose signature is short", func(_ *testing.T, fx *aciTestFixture) { fx.custody.Keys[0].SignatureChain[0] = "00" }, "recoverable signature must be 65 bytes, got 1"},
		{"root signature is not hex", func(_ *testing.T, fx *aciTestFixture) { fx.custody.Keys[0].SignatureChain[1] = "zz" }, "decode signature_chain[1]"},
		{"root signature is all zeros", func(_ *testing.T, fx *aciTestFixture) {
			fx.custody.Keys[0].SignatureChain[1] = strings.Repeat("00", 65)
		}, "recover KMS root from app signature"},
		{"root is not accepted", func(_ *testing.T, fx *aciTestFixture) { fx.rootHex = "03" + strings.Repeat("11", 32) }, "is not an accepted dstack-KMS root"},
		{"app id differs from the signed one", func(_ *testing.T, fx *aciTestFixture) {
			fx.appID = append([]byte(nil), fx.appID...)
			fx.appID[0] ^= 1
			fx.appIDHex = hex.EncodeToString(fx.appID)
		}, "is not an accepted dstack-KMS root"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := keysetFixture(t)
			tc.mutate(t, &fx)
			detail, err := verifyFixtureCustody(&fx)
			if err == nil || !strings.Contains(err.Error(), tc.want) || detail != "" {
				t.Fatalf("detail = %q, err = %v; want error containing %q", detail, err, tc.want)
			}
		})
	}
}

// TestVerifyKeysetRefusesUnboundServedKeyset checks that verifyKeyset
// reports an error and no digest match when the served keyset object is not
// recorded, or does not hold the typed members teep decided on.
func TestVerifyKeysetRefusesUnboundServedKeyset(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(fx *aciTestFixture)
		want   string
	}{
		{"served keyset is not recorded", func(fx *aciTestFixture) { fx.keyset.served = nil }, "served keyset: not recorded"},
		{"served keyset failed to parse", func(fx *aciTestFixture) {
			fx.keyset.served, fx.keyset.servedErr = nil, errors.New("boom")
		}, "served keyset: boom"},
		{"served keyset lacks a typed member", func(fx *aciTestFixture) {
			delete(fx.keyset.served, "not_after")
		}, "workload_keyset.not_after: not in the served object"},
		{"served list is shorter", func(fx *aciTestFixture) {
			fx.keyset.served["e2ee_public_keys"] = []any{}
		}, "workload_keyset.e2ee_public_keys: the served list differs in length"},
		{"served list is not a list", func(fx *aciTestFixture) {
			fx.keyset.served["e2ee_public_keys"] = "x"
		}, "workload_keyset.e2ee_public_keys: the served list differs in length"},
		{"served value differs", func(fx *aciTestFixture) {
			fx.keyset.served["not_after"] = uint64(1)
		}, "workload_keyset.not_after: the served value differs from the decoded value"},
		{"served value is a float", func(fx *aciTestFixture) {
			fx.keyset.served["not_after"] = 1.5
		}, "float64 not allowed"},
		{"not_after is not a number", func(fx *aciTestFixture) { fx.keyset.NotAfter = "abc" }, "parse not_after"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := keysetFixture(t)
			tc.mutate(&fx)
			result := fx.run()
			if result.Err == nil || !strings.Contains(result.Err.Error(), tc.want) || result.KeysetDigestMatch {
				t.Fatalf("result = %+v; want an error containing %q and no digest match", result, tc.want)
			}
		})
	}
}

// TestVerifyKeysetReportsFailureDetails checks that the detail of a keyset
// with several failed checks names each failed check, and that no failed
// check is reported as passed.
func TestVerifyKeysetReportsFailureDetails(t *testing.T) {
	fx := keysetFixture(t)
	other := "app-id:0xdeadbeef"
	fx.keyset.Subject = &other
	fx.keyset.NotAfter = "1000"
	fx.keyset.E2EEPublicKeys = nil
	setServed(t, fx.keyset)
	fx.custody.Provider = "other"
	result := verifyKeyset(fx.keyset, fx.custody, "sha256:00", fx.signingKey, fx.appID, fixtureNow, []GatewayIdentity{{KMSRoot: fx.rootHex, AppID: fx.appIDHex}})
	if result.Err != nil {
		t.Fatalf("unexpected error: %v", result.Err)
	}
	for _, want := range []string{"keyset digest mismatch", "signing key is not in the keyset", "key custody: unsupported key custody provider", "keyset subject:", "keyset expired"} {
		if !strings.Contains(result.Detail, want) {
			t.Errorf("detail %q lacks %q", result.Detail, want)
		}
	}
	if result.CustodyChainValid || result.GatewayIdentityValid || result.KeysetNotExpired || result.SigningKeyInKeyset || result.KeysetDigestMatch {
		t.Errorf("a failed check is reported as passed: %+v", result)
	}
}

// TestKeysetContainsE2EEKeyRefusesUnusableKeys checks that an empty or
// undecodable signing key, a key entry of another suite, and an entry with
// bad hex or a different length match nothing.
func TestKeysetContainsE2EEKeyRefusesUnusableKeys(t *testing.T) {
	fx := keysetFixture(t)
	good := fx.keyset.E2EEPublicKeys[0]
	if !keysetContainsE2EEKey(fx.keyset, fx.signingKey) {
		t.Fatal("the fixture's own signing key is not found")
	}
	for _, key := range []string{"", "zz"} {
		if keysetContainsE2EEKey(fx.keyset, key) {
			t.Errorf("signing key %q matched", key)
		}
	}
	for name, entry := range map[string]aciKey{
		"other suite":      {Algo: "other", PublicKey: good.PublicKey},
		"entry is not hex": {Algo: good.Algo, PublicKey: "zz"},
		"entry is shorter": {Algo: good.Algo, PublicKey: good.PublicKey[:len(good.PublicKey)-2]},
	} {
		fx.keyset.E2EEPublicKeys = []aciKey{entry}
		if keysetContainsE2EEKey(fx.keyset, fx.signingKey) {
			t.Errorf("%s: signing key matched", name)
		}
	}
}

// TestVerifyKeysetSubjectRefusesOtherApp checks the subject rule: null
// passes, the accepted app id passes, any other subject fails.
func TestVerifyKeysetSubjectRefusesOtherApp(t *testing.T) {
	appID := []byte{0xab, 0xcd}
	good, bad := "app-id:0xabcd", "app-id:0xabce"
	if err := verifyKeysetSubject(nil, appID); err != nil {
		t.Errorf("null subject: %v", err)
	}
	if err := verifyKeysetSubject(&good, appID); err != nil {
		t.Errorf("accepted subject: %v", err)
	}
	if err := verifyKeysetSubject(&bad, appID); err == nil || !strings.Contains(err.Error(), "does not name the accepted app id") {
		t.Errorf("other subject: err = %v", err)
	}
}

// TestKeysetNotExpiredRefusesUnparseableNotAfter checks that a not_after that
// is not a number counts as expired and says why.
func TestKeysetNotExpiredRefusesUnparseableNotAfter(t *testing.T) {
	for _, na := range []string{"abc", "-1", "1e400", "99999999999999999999999"} {
		ok, detail := keysetNotExpired(na, fixtureNow)
		if ok || !strings.Contains(detail, "not_after") {
			t.Errorf("keysetNotExpired(%q) = %v %q; want a refusal that names not_after", na, ok, detail)
		}
	}
}

// TestVerifyKeysetRawRefusesBadEventLog checks that VerifyKeyset returns the
// event log error, and that a missing custody structure fails closed.
func TestVerifyKeysetRawRefusesBadEventLog(t *testing.T) {
	fx := keysetFixture(t)
	runtime := func(payload string) attestation.EventLogEntry {
		return attestation.EventLogEntry{IMR: 3, EventType: attestation.DstackRuntimeEventType, Event: "app-id", EventPayload: payload}
	}
	raw := &attestation.RawAttestation{
		BackendFormat:           attestation.FormatACI1,
		ACIWorkloadKeyset:       fx.keyset,
		ACIKeyCustody:           fx.custody,
		ACIWorkloadKeysetDigest: fx.digest,
		SigningKey:              fx.signingKey,
		GatewayEventLog:         []attestation.EventLogEntry{runtime("zz")},
	}
	if result := VerifyKeyset(raw, fixtureNow, GatewayPins()); result == nil || result.Err == nil || !strings.Contains(result.Err.Error(), "decode app-id event payload") {
		t.Errorf("bad payload: result = %+v", result)
	}
	raw.GatewayEventLog = []attestation.EventLogEntry{runtime("1122"), runtime("3344")}
	if result := VerifyKeyset(raw, fixtureNow, GatewayPins()); result == nil || result.Err == nil || !strings.Contains(result.Err.Error(), "multiple app-id events") {
		t.Errorf("duplicate app id: result = %+v", result)
	}
	raw.ACIKeyCustody = nil
	if result := VerifyKeyset(raw, fixtureNow, GatewayPins()); result == nil || result.Err == nil || !strings.Contains(result.Err.Error(), "key custody not available") {
		t.Errorf("missing custody: result = %+v", result)
	}
}

// TestRecoverK256AndCompressedK256HexRefuseBadInput checks the refusals of
// the key helpers.
func TestRecoverK256AndCompressedK256HexRefuseBadInput(t *testing.T) {
	if _, err := recoverK256([]byte("m"), make([]byte, 64)); err == nil || !strings.Contains(err.Error(), "must be 65 bytes, got 64") {
		t.Errorf("short signature: err = %v", err)
	}
	if pub, err := recoverK256([]byte("m"), make([]byte, 65)); err == nil || pub != nil {
		t.Errorf("all-zero signature: pub = %v, err = %v", pub, err)
	}
	if _, err := compressedK256Hex("zz"); err == nil || !strings.Contains(err.Error(), "not valid hex") {
		t.Errorf("non-hex key: err = %v", err)
	}
	if _, err := compressedK256Hex("04aabb"); err == nil || !strings.Contains(err.Error(), "not a valid secp256k1 public key") {
		t.Errorf("short key: err = %v", err)
	}
}

// TestCanonicalizeEscapesAndRefusals checks the RFC 8785 escapes of control
// characters, and that a float or an unsupported type fails at any depth.
func TestCanonicalizeEscapesAndRefusals(t *testing.T) {
	got, err := canonicalize("a\b\f\r\x01\x1f\u007fé")
	if err != nil || string(got) != "\"a\\b\\f\\r\\u0001\\u001f\u007fé\"" {
		t.Fatalf("canonicalize string = %q, %v", got, err)
	}
	for name, v := range map[string]any{
		"float in a list":       []any{1.5},
		"float in an object":    map[string]any{"a": 1.5},
		"unsupported type":      struct{}{},
		"unsupported in a list": []any{struct{}{}},
	} {
		if out, err := canonicalize(v); err == nil || out != nil {
			t.Errorf("%s: out = %q, err = %v; want a refusal", name, out, err)
		}
	}
}
