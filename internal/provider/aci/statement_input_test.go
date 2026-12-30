package aci

import (
	"crypto/subtle"
	"testing"
	"time"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/jsonstrict"
)

// StatementSample contains public evidence for comparing signed REPORTDATA.
type StatementSample struct {
	Authority string    `json:"authority"`
	Time      time.Time `json:"time"`
	Nonce     string    `json:"nonce"`
	Quote     string    `json:"quote"`
	Data      struct {
		Keys aciWorkloadKeyset `json:"workload_keyset"`
	} `json:"attestation"`
	Digest string `json:"workload_keyset_digest"`
}

// StatementInput decodes the reduced samples without selecting a suite.
func StatementInput(t *testing.T, body []byte) (StatementSample, *attestation.RawAttestation) {
	t.Helper()
	var sample StatementSample
	if unknown, missing, err := jsonstrict.Unmarshal(body, &sample); err != nil || len(missing)+len(unknown) > 0 {
		t.Fatal("incomplete workload keyset")
	}
	ks := &sample.Data.Keys
	ks.served, ks.servedErr = servedKeyset(body)
	key, err := canonicalE2EEKey(ks)
	if err != nil {
		t.Fatal(err)
	}
	value, err := ks.digestValue()
	if err != nil {
		t.Fatal(err)
	}
	digest, err := jcsSHA256Hex(value)
	if err != nil || subtle.ConstantTimeCompare([]byte(digest), []byte(sample.Digest)) != 1 {
		t.Fatal("keyset digest mismatch")
	}
	return sample, &attestation.RawAttestation{SigningKey: key, ACIWorkloadKeyset: ks, ACIWorkloadKeysetDigest: sample.Digest}
}
