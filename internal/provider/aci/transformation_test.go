package aci

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"testing"
)

func TestForwardedRequestHash(t *testing.T) {
	for _, tc := range []struct{ body, want string }{
		{`{"model":"m","messages":[],"provider":{"aci_session_ids":["x"]}}`, `{"messages":[],"model":"m"}`},
		{`{"provider":{"aci_session_ids":["x"],"region":"a"},"extra":"<b>"}`, `{"extra":"<b>","provider":{"region":"a"}}`},
	} {
		got, err := ForwardedRequestHash([]byte(tc.body))
		want := sha256.Sum256([]byte(tc.want))
		if err != nil || got == nil || subtle.ConstantTimeCompare(got[:], want[:]) != 1 {
			t.Error("unexpected digest after removing session pins")
		}
	}
	if got, err := ForwardedRequestHash([]byte(`{"provider":{"aci_session_ids":["x"]},"x":1e99}`)); err != nil || got != nil {
		t.Fatal("ambiguous serialization produced an expected hash")
	}
	for _, bad := range []string{`{}{`, `{"provider":0}`, `{}`, `{"provider":null}`, `{"provider":{"aci_session_ids":[]}}`, `{"x":1,"x":2}`} {
		if _, err := ForwardedRequestHash([]byte(bad)); err == nil {
			t.Error("accepted invalid request")
		}
	}
}

func TestSignedRequestTransformation(t *testing.T) {
	r, c := receiptFixture(t)
	if err := VerifyReceipt(r, c); err != nil {
		t.Fatal(err)
	}
	if r.TransformationVerified(c) {
		t.Fatal("the recorded final request differs from pin removal alone")
	}
	c.ForwardedHash = nil
	if r.TransformationVerified(c) {
		t.Fatal("verified a transformation without a local digest")
	}
	sum := sha256.Sum256([]byte(`{"messages":[]}`))
	c.ForwardedHash = &sum
	c.RequestHash = nil
	unbound := &Receipt{RequestForwarded: "sha256:" + hex.EncodeToString(sum[:])}
	if unbound.TransformationVerified(c) {
		t.Fatal("verified a transformation without a received request binding")
	}
}
