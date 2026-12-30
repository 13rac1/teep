package aci

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// liveReceiptDoc decodes testdata/receipt.json into a generic document that a
// test can change.
func liveReceiptDoc(t *testing.T) map[string]any {
	t.Helper()
	body, err := os.ReadFile("testdata/receipt.json")
	if err != nil {
		t.Fatal(err)
	}
	var d map[string]any
	if err := json.Unmarshal(body, &d); err != nil {
		t.Fatal(err)
	}
	return d
}

// receiptEvent returns the first event of the given type in a decoded receipt.
func receiptEvent(t *testing.T, d map[string]any, typ string) map[string]any {
	t.Helper()
	for _, e := range d["event_log"].([]any) {
		if m, ok := e.(map[string]any); ok && m["type"] == typ {
			return m
		}
	}
	t.Fatalf("the receipt has no %s event", typ)
	return nil
}

// TestParseReceiptNamesTheMalformedMember checks that ParseReceipt refuses
// each malformed receipt and that the error names the cause.
func TestParseReceiptNamesTheMalformedMember(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(t *testing.T, d map[string]any)
		want   string
	}{
		{"api_version is aci/2", func(_ *testing.T, d map[string]any) { d["api_version"] = "aci/2" }, `receipt api_version is "aci/2", want aci/1`},
		{"signature is missing", func(_ *testing.T, d map[string]any) { delete(d, "signature") }, "missing members"},
		{"receipt_id is empty", func(_ *testing.T, d map[string]any) { d["receipt_id"] = "" }, "needs a receipt_id, a key_id and a sha256"},
		{"key_id is empty", func(_ *testing.T, d map[string]any) { d["key_id"] = "" }, "needs a receipt_id, a key_id and a sha256"},
		{"keyset digest is uppercase", func(_ *testing.T, d map[string]any) {
			d["workload_keyset_digest"] = strings.ToUpper(d["workload_keyset_digest"].(string))
		}, "needs a receipt_id, a key_id and a sha256"},
		{"event_log is empty", func(_ *testing.T, d map[string]any) { d["event_log"] = []any{} }, "receipt has no events"},
		{"event is a number", func(_ *testing.T, d map[string]any) { d["event_log"] = append(d["event_log"].([]any), 5) }, "receipt event 7: not an object with a string type"},
		{"event type is empty", func(_ *testing.T, d map[string]any) {
			d["event_log"] = append(d["event_log"].([]any), map[string]any{"type": ""})
		}, "receipt event 7: not an object with a string type"},
		{"first event is another type", func(_ *testing.T, d map[string]any) {
			d["event_log"] = append([]any{map[string]any{"type": "route.selected"}}, d["event_log"].([]any)...)
		}, `receipt event 0 is "route.selected", want request.received`},
		{"request.forwarded appears twice", func(t *testing.T, d map[string]any) {
			t.Helper()
			d["event_log"] = append(d["event_log"].([]any), receiptEvent(t, d, "request.forwarded"))
		}, "request.forwarded appears twice"},
		{"response.returned appears twice", func(t *testing.T, d map[string]any) {
			t.Helper()
			d["event_log"] = append(d["event_log"].([]any), receiptEvent(t, d, "response.returned"))
		}, "response.returned appears twice"},
		{"body_hash is not a digest", func(t *testing.T, d map[string]any) {
			t.Helper()
			receiptEvent(t, d, "request.received")["body_hash"] = "sha256:abc"
		}, "request.received: body_hash is not sha256:<64 lowercase hex>"},
		{"body_hash is missing", func(t *testing.T, d map[string]any) {
			t.Helper()
			delete(receiptEvent(t, d, "response.returned"), "body_hash")
		}, "response.returned: missing members"},
		{"no response.returned", func(_ *testing.T, d map[string]any) {
			events := d["event_log"].([]any)
			d["event_log"] = events[:len(events)-1]
		}, "receipt has no response.returned event"},
		{"upstream result is missing", func(t *testing.T, d map[string]any) {
			t.Helper()
			delete(receiptEvent(t, d, "upstream.verified"), "result")
		}, "upstream.verified"},
		{"upstream result is unknown", func(t *testing.T, d map[string]any) {
			t.Helper()
			receiptEvent(t, d, "upstream.verified")["result"] = "skipped"
		}, `result "skipped" is not verified or failed`},
		{"verified event has a reason", func(t *testing.T, d map[string]any) {
			t.Helper()
			receiptEvent(t, d, "upstream.verified")["reason"] = "x"
		}, "member reason belongs to the other form of the event"},
		{"verified event has a null required", func(t *testing.T, d map[string]any) {
			t.Helper()
			receiptEvent(t, d, "upstream.verified")["required"] = nil
		}, "required is null"},
		{"verified session_id is not hex", func(t *testing.T, d map[string]any) {
			t.Helper()
			receiptEvent(t, d, "upstream.verified")["session_id"] = strings.Repeat("g", 64)
		}, "session_id is not 64 lowercase hex characters"},
		{"verified session_id is uppercase", func(t *testing.T, d map[string]any) {
			t.Helper()
			ev := receiptEvent(t, d, "upstream.verified")
			ev["session_id"] = strings.ToUpper(ev["session_id"].(string))
		}, "session_id is not 64 lowercase hex characters"},
		{"failed event has a session_id", func(t *testing.T, d map[string]any) {
			t.Helper()
			ev := receiptEvent(t, d, "upstream.verified")
			ev["result"], ev["reason"] = "failed", "x"
		}, "member session_id belongs to the other form of the event"},
		{"failed event has a null required", func(t *testing.T, d map[string]any) {
			t.Helper()
			ev := receiptEvent(t, d, "upstream.verified")
			delete(ev, "session_id")
			ev["result"], ev["reason"], ev["required"] = "failed", "x", nil
		}, "required is null"},
		{"failed event has no reason", func(t *testing.T, d map[string]any) {
			t.Helper()
			ev := receiptEvent(t, d, "upstream.verified")
			delete(ev, "session_id")
			ev["result"] = "failed"
		}, "missing members"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := liveReceiptDoc(t)
			tc.change(t, d)
			body, err := json.Marshal(d)
			if err != nil {
				t.Fatal(err)
			}
			r, err := ParseReceipt(body)
			if err == nil || !strings.Contains(err.Error(), tc.want) || r != nil {
				t.Fatalf("receipt = %v, err = %v; want error containing %q", r, err, tc.want)
			}
		})
	}
}

// TestParseReceiptRefusesBadDocument checks the refusals that depend on the
// bytes of the document, not on one member.
func TestParseReceiptRefusesBadDocument(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
		want string
	}{
		{"not JSON", "{", "receipt:"},
		{"an array", "[]", "receipt:"},
		{"larger than the limit", strings.Repeat(" ", MaxReceiptBytes+1), "receipt exceeds"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := ParseReceipt([]byte(tc.body))
			if err == nil || !strings.Contains(err.Error(), tc.want) || r != nil {
				t.Fatalf("receipt = %v, err = %v; want error containing %q", r, err, tc.want)
			}
		})
	}
}

// TestParseReceiptKeepsNullAndOtherEvents checks that a null chat_id and
// model read as empty, and that events of another type, which §7.4 lets
// have their own members, do not fail the receipt.
func TestParseReceiptKeepsNullAndOtherEvents(t *testing.T) {
	d := liveReceiptDoc(t)
	d["chat_id"], d["model"] = nil, nil
	d["event_log"] = append(d["event_log"].([]any), map[string]any{"type": "other.event", "anything": []any{1, 2}})
	body, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	r, err := ParseReceipt(body)
	if err != nil {
		t.Fatal(err)
	}
	if r.ChatID != "" || r.Model != "" || len(r.Upstream) != 1 || r.Upstream[0].Result != "verified" {
		t.Fatalf("receipt = %+v", r)
	}
	if r.RequestReceived == "" || r.RequestForwarded == "" || r.ResponseReturned == "" {
		t.Fatalf("body hashes = %q %q %q", r.RequestReceived, r.RequestForwarded, r.ResponseReturned)
	}
}

// TestVerifyReceiptRefusesBadReceiptKeys checks that the keyset's receipt keys
// are used only when exactly one ed25519 key of the right size names the
// receipt's key_id, and that a malformed signature fails.
func TestVerifyReceiptRefusesBadReceiptKeys(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(r *Receipt, c *ReceiptCheck)
		want   string
	}{
		{"key_id is listed twice", func(_ *Receipt, c *ReceiptCheck) { c.Keys = append(c.Keys, c.Keys[0]) }, "lists receipt key"},
		{"key is not ed25519", func(_ *Receipt, c *ReceiptCheck) { c.Keys[0].Algo = "secp256k1" }, "is secp256k1, not ed25519"},
		{"key is not hex", func(_ *Receipt, c *ReceiptCheck) { c.Keys[0].PublicKey = "zz" }, "is not a 32-byte ed25519 key"},
		{"key is too short", func(_ *Receipt, c *ReceiptCheck) { c.Keys[0].PublicKey = c.Keys[0].PublicKey[:62] }, "is not a 32-byte ed25519 key"},
		{"signature is not hex", func(r *Receipt, _ *ReceiptCheck) { r.Signature = "zz" }, "receipt signature is not 64 bytes of hex"},
		{"signature is too short", func(r *Receipt, _ *ReceiptCheck) { r.Signature = r.Signature[:126] }, "receipt signature is not 64 bytes of hex"},
		{"keyset has no keys", func(_ *Receipt, c *ReceiptCheck) { c.Keys = nil }, "keyset has no receipt key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, c := receiptFixture(t)
			c.Keys = append(c.Keys[:0:0], c.Keys...)
			tc.change(r, c)
			err := VerifyReceipt(r, c)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want one containing %q", err, tc.want)
			}
		})
	}
}
