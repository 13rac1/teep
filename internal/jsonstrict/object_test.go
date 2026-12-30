package jsonstrict

import (
	"errors"
	"strings"
	"sync"
	"testing"
)

func TestUnmarshalObjectBoundaries(t *testing.T) {
	for _, tc := range []struct {
		body    string
		valid   bool
		unknown int
	}{
		{`{"name":"valid"}`, true, 0},
		{`{"name":"valid","NAME":"overwrite"}`, false, 0}, // a case-folded alias is refused
		{`{"name":"valid","extra":{"x":1}}`, true, 1},
		{`{"name":"valid","extra":{"x":1,"x":2}}`, false, 0},
		{`{"name":"valid","\u006eame":"duplicate"}`, false, 0},
		{`{"NAME":"missing"}`, false, 0},
		{`{"name":null}`, false, 0},
		{`{"name":2}`, false, 0},
		{`null`, false, 0},
		{`[]`, false, 0},
		{`{"name":"valid"} {}`, false, 0},
	} {
		t.Run(tc.body, func(t *testing.T) {
			var value struct {
				Name string `json:"name"`
			}
			unknown, err := UnmarshalObject([]byte(tc.body), &value, "object")
			if (err == nil) != tc.valid {
				t.Fatalf("unexpected validity: %v", err)
			}
			if tc.valid && (value.Name != "valid" || len(unknown) != tc.unknown) {
				t.Fatal("supported value or diagnostics changed")
			}
		})
	}
}

func TestUnmarshalObjectConcurrentNullable(t *testing.T) {
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			var value struct {
				Name *string `json:"name"`
			}
			unknown, err := UnmarshalObject([]byte(`{"name":null,"extra":true}`), &value, "object", "name")
			if err != nil || value.Name != nil || len(unknown) != 1 || unknown[0] != "object.extra" {
				t.Errorf("nullable decode: %v %v", unknown, err)
			}
		})
	}
	wg.Wait()
}

func TestRawFieldsBoundaries(t *testing.T) {
	for _, tc := range []struct {
		body  string
		valid bool
	}{
		{`{"model":"a"}`, true},
		{`{}`, true},
		{`{"model":"a"},"injected":"b"`, false},
		{`{"model":"a"} {}`, false},
		{`{"a":1,"a":2}`, false},
		{`null`, false},
		{`[]`, false},
		{`"str"`, false},
		{``, false},
	} {
		t.Run(tc.body, func(t *testing.T) {
			fields, err := RawFields([]byte(tc.body))
			if (err == nil) != tc.valid {
				t.Fatalf("RawFields(%q) = (%v, %v), want valid=%v", tc.body, fields, err, tc.valid)
			}
		})
	}
}

func TestRawArrayBoundaries(t *testing.T) {
	for _, tc := range []struct {
		body  string
		valid bool
	}{
		{`[{"a":1}]`, true},
		{`[]`, true},
		{`[{"a":1}],"injected":"b"`, false},
		{`[{"a":1}] []`, false},
		{`[{"a":1,"a":2}]`, false},
		{`null`, false},
		{`{}`, false},
		{``, false},
	} {
		t.Run(tc.body, func(t *testing.T) {
			items, err := RawArray([]byte(tc.body))
			if (err == nil) != tc.valid {
				t.Fatalf("RawArray(%q) = (%v, %v), want valid=%v", tc.body, items, err, tc.valid)
			}
		})
	}
}

func TestUnmarshalArrayStrings(t *testing.T) {
	got, err := UnmarshalArray[string]([]byte(`["a","b"]`))
	if err != nil || len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Fatalf("UnmarshalArray valid = (%v, %v)", got, err)
	}
	empty, err := UnmarshalArray[string]([]byte(`[]`))
	if err != nil || empty == nil || len(empty) != 0 {
		t.Fatalf("UnmarshalArray empty = (%v, %v)", empty, err)
	}
	for _, bad := range []string{`null`, `{}`, `[1]`, `["a"],"extra":1`, `["a"] []`, ``} {
		if _, err := UnmarshalArray[string]([]byte(bad)); err == nil {
			t.Errorf("UnmarshalArray(%q) succeeded, want error", bad)
		}
	}
}

func TestCheckCaseFold(t *testing.T) {
	for _, tc := range []struct {
		name         string
		body         string
		canonical    []string
		wantErr      bool
		wantCaseFold bool
	}{
		{"exact", `{"content":"a","extra":1}`, []string{"content", "refusal"}, false, false},
		{"ascii_case_fold", `{"Content":"a"}`, []string{"content", "refusal"}, true, true},
		{"both_exact_and_folded", `{"content":"a","CONTENT":"b"}`, []string{"content"}, true, true},
		{"unicode_kelvin_sign", `{"\u212aey":"a"}`, []string{"key"}, true, true},
		{"unrelated_upper", `{"OTHER":"a"}`, []string{"content"}, false, false},
		{"empty_canonical", `{"Content":"a"}`, nil, false, false},
		{"malformed_json", `{"content":`, []string{"content"}, true, false},
		{"null", `null`, []string{"content"}, true, false},
		{"array", `[]`, []string{"content"}, true, false},
		{"primitive", `"str"`, []string{"content"}, true, false},
		{"empty_input", ``, []string{"content"}, true, false},
		{"trailing_tokens", `{"content":"a"} {}`, []string{"content"}, true, false},
		{"duplicate_keys", `{"extra":1,"extra":2}`, []string{"content"}, true, false},
		{"invalid_utf8", "{\"content\":\"\xff\"}", []string{"content"}, true, false},
		{"empty_canonical_malformed", `null`, nil, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := CheckCaseFold([]byte(tc.body), tc.canonical...)
			if (err != nil) != tc.wantErr {
				t.Fatalf("CheckCaseFold(%q) = %v, wantErr=%v", tc.body, err, tc.wantErr)
			}
			if tc.wantCaseFold && !errors.Is(err, ErrCaseFold) {
				t.Fatalf("CheckCaseFold(%q) error = %v, want errors.Is(ErrCaseFold)", tc.body, err)
			}
			if tc.wantErr && !tc.wantCaseFold && errors.Is(err, ErrCaseFold) {
				t.Fatalf("CheckCaseFold(%q) error = %v, unexpected ErrCaseFold", tc.body, err)
			}
		})
	}
}

func BenchmarkUnmarshalObject(b *testing.B) {
	for _, extra := range []string{"", `,"extra":true`} {
		b.Run(extra, func(b *testing.B) {
			data := []byte(`{"name":"` + strings.Repeat("x", 1024) + `"` + extra + `}`)
			b.ReportAllocs()
			for b.Loop() {
				var value struct {
					Name string `json:"name"`
				}
				if _, err := UnmarshalObject(data, &value, "object"); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
