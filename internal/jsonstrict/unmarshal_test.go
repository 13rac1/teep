package jsonstrict

import (
	"bytes"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"testing"
)

type inner struct {
	Name string `json:"name"`
	Opt  string `json:"opt,omitempty"`
}

type outer struct {
	ID    string  `json:"id"`
	Inner inner   `json:"inner"`
	Items []inner `json:"items"`
}

// Unknown and missing fields are reported at every depth as dotted paths;
// top-level fields keep their bare names.
func TestUnmarshalNestedPaths(t *testing.T) {
	var v outer
	unknown, missing, err := Unmarshal([]byte(`{"extra":1,"inner":{"x":2},"items":[{"name":"a"},{"y":3}]}`), &v)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"extra", "inner.x", "items[1].y"}; !slices.Equal(unknown, want) {
		t.Errorf("unknown = %v, want %v", unknown, want)
	}
	if want := []string{"id", "inner.name", "items[1].name"}; !slices.Equal(missing, want) {
		t.Errorf("missing = %v, want %v", missing, want)
	}
}

// Duplicate members, also differently escaped ones and nested ones, and
// invalid UTF-8 fail the decode.
func TestUnmarshalStructuralErrors(t *testing.T) {
	for _, input := range []string{
		`{"id":"a","id":"b","inner":{"name":"n"},"items":[]}`,
		`{"id":"a","id":"b","inner":{"name":"n"},"items":[]}`,
		`{"id":"a","inner":{"name":"n","name":"m"},"items":[]}`,
		`{"id":"a","extra":{"k":1,"k":2},"inner":{"name":"n"},"items":[]}`,
		"{\"id\":\"\xff\",\"inner\":{\"name\":\"n\"},\"items\":[]}",
	} {
		var v outer
		if _, _, err := Unmarshal([]byte(input), &v); err == nil {
			t.Errorf("accepted %q", input)
		}
	}
}

func TestDottedPath(t *testing.T) {
	for in, want := range map[string]string{
		`["a"]`:                "a",
		`["a"]["b"]`:           "a.b",
		`["items"][0]["name"]`: "items[0].name",
		`["a.b"]`:              "a.b",
		`["q\"t"]`:             `q"t`,
		`not-a-path`:           "not-a-path",
		`["unterminated`:       `["unterminated`,
		`[x]`:                  "[x]",
	} {
		if got := dottedPath(in); got != want {
			t.Errorf("dottedPath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestUnmarshalWarnBounds(t *testing.T) {
	t.Parallel()

	t.Run("unknown fields capped with omitted count", func(t *testing.T) {
		t.Parallel()
		// Prefix with "0" so longKey sorts first, before exactKey and u_*,
		// ensuring it is rejected by the byte-length check rather than count.
		longKey := "0" + strings.Repeat("z", maxWarnFieldPathBytes)
		exactKey := "a" + strings.Repeat("b", maxWarnFieldPathBytes-1)
		var b strings.Builder
		b.WriteString(`{"id":"1","inner":{"name":"n"},"items":[],"`)
		b.WriteString(longKey)
		b.WriteString(`":1,"`)
		b.WriteString(exactKey)
		b.WriteString(`":1`)
		for i := range maxWarnFieldPaths + 4 {
			fmt.Fprintf(&b, `,"u_%03d":1`, i)
		}
		b.WriteByte('}')

		var logs bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&logs, nil))

		var v outer
		unknown, missing, err := unmarshalWarn(logger, []byte(b.String()), &v, "unknown test")
		if err != nil {
			t.Fatalf("unmarshalWarn: %v", err)
		}
		if len(missing) != 0 {
			t.Errorf("missing = %v, want empty", missing)
		}
		// 1 longKey + 1 exactKey + (maxWarnFieldPaths + 4) u_* = maxWarnFieldPaths + 6.
		if want := maxWarnFieldPaths + 6; len(unknown) != want {
			t.Errorf("len(unknown) = %d, want %d (callers receive full slice)", len(unknown), want)
		}
		out := logs.String()
		if strings.Contains(out, longKey) {
			t.Error("log output retained an oversized field path")
		}
		if !strings.Contains(out, exactKey) {
			t.Error("log output dropped an exact-bound 256-byte path")
		}
		if !strings.Contains(out, "truncated=true") || !strings.Contains(out, "omitted=6") {
			t.Errorf("log output missing truncated=true omitted=6: %q", out)
		}
		if strings.Contains(out, fmt.Sprintf("u_%03d", maxWarnFieldPaths-1)) {
			t.Errorf("log output exceeded %d retained paths: %q", maxWarnFieldPaths, out)
		}
	})

	t.Run("oversized single unknown field omitted", func(t *testing.T) {
		t.Parallel()
		longKey := strings.Repeat("k", maxWarnFieldPathBytes+1)
		payload := `{"id":"1","inner":{"name":"n"},"items":[],"` + longKey + `":1}`

		var logs bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&logs, nil))

		var v outer
		unknown, missing, err := unmarshalWarn(logger, []byte(payload), &v, "single oversize test")
		if err != nil {
			t.Fatalf("unmarshalWarn: %v", err)
		}
		if len(missing) != 0 {
			t.Errorf("missing = %v, want empty", missing)
		}
		if !slices.Equal(unknown, []string{longKey}) {
			t.Errorf("unknown = %v, want [%q]", unknown, longKey)
		}
		out := logs.String()
		if strings.Contains(out, longKey) {
			t.Error("log output retained an oversized field path")
		}
		if !strings.Contains(out, "fields=[]") || !strings.Contains(out, "truncated=true") || !strings.Contains(out, "omitted=1") {
			t.Errorf("log output missing fields=[] truncated=true omitted=1: %q", out)
		}
	})

	t.Run("missing fields capped with omitted count", func(t *testing.T) {
		t.Parallel()
		const itemCount = maxWarnFieldPaths + 3
		var b strings.Builder
		b.WriteString(`{"id":"1","inner":{"name":"n"},"items":[`)
		for i := range itemCount {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(`{}`)
		}
		b.WriteString(`]}`)

		var logs bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&logs, nil))

		var v outer
		unknown, missing, err := unmarshalWarn(logger, []byte(b.String()), &v, "missing test")
		if err != nil {
			t.Fatalf("unmarshalWarn: %v", err)
		}
		if len(unknown) != 0 {
			t.Errorf("unknown = %v, want empty", unknown)
		}
		if len(missing) != itemCount {
			t.Errorf("len(missing) = %d, want %d (callers receive full slice)", len(missing), itemCount)
		}
		out := logs.String()
		if !strings.Contains(out, `msg="missing JSON fields"`) {
			t.Errorf("expected missing JSON fields warning, got: %q", out)
		}
		if !strings.Contains(out, "truncated=true") || !strings.Contains(out, "omitted=3") {
			t.Errorf("log output missing truncated=true omitted=3: %q", out)
		}
	})

	t.Run("within bounds omits truncation attributes", func(t *testing.T) {
		t.Parallel()
		var logs bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&logs, nil))

		var v outer
		_, _, err := unmarshalWarn(logger, []byte(`{"extra":1,"inner":{"name":"n"},"items":[]}`), &v, "small test")
		if err != nil {
			t.Fatalf("unmarshalWarn: %v", err)
		}
		out := logs.String()
		if strings.Contains(out, "truncated=") || strings.Contains(out, "omitted=") {
			t.Errorf("within-bounds warning should not include truncation attrs: %q", out)
		}
	})
}
