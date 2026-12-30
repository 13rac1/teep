package jsonstrict

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"

	strict "github.com/13rac1/jsonstrict"
)

// ErrCaseFold is wrapped when a JSON object contains a key that matches a
// canonical field name only under case folding.
var ErrCaseFold = errors.New("ambiguous field name")

// UnmarshalObject decodes exact supported field names and returns unknown paths.
// Callers must bound data. Required fields cannot be absent, and supported fields
// cannot be null unless listed in nullable. Duplicate members at any depth fail,
// including within unknown additions. Nested decoders remain independently safe.
func UnmarshalObject(data []byte, target any, path string, nullable ...string) ([]string, error) {
	data = bytes.TrimSpace(data)
	if len(data) == 0 || data[0] != '{' {
		return nil, fmt.Errorf("%s: expected JSON object", path)
	}
	result, err := strict.Unmarshal(data, target)
	if _, ok := errors.AsType[*strict.CaseFoldError](err); ok {
		return nil, fmt.Errorf("%s: ambiguous JSON document: %w: %w", path, ErrCaseFold, err)
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := structuralError(&result); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	known := make(map[string]bool)
	for _, field := range reflect.VisibleFields(reflect.TypeOf(target).Elem()) {
		name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		if name != "" && name != "-" {
			known[name] = true
		}
	}
	var unknown []string
	for name, value := range fields {
		if !known[name] {
			unknown = append(unknown, path+"."+name)
			continue
		}
		if string(bytes.TrimSpace(value)) == "null" && !slices.Contains(nullable, name) {
			return unknown, fmt.Errorf("%s.%s: null is not permitted", path, name)
		}
	}
	slices.Sort(unknown)
	if len(result.Missing) != 0 {
		return unknown, fmt.Errorf("%s: missing required fields: %s", path, strings.Join(dottedPaths(result.Missing), ", "))
	}
	return unknown, nil
}

func structTypeForKeys(names []string) reflect.Type {
	rawType := reflect.TypeFor[json.RawMessage]()
	fields := make([]reflect.StructField, len(names))
	for i, name := range names {
		fields[i] = reflect.StructField{
			Name: fmt.Sprintf("F%d", i),
			Type: rawType,
			Tag:  reflect.StructTag(fmt.Sprintf(`json:"%s,omitempty"`, name)),
		}
	}
	return reflect.StructOf(fields)
}

// CheckCaseFold rejects a JSON object that contains any member whose
// case-folded form matches one of canonicalNames under a different spelling,
// using jsonstrict's *strict.CaseFoldError check. It also fails closed on
// non-objects, malformed JSON, trailing tokens, duplicate members, and
// invalid UTF-8.
func CheckCaseFold(data []byte, canonicalNames ...string) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return errors.New("expected JSON object")
	}
	var probe any
	if len(canonicalNames) == 0 {
		probe = &struct{}{}
	} else {
		probe = reflect.New(structTypeForKeys(canonicalNames)).Interface()
	}
	result, err := strict.Unmarshal(trimmed, probe)
	if _, ok := errors.AsType[*strict.CaseFoldError](err); ok {
		return fmt.Errorf("%w: %w", ErrCaseFold, err)
	}
	if err != nil {
		return err
	}
	return structuralError(&result)
}

// RawFields retains the exact member values of a bounded JSON object. Callers
// validate the known names and types with UnmarshalObject before use.
func RawFields(data []byte) (map[string]json.RawMessage, error) {
	if !json.Valid(data) {
		return nil, errors.New("invalid JSON object")
	}
	var obj struct {
		Fields map[string]json.RawMessage `json:"fields"`
	}
	unknown, _, err := Unmarshal(append(append([]byte(`{"fields":`), data...), '}'), &obj)
	if err != nil {
		return nil, err
	}
	if len(unknown) != 0 || obj.Fields == nil {
		return nil, errors.New("expected JSON object")
	}
	return obj.Fields, nil
}

// UnmarshalArray strictly decodes a bounded JSON array into a non-nil slice,
// enforcing duplicate-key, case-fold, and UTF-8 checks on every element.
func UnmarshalArray[T any](data []byte) ([]T, error) {
	if !json.Valid(data) {
		return nil, errors.New("invalid JSON array")
	}
	var obj struct {
		Items []T `json:"items"`
	}
	unknown, _, err := Unmarshal(append(append([]byte(`{"items":`), data...), '}'), &obj)
	if err != nil {
		return nil, err
	}
	if len(unknown) != 0 || obj.Items == nil {
		return nil, errors.New("expected JSON array")
	}
	return obj.Items, nil
}

// RawArray retains the exact elements of a bounded JSON array while enforcing
// strict duplicate-key and UTF-8 checks on every nested value.
func RawArray(data []byte) ([]json.RawMessage, error) {
	return UnmarshalArray[json.RawMessage](data)
}
