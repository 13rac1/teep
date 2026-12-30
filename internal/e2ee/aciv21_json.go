package e2ee

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math"
	"strconv"
	"unicode/utf16"

	"github.com/13rac1/teep/internal/jsonstrict"
)

const maxACISafeInteger = 1<<53 - 1

// ValidateACIJSON excludes ambiguous JSON before a map conversion or a
// canonical hash can erase information (§10.3). Callers bound the input.
func ValidateACIJSON(body []byte) error {
	if err := jsonstrict.ValidateUniqueFields(body); err != nil {
		return err
	}
	return validateACIValues(body)
}

// The caller has checked JSON syntax, unique members and UTF-8.
func validateACIValues(body []byte) error {
	if !validACIEscapes(body) {
		return errors.New("invalid E2EE v2.1 Unicode escape")
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return errors.New("invalid E2EE v2.1 JSON token")
		}
		switch v := tok.(type) {
		case float64:
			if math.Abs(v) > maxACISafeInteger {
				return errors.New("E2EE v2.1 number exceeds safe integer range")
			}
		case string:
			for _, r := range v {
				if (r >= 0xfdd0 && r <= 0xfdef) || r&0xffff >= 0xfffe {
					return errors.New("E2EE v2.1 JSON contains a Unicode noncharacter")
				}
			}
		}
	}
}

// encoding/json replaces unpaired UTF-16 surrogates with U+FFFD. Check
// escape pairs in the validated JSON before decoding any strings.
func validACIEscapes(body []byte) bool {
	for i := 0; i < len(body); i++ {
		if body[i] != '\\' {
			continue
		}
		i++
		if body[i] != 'u' {
			continue
		}
		v, err := strconv.ParseUint(string(body[i+1:i+5]), 16, 16)
		if err != nil {
			return false
		}
		i += 4
		if !utf16.IsSurrogate(rune(v)) {
			continue
		}
		if v > 0xdbff || i+6 >= len(body) || body[i+1] != '\\' || body[i+2] != 'u' {
			return false
		}
		lo, err := strconv.ParseUint(string(body[i+3:i+7]), 16, 16)
		if err != nil || lo < 0xdc00 || lo > 0xdfff {
			return false
		}
		i += 6
	}
	return true
}

// ACIv21Index uses the JSON numeric value of a nonnegative safe integer
// and otherwise the array position (§10.5). This includes 1.0 and 1e0.
func ACIv21Index(raw json.RawMessage, position int) uint64 {
	var index float64
	if len(raw) > 0 && !IsJSONNull(raw) && json.Unmarshal(raw, &index) == nil && index >= 0 && index <= maxACISafeInteger && math.Trunc(index) == index {
		return uint64(index)
	}
	if position < 0 {
		panic("negative ACI array position")
	}
	return uint64(position)
}
