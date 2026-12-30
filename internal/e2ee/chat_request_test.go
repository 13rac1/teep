package e2ee

import (
	"testing"
)

func TestSingleEncryptedChatNearRequestAliases(t *testing.T) {
	pub, _ := ed25519KeyPairHex(t)
	key := testNearModelKey(t, pub)
	for _, fields := range []string{
		`"messages":[{"content":"ok"},{"Content":"clear"}]`,
		`"messages":[{"content":"ok"},{"Reasoning_content":"clear"}]`,
		`"messages":[{"content":"ok"},{"audio":{"Data":"clear"}}]`,
		`"messages":[{"content":"ok"},{"Tool_calls":[]}]`,
		`"messages":[{"content":"ok"},{"tool_calls":[{"Function":{}}]}]`,
		`"messages":[{"content":"ok"},{"tool_calls":[{"function":{"Arguments":"clear"}}]}]`,
		`"messages":[{"content":"ok"},{"function_call":{"Name":"clear"}}]`,
		`"messages":[{"content":"ok"}],"function_call":{"Name":"clear"}`,
		`"messages":[{"content":"ok"}],"tool_choice":{"Function":{"name":"clear"}}`,
		`"messages":[{"content":"ok"}],"tools":[{"function":{"Parameters":{}}}]`,
	} {
		out, s, err := EncryptChatMessagesNearCloud([]byte("{"+fields+"}"), key)
		if s != nil {
			s.Zero()
		}
		if err == nil || out != nil || s != nil {
			t.Errorf("accepted request alias in %s", fields)
		}
	}
	for _, selector := range []string{`"auto"`, `"none"`, `{"function":{"name":"run"}}`} {
		body := `{"messages":[{"content":"ok"},{"content":[{"type":"text","text":"ok"}],"function_call":"auto"}],"tool_choice":` + selector + `,"function_call":"none","tools":[{"function":{"parameters":{"properties":{"Content":{}}}}}],"extension":{"Messages":"ok"}}`
		if err := CheckSingleChatRequest([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
}
