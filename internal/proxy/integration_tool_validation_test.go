package proxy_test

import "testing"

func TestStreamToolIdentity(t *testing.T) {
	const first = `{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"one","type":"function","function":{"name":"get_weather","arguments":"{"}}]}}]}`
	for _, fragment := range []string{
		`{"index":0,"id":"other"}`,
		`{"index":0,"type":"other"}`,
		`{"index":1,"id":"one"}`,
		`{"index":0,"index":1}`,
		`{"id":"one"}`,
		`{"index":-1}`,
	} {
		if _, err := decodeStreamToolCallLeaves([]string{first, `{"choices":[{"delta":{"tool_calls":[` + fragment + `]}}]}`}); err == nil {
			t.Error("accepted ambiguous tool fragment")
		}
	}
	const last = `{"choices":[{"delta":{"tool_calls":[{"index":0,"id":null,"type":"function","function":{"name":null,"arguments":"\"location\":\"San Francisco\"}"}}]}}]}`
	calls, err := decodeStreamToolCallLeaves([]string{first, last})
	if err != nil || len(calls) != 1 {
		t.Fatal("rejected valid continuation")
	}
	assertToolCallLeavesPlaintext(t, "test", calls)
}

func TestToolCompletionBySelection(t *testing.T) {
	calls := []integrationToolCallLeaf{{ID: "id", Type: "function", Name: "get_weather", Arguments: `{"location":"San Francisco"}`}}
	for _, tc := range []struct {
		selection toolSelection
		reason    string
		ok        bool
	}{
		{namedTool, "stop", true}, {automaticTools, "stop", false}, {noTools, "stop", false},
		{namedTool, "tool_calls", true}, {automaticTools, "tool_calls", true}, {noTools, "tool_calls", false},
		{namedTool, "length", false}, {automaticTools, "length", false},
	} {
		_, err := completedIntegrationReply(tc.reason, false, calls, tc.selection)
		if (err == nil) != tc.ok {
			t.Errorf("wrong completion decision for selection %d", tc.selection)
		}
	}
}
