package main

import (
	"strings"
	"testing"
)

const terminalPolicyFixture = `{"schema":"milepost.linux_terminal_policy.v1","allow_terminal":true}`

func TestTerminalPolicy(t *testing.T) {
	with := func(value string) string { return strings.Replace(terminalPolicyFixture, "true", value, 1) }
	for _, tc := range []struct {
		body         string
		allow, valid bool
	}{
		{terminalPolicyFixture, true, true}, {with("false"), false, true},
		{with(`true,"future":{"value":1}`), true, true},
		{with("null"), false, false}, {with("1"), false, false}, {with(`"true"`), false, false},
		{with(`false,"allow_terminal":true`), false, false}, {with(`false,"allow_\u0074erminal":true`), false, false},
		{strings.Replace(terminalPolicyFixture, "allow_terminal", "Allow_Terminal", 1), false, false},
		{strings.Replace(terminalPolicyFixture, "v1", "v2", 1), false, false},
		{terminalPolicyFixture + "{}", false, false}, {"{}", false, false},
		{terminalPolicyFixture + strings.Repeat(" ", 4096), false, false},
	} {
		allow, err := parseTerminalPolicy([]byte(tc.body))
		if allow != tc.allow || (err == nil) != tc.valid {
			t.Errorf("unexpected policy result for %q", tc.body)
		}
	}
}
