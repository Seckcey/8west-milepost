package main

import (
	"os"
	"testing"
)

func TestTerminalPolicyInitShippedHash(t *testing.T) {
	b, err := os.ReadFile("../../packaging/helper-policy.json")
	if err != nil || !shippedHelperPolicy(b) {
		t.Fatal("append the shipped helper policy digest")
	}
	b[0] ^= 1
	if shippedHelperPolicy(b) {
		t.Fatal("accepted edited policy")
	}
}

func TestTerminalPolicyInitArgs(t *testing.T) {
	if !terminalPolicyInitArgs([]string{"--terminal-policy-init"}) {
		t.Fatal("init refused")
	}
	for _, args := range [][]string{nil, {"--terminal-policy-init=true"}, {"--terminal-policy-init", "extra"}, {"--terminal-runner", "--terminal-policy-init"}, {"--terminal-policy-init "}} {
		if terminalPolicyInitArgs(args) {
			t.Fatal("accepted inexact init form")
		}
	}
}
