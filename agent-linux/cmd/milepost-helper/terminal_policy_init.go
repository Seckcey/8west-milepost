package main

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
)

var shippedHelperPolicySHA256 = []string{"e7a5377ba2bfaf76bc172ef6a4ea2a94e47924a52ffe63148fb9cee8e4530560"}

func shippedHelperPolicy(data []byte) bool {
	sum := sha256.Sum256(data)
	return slices.Contains(shippedHelperPolicySHA256, hex.EncodeToString(sum[:]))
}

func terminalPolicyInitArgs(args []string) bool {
	return len(args) == 1 && args[0] == "--terminal-policy-init"
}
