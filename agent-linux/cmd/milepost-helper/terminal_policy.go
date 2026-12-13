package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"unicode/utf8"
)

const terminalPolicyPath = "/etc/milepost-agent/terminal-policy.json"

var errTerminalData = errors.New("invalid terminal data")

// Struct decoding alone accepts duplicate keys and case-insensitive matches.
func terminalObject(data []byte) (map[string]json.RawMessage, error) {
	return readTerminalObject(data, false)
}

func readTerminalObject(data []byte, enrollment bool) (map[string]json.RawMessage, error) {
	d := json.NewDecoder(bytes.NewReader(data))
	t, err := d.Token()
	if !utf8.Valid(data) || err != nil || t != json.Delim('{') {
		return nil, errTerminalData
	}
	fields := make(map[string]json.RawMessage)
	for d.More() {
		key, err := d.Token()
		k, ok := key.(string)
		var v json.RawMessage
		if err != nil || !ok || d.Decode(&v) != nil {
			return nil, errTerminalData
		}
		if fields[k] != nil {
			if !enrollment || k != "agent_id" {
				return nil, errTerminalData
			}
			// An ambiguous ID invalidates the binding, but the replacement token is still needed.
			v = json.RawMessage("null")
		}
		fields[k] = v
	}
	if t, err = d.Token(); err != nil || t != json.Delim('}') || d.Decode(new(any)) != io.EOF {
		return nil, errTerminalData
	}
	return fields, nil
}

func terminalField(fields map[string]json.RawMessage, key string, dst any) bool {
	v := fields[key]
	return v != nil && !bytes.Equal(v, []byte("null")) && json.Unmarshal(v, dst) == nil
}

func parseTerminalPolicy(data []byte) (bool, error) {
	if len(data) > 4096 {
		return false, errTerminalData
	}
	f, err := terminalObject(data)
	var schema string
	var allow bool
	if err != nil || !terminalField(f, "schema", &schema) || schema != "milepost.linux_terminal_policy.v1" || !terminalField(f, "allow_terminal", &allow) {
		return false, errTerminalData
	}
	return allow, nil
}
