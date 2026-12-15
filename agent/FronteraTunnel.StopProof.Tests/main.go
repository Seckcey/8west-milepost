// Command frontera-stop-proof-synthetic verifies one offline synthetic proof over
// private stdin/stdout. It does not consume tickets or contact a network.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strconv"
	"unicode/utf8"
)

const (
	maxEnvelope = 8192
	maxBody     = 4096
	maxScope    = 4096
	maxSafeMs   = 1<<53 - 1
)

var rejected = errors.New("rejected synthetic Stop proof")
var rawURL = base64.RawURLEncoding.Strict()

type fields map[string]json.RawMessage

func exactObject(raw []byte, keys ...string) (fields, error) {
	if !utf8.Valid(raw) {
		return nil, rejected
	}
	allowed := make(map[string]bool, len(keys))
	for _, key := range keys {
		allowed[key] = true
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if open, err := dec.Token(); err != nil || open != json.Delim('{') {
		return nil, rejected
	}
	result := make(fields, len(keys))
	for dec.More() {
		token, err := dec.Token()
		key, validKey := token.(string)
		if err != nil || !validKey || !allowed[key] {
			return nil, rejected
		}
		delete(allowed, key)
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return nil, rejected
		}
		result[key] = value
	}
	if close, err := dec.Token(); err != nil || close != json.Delim('}') || len(allowed) != 0 {
		return nil, rejected
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, rejected
	}
	return result, nil
}

func (f fields) str(key string) string {
	var value string
	if raw := f[key]; len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &value) != nil {
		return ""
	}
	return value
}

func (f fields) ms(key string) int64 {
	n, err := strconv.ParseInt(string(f[key]), 10, 64)
	if err != nil || n <= 0 || n > maxSafeMs {
		return 0
	}
	return n
}

func decode(s string, max int) []byte {
	if s == "" || len(s) > rawURL.EncodedLen(max) {
		return nil
	}
	b, err := rawURL.DecodeString(s)
	if err != nil || rawURL.EncodeToString(b) != s {
		return nil
	}
	return b
}

func canonicalNonzero(s string, size int) bool {
	value := decode(s, size)
	return len(value) == size && !bytes.Equal(value, make([]byte, size))
}

func distinctKeys(keys ...string) bool {
	seen := make(map[string]bool, len(keys))
	for _, key := range keys {
		if !canonicalNonzero(key, ed25519.PublicKeySize) || seen[key] {
			return false
		}
		seen[key] = true
	}
	return true
}

func verifiedBody(raw []byte, authority ed25519.PublicKey) ([]byte, error) {
	envelope, err := exactObject(raw, "body", "signature")
	if err != nil {
		return nil, err
	}
	body := decode(envelope.str("body"), maxBody)
	sig := decode(envelope.str("signature"), ed25519.SignatureSize)
	if len(body) == 0 || !ed25519.Verify(authority, body, sig) {
		return nil, rejected
	}
	return body, nil
}

func verify(kind byte, scopeRaw, manifestRaw, noticeRaw []byte) (int64, error) {
	scope, err := exactObject(scopeRaw, "sid", "binding", "viewerOrigin", "hostOrigin",
		"authorityPublicKey", "hostKx", "hostSign", "hardExpiryMs")
	if err != nil {
		return 0, err
	}
	sid, binding := scope.str("sid"), scope.str("binding")
	viewer, host := scope.str("viewerOrigin"), scope.str("hostOrigin")
	authority, kx, sign := scope.str("authorityPublicKey"), scope.str("hostKx"), scope.str("hostSign")
	hard := scope.ms("hardExpiryMs")
	if !canonicalNonzero(sid, 16) || !canonicalNonzero(binding, 32) ||
		viewer == "" || host != "https://frontera-host.invalid" || viewer == host ||
		hard == 0 || !canonicalNonzero(authority, ed25519.PublicKeySize) {
		return 0, rejected
	}
	publicKey := ed25519.PublicKey(decode(authority, ed25519.PublicKeySize))
	body, err := verifiedBody(manifestRaw, publicKey)
	if err != nil {
		return 0, err
	}
	m, err := exactObject(body, "type", "sid", "binding", "purpose", "viewerOrigin", "hostOrigin",
		"viewerKx", "hostKx", "viewerSign", "hostSign", "hardExpiryMs")
	if err != nil || m.str("type") != "frontera-manifest-v2" || m.str("purpose") != "staff" ||
		m.str("sid") != sid || m.str("binding") != binding || m.str("viewerOrigin") != viewer ||
		m.str("hostOrigin") != host || m.ms("hardExpiryMs") != hard ||
		m.str("hostKx") != kx || m.str("hostSign") != sign ||
		!distinctKeys(authority, kx, sign, m.str("viewerKx"), m.str("viewerSign")) {
		return 0, rejected
	}
	manifestHash := sha256.Sum256(body)
	digest := rawURL.EncodeToString(manifestHash[:])
	notice, err := verifiedBody(noticeRaw, publicKey)
	if err != nil {
		return 0, err
	}
	switch kind {
	case 'S':
		s, err := exactObject(notice, "type", "digest", "challenge", "deadlineMs")
		deadline := s.ms("deadlineMs")
		if err != nil || s.str("type") != "frontera-stop-v2" || s.str("digest") != digest ||
			len(decode(s.str("challenge"), 32)) != 32 || deadline == 0 || deadline > hard {
			return 0, rejected
		}
		return deadline, nil
	case 'E', 'U':
		e, err := exactObject(notice, "type", "digest", "reason", "confirmed", "endedMs")
		ended := e.ms("endedMs")
		if err != nil || e.str("type") != "frontera-ended-v2" || e.str("digest") != digest ||
			ended == 0 || ended > hard {
			return 0, rejected
		}
		reason, confirmed := e.str("reason"), string(e["confirmed"])
		if (kind == 'E' && (reason != "stop_confirmed" || confirmed != "true" || ended == hard)) ||
			(kind == 'U' && (reason != "stop_unconfirmed" || confirmed != "false")) {
			return 0, rejected
		}
		return ended, nil
	default:
		return 0, rejected
	}
}

// Request: one operation byte, then three u32 LE length-prefixed frames (trusted
// scope JSON, raw Manifest envelope, raw Stop or Ended envelope), then EOF.
// Reply: the operation and one u64 LE authenticated timestamp, or failure (no reply).
func run(reader io.Reader, writer io.Writer) error {
	var kind [1]byte
	if _, err := io.ReadFull(reader, kind[:]); err != nil || (kind[0] != 'S' && kind[0] != 'E' && kind[0] != 'U' && kind[0] != 'V') {
		return rejected
	}
	scope, err := readFrame(reader, maxScope)
	if err != nil {
		return err
	}
	manifest, err := readFrame(reader, maxEnvelope)
	if err != nil {
		return err
	}
	notice, err := readFrame(reader, maxEnvelope)
	if err != nil {
		return err
	}
	var extra [1]byte
	if _, err := io.ReadFull(reader, extra[:]); err != io.EOF {
		return rejected
	}
	// The managed production-source checks inject only the primitive through
	// this test-only private operation. Go does not parse the managed proof for it.
	if kind[0] == 'V' {
		if len(scope) != ed25519.PublicKeySize || len(manifest) > maxBody || len(notice) != ed25519.SignatureSize ||
			!ed25519.Verify(ed25519.PublicKey(scope), manifest, notice) {
			return rejected
		}
		_, err := writer.Write(kind[:])
		return err
	}
	timestamp, err := verify(kind[0], scope, manifest, notice)
	if err != nil {
		return err
	}
	var reply [9]byte
	reply[0] = kind[0]
	binary.LittleEndian.PutUint64(reply[1:], uint64(timestamp))
	_, err = writer.Write(reply[:])
	return err
}

func readFrame(reader io.Reader, max uint32) ([]byte, error) {
	var header [4]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return nil, rejected
	}
	n := binary.LittleEndian.Uint32(header[:])
	if n == 0 || n > max {
		return nil, rejected
	}
	value := make([]byte, n)
	if _, err := io.ReadFull(reader, value); err != nil {
		return nil, rejected
	}
	return value, nil
}

func main() {
	if len(os.Args) != 1 || run(os.Stdin, os.Stdout) != nil {
		os.Exit(1)
	}
}
