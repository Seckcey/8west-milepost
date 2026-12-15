package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"maps"
	"testing"
)

const (
	testNow  int64 = 1700000000000
	testHard       = testNow + 10000
)

type testVector struct {
	key                          ed25519.PrivateKey
	scope, manifest, stop, ended map[string]any
}

func jsonBytes(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func signed(t *testing.T, key ed25519.PrivateKey, body []byte) []byte {
	t.Helper()
	return jsonBytes(t, map[string]string{
		"body": rawURL.EncodeToString(body), "signature": rawURL.EncodeToString(ed25519.Sign(key, body)),
	})
}

func fixture(t *testing.T) testVector {
	t.Helper()
	b64 := func(value byte, length int) string { return rawURL.EncodeToString(bytes.Repeat([]byte{value}, length)) }
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	scope := map[string]any{
		"sid": b64(1, 16), "binding": b64(2, 32), "hostKx": b64(3, 32), "hostSign": b64(4, 32),
		"authorityPublicKey": rawURL.EncodeToString(key.Public().(ed25519.PublicKey)), "hardExpiryMs": testHard,
		"viewerOrigin": "https://viewer.frontera.test:8443", "hostOrigin": "https://frontera-host.invalid",
	}
	manifest := maps.Clone(scope)
	delete(manifest, "authorityPublicKey")
	manifest["type"], manifest["purpose"] = "frontera-manifest-v2", "staff"
	manifest["viewerKx"], manifest["viewerSign"] = b64(5, 32), b64(6, 32)
	digest := sha256.Sum256(jsonBytes(t, manifest))
	stop := map[string]any{
		"type": "frontera-stop-v2", "digest": rawURL.EncodeToString(digest[:]),
		"challenge": b64(8, 32), "deadlineMs": testNow + 2200,
	}
	ended := map[string]any{
		"type": "frontera-ended-v2", "digest": stop["digest"], "reason": "stop_confirmed",
		"confirmed": true, "endedMs": testNow + 200,
	}
	return testVector{key: key, scope: scope, manifest: manifest, stop: stop, ended: ended}
}

func TestSignedProofs(t *testing.T) {
	f := fixture(t)
	body := append([]byte(" {\n "), jsonBytes(t, f.manifest)[1:]...)
	digest := sha256.Sum256(body)
	f.stop["digest"] = rawURL.EncodeToString(digest[:])
	f.ended["digest"] = f.stop["digest"]
	for _, test := range []struct {
		kind   byte
		notice map[string]any
		want   int64
	}{
		{'S', f.stop, testNow + 2200}, {'E', f.ended, testNow + 200},
	} {
		if got, err := verify(test.kind, jsonBytes(t, f.scope), signed(t, f.key, body),
			signed(t, f.key, jsonBytes(t, test.notice))); err != nil || got != test.want {
			t.Errorf("%c: got (%d, %v), want %d", test.kind, got, err, test.want)
		}
	}
}

func TestRejectWrongScopeAndManifest(t *testing.T) {
	f := fixture(t)
	otherKey := rawURL.EncodeToString(bytes.Repeat([]byte{9}, 32))
	for field, value := range map[string]any{
		"sid": rawURL.EncodeToString(bytes.Repeat([]byte{9}, 16)), "binding": otherKey,
		"viewerOrigin": "https://other.frontera.test", "hostOrigin": "https://other-host.frontera.test",
		"authorityPublicKey": otherKey, "hostKx": otherKey, "hostSign": otherKey,
		"hardExpiryMs": testHard + 1, "extra": true,
	} {
		t.Run("scope/"+field, func(t *testing.T) {
			scope := maps.Clone(f.scope)
			scope[field] = value
			if _, err := verify('S', jsonBytes(t, scope), signed(t, f.key, jsonBytes(t, f.manifest)),
				signed(t, f.key, jsonBytes(t, f.stop))); err == nil {
				t.Fatal("accepted wrong trusted scope")
			}
		})
	}
	for _, test := range []struct {
		name, field string
		value       any
	}{
		{"other purpose", "purpose", "customer"},
		{"authority reused by viewer", "viewerKx", f.scope["authorityPublicKey"]},
		{"host key reused by viewer", "viewerSign", f.scope["hostSign"]},
		{"viewer keys equal", "viewerSign", f.manifest["viewerKx"]},
		{"zero key", "viewerKx", rawURL.EncodeToString(make([]byte, 32))},
		{"unknown manifest field", "extra", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			manifest := maps.Clone(f.manifest)
			manifest[test.field] = test.value
			body := jsonBytes(t, manifest)
			stop := maps.Clone(f.stop)
			digest := sha256.Sum256(body)
			stop["digest"] = rawURL.EncodeToString(digest[:])
			if _, err := verify('S', jsonBytes(t, f.scope), signed(t, f.key, body),
				signed(t, f.key, jsonBytes(t, stop))); err == nil {
				t.Fatal("accepted incompatible manifest with a matching Stop digest")
			}
		})
	}
}

func TestRejectMalformedNoticesAndEnvelopes(t *testing.T) {
	f := fixture(t)
	scope := jsonBytes(t, f.scope)
	manifest := signed(t, f.key, jsonBytes(t, f.manifest))
	stopBody := jsonBytes(t, f.stop)
	signStop := func(body []byte) []byte { return signed(t, f.key, body) }
	stop := signStop(stopBody)
	wrongSigner := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize))
	challenge := f.stop["challenge"].(string)
	change := func(old, value string) []byte {
		return signStop(bytes.Replace(stopBody, []byte(old), []byte(value), 1))
	}
	for name, raw := range map[string][]byte{
		"wrong signature":             signed(t, wrongSigner, stopBody),
		"wrong digest":                change(f.stop["digest"].(string), challenge),
		"wrong challenge length":      change(challenge, "AQ"),
		"noncanonical challenge":      change(challenge, challenge+"="),
		"noncanonical unused bits":    change(challenge, challenge[:42]+"h"),
		"duplicate field":             signStop(append([]byte(`{"\u0074ype":"frontera-stop-v2",`), stopBody[1:]...)),
		"unknown field":               signStop(append([]byte(`{"unexpected":false,`), stopBody[1:]...)),
		"missing field":               signStop([]byte(`{"type":"frontera-stop-v2"}`)),
		"fractional deadline":         change("1700000002200", "1700000002200.0"),
		"deadline beyond hard expiry": change("1700000002200", "1700000010001"),
		"invalid UTF-8 body":          signStop(append(bytes.Clone(stopBody), 0xff)),
		"duplicate envelope field":    append([]byte(`{"body":"AQ",`), stop[1:]...),
		"unknown envelope field":      append([]byte(`{"type":"frontera-stop-v2",`), stop[1:]...),
		"trailing JSON":               append(bytes.Clone(stop), []byte("{}")...),
		"oversized decoded body":      signStop(bytes.Repeat([]byte(" "), maxBody+1)),
		"Ended in place of Stop":      signed(t, f.key, jsonBytes(t, f.ended)),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := verify('S', scope, manifest, raw); err == nil {
				t.Fatal("accepted malformed or mismatched Stop proof")
			}
		})
	}
	for _, raw := range [][]byte{stop, signStop(bytes.Replace(jsonBytes(t, f.ended), []byte("true"), []byte("false"), 1))} {
		if _, err := verify('E', scope, manifest, raw); err == nil {
			t.Fatal("accepted Stop or unconfirmed Ended as a confirmed Ended")
		}
	}
}

func TestUnconfirmedEnded(t *testing.T) {
	f := fixture(t)
	scope := jsonBytes(t, f.scope)
	manifest := signed(t, f.key, jsonBytes(t, f.manifest))
	ended := maps.Clone(f.ended)
	ended["reason"], ended["confirmed"], ended["endedMs"] = "stop_unconfirmed", false, testHard
	wire := signed(t, f.key, jsonBytes(t, ended))
	if got, err := verify('U', scope, manifest, wire); err != nil || got != testHard {
		t.Fatalf("truly unconfirmed Ended: got (%d, %v)", got, err)
	}
	if _, err := verify('E', scope, manifest, wire); err == nil {
		t.Fatal("positive verifier accepted unconfirmed Ended")
	}
	for field, value := range map[string]any{
		"reason": "lease_expired", "confirmed": true, "endedMs": testHard + 1, "digest": f.stop["challenge"],
	} {
		changed := maps.Clone(ended)
		changed[field] = value
		if _, err := verify('U', scope, manifest, signed(t, f.key, jsonBytes(t, changed))); err == nil {
			t.Fatalf("accepted incompatible unconfirmed Ended field %s", field)
		}
	}
	wrongSigner := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize))
	if _, err := verify('U', scope, manifest, signed(t, wrongSigner, jsonBytes(t, ended))); err == nil {
		t.Fatal("accepted a forged unconfirmed Ended")
	}
	var request bytes.Buffer
	request.WriteByte('U')
	for _, frame := range [][]byte{scope, manifest, wire} {
		var length [4]byte
		binary.LittleEndian.PutUint32(length[:], uint32(len(frame)))
		request.Write(length[:])
		request.Write(frame)
	}
	var response bytes.Buffer
	if err := run(bytes.NewReader(request.Bytes()), &response); err != nil || response.Len() != 9 ||
		response.Bytes()[0] != 'U' || binary.LittleEndian.Uint64(response.Bytes()[1:]) != uint64(testHard) {
		t.Fatalf("expected one exact U response, got %x (%v)", response.Bytes(), err)
	}
	response.Reset()
	if err := run(bytes.NewReader(append(request.Bytes(), 0)), &response); err == nil || response.Len() != 0 {
		t.Fatal("accepted trailing data after three U frames")
	}
}

func TestPrivateFraming(t *testing.T) {
	f := fixture(t)
	var request bytes.Buffer
	request.WriteByte('S')
	for _, frame := range [][]byte{
		jsonBytes(t, f.scope), signed(t, f.key, jsonBytes(t, f.manifest)), signed(t, f.key, jsonBytes(t, f.stop)),
	} {
		var length [4]byte
		binary.LittleEndian.PutUint32(length[:], uint32(len(frame)))
		request.Write(length[:])
		request.Write(frame)
	}
	raw := request.Bytes()
	var response bytes.Buffer
	if err := run(bytes.NewReader(raw), &response); err != nil || response.Len() != 9 ||
		response.Bytes()[0] != 'S' || binary.LittleEndian.Uint64(response.Bytes()[1:]) != uint64(testNow+2200) {
		t.Fatal("expected one exact authenticated response")
	}
	for _, malformed := range [][]byte{
		nil, []byte("X"), raw[:4], raw[:len(raw)-1], append(bytes.Clone(raw), 0),
		append([]byte{'S', 0xff, 0xff, 0xff, 0xff}, raw[5:]...),
	} {
		response.Reset()
		if err := run(bytes.NewReader(malformed), &response); err == nil || response.Len() != 0 {
			t.Fatal("malformed framing returned a proof")
		}
	}
}
