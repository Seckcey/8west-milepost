package termwire

import (
	"bytes"
	"io"
	"strings"
	"testing"
)

func TestGrantGrammar(t *testing.T) {
	nonce := strings.Repeat("A", 22)
	raw := "v3.17.7.3.system.admin." + nonce + ".1120." + strings.Repeat("a", 64) + "." + strings.Repeat("b", 128)
	g, err := ParseGrant(raw)
	if err != nil || g.AgentID != 17 || g.UserID != 7 || g.TenantID != 3 || g.Exp != 1120 || g.Nonce != nonce || g.Payload != "v2.17.7.3.system.admin."+nonce+".1120" || g.MAC != strings.Repeat("a", 64) || !bytes.Equal(g.Sig, bytes.Repeat([]byte{0xbb}, 64)) {
		t.Fatal("valid v3 fields changed")
	}
	if SessionRef(nonce) != "5b589f38be8121b8" || SessionRef("bad") != "" {
		t.Fatal("portal reference mismatch")
	}
	check := func(s string, valid bool) {
		t.Helper()
		if _, err := ParseGrant(s); (err == nil) != valid {
			t.Errorf("unexpected grant acceptance (length %d, want valid %t)", len(s), valid)
		}
	}
	for _, s := range []string{"", raw + ".", raw + "\n", " " + raw, raw + "\x00", strings.Repeat("x", 513), strings.Join(strings.Split(raw, ".")[:9], ".")} {
		check(s, false)
	}
	replace := func(i int, v string) string { p := strings.Split(raw, "."); p[i] = v; return strings.Join(p, ".") }
	for _, i := range []int{1, 2, 3, 7} {
		check(replace(i, "9007199254740991"), true)
		for _, s := range []string{"", "0", "01", "+1", "-1", "1e2", " 1", "1\n", "9007199254740992", "18446744073709551616"} {
			check(replace(i, s), false)
		}
	}
	for i, bad := range map[int][]string{
		0: {"v1", "v2", "V3"}, 4: {"user", "System"}, 5: {"tech", "Admin"},
		6: {nonce[:21], nonce + "A", nonce[:21] + "B", nonce[:21] + "=", "+" + nonce[1:], "/" + nonce[1:], "\n" + nonce[1:]},
		8: {strings.Repeat("a", 63), strings.Repeat("a", 65), strings.Repeat("A", 64), strings.Repeat("g", 64)},
		9: {strings.Repeat("b", 127), strings.Repeat("b", 129), strings.Repeat("B", 128), strings.Repeat("z", 128)},
	} {
		for _, s := range bad {
			check(replace(i, s), false)
		}
	}
	for _, last := range []string{"A", "Q", "g", "w"} {
		check(replace(6, "-_09"+nonce[:17]+last), true)
	}
}

func TestFrames(t *testing.T) {
	for _, tc := range []struct {
		kind byte
		body []byte
	}{
		{1, []byte{0}}, {1, make([]byte, 32768)}, {2, []byte{1, 2, 3, 4}}, {3, []byte{4}}, {17, make([]byte, 32768)}, {18, []byte{5, 0, 0, 0, 1}},
	} {
		var b bytes.Buffer
		if err := WriteFrame(&b, tc.kind, tc.body); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(b.Bytes()[:4], []byte{tc.kind, 0, byte(len(tc.body) >> 8), byte(len(tc.body))}) {
			t.Fatal("header")
		}
		kind, p, err := ReadFrame(&b)
		if err != nil || kind != tc.kind || !bytes.Equal(p, tc.body) {
			t.Fatal("frame round trip")
		}
	}
	for _, bad := range [][]byte{{}, {1, 0, 0}, {1, 0, 0, 1}, {1, 0, 0, 0}, {1, 0, 128, 1}, {17, 1, 0, 0}, {2, 0, 0, 1, 0}, {3, 0, 0, 1, 0}, {3, 0, 0, 1, 5}, {18, 0, 0, 1, 1}, {18, 0, 0, 5, 6, 0, 0, 0, 0}, {7, 0, 0, 1, 0}} {
		if _, _, err := ReadFrame(bytes.NewReader(bad)); err == nil {
			t.Fatal("invalid frame accepted")
		}
	}
	if err := WriteFrame(io.Discard, 1, make([]byte, 32769)); err == nil {
		t.Fatal("oversized write")
	}
	if err := WriteFrame(io.Discard, 17, nil); err == nil {
		t.Fatal("empty output")
	}
	if err := WriteFrame(shortWriter{}, 1, []byte{1}); err != io.ErrShortWrite {
		t.Fatal("short write lost")
	}
}

type shortWriter struct{}

func (shortWriter) Write(b []byte) (int, error) { return len(b) - 1, nil }
