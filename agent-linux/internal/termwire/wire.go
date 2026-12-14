// Package termwire defines the Linux terminal grant and local stream formats.
package termwire

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"regexp"
	"strconv"
	"strings"
)

const (
	MaxID         = 1<<53 - 1
	MaxFrame      = 32768
	Input    byte = 0x01
	Resize   byte = 0x02
	Close    byte = 0x03
	Output   byte = 0x11
	End      byte = 0x12
)

type Grant struct {
	AgentID, UserID, TenantID uint64
	Nonce                     string
	Exp                       int64
	Payload, MAC              string
	Sig                       []byte
}

var (
	nonceRE  = regexp.MustCompile(`^[A-Za-z0-9_-]{21}[AQgw]$`)
	hexRE    = regexp.MustCompile(`^[0-9a-f]+$`)
	errGrant = errors.New("invalid terminal grant")
	errFrame = errors.New("invalid terminal frame")
)

func ParseGrant(raw string) (Grant, error) {
	if len(raw) > 512 {
		return Grant{}, errGrant
	}
	p := strings.Split(raw, ".")
	if len(p) != 10 || p[0] != "v3" || p[4] != "system" || p[5] != "admin" || !nonceRE.MatchString(p[6]) ||
		len(p[8]) != 64 || !hexRE.MatchString(p[8]) || len(p[9]) != 128 || !hexRE.MatchString(p[9]) {
		return Grant{}, errGrant
	}
	var ids [4]uint64
	for i, s := range []string{p[1], p[2], p[3], p[7]} {
		n, err := strconv.ParseUint(s, 10, 53)
		if err != nil || n == 0 || s[0] == '0' {
			return Grant{}, errGrant
		}
		ids[i] = n
	}
	sig, _ := hex.DecodeString(p[9])
	return Grant{AgentID: ids[0], UserID: ids[1], TenantID: ids[2], Nonce: p[6], Exp: int64(ids[3]),
		Payload: "v2." + strings.Join(p[1:8], "."), MAC: p[8], Sig: sig}, nil
}

func SessionRef(nonce string) string {
	if !nonceRE.MatchString(nonce) {
		return ""
	}
	h := sha256.Sum256([]byte("milepost-term-ref|" + nonce))
	return hex.EncodeToString(h[:8])
}

func validSize(kind byte, n int) bool {
	switch kind {
	case Input, Output:
		return n >= 1 && n <= MaxFrame
	case Resize:
		return n == 4
	case Close:
		return n == 1
	case End:
		return n == 5
	}
	return false
}

func validReason(kind byte, p []byte) bool {
	switch kind {
	case Close:
		return p[0] >= 1 && p[0] <= 4
	case End:
		return p[0] >= 1 && p[0] <= 5
	}
	return true
}

func WriteFrame(w io.Writer, kind byte, payload []byte) error {
	n := len(payload)
	if !validSize(kind, n) || !validReason(kind, payload) {
		return errFrame
	}
	header := []byte{kind, 0, byte(n >> 8), byte(n)}
	for _, b := range [][]byte{header, payload} {
		if written, err := w.Write(b); err != nil {
			return err
		} else if written != len(b) {
			return io.ErrShortWrite
		}
	}
	return nil
}

func ReadFrame(r io.Reader) (byte, []byte, error) {
	var h [4]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, nil, err
	}
	n := int(h[1])<<16 | int(h[2])<<8 | int(h[3])
	if !validSize(h[0], n) {
		return 0, nil, errFrame
	}
	p := make([]byte, n)
	if _, err := io.ReadFull(r, p); err != nil {
		return 0, nil, err
	}
	if !validReason(h[0], p) {
		return 0, nil, errFrame
	}
	return h[0], p, nil
}
