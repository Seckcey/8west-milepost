package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"
)

const realtimeLimit = 262144

var errRealtime = errors.New("real-time connection failed")

func validRealtimeURL(raw string) bool {
	if len(raw) > 2048 || strings.ContainsAny(raw, "?#\\ ") {
		return false
	}
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "wss" && u.Hostname() != "" && u.User == nil && u.Opaque == ""
}

func realtimeTransport() *http.Transport {
	return &http.Transport{
		Proxy:             http.ProxyFromEnvironment,
		DialContext:       (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}},
		TLSNextProto:      map[string]func(string, *tls.Conn) http.RoundTripper{},
		DisableKeepAlives: true, DisableCompression: true,
		TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 10 * time.Second, MaxResponseHeaderBytes: 65536,
	}
}

func dialRealtime(ctx context.Context, rawURL string) (*wsConn, error) {
	return upgradeRealtime(ctx, rawURL, realtimeTransport())
}

func upgradeRealtime(ctx context.Context, rawURL string, tr *http.Transport) (*wsConn, error) {
	if !validRealtimeURL(rawURL) {
		return nil, errRealtime
	}
	u, _ := url.Parse(rawURL)
	u.Scheme = "https"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, errRealtime
	}
	var nonce [16]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return nil, errRealtime
	}
	key := base64.StdEncoding.EncodeToString(nonce[:])
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Sec-WebSocket-Key", key)
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Protocol", "milepost.v1")
	req.Header.Set("User-Agent", "MilepostLinuxAgent/"+agentVersion)
	resp, err := tr.RoundTrip(req)
	if err != nil {
		return nil, errRealtime
	}
	// The upgrade challenge is defined by RFC 6455, independent of authentication.
	sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	h := resp.Header
	upgraded := false
	for _, token := range strings.Split(strings.Join(h.Values("Connection"), ","), ",") {
		if strings.EqualFold(strings.TrimSpace(token), "upgrade") {
			upgraded = true
		}
	}
	rw, ok := resp.Body.(io.ReadWriteCloser)
	if !ok || resp.StatusCode != 101 || !upgraded || !strings.EqualFold(strings.Join(h.Values("Upgrade"), ","), "websocket") ||
		strings.Join(h.Values("Sec-WebSocket-Accept"), ",") != base64.StdEncoding.EncodeToString(sum[:]) ||
		strings.Join(h.Values("Sec-WebSocket-Protocol"), ",") != "milepost.v1" || len(h.Values("Sec-WebSocket-Extensions")) != 0 {
		resp.Body.Close()
		return nil, errRealtime
	}
	return &wsConn{rw: rw}, nil
}

type wsConn struct {
	rw       io.ReadWriteCloser
	pong     func([]byte) error
	activity func()
	code     int
	echo     []byte
}

func (c *wsConn) writeFrame(op byte, data []byte) error {
	if (op != 1 && op != 8 && op != 10) || (op != 1 && len(data) > 125) || len(data) > realtimeLimit || (op == 1 && !utf8.Valid(data)) {
		return errRealtime
	}
	var mask [4]byte
	if _, err := rand.Read(mask[:]); err != nil {
		return errRealtime
	}
	frame := make([]byte, 1, len(data)+14)
	frame[0] = 128 | op
	switch n := len(data); {
	case n < 126:
		frame = append(frame, 128|byte(n))
	case n <= 65535:
		frame = binary.BigEndian.AppendUint16(append(frame, 254), uint16(n))
	default:
		frame = binary.BigEndian.AppendUint64(append(frame, 255), uint64(n))
	}
	frame = append(frame, mask[:]...)
	for i, b := range data {
		frame = append(frame, b^mask[i%4])
	}
	timer := time.AfterFunc(30*time.Second, func() { c.rw.Close() })
	defer timer.Stop()
	if n, err := c.rw.Write(frame); err != nil || n != len(frame) {
		return errRealtime
	}
	return nil
}

func (c *wsConn) WriteText(data []byte) error { return c.writeFrame(1, data) }
func (c *wsConn) Close(code int) error {
	defer c.rw.Close()
	return c.writeFrame(8, binary.BigEndian.AppendUint16(nil, uint16(code)))
}

func (c *wsConn) fail(code int) ([]byte, error) {
	c.code = code
	return nil, errRealtime
}

func (c *wsConn) ReadMessage() ([]byte, error) {
	var msg []byte
	fragmented := false
	for {
		var h [2]byte
		if _, err := io.ReadFull(c.rw, h[:]); err != nil {
			return nil, errRealtime
		}
		op, final := h[0]&15, h[0]&128 != 0
		n := uint64(h[1] & 127)
		if h[0]&112 != 0 || h[1]&128 != 0 || (op >= 8 && (!final || n > 125)) {
			return c.fail(1002)
		}
		switch op {
		case 0, 1:
			if (op == 0) != fragmented {
				return c.fail(1002)
			}
		case 2:
			if fragmented {
				return c.fail(1002)
			}
			return c.fail(1003)
		case 8, 9, 10:
		default:
			return c.fail(1002)
		}
		switch n {
		case 126:
			var v uint16
			if binary.Read(c.rw, binary.BigEndian, &v) != nil {
				return nil, errRealtime
			}
			if v < 126 {
				return c.fail(1002)
			}
			n = uint64(v)
		case 127:
			if binary.Read(c.rw, binary.BigEndian, &n) != nil {
				return nil, errRealtime
			}
			if n < 65536 || n>>63 != 0 {
				return c.fail(1002)
			}
		}
		if op < 8 && n > uint64(realtimeLimit-len(msg)) {
			return c.fail(1009)
		}
		p := make([]byte, int(n))
		if _, err := io.ReadFull(c.rw, p); err != nil {
			return nil, errRealtime
		}
		if c.activity != nil {
			c.activity()
		}
		switch op {
		case 8:
			if n == 1 {
				return c.fail(1002)
			}
			c.echo = p
			if n == 0 {
				return c.fail(1000)
			}
			return c.fail(int(binary.BigEndian.Uint16(p)))
		case 9:
			var err error
			if c.pong != nil {
				err = c.pong(p)
			} else {
				err = c.writeFrame(10, p)
			}
			if err != nil {
				return nil, errRealtime
			}
		case 10:
		default:
			msg = append(msg, p...)
			fragmented = !final
			if final {
				if !utf8.Valid(msg) {
					return c.fail(1007)
				}
				msg = bytes.Trim(msg, " \t\r\n")
				if len(msg) == 0 || msg[0] != '{' || !json.Valid(msg) {
					return c.fail(1002)
				}
				return msg, nil
			}
		}
	}
}
