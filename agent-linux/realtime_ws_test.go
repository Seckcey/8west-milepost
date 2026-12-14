package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func wsAcceptForTest(key string) string {
	sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	return base64.StdEncoding.EncodeToString(sum[:])
}

func testUpgrade(t *testing.T, w http.ResponseWriter, r *http.Request, change func(http.Header)) net.Conn {
	t.Helper()
	key := r.Header.Get("Sec-WebSocket-Key")
	b, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(b) != 16 || r.Method != "GET" || r.Proto != "HTTP/1.1" || r.Header.Get("Upgrade") != "websocket" || !strings.EqualFold(r.Header.Get("Connection"), "upgrade") || r.Header.Get("Sec-WebSocket-Version") != "13" || r.Header.Get("Sec-WebSocket-Protocol") != "milepost.v1" || r.UserAgent() == "" {
		t.Error("bad client handshake")
	}
	for _, name := range []string{"Origin", "Cookie", "Authorization", "Sec-WebSocket-Extensions", "Accept-Encoding"} {
		if r.Header.Get(name) != "" {
			t.Error("unwanted upgrade header", name)
		}
	}
	h := http.Header{}
	h.Set("Connection", "keep-alive, Upgrade")
	h.Set("Upgrade", "websocket")
	h.Set("Sec-WebSocket-Accept", wsAcceptForTest(key))
	h.Set("Sec-WebSocket-Protocol", "milepost.v1")
	if change != nil {
		change(h)
	}
	conn, buf, err := w.(http.Hijacker).Hijack()
	if err != nil {
		t.Error("hijack")
		return nil
	}
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprint(buf, "HTTP/1.1 101 Switching Protocols\r\n")
	h.Write(buf)
	fmt.Fprint(buf, "\r\n")
	buf.Flush()
	return conn
}

func trustedTransport(s *httptest.Server) *http.Transport {
	tr := realtimeTransport()
	tr.TLSClientConfig.RootCAs = s.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	return tr
}

func TestRealtimeHandshake(t *testing.T) {
	for _, bad := range []string{"ws://example.test", "https://example.test", "wss://", "wss://user@example.test", "wss://example.test?", "wss://example.test/x#", "wss://example.test/a b", "wss://example.test/" + strings.Repeat("x", 2048)} {
		if validRealtimeURL(bad) {
			t.Fatal("accepted bad target")
		}
	}
	tr := realtimeTransport()
	if tr.Proxy == nil || tr.TLSClientConfig.MinVersion != tls.VersionTLS12 || tr.TLSClientConfig.InsecureSkipVerify || tr.TLSClientConfig.RootCAs != nil || tr.ForceAttemptHTTP2 || !tr.DisableCompression || !tr.DisableKeepAlives || tr.TLSHandshakeTimeout != 5*time.Second || tr.ResponseHeaderTimeout != 10*time.Second || strings.Join(tr.TLSClientConfig.NextProtos, " ") != "http/1.1" {
		t.Fatal("transport bounds")
	}
	var hits atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/agent", 302)
			return
		}
		conn := testUpgrade(t, w, r, func(h http.Header) {
			switch r.URL.Path {
			case "/extension":
				h.Set("Sec-WebSocket-Extensions", "x")
			case "/protocol":
				h.Add("Sec-WebSocket-Protocol", "other")
			case "/accept":
				h.Set("Sec-WebSocket-Accept", "bad")
			case "/connection":
				h.Del("Connection")
			case "/upgrade":
				h.Set("Upgrade", "other")
			}
		})
		if conn != nil {
			conn.Close()
		}
	}))
	defer server.Close()
	for _, path := range []string{"/agent", "/redirect", "/extension", "/protocol", "/accept", "/connection", "/upgrade"} {
		old := hits.Load()
		c, err := upgradeRealtime(context.Background(), "wss"+strings.TrimPrefix(server.URL, "https")+path, trustedTransport(server))
		if c != nil {
			c.Close(1000)
		}
		if (err == nil) != (path == "/agent") || hits.Load() != old+1 {
			t.Fatal("bad upgrade handling", path)
		}
	}
}

func TestRealtimeProxy(t *testing.T) {
	if mode := os.Getenv("TEST_RT_PROXY_CASE"); mode != "" {
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if c := testUpgrade(t, w, r, nil); c != nil {
				c.Close()
			}
		}))
		defer server.Close()
		tr := trustedTransport(server)
		var proxyUsed atomic.Bool
		tr.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
			if address == "example.com:443" {
				return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
			}
			if address != "proxy.test:8443" {
				return nil, io.ErrUnexpectedEOF
			}
			proxyUsed.Store(true)
			a, b := net.Pipe()
			go func() {
				defer b.Close()
				b.SetDeadline(time.Now().Add(5 * time.Second))
				r, err := http.ReadRequest(bufio.NewReader(b))
				if err != nil || r.Method != "CONNECT" || r.Host != "example.com:443" {
					t.Error("bad CONNECT")
					return
				}
				remote, err := net.DialTimeout("tcp", server.Listener.Addr().String(), time.Second)
				if err != nil {
					t.Error("proxy target")
					return
				}
				defer remote.Close()
				io.WriteString(b, "HTTP/1.1 200 Connection Established\r\n\r\n")
				go io.Copy(remote, b)
				io.Copy(b, remote)
			}()
			return a, nil
		}
		c, err := upgradeRealtime(context.Background(), "wss://example.com/agent", tr)
		if err != nil || proxyUsed.Load() != (mode == "proxy") {
			t.Fatal("proxy route failed")
		}
		c.Close(1000)
		return
	}
	for _, mode := range []string{"proxy", "bypass"} {
		bypass := ""
		if mode == "bypass" {
			bypass = "example.com"
		}
		cmd := exec.Command(os.Args[0], "-test.run=^TestRealtimeProxy$")
		cmd.Env = append(os.Environ(), "TEST_RT_PROXY_CASE="+mode, "https_proxy=", "no_proxy=", "HTTPS_PROXY=http://proxy.test:8443", "NO_PROXY="+bypass)
		if err := cmd.Run(); err != nil {
			t.Fatal("proxy test failed", mode)
		}
	}
}

type wsBuffer struct{ bytes.Buffer }

func (*wsBuffer) Close() error { return nil }

func testFrame(op byte, b []byte) []byte {
	h := []byte{op}
	switch {
	case len(b) < 126:
		h = append(h, byte(len(b)))
	case len(b) <= 65535:
		h = binary.BigEndian.AppendUint16(append(h, 126), uint16(len(b)))
	default:
		h = binary.BigEndian.AppendUint64(append(h, 127), uint64(len(b)))
	}
	return append(h, b...)
}

func readClientFrame(r io.Reader) (byte, []byte, [4]byte, error) {
	var mask [4]byte
	var header [2]byte
	bad := func() (byte, []byte, [4]byte, error) { return 0, nil, mask, io.ErrUnexpectedEOF }
	if _, err := io.ReadFull(r, header[:]); err != nil || header[0]&0xf0 != 0x80 || header[1]&128 == 0 {
		return bad()
	}
	n := uint64(header[1] & 127)
	if n == 126 {
		var x uint16
		if binary.Read(r, binary.BigEndian, &x) != nil {
			return bad()
		}
		n = uint64(x)
	} else if n == 127 {
		if binary.Read(r, binary.BigEndian, &n) != nil {
			return bad()
		}
	}
	if n > 262144 {
		return bad()
	}
	if _, err := io.ReadFull(r, mask[:]); err != nil {
		return bad()
	}
	data := make([]byte, n)
	if _, err := io.ReadFull(r, data); err != nil {
		return bad()
	}
	for i := range data {
		data[i] ^= mask[i%4]
	}
	return header[0] & 15, data, mask, nil
}

func TestRealtimeFrames(t *testing.T) {
	var last [4]byte
	for _, n := range []int{2, 125, 126, 65535, 65536, 262144} {
		b := &wsBuffer{}
		c := &wsConn{rw: b}
		msg := []byte("{" + strings.Repeat(" ", n-2) + "}")
		if c.WriteText(msg) != nil {
			t.Fatal("send", n)
		}
		op, p, mask, err := readClientFrame(b)
		if err != nil || op != 1 || !bytes.Equal(p, msg) || mask == last {
			t.Fatal("invalid client frame", n)
		}
		last = mask
		b.Write(testFrame(129, msg))
		got, err := c.ReadMessage()
		if err != nil || !bytes.Equal(got, msg) {
			t.Fatal("receive", n)
		}
	}
	c := &wsConn{rw: &wsBuffer{}}
	if c.WriteText(make([]byte, 262145)) == nil || c.writeFrame(2, nil) == nil || c.writeFrame(9, nil) == nil {
		t.Fatal("accepted unsupported outgoing frame")
	}
	for _, tc := range []struct {
		wire []byte
		code int
	}{
		{[]byte{129, 128}, 1002}, {[]byte{193, 0}, 1002}, {[]byte{131, 0}, 1002}, {[]byte{130, 0}, 1003},
		{[]byte{129, 127, 128, 0, 0, 0, 0, 0, 0, 0}, 1002}, {[]byte{129, 127, 0, 0, 0, 0, 0, 4, 0, 1}, 1009},
		{[]byte{128, 0}, 1002}, {[]byte{1, 0, 129, 0}, 1002}, {[]byte{9, 0}, 1002}, {[]byte{137, 126}, 1002},
		{[]byte{1, 0, 130, 0}, 1002}, {testFrame(129, []byte("\u00a0{}")), 1002},
		{[]byte{129, 1, 255}, 1007}, {testFrame(129, []byte("[]")), 1002}, {testFrame(129, []byte("{}{}")), 1002},
		{[]byte{136, 1, 1}, 1002}, {[]byte{136, 2, 17, 49}, 4401},
		{append(testFrame(1, make([]byte, 262144)), 128, 1), 1009},
	} {
		b := &wsBuffer{}
		b.Write(tc.wire)
		c := &wsConn{rw: b}
		if _, err := c.ReadMessage(); err == nil || c.code != tc.code {
			t.Fatal("wrong close code", c.code, tc.code)
		}
	}
	b := &wsBuffer{}
	b.Write([]byte{1, 1, '{', 137, 1, 'x', 128, 1, '}'})
	c = &wsConn{rw: b}
	p, err := c.ReadMessage()
	if err != nil || string(p) != "{}" {
		t.Fatal("fragmented text")
	}
	op, data, _, err := readClientFrame(b)
	if err != nil || op != 10 || string(data) != "x" {
		t.Fatal("missing pong")
	}
}
