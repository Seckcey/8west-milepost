package main

import (
	"context"
	"net"
	"syscall"
	"time"
)

func newTerminalHelper() terminalHelper {
	return &terminalClient{dial: func(ctx context.Context) (net.Conn, error) {
		d := net.Dialer{Timeout: 2 * time.Second}
		conn, err := d.DialContext(ctx, "unix", defaultHelperSocket)
		if err != nil {
			return nil, errTerminalHelper
		}
		raw, err := conn.(*net.UnixConn).SyscallConn()
		root := false
		if err == nil {
			err = raw.Control(func(fd uintptr) {
				peer, e := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
				root = e == nil && peer.Uid == 0
			})
		}
		if err != nil || !root {
			conn.Close()
			return nil, errTerminalHelper
		}
		return conn, nil
	}}
}
