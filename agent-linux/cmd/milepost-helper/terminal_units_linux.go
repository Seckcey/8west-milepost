package main

import (
	"encoding/json"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const terminalUnitPrefix = "milepost-agent-terminal@"

var systemdVersion = regexp.MustCompile(`^([0-9]+)([. ~+-]|$)`)

func supportedSystemd(s string) bool {
	parts := systemdVersion.FindStringSubmatch(strings.TrimSpace(s))
	if len(parts) == 0 {
		return false
	}
	v, err := strconv.Atoi(parts[1])
	return err == nil && v >= 245
}

func terminalSystemctl(deadline time.Time, args ...string) (string, error) {
	if time.Until(deadline) <= 0 {
		return "", errTerminalData
	}
	return commandOutput(time.Until(deadline), "/usr/bin/systemctl", args...)
}

func terminalUnitReady() bool {
	if validateRootRegular("/lib/systemd/system/"+terminalUnitPrefix+".service", 0644) != nil || validateRootDirectory(terminalDir, 0700) != nil {
		return false
	}
	out, err := terminalSystemctl(time.Now().Add(time.Second), "show", "--property=LoadState", "--value", terminalUnitPrefix+"0000000000000000.service")
	return err == nil && strings.TrimSpace(out) == "loaded"
}

func inactiveTerminals(output string) bool {
	for _, line := range strings.Split(strings.TrimSpace(output), "\n") {
		if line == "" {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 4 || !strings.HasPrefix(f[0], terminalUnitPrefix) || f[2] != "inactive" || f[3] != "dead" {
			return false
		}
	}
	return true
}

func stopTerminalUnits(pattern string, deadline time.Time) bool {
	// CollectMode may already have unloaded the unit by the time stop runs.
	_, _ = terminalSystemctl(deadline, "stop", "--", pattern)
	output, err := terminalSystemctl(deadline, "list-units", "--all", "--plain", "--full", "--no-legend", "--", pattern)
	return err == nil && inactiveTerminals(output)
}

func prepareTerminalDirectory() bool {
	if err := os.Mkdir(terminalDir, 0700); err != nil && !os.IsExist(err) {
		return false
	}
	return validateRootDirectory(terminalDir, 0700) == nil
}

func startTerminalUnit(instance string, size terminalSize, deadline time.Time, authorize func(*net.UnixConn, terminalSize) bool) (*net.UnixConn, *os.File, error) {
	if !terminalRefRE.MatchString(instance) || validateRootDirectory(terminalDir, 0700) != nil {
		return nil, nil, errTerminalData
	}
	path := terminalDir + "/" + instance + ".sock"
	unit := terminalUnitPrefix + instance + ".service"
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, nil, errTerminalData
	}
	defer listener.Close()
	if os.Chmod(path, 0600) != nil || listener.SetDeadline(deadline) != nil {
		return nil, nil, errTerminalData
	}
	if _, err = terminalSystemctl(deadline, "start", "--no-block", "--", unit); err != nil {
		return nil, nil, errTerminalData
	}
	c, err := listener.AcceptUnix()
	listener.Close()
	if err != nil {
		return nil, nil, errTerminalData
	}
	peer, err := terminalPeer(c)
	if err != nil || peer.Uid != 0 || peer.Pid <= 0 || c.SetDeadline(deadline) != nil {
		c.Close()
		return nil, nil, errTerminalData
	}
	pid, err := terminalSystemctl(deadline, "show", "--property=MainPID", "--value", unit)
	if err != nil || strings.TrimSpace(pid) != strconv.Itoa(int(peer.Pid)) || !authorize(c, size) {
		c.Close()
		return nil, nil, errTerminalData
	}
	master, err := receiveMaster(c)
	if err != nil || c.SetDeadline(time.Time{}) != nil {
		if master != nil {
			master.Close()
		}
		c.Close()
		return nil, nil, errTerminalData
	}
	return c, master, nil
}

func sendTerminalSize(c *net.UnixConn, size terminalSize) bool {
	return json.NewEncoder(c).Encode(size) == nil
}
