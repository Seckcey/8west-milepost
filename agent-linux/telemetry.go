package main

import (
	"context"
	"errors"
	"math"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

const nativeTelemetrySchema = "milepost.native_telemetry.v1"

type nativeTelemetryPortal interface {
	postNativeTelemetry(context.Context, string, map[string]any) error
}

type telemetrySampler interface {
	Collect(context.Context) map[string]any
	UpdateInventory(map[string]any)
}

type nativeTelemetryCollector struct {
	source           hostSource
	mu               sync.Mutex
	previousCPUIdle  uint64
	previousCPUTotal uint64
	updatesAvailable any
	updatesBackend   string
	updatesStatus    string
}

func newNativeTelemetryCollector() *nativeTelemetryCollector {
	return &nativeTelemetryCollector{source: realHostSource{}, updatesBackend: "unknown", updatesStatus: "not_scanned"}
}

func (c *nativeTelemetryCollector) UpdateInventory(inventory map[string]any) {
	health, ok := inventory["linux_health"].(map[string]any)
	if !ok {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.updatesAvailable = health["updates_available"]
	if backend, ok := health["package_backend"].(string); ok {
		c.updatesBackend = backend
	}
	c.updatesStatus = "inventory_scan"
}

func (c *nativeTelemetryCollector) Collect(ctx context.Context) map[string]any {
	statuses := []string{}
	load := parseLoad(c.read("/proc/loadavg", 1024))
	uptime := parseUptime(c.read("/proc/uptime", 1024))
	memory := parseNativeMemory(c.read("/proc/meminfo", 64*1024))
	idle, total, cpuOK := parseCPUStat(c.read("/proc/stat", 64*1024))
	cpu := map[string]any{"logical_count": runtime.NumCPU(), "load_1m": load[0], "load_5m": load[1], "load_15m": load[2]}
	c.mu.Lock()
	if cpuOK && c.previousCPUTotal > 0 && total > c.previousCPUTotal && idle >= c.previousCPUIdle {
		deltaTotal, deltaIdle := total-c.previousCPUTotal, idle-c.previousCPUIdle
		cpu["utilization_pct"] = math.Round((100*(1-float64(deltaIdle)/float64(deltaTotal)))*100) / 100
	} else {
		cpu["utilization_pct"] = nil
		statuses = append(statuses, "cpu_utilization_warming")
	}
	if cpuOK {
		c.previousCPUIdle, c.previousCPUTotal = idle, total
	}
	updates := map[string]any{"backend": c.updatesBackend, "available": c.updatesAvailable, "scan_status": c.updatesStatus}
	c.mu.Unlock()
	rebootRequired := false
	if _, err := c.source.ReadFile("/var/run/reboot-required", 1024); err == nil {
		rebootRequired = true
	}
	updates["reboot_required"] = rebootRequired

	mountData, mountErr := c.source.ReadFile("/proc/self/mounts", 512*1024)
	disks := collectDiskTelemetry(parseTelemetryMounts(string(mountData)))
	if mountErr != nil {
		statuses = append(statuses, "disks_unavailable")
	}
	ioStats, ioOK := parseDiskstats(c.read("/proc/diskstats", 512*1024))
	if !ioOK {
		statuses = append(statuses, "io_unavailable")
	}
	statuses = append(statuses, "container_health_unavailable")
	network, networkOK := c.network()
	if !networkOK {
		statuses = append(statuses, "network_partial")
	}
	processes, processOK := c.processes()
	if !processOK {
		statuses = append(statuses, "processes_partial")
	}
	services := c.services(ctx)

	hostname, _ := os.Hostname()
	virtualization := "unknown"
	virt := c.source.Run(ctx, []string{"/usr/bin/systemd-detect-virt", "/bin/systemd-detect-virt"}, nil, 2*time.Second, 256)
	if virt.Found && virt.Err == nil {
		virtualization = strings.TrimSpace(virt.Output)
	}
	security := map[string]any{
		"selinux":     securityState(c.read("/sys/fs/selinux/enforce", 32), "1", "enforcing", "0", "permissive"),
		"apparmor":    appArmorState(c.read("/sys/module/apparmor/parameters/enabled", 32)),
		"secure_boot": secureBootState(),
	}
	return map[string]any{
		"schema":            nativeTelemetrySchema,
		"uptime_seconds":    uptime,
		"cpu":               cpu,
		"memory":            memory,
		"disks":             disks,
		"io":                ioStats,
		"network":           map[string]any{"interfaces": network},
		"processes":         processes,
		"services":          services,
		"updates":           updates,
		"hardware":          map[string]any{"architecture": runtime.GOARCH, "kernel_release": strings.TrimSpace(c.read("/proc/sys/kernel/osrelease", 512)), "hostname": sanitizeString(hostname, 128), "virtualization": virtualization},
		"security":          security,
		"containers":        map[string]any{"available": false, "source": "unavailable", "total": 0, "running": 0, "unhealthy": 0, "paused": 0},
		"collection_status": statuses,
	}
}

func (c *nativeTelemetryCollector) read(path string, maximum int64) string {
	b, err := c.source.ReadFile(path, maximum)
	if err != nil {
		return ""
	}
	return string(b)
}

func (c *nativeTelemetryCollector) network() ([]map[string]any, bool) {
	interfaces, _, err := c.source.NetworkInterfaces()
	if err != nil {
		return []map[string]any{}, false
	}
	rows := make([]map[string]any, 0, len(interfaces))
	if len(interfaces) > 64 {
		interfaces = interfaces[:64]
	}
	ok := true
	for _, iface := range interfaces {
		base := "/sys/class/net/" + iface.Name + "/"
		row := map[string]any{"name": iface.Name, "mtu": iface.MTU, "up": strings.TrimSpace(c.read(base+"operstate", 32)) == "up"}
		for field, file := range map[string]string{"rx_bytes": "rx_bytes", "tx_bytes": "tx_bytes", "rx_packets": "rx_packets", "tx_packets": "tx_packets", "rx_errors": "rx_errors", "tx_errors": "tx_errors", "rx_dropped": "rx_dropped", "tx_dropped": "tx_dropped"} {
			value, err := strconv.ParseUint(strings.TrimSpace(c.read(base+"statistics/"+file, 64)), 10, 64)
			if err != nil {
				ok = false
				value = 0
			}
			row[field] = value
		}
		rows = append(rows, row)
	}
	return rows, ok
}

func (c *nativeTelemetryCollector) processes() (map[string]any, bool) {
	stat := c.read("/proc/stat", 64*1024)
	running, blocked, ok := uint64(0), uint64(0), false
	for _, line := range strings.Split(stat, "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		value, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			continue
		}
		if fields[0] == "procs_running" {
			running = value
			ok = true
		}
		if fields[0] == "procs_blocked" {
			blocked = value
		}
	}
	total := 0
	if entries, err := os.ReadDir("/proc"); err == nil {
		for _, entry := range entries {
			if _, err := strconv.Atoi(entry.Name()); err == nil {
				total++
			}
		}
	} else {
		ok = false
	}
	return map[string]any{"total": total, "running": running, "blocked": blocked}, ok
}

func (c *nativeTelemetryCollector) services(ctx context.Context) map[string]any {
	state := "unknown"
	stateResult := c.source.Run(ctx, []string{"/usr/bin/systemctl", "/bin/systemctl"}, []string{"is-system-running"}, 3*time.Second, 256)
	if stateResult.Found {
		state = strings.TrimSpace(stateResult.Output)
		if state == "" {
			state = "unknown"
		}
	}
	failed := c.source.Run(ctx, []string{"/usr/bin/systemctl", "/bin/systemctl"}, []string{"list-units", "--state=failed", "--no-legend", "--no-pager", "--plain"}, 5*time.Second, 16*1024)
	units := []string{}
	if failed.Found {
		for _, line := range strings.Split(failed.Output, "\n") {
			fields := strings.Fields(line)
			if len(fields) > 0 && len(units) < 50 {
				units = append(units, fields[0])
			}
		}
	}
	return map[string]any{"system_state": state, "failed_count": len(units), "failed_units": units}
}

func parseLoad(text string) [3]float64 {
	var out [3]float64
	f := strings.Fields(text)
	for i := 0; i < 3 && i < len(f); i++ {
		out[i], _ = strconv.ParseFloat(f[i], 64)
	}
	return out
}
func parseUptime(text string) uint64 {
	f := strings.Fields(text)
	if len(f) == 0 {
		return 0
	}
	v, _ := strconv.ParseFloat(f[0], 64)
	if v < 0 {
		return 0
	}
	return uint64(v)
}
func parseNativeMemory(text string) map[string]any {
	values := map[string]uint64{}
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		v, e := strconv.ParseUint(f[1], 10, 64)
		if e == nil {
			values[strings.TrimSuffix(f[0], ":")] = v * 1024
		}
	}
	return map[string]any{"total_bytes": values["MemTotal"], "available_bytes": values["MemAvailable"], "swap_total_bytes": values["SwapTotal"], "swap_free_bytes": values["SwapFree"]}
}
func parseCPUStat(text string) (uint64, uint64, bool) {
	f := strings.Fields(strings.SplitN(text, "\n", 2)[0])
	if len(f) < 5 || f[0] != "cpu" {
		return 0, 0, false
	}
	var total uint64
	var values []uint64
	for _, s := range f[1:] {
		v, e := strconv.ParseUint(s, 10, 64)
		if e != nil {
			return 0, 0, false
		}
		values = append(values, v)
		total += v
	}
	idle := values[3]
	if len(values) > 4 {
		idle += values[4]
	}
	return idle, total, true
}
func parseDiskstats(text string) (map[string]any, bool) {
	var reads, writes, readBytes, writeBytes uint64
	ok := false
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) < 14 {
			continue
		}
		if !wholeBlockDevice(f[2]) {
			continue
		}
		r, e1 := strconv.ParseUint(f[3], 10, 64)
		rs, e2 := strconv.ParseUint(f[5], 10, 64)
		w, e3 := strconv.ParseUint(f[7], 10, 64)
		ws, e4 := strconv.ParseUint(f[9], 10, 64)
		if e1 == nil && e2 == nil && e3 == nil && e4 == nil {
			reads += r
			writes += w
			readBytes += rs * 512
			writeBytes += ws * 512
			ok = true
		}
	}
	return map[string]any{"read_bytes": readBytes, "write_bytes": writeBytes, "read_ops": reads, "write_ops": writes}, ok
}

var wholeBlockDeviceRE = regexp.MustCompile(`^(?:[svh]d[a-z]+|xvd[a-z]+|nvme[0-9]+n[0-9]+|mmcblk[0-9]+)$`)

func wholeBlockDevice(name string) bool { return wholeBlockDeviceRE.MatchString(name) }
func securityState(value, yes, yesName, no, noName string) string {
	v := strings.TrimSpace(value)
	if v == yes {
		return yesName
	}
	if v == no {
		return noName
	}
	if v == "" {
		return "disabled"
	}
	return "unknown"
}
func appArmorState(value string) string {
	v := strings.ToLower(strings.TrimSpace(value))
	if v == "y" || v == "yes" || v == "1" {
		return "enabled"
	}
	if v == "n" || v == "no" || v == "0" || v == "" {
		return "disabled"
	}
	return "unknown"
}

func nativeTelemetryLoop(ctx context.Context, gate *credentialGate, portal nativeTelemetryPortal, sampler telemetrySampler) error {
	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()
	for {
		telemetry := sampler.Collect(ctx)
		if err := gate.Use(func(c credentialSnapshot) error { return portal.postNativeTelemetry(ctx, c.Token, telemetry) }); errors.Is(err, errUnauthorized) {
			return errUnauthorized
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

type telemetryMount struct {
	Path, Type string
	ReadOnly   bool
}

func parseTelemetryMounts(text string) []telemetryMount {
	out := []telemetryMount{}
	seen := map[string]bool{}
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		p := decodeMountField(f[1])
		if p == "" || seen[p] || len(out) >= 64 {
			continue
		}
		seen[p] = true
		ro := false
		for _, o := range strings.Split(f[3], ",") {
			if o == "ro" {
				ro = true
			}
		}
		out = append(out, telemetryMount{p, f[2], ro})
	}
	return out
}

func secureBootState() any { return nil }
