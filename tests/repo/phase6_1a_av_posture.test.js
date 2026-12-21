'use strict';
/**
 * Phase 6.1a — AV/EDR posture sensor guard (test-only).
 *
 * Runs the hermetic pure suite (portal/tests/av_posture_test.php — DB-free) in CI, and statically
 * pins the slice's safety posture per docs/PHASE_6_1A_AV_POSTURE_SENSOR.md:
 *  - DEFAULT-OFF by omission: the heartbeat emits the directive only when the effective policy
 *    enables it; absent policy = byte-identical agent behavior (the 2.1 doctrine);
 *  - authoring STRICT / serve TOLERANT lockstep across policy_admin.php + policy.php;
 *  - the agent's query surface is READ-ONLY WMI (no method invocation, no Defender mutation,
 *    no registry writes) and fails CLOSED — an unreadable value is NO sample, never fabricated;
 *  - exactly the spec's three metric keys exist (no invented metrics); the product identity rides
 *    the metric instance label inside the portal's accepted charset;
 *  - the Mac agent is untouched (6.1a is Windows-only).
 */
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { REPO_ROOT, assertWindowsCapabilityBaseline } = require('./_helpers');

const IN_CI = process.env.GITHUB_ACTIONS === 'true';
const readN = (rel) => fs.readFileSync(path.join(REPO_ROOT, rel), 'utf8').replace(/\r\n/g, '\n');

const POLICY = readN('portal/lib/policy.php');
const PADMIN = readN('portal/lib/policy_admin.php');
const HB = readN('portal/public/api/heartbeat.php');
const ALERTS = readN('portal/lib/alerts.php');
const CAPS = readN('portal/lib/capabilities.php');
const AV = readN('agent/EightWestAgent/AvPosture.cs');
const COLLECTOR = readN('agent/EightWestAgent/MetricsCollector.cs');
const WORKER = readN('agent/EightWestAgent/Worker.cs');
const CSPROJ = readN('agent/EightWestAgent/EightWestAgent.csproj');
const HARNESS = readN('agent/EightWestAgent.Tests/Program.cs');
const CI = readN('.github/workflows/ci.yml');

test('DEFAULT-OFF by omission: the serve side tolerates and omits; authoring stays strict', () => {
  assert.match(POLICY, /function mp_sensor_av_posture_sanitize\(\$value\): array/,
    'the tolerant serve-side sanitizer must exist beside mp_monitor_services_sanitize()');
  assert.match(POLICY, /if \(!is_array\(\$value\) \|\| empty\(\$value\['enabled'\]\)\) return \[\];/,
    'absent/malformed/disabled => [] => the directive is omitted entirely (DEFAULT-OFF by omission)');
  assert.match(POLICY, /max\(5, min\(1440, \$iv\)\)/, 'the serve side clamps the interval to 5–1440');
  // Pin moved deliberately in 6.1b b1: the list tail gained 'sensor_rw_canary' after this key.
  assert.match(PADMIN, /'alert_dependency', 'sensor_av_posture',/,
    'the authorable-keys list must include sensor_av_posture (lockstep with the validator)');
  assert.match(PADMIN, /case 'sensor_av_posture':/, 'the validator must own the sensor_av_posture case');
  assert.match(PADMIN, /sensor_av_posture does not accept '/, 'unknown sub-keys are refused by name (strict)');
  assert.match(HB, /\$avp = mp_sensor_av_posture_sanitize\(\$eff\['sensor_av_posture'\] \?\? null\);/,
    'the heartbeat resolves the directive from the effective policy');
  assert.match(HB, /if \(\$avp !== \[\]\) \$resp\['sensor_av_posture'\] = \$avp;/,
    'the heartbeat emits the key ONLY when enabled — absent policy is byte-identical behavior');
});

test('the two default alert rules and the human labels ship exactly as specced', () => {
  assert.match(ALERTS, /'av_rtp_enabled'\s+=> \['op' => 'lt', 'critical' => 1, 'for_min' => 5\]/,
    'RTP off for 5+ minutes is critical by default (a SAMPLE reporting 0; missing data never alerts)');
  assert.match(ALERTS, /'av_signature_age_days'\s+=> \['op' => 'gt', 'warning' => 7, 'critical' => 14, 'for_min' => 360\]/,
    'signature age warns past 7 days / critical past 14, sustained 6 hours');
  for (const label of ["'av_rtp_enabled' => 'AV real-time protection'",
    "'av_tamper_protected' => 'AV tamper protection'", "'av_signature_age_days' => 'AV signature age'"]) {
    assert.ok(ALERTS.includes(label), `alert label missing: ${label}`);
  }
  assert.match(ALERTS, /'av_signature_age_days' => ' days'/, 'signature age renders in days');
  assert.match(CAPS, /'sensor_av_posture' => \['label' => 'AV\/EDR posture sensor \(6\.1a\)', 'platforms' => \['windows'\], 'min_version' => '1\.10\.0'\]/,
    'the capability registry row records the 1.10.0 minimum, Windows-only');
});

test('the agent sensor is read-only WMI, fails closed, and invents no metrics', () => {
  for (const sig of ['public static Directive ParseDirective(object raw)',
    'public static bool IsThirdPartyProduct(string displayName)',
    'public static List<KeyValuePair<string, double>> DecideSamples(',
    'public static List<KeyValuePair<string, double>> Sample()']) {
    assert.ok(AV.includes(sig), `AvPosture missing seam: ${sig}`);
  }
  assert.match(AV, /root\\Microsoft\\Windows\\Defender/, 'Defender CIM surface is the posture source');
  assert.match(AV, /SELECT AMRunningMode, RealTimeProtectionEnabled, IsTamperProtected, AntivirusSignatureAge FROM MSFT_MpComputerStatus/,
    'the query is a single read-only SELECT of the four posture fields');
  assert.match(AV, /root\\SecurityCenter2/, 'SecurityCenter2 is used for registered-product detection only');
  // The no-write doctrine is pinned on CODE (comments stripped — the comments are where the
  // doctrine itself is narrated, e.g. "productState byte-decoding … is never used").
  const AVCODE = AV.replace(/\/\/[^\n]*/g, '').replace(/\/\*[\s\S]*?\*\//g, '');
  assert.ok(!/productState/.test(AVCODE), 'productState byte-decoding is NEVER used (famously unreliable)');
  for (const forbidden of [/InvokeMethod/, /Set-MpPreference/, /Start-MpScan/, /Remove-Mp/,
    /SetItem/, /New-Item/, /Registry/, /regedit/i]) {
    assert.doesNotMatch(AVCODE, forbidden, `AvPosture.cs code must not match ${forbidden} — SENSING ONLY, read-only queries`);
  }
  assert.match(AV, /if \(!statusReadable\) return outList;/, 'unreadable status => NO samples (fail closed)');
  assert.match(AV, /if \(!defenderActive\) return outList;/,
    'third-party active + Defender passive => honest blank (never a false "unprotected")');
  const keys = [...new Set((AV.match(/"(av_[a-z_]+)"/g) || []))].sort();
  assert.deepEqual(keys, ['"av_rtp_enabled"', '"av_signature_age_days"', '"av_tamper_protected"'].sort(),
    'exactly the spec\'s three metric keys exist — no invented metrics');
  assert.match(AV, /"Microsoft Defender Antivirus"/, 'the product identity is the instance label');
  assert.match('Microsoft Defender Antivirus', /^[A-Za-z0-9 :._-]{1,64}$/,
    'the instance constant sits inside the portal\'s accepted charset (round-trip parity)');
});

test('the worker wiring advertises, applies, and re-applies the directive every heartbeat', () => {
  assert.match(WORKER, /_avDirective = AvPosture\.ParseDirective\(\s*resp\.ContainsKey\("sensor_av_posture"\)/,
    'the heartbeat cycle parses the directive (absent => disabled, overwritten every cycle)');
  assert.match(WORKER, /_metrics\?\.SetAvPosture\(_avDirective\.Enabled, _avDirective\.IntervalMinutes\);/,
    'the directive is applied to the live collector');
  assert.match(WORKER, /"sensor_av_posture",/, 'the advertised capability set carries the 6.1a sensor');
  assert.ok(WORKER.indexOf('"sensor_av_posture",') > WORKER.indexOf('"realtime_ws",'),
    'the sensor key appends after the existing set (additive, ordered)');
  assert.match(COLLECTOR, /AddAvPostureSeries\(series\);/, 'the collector frames include the AV series');
  assert.match(COLLECTOR, /if \(!_avPostureEnabled\) return;/, 'disabled => zero av_* samples');
  assert.match(COLLECTOR, /_avPostureCache = AvPosture\.Sample\(\);/, 'WMI is queried only on the directive cadence');
<<<<<<< HEAD
  assert.match(CSPROJ, /<Version>1\.36\.0<\/Version>/, 'the sensor shipped in agent 1.10.0; the current build is release candidate agent 1.36.0');
=======
  assert.match(CSPROJ, /<Version>1\.34\.0<\/Version>/, 'the sensor shipped in agent 1.10.0; the current build is private pilot agent 1.34.0');
>>>>>>> claude/frontera-140s-agent-78442df3
  assert.match(HARNESS, /AvPosture\.ParseDirective/, 'the harness exercises the parse seam');
  assert.match(HARNESS, /AvPosture\.DecideSamples/, 'the harness exercises the honesty rule');
  assert.match(HARNESS, /caps\.Length == 30 && caps\.Contains\("rustdesk_inbound_watch_v1"\)/,
    'the harness pins exactly 30 Windows capabilities including rustdesk_inbound_watch_v1');
  assertWindowsCapabilityBaseline(WORKER, HARNESS);
});

test('the Mac agent remains outside 6.1a while its later M1 remote capability stays explicit', () => {
  const MACMAIN = readN('agent-mac/main.go');
  const MACPORTAL = readN('agent-mac/portal.go');
  assert.match(MACMAIN, /const agentVersion = "0\.6\.1"/, 'the Mac health build is pinned at 0.6.1');
  assert.ok(!MACMAIN.includes('av_posture') && !MACPORTAL.includes('av_posture'),
    'no av_posture surface on the Mac agent');
  assert.match(MACPORTAL, /var advertisedCapabilities = \[\]string\{"heartbeat_presence", "inventory", "macos_rustdesk_remote_in", "macos_host_health",\s*"macos_rustdesk_managed_credential", "macos_rustdesk_attended"\}/,
    'the Mac advertised set includes its remote and host-health capabilities, never AV posture');
});

