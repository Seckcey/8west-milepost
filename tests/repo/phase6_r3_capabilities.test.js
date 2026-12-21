'use strict';
/**
 * Phase 6 readiness R3 — agent capability fleet-visibility guard.
 *
 * Runs the hermetic registry/sanitize/fold suite (portal/tests/capabilities_test.php — pure,
 * DB-free) in CI, and statically pins the slice's safety posture:
 *  - the advertised set is a compile-time constant on BOTH agents (version-pinned by construction)
 *    and rides the EXISTING heartbeat (no new endpoint, no new POST surface);
 *  - receipt is whitelist-sanitized against the registry (never just character classes), stored
 *    behind the same CASE-guard/42S22 pre-migration tolerance as rustdesk_status_json;
 *  - the NOC card is read-only visibility (no write path of its own) and keeps the honesty
 *    language (not-ready stated, zero-support shown not hidden, unknown never counted below);
 *  - the registry carries the planned 6.1 sensor row and only code-documented min_versions —
 *    nothing invented.
 */
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { REPO_ROOT, assertWindowsCapabilityBaseline } = require('./_helpers');

const IN_CI = process.env.GITHUB_ACTIONS === 'true';
const readN = (rel) => fs.readFileSync(path.join(REPO_ROOT, rel), 'utf8').replace(/\r\n/g, '\n');

const LIB = readN('portal/lib/capabilities.php');
const HB = readN('portal/public/api/heartbeat.php');
const NOC = readN('portal/public/noc.php');
const MIG = readN('portal/db/migrations/2026-07-30_agent_capabilities.sql');
const WORKER = readN('agent/EightWestAgent/Worker.cs');
const CSPROJ = readN('agent/EightWestAgent/EightWestAgent.csproj');
const HARNESS = readN('agent/EightWestAgent.Tests/Program.cs');
const MACPORTAL = readN('agent-mac/portal.go');
const MACMAIN = readN('agent-mac/main.go');
const MACTEST = readN('agent-mac/agent_test.go');

test('the hermetic capability suite passes', (t) => {
  let stdout;
  try {
    stdout = execFileSync('php', ['portal/tests/capabilities_test.php'], { cwd: REPO_ROOT, encoding: 'utf8' });
  } catch (e) {
    if (e && e.code === 'ENOENT') {
      if (IN_CI) assert.fail('php is unavailable in CI — the capability test must not skip');
      t.skip('php CLI not available locally');
      return;
    }
    assert.fail(`PHP capability test failed:\n${(e.stdout || '') + (e.stderr || '')}`);
  }
  assert.match(stdout, /PHASE 6 R3 CAPABILITY TESTS PASSED/, stdout);
});

test('the registry is the closed universe: 56 rows, one planned zero-support row, exactly 44 recorded minimums', () => {
  const rows = LIB.match(/=> \['label' =>/g) || [];
  // 6.1b b1: count moved 14 -> 15 (sensor_rw_canary); b2 moved its min null -> 1.12.0.
  // 6.2b: count moved 15 -> 16 (sensor_usb_storage); min moved 5 -> 6 (1.15.0 recorded).
  // Phase 7.3 adds snmp_collector (19 -> 20), interface polling (20 -> 21), and LLDP topology (21 -> 22).
  // Mac Remote M1 adds its separate Mac-only capability (22 -> 23); Linux L1 adds the read-only
  // linux_host_health row (23 -> 24), with neither capability granting an executable job type.
  // Phase 6.4 adds terminal (24 -> 25), min 14 -> 15 (1.24.0 = the first build shipping
  // TerminalManager, docs/PHASE_6_4_REALTIME_TERMINAL.md §7) — the portal gates the terminal
  // button on the advertisement instead of trying and failing.
  // Bitdefender 2D adds bitdefender_install (25 -> 26), min 15 -> 16 (1.25.0 = the first build
  // shipping the compiled installer, docs/PHASE_6_1F_BITDEFENDER_PHASE_2D_DEPLOYMENT.md). It is a
  // dedicated capability precisely so no generic execution capability can satisfy the job.
  // Mac 0.6.0 adds managed credential, attended Remote In, and Westy Companion pairing (37 -> 40),
  // min 27 -> 30, each Mac-only at 0.6.0 so no Windows or Linux job can inherit them.
  // Signed terminal open adds terminal_v2 (40 -> 41), min 30 -> 31 (1.27.0 = the first build that speaks
  // grant v2 and signs its open answer, docs/TERMINAL_USER_SHELL_DESIGN.md); Windows-only.
  // The signed network install adds lan_agent_install (41 -> 42), no minimum recorded until a
  // release is allocated for it; lan_deploy jobs require it, so older builds never receive one.
  // terminal_v2_capable (42 -> 43), min 31 -> 32: the agent can hold a terminal key. It only asks the portal
  // to send one; the stored terminal_v2 (kept with the current key id) is what a v2 grant is minted on.
  // S2 adds modules_v1 (43 -> 44), min 32 -> 33: 1.28.0 supports the module store.
  // LAN install v2 adds its own Windows advertisement (44 -> 45). No release floor is allocated yet.
  // The Windows inbound watch adds a release-owned version floor.
  // All five Linux terminal capabilities record a 0.3.0 minimum.
  // The first Windows file transfer handlers ship in 1.32.0.
  // computer_rename is Windows-only at 1.36.0, the first build that renames a PC.
  assert.match(LIB, /'computer_rename' => \['label' => 'Rename this PC', 'platforms' => \['windows'\], 'min_version' => '1\.36\.0'\]/);
  assert.equal(rows.length, 55, `registry must hold exactly 55 capability rows (found ${rows.length})`);
  assert.match(LIB, /'frontera_support_v1' => \['label' => 'Frontera support approval verification', 'platforms' => \['windows'\], 'min_version' => '1\.33\.4'\]/);
  assert.match(LIB, /'file_transfer' => \['label' => 'Administrator file transfer', 'platforms' => \['windows'\], 'min_version' => '1\.32\.0'\]/);
  assert.match(LIB, /'linux_realtime_ws' => \['label' => 'Linux real-time channel', 'platforms' => \['linux'\], 'min_version' => '0\.3\.0'\]/);
  assert.match(LIB, /'linux_terminal' => \['label' => 'Linux administrator terminal', 'platforms' => \['linux'\], 'min_version' => '0\.3\.0'\]/);
  assert.match(LIB, /'linux_terminal_key' => \['label' => 'Linux terminal key handshake', 'platforms' => \['linux'\], 'min_version' => '0\.3\.0'\]/);
  assert.match(LIB, /'linux_terminal_off' => \['label' => 'Linux terminal turned off', 'platforms' => \['linux'\], 'min_version' => '0\.3\.0'\]/);
  assert.match(LIB, /'linux_terminal_blocked' => \['label' => 'Linux terminal cannot start', 'platforms' => \['linux'\], 'min_version' => '0\.3\.0'\]/);
  assert.match(LIB, /'rustdesk_inbound_watch_v1'\s+=> \[[^\n]*'platforms' => \['windows'\], 'min_version' => MP_RUSTDESK_INBOUND_WATCH_MIN_VERSION\]/);
  assert.match(LIB, /'lan_agent_install_v2'\s+=> \['label' => 'Install over the network \(signed core installer\)', 'platforms' => \['windows'\], 'min_version' => null\]/);
  assert.match(LIB, /'lan_install'\s+=> \['platforms' => \['windows'\], 'capability' => 'lan_agent_install_v2'\]/);
  assert.match(LIB, /'sensor_script_signals' => \['label' => '[^']*\(6\.1, planned\)'/,
    'the planned Phase 6.1 sensor row must ship in the registry (the zero-support honesty proof)');
  assert.match(LIB, /'snmp_collector'\s+=> \['label' => '[^']*\(7\.3\)'[^\n]*'min_version' => '1\.17\.0'/,
    'the shipped SNMP collector records the exact 1.17.0 minimum');
  assert.match(LIB, /'snmp_interface_polling'\s+=> \['label' => '[^']*\(7\.3\)'[^\n]*'min_version' => '1\.19\.0'/,
    'the bounded interface snapshot operation records the exact 1.19.0 minimum');
  assert.match(LIB, /'snmp_lldp_topology'\s+=> \['label' => '[^']*\(7\.3\)'[^\n]*'min_version' => '1\.20\.0'/,
    'the bounded LLDP topology operation records the exact 1.20.0 minimum');
  assert.match(LIB, /'linux_host_health'\s+=> \['label' => '[^']*'[^\n]*'platforms' => \['linux'\][^\n]*'min_version' => '0\.1\.0'/,
    'Linux L1 health records the exact 0.1.0 Linux-only minimum');
  assert.match(LIB, /'sensor_rw_canary' => \['label' => '[^']*\(6\.1b\)', 'platforms' => \['windows'\], 'min_version' => '1\.12\.0'\]/,
    'the 6.1b canary row records its 1.12.0 minimum (moved null -> 1.12.0 DELIBERATELY in the b2 PR)');
  // 6.1c: the governed-isolation capability ships in the registry (count moved 13 -> 14 in i1);
  // its min_version moved null -> 1.11.0 DELIBERATELY in the i2 PR — the build that ships the
  // capability is now the documented number, per the R3 doctrine (recorded, never invented).
  assert.match(LIB, /'action_host_isolate' => \['label' => '[^']*\(6\.1c\)'/,
    'the 6.1c governed-isolation row must ship in the registry');
  const mins = LIB.match(/'min_version' => (?:'[^']+'|MP_RUSTDESK_INBOUND_WATCH_MIN_VERSION\b)/g) || [];
  assert.equal(mins.length, 43, `exactly 43 code-documented minimums may be recorded (found ${mins.length})`);
  for (const key of ['macos_rustdesk_managed_credential', 'macos_rustdesk_attended', 'macos_westy_companion']) {
    assert.match(LIB, new RegExp(`'${key}' => \\[[^\\n]*'platforms' => \\['macos'\\][^\\n]*'min_version' => '0\\.6\\.0'`),
      `${key} is a Mac-only 0.6.0 capability`);
  }
  assert.match(LIB, /'terminal' => \['label' => '[^']*\(6\.4\)', 'platforms' => \['windows'\], 'min_version' => '1\.24\.0'\]/,
    'the 6.4 terminal row records its 1.24.0 minimum (= the first build shipping TerminalManager), Windows-only');
  assert.match(LIB, /'rustdesk_remote_in'\s+=> \[[^\n]*'min_version' => '1\.6\.0'/,
    'rustdesk_remote_in records 1.6.0 (= rustdesk_agent_min_version())');
  assert.match(LIB, /'macos_rustdesk_remote_in'\s+=> \[[^\n]*'platforms' => \['macos'\][^\n]*'min_version' => '0\.3\.0'/,
    'macos_rustdesk_remote_in has its separate Mac-only 0.3.0 contract');
  assert.match(LIB, /'lan_scan'\s+=> \[[^\n]*'min_version' => '1\.7\.0'/,
    'lan_scan records 1.7.0 (= heartbeat.php\'s documented 1.7.0+ directive)');
  assert.match(LIB, /'sensor_av_posture' => \[[^\n]*'min_version' => '1\.10\.0'/,
    'sensor_av_posture records 1.10.0 (= the first build shipping the 6.1a sampler)');
  assert.match(LIB, /'action_host_isolate' => \[[^\n]*'min_version' => '1\.11\.0'/,
    'action_host_isolate records 1.11.0 (= the first build shipping the 6.1c i2 isolation manager)');
});

test('lib/capabilities.php is pure and carries the tested signatures', () => {
  for (const sig of [
    'function mp_capabilities_registry(): array',
    'function mp_capabilities_sanitize($value): array',
    'function mp_capabilities_from_stored($json): array',
    'function mp_capabilities_stored_reported($json): bool',
    'function mp_agent_has_capability(array $agentRow, string $capability): bool',
    'function mp_platform_values(): array',
    'function mp_platform_from_os_name(string $osName): string',
    'function mp_agent_platform(array $agentRow): string',
    'function mp_agent_supports_capability(array $agentRow, string $capability): bool',
    'function mp_job_requirements(): array',
    'function mp_agent_job_decision(array $agentRow, string $jobType): array',
    'function mp_agent_allowed_job_types(array $agentRow): array',
    'function noc_capability_snapshot(array $agents): array',
  ]) {
    assert.ok(LIB.includes(sig), `missing signature: ${sig}`);
  }
  assert.match(LIB, /count\(\$out\) >= 32/, 'the sanitizer must cap at 32 entries (the 2.1 discipline)');
  assert.ok(!/\bdb\(\)|\bcfg\(\)|require(_once)? /.test(LIB.replace(/\/\*[\s\S]*?\*\//g, '')),
    'lib/capabilities.php must stay pure (no db()/cfg()/requires) so the hermetic suite proves it');
});

test('heartbeat receipt: registry-whitelist sanitize, CASE-guard store, 42S22 tolerance retained', () => {
  assert.match(HB, /require_once __DIR__ \. '\/\.\.\/\.\.\/lib\/capabilities\.php';/,
    'heartbeat must load the capability lib');
  assert.match(HB, /mp_capabilities_sanitize_without\(\$in\['capabilities'\], MP_FRONTERA_CONSOLE_PAYLOADS\)/,
    'receipt must whitelist-sanitize the agent-supplied set against the registry');
  assert.match(HB, /strlen\(\$enc\) <= 4000/, 'the stored blob must be size-capped');
  assert.match(HB, /capabilities_json\s+= CASE WHEN \? <> \\'\\' THEN \? ELSE capabilities_json\s+END/,
    'storage must keep the prior set on an absent report (the rustdesk_status_json pattern)');
  assert.match(HB, /Pre-migration tolerance[\s\S]*?42S22/, 'the 42S22 fallback comment must survive');
  const fallbackStart = HB.indexOf('$stmt = $transactionPdo->prepare(', HB.indexOf('42S22'));
  const fallbackEnd = HB.indexOf('if (mp_key_changed_has($writtenCaps))', fallbackStart);
  assert.ok(fallbackStart >= 0 && fallbackEnd > fallbackStart, 'the hold release must follow the fallback');
  const fallback = HB.slice(fallbackStart, fallbackEnd);
  assert.match(fallback, /UPDATE agents SET last_seen_at = NOW\(\)/, 'the legacy fallback UPDATE must survive');
  assert.ok(!fallback.includes('capabilities_json'),
    'the fallback statement must stay on the legacy column set (no capabilities_json in it)');
  const assignments = fallback.slice(fallback.indexOf('SET '), fallback.indexOf('WHERE id'));
  assert.deepEqual([...assignments.matchAll(/(?:SET |,\s*)(\w+)\s*=/g)].map(m => m[1]),
    ['last_seen_at', 'last_user', 'public_ip', 'local_ip', 'agent_version', 'rustdesk_id', 'rustdesk_pass'],
    'the fallback must write only the original legacy fields');
  assert.match(HB.slice(fallbackEnd), /^if \(mp_key_changed_has\(\$writtenCaps\)\) \{\s*\$released = mp_key_changed_remove\(\$writtenCaps\);\s*\$transactionPdo->prepare\('UPDATE agents SET capabilities_json = \?\s+WHERE/,
    'only a remaining server hold triggers a separate capability-only update');
});

test('the migration is the one additive nullable column', () => {
  assert.match(MIG, /ALTER TABLE agents\s+ADD COLUMN capabilities_json TEXT NULL AFTER rustdesk_status_json;/,
    'the migration must add exactly agents.capabilities_json TEXT NULL');
  assert.match(MIG, /ADDITIVE and backward-compatible/i, 'the additive doctrine must stay documented');
});

test('the NOC card folds through the pure snapshot and stays read-only + honest', () => {
  assert.match(NOC, /noc_capability_snapshot\(\$capRows\)/, 'the page must fold through the pure snapshot');
  assert.match(NOC, /catch \(Throwable \$e\) \{ \$caps = null; \}/,
    'the gather must be deploy-order tolerant (pre-migration column absence never 500s the page)');
  for (const honesty of [
    /visibility is not authorization/i,
    /Capability storage is not ready yet/i,
    /shown, not hidden/i,
    /never counted as below/i,
  ]) {
    assert.match(NOC, honesty, `card honesty language missing: ${honesty}`);
  }
  for (const forbidden of [
    /REQUEST_METHOD[^\n]*POST/, /csrf_check\(/, /<form/i,
    /INSERT\s+INTO/i, /UPDATE\s+[a-z_]+\s+SET/i, /DELETE\s+FROM/i,
    /update_agent_version/i, /target_version=/,
  ]) {
    assert.doesNotMatch(NOC, forbidden, `noc.php must not match ${forbidden} — visibility is not authorization`);
  }
});

test('the Windows agent advertises a compile-time constant set and the harness pins it', () => {
  const keys = assertWindowsCapabilityBaseline(WORKER, HARNESS);
  // The heartbeat carries the constant set, plus terminal_v2 only while this agent holds a
  // terminal key and a trusted numeric id (grant v2). Nothing else can be added at run time.
  assert.match(WORKER, /\["capabilities"\] = BuildAdvertisedCapabilities\(terminalCredentials\),/,
    'the heartbeat body must carry the advertised set');
  assert.match(WORKER, /\? new\[\] \{ "terminal_v2" \}\.Concat\(AdvertisedCapabilities\)\.ToArray\(\)\s*: \(string\[\]\)AdvertisedCapabilities\.Clone\(\);/,
    'the heartbeat set is the constant set, with terminal_v2 as the only run-time addition');
  assert.deepStrictEqual(keys, [
    'heartbeat_presence', 'terminal', 'terminal_v2_capable', 'inventory', 'powershell_jobs', 'metrics_stream',
    'rustdesk_remote_in', 'rustdesk_inbound_watch_v1', 'service_monitoring', 'patch_scan',
    'action_patch_install', 'action_patch_reboot', 'winget_scan', 'action_winget_install', 'lan_scan',
    'lan_agent_install', 'lan_agent_install_v2', 'snmp_collector', 'snmp_interface_polling',
    'snmp_lldp_topology', 'self_update_signed', 'realtime_ws', 'sensor_av_posture', 'action_host_isolate',
<<<<<<< HEAD
    'sensor_rw_canary', 'sensor_usb_storage', 'bitdefender_install', 'modules_v1', 'file_transfer', 'computer_rename',
  ].sort(), 'the baseline array must contain exactly the 30 shipped Windows capability keys');
  assert.ok(!WORKER.includes('"sensor_script_signals"'),
    'the Windows agent must NOT advertise the planned 6.1 sensor before it exists');
  assert.match(CSPROJ, /<Version>1\.36\.0<\/Version>/, 'the capability-advertising build is release candidate agent 1.36.0');
=======
    'sensor_rw_canary', 'sensor_usb_storage', 'bitdefender_install', 'modules_v1', 'file_transfer',
    'frontera_support_v1',
  ].sort(), 'the baseline array must contain exactly the 30 shipped Windows capability keys');
  assert.ok(!WORKER.includes('"sensor_script_signals"'),
    'the Windows agent must NOT advertise the planned 6.1 sensor before it exists');
  assert.match(CSPROJ, /<Version>1\.34\.0<\/Version>/, 'the capability-advertising build is private pilot agent 1.34.0');
>>>>>>> claude/frontera-140s-agent-78442df3
  assert.match(HARNESS, /var caps = Worker\.AdvertisedCapabilities;\s*AssertBaselineCapabilities\(caps\);/,
    'the full harness must pass the actual advertised array to its baseline assertions');
  assert.match(HARNESS, /caps\.Length == 30 && caps\.Contains\("rustdesk_inbound_watch_v1"\)/,
    'the harness must pin exactly 30 Windows capabilities including rustdesk_inbound_watch_v1');
  assert.match(HARNESS, /caps\.Contains\("sensor_av_posture"\)/, 'the harness must pin the shipped 6.1a sensor');
  assert.match(HARNESS, /caps\.Contains\("action_host_isolate"\)/, 'the harness must pin the shipped 6.1c i2 capability');
  assert.match(HARNESS, /!caps\.Contains\("sensor_script_signals"\)/, 'the harness must pin the honesty exclusion');
});

test('the Mac 0.6.0 agent advertises health independently of its remote-readiness surface', () => {
  assert.match(MACPORTAL, /var advertisedCapabilities = \[\]string\{"heartbeat_presence", "inventory", "macos_rustdesk_remote_in", "macos_host_health",\s*"macos_rustdesk_managed_credential", "macos_rustdesk_attended"\}/,
    'the Mac advertised set includes health separately from remote readiness');
  assert.match(MACPORTAL, /"capabilities":\s+currentCapabilities\(\),/,
    'the Mac heartbeat body must carry the advertised set');
  assert.match(MACMAIN, /const agentVersion = "0\.6\.1"/, 'the Mac health build is 0.6.1');
  assert.match(MACTEST, /b\["capabilities"\]\.\(\[\]string\)/, 'the Mac test must assert the heartbeat key');
});

