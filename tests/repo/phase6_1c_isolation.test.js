'use strict';

/**
 * PHASE 6.1c — GOVERNED HOST ISOLATION (portal chain, i1) GUARD (test-only).
 *
 * Runs automatically in CI via the existing `node --test "tests/repo/*.test.js"` job. It proves,
 * without a database, a network, or production:
 *
 *   1. the migration ships agents.isolated (measured state, D5) + the two governed actions seeded
 *      DISABLED (is_enabled=0 at birth), destructive-tier, requires_approval, EMPTY payload_tmpl
 *      (dedicated agent job types — never shell templates; the i4 migration then puts the operator reason into the job payload as inert audit text), and the seed's UPDATE clause can never
 *      flip a founder's toggle;
 *   2. tool_invoke carries the capability gate (capability_missing) and routes the offline guard
 *      through the pure decision with the audible queued_offline_lift carve-out note;
 *   3. the heartbeat writes isolated CASE-guarded (old agents can't disturb it) and records
 *      agent-reported events;
 *   4. the capability registry row exists; badges are measured-state-only; the probe cron is
 *      CLI-only, 42S22-tolerant, and RT-probes at the ruled window;
 *   5. THE NO-AUTONOMY PIN: the host_isolate action namespace appears ONLY in whitelisted files —
 *      any future PR wiring an alert rule, automation, schedule, or sensor to fire isolation
 *      FAILS THIS BUILD;
 *   6. the hermetic PHP suite exists and is wired into CI.
 *   7. F1/F8 (i3 findings): the latched alert path still writes every audit row (the
 *      LEDGER never latches), and the governed-action toggle path's audit call is pinned.
 */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync, execSync } = require('node:child_process');

const { REPO_ROOT, assertWindowsCapabilityBaseline } = require('./_helpers');

function readN(rel) { return fs.readFileSync(path.join(REPO_ROOT, rel), 'utf8').replace(/\r\n/g, '\n'); }

function gitGrepFiles(pattern) {
  try {
    return execFileSync('git', ['grep', '-l', '-i', '-E', pattern, '--', 'agent/'],
      { cwd: REPO_ROOT, encoding: 'utf8' });
  } catch (err) {
    if (err && err.status === 1) return '';
    throw err;
  }
}

const MIG = readN('portal/db/migrations/2026-07-31_phase6_1c_isolation.sql');
const LIB = readN('portal/lib/isolation.php');
const TOOLS = readN('portal/lib/tools.php');
const CAPS = readN('portal/lib/capabilities.php');
const HEARTBEAT = readN('portal/public/api/heartbeat.php');
const AGENT_PAGE = readN('portal/public/agent.php');
const DASHBOARD = readN('portal/public/computers.php');
const CRON = readN('portal/cron/isolation_watch.php');
const SUITE = readN('portal/tests/isolation_test.php');
const CI = readN('.github/workflows/ci.yml');
const TOOLS_ACTION = readN('portal/public/tools_action.php');

test('migration: measured column + both actions seeded DISABLED, destructive, approval-gated', () => {
  assert.match(MIG, /ADD COLUMN isolated TINYINT\(1\) NOT NULL DEFAULT 0/, 'agents.isolated must be additive with a truthful default');
  for (const id of ['host_isolate', 'host_isolate_lift']) {
    const row = MIG.match(new RegExp("\\('" + id + "'[\\s\\S]*?'destructive', 1, 1, 0\\)"));
    assert.ok(row, `seed row for ${id} must end destructive / blast 1 / requires_approval=1 / is_enabled=0`);
    assert.ok(MIG.includes(`'${id}', ''`), `${id} payload_tmpl must be EMPTY (dedicated job type, no shell template)`);
  }
  assert.equal((MIG.match(/"maxLength":200/g) || []).length, 2, 'both reason params bounded at 200 (D2)');
  const upd = MIG.slice(MIG.lastIndexOf('ON DUPLICATE KEY UPDATE'));
  assert.ok(!/is_enabled/.test(upd), 'the seed UPDATE clause must NEVER touch is_enabled (a re-run cannot flip the founder\'s toggle)');
  assert.match(MIG, /42S22|either order/i, 'the runbook must record deploy-order tolerance');
});

test('the pure library carries the ruled decisions', () => {
  assert.match(LIB, /function mp_isolation_required_capability\(string \$jobType\): \?string/, 'capability map must exist');
  assert.match(LIB, /function mp_isolation_offline_decision\(string \$actionId, string \$tier, bool \$online\): array/, 'the offline decision must be pure');
  assert.match(LIB, /'queued_offline_lift'/, 'the carve-out note string must exist');
  assert.match(LIB, /function mp_isolation_silent_secs\(\): int\s*\{\s*return 900;/, 'the ruled 900s window must be the constant');
  assert.match(LIB, /self_lift_deadman/, 'dead-man self-lift event kind must exist');
  assert.match(LIB, /lift_external/, 'external-removal event kind must exist');
  assert.match(LIB, /function mp_isolation_badge\(\$isolatedRaw, \?array \$invocation\): \?array/, 'the badge fold must be pure');
  assert.ok(!/require_once/.test(LIB), 'the library must stay pure (no requires — callers wire alert/audit functions)');
  assert.ok(!/tool_invoke\s*\(/.test(LIB), 'the library must NEVER be able to fire an action');
  // F1 (i3 finding): the ALERT latch may hold -- the LEDGER never does. Every agent-reported
  // event writes its audit row; a repeat under a held latch is marked latched_repeat=1.
  assert.match(LIB, /latched_repeat=1/, 'the latched path must still audit, marked latched_repeat=1');
  const latchAt = LIB.indexOf('if ($st->fetch()) {');
  const latchAudit = LIB.indexOf("audit(null, $agentId, $spec['audit_action'], $spec['audit_detail'] . ' latched_repeat=1')", latchAt);
  const latchReturn = LIB.indexOf('return;', latchAt);
  assert.ok(latchAt > 0 && latchAudit > latchAt && latchAudit < latchReturn,
    'the latched branch must audit BEFORE returning (the ledger never latches)');
});

test('F8: the governed-action toggle path writes its audit row (regression pin)', () => {
  // i3 drill-1's missing row was OPERATIONAL -- the enablement bypassed the endpoint via an
  // out-of-band DB write (spec 6c). The endpoint itself audits; this pin keeps it that way.
  assert.match(TOOLS_ACTION, /'tool_action_toggle'/, 'the toggle path must audit as tool_action_toggle');
  assert.match(TOOLS_ACTION, /audit\(\(int\)\$user\['id'\], null, 'tool_action_toggle'/, 'the toggle audit names the operator');
});

test('tool_invoke: capability gate + carve-out routing + audible audit note', () => {
  assert.match(TOOLS, /require_once __DIR__ . '\/isolation\.php';/, 'tools must load the isolation library');
  assert.match(TOOLS, /\$reqCap = mp_isolation_required_capability\(\$jobType\);/, 'the capability gate must consult the map');
  assert.match(TOOLS, /'capability_missing'/, 'the refusal must be audited as capability_missing');
  const gateAt = TOOLS.indexOf('mp_isolation_required_capability($jobType)');
  const invAt = TOOLS.indexOf('INSERT INTO tool_invocations');
  assert.ok(gateAt > 0 && invAt > gateAt, 'the gate must run BEFORE the invocation ledger row (denied runs leave no partial row)');
  assert.match(TOOLS, /\$od = mp_isolation_offline_decision\(\$actionId, \$tier, \$online\);/, 'the offline guard must route through the pure decision');
  assert.match(TOOLS, /note=\$offlineNote|\$offlineNote !== ''/, 'the audit line must carry the carve-out note');
});

test('heartbeat: measured state CASE-guarded + agent-reported events recorded', () => {
  assert.match(HEARTBEAT, /isolated\s+= CASE WHEN \? IS NOT NULL THEN \? ELSE isolated\s+END/, 'isolated must write CASE-guarded (unreported never disturbs the stored value)');
  assert.match(HEARTBEAT, /mp_isolation_sanitize_state\(\$in\['isolated'\] \?\? null\)/, 'the state must be sanitized closed-world');
  assert.match(HEARTBEAT, /mp_isolation_sanitize_event\(\$in\['isolation_event'\] \?\? null\)/, 'the event must be sanitized closed-world');
  assert.match(HEARTBEAT, /isolation_record_event\(\s*\$transactionPdo,\s*\(int\)\$agent\['id'\],\s*\$isoEvent/,
    'events must be recorded after the write on the same lifecycle-locked connection');
  assert.match(HEARTBEAT, /best-effort/i, 'event recording must never fail a heartbeat');
  const fb = HEARTBEAT.split('42S22')[1] || '';
  assert.ok(!/isolated/.test(fb.split('UPDATE agents')[1] || ''), 'the pre-migration fallback must NOT reference the new column');
});

test('registry, badges, and the probe cron are honest and measured', () => {
  assert.match(CAPS, /'action_host_isolate' => \['label' => 'Governed host isolation \(6\.1c\)', 'platforms' => \['windows'\], 'min_version' => '1\.11\.0'\]/,
    'the capability registry row must record 1.11.0 (the i2 build that ships it — moved from null deliberately in the i2 PR)');
  assert.match(AGENT_PAGE, /mp_isolation_badge\(\$agent\['isolated'\], \$isoInv\)/, 'the device page badge must come from the pure fold');
  assert.match(AGENT_PAGE, /\$agent\['isolated'\] \?\? 0/, 'the device page must tolerate the pre-migration column');
  assert.match(DASHBOARD, /\$r\['isolated'\] \?\? 0/, 'the dashboard tag must tolerate the pre-migration column');
  assert.match(CRON, /PHP_SAPI !== 'cli'/, 'the probe cron must be CLI-only');
  assert.match(CRON, /42S22/, 'the probe cron must tolerate the pre-migration column');
  // D5, re-pinned 2026-08-10 (T-7) — now STRONGER, not merely adjusted. The probe must still
  // actively contact the device, and it must NAME THE TENANT while doing so: T-7 hardened the RT
  // backend to answer a presence read only when the caller's tenant and the connection's
  // portal-verified tenant AGREE, so the old unfiltered `rt_agent_online($aid)` would read OFFLINE
  // for every agent — the probe could never report ANSWERED and every latched critical alert would
  // carry "no answer (agent dark)" for a live device. The tenant is the DEVICE's lineage, never the
  // bound one (tenancy.php pins that rule for exactly this per-tenant-cron case).
  assert.match(CRON, /rt_agent_online\(\$aid, mp_agent_tenant_lineage\(\$pdo, \$aid\)\)/,
    'the probe must actively contact the device (D5) AND name its tenant, or it always reads offline');
  assert.match(CRON, /'isolated_device_silent'/, 'the probe alert rule key must exist');
  assert.match(CRON, /maintenance_active_for_agent/, 'maintenance windows must suppress the probe');
  assert.match(CRON, /\*\/5 \* \* \* \*/, 'the cron docblock must carry the every-5-minutes schedule');
});

test('THE NO-AUTONOMY PIN: the host_isolate namespace is confined to whitelisted files', () => {
  // The action ids are the firing pins of isolation. Any appearance outside this list — an alert
  // rule, an automation, a scheduler, a sensor hook — is a build failure, not a doc promise.
  const ALLOWED = new Set([
    'portal/db/migrations/2026-07-31_phase6_1c_isolation.sql',
    // i3 drill repair: the jobs.job_type ENUM widen names both isolation job types (the dispatch-side
    // gap drill 2 evidenced) — registry/dispatch parity DDL, never a firing path.
    'portal/db/migrations/2026-08-01_phase6_1c_jobs_enum.sql',
    // i4 take-five repair: the reason-payload migration sets payload_tmpl on the two seeded
    // tool_actions rows so the operator's typed reason reaches the agent log — a data fix on the
    // governed registry rows, never a firing path.
    'portal/db/migrations/2026-08-01_phase6_1c_reason_payload.sql',
    // Bitdefender 2D: widening jobs.job_type for 'bitdefender_install' requires re-declaring the
    // WHOLE enum, which necessarily re-lists both isolation values. Same shape as the i3 repair
    // above — registry/dispatch parity DDL, one ALTER, no seed row, never a firing path.
    'portal/db/migrations/2026-09-11_bitdefender_deployments.sql',
    // Native operation ENUM appends preserve the old Windows vocabulary; these are schema fixtures only.
    'portal/db/migrations/2026-09-24_native_agent_operations.sql',
    'portal/tests/native_operations_mysql_test.php',
    'portal/lib/tenancy.php',
    'portal/tests/queue_expiry_mysql_test.php',
    // Appending lan_install redeclares the whole jobs ENUM, including both isolation values.
    // This migration is registry/dispatch parity DDL and never a firing path.
    'portal/db/migrations/2026-12-04_lan_install_v2.sql',
    // ENUM parity only. The transfer migration appends its two types after every shipped type.
    'portal/db/migrations/2026-12-10_file_transfers.sql',
    // ENUM parity only. Appending computer_rename repeats the isolation values, never a firing path.
    'portal/db/migrations/2026-12-22_computer_rename.sql',
    'portal/lib/isolation.php',
    'portal/lib/tools.php',
    'portal/lib/capabilities.php',
    // Read-only busy-type inventory; saved-run mint accepts only powershell/cmd.
    'portal/lib/script_run_admission.php',
    'tests/repo/script_run_admission.test.js',
    'portal/public/agent.php',
    'portal/tests/isolation_test.php',
    // The hermetic capability suite names action_host_isolate to PIN its registry minimum (A9) —
    // visibility only, it cannot fire anything.
    'portal/tests/capabilities_test.php',
    'tests/repo/phase6_1c_isolation.test.js',
    'tests/repo/phase6_1c_jobs_enum.test.js',
    // Bitdefender 2D guard — VISIBILITY ONLY. Its single appearance is in a list of capabilities
    // the install job must NOT be allowed to ride, i.e. an assertion that isolation and
    // deployment stay separate. It dispatches nothing and cannot fire.
    'tests/repo/phase6_1f_bitdefender_deployment.test.js',
    // The EXECUTED MySQL proof of that migration inserts one 'host_isolate_lift' job row to show the
    // widened ENUM preserved the last pre-existing value. It runs only in a scratch CI schema.
    'portal/tests/bitdefender_deployments_migration_mysql_test.php',
    'tests/repo/phase6_r3_capabilities.test.js',
    // 6.3b compliance evidence packs — VISIBILITY ONLY, exactly like capabilities_test.php above.
    // The only appearance is `in_array('action_host_isolate', $caps, true)`: a capability PRESENCE
    // check, so a control area can report that containment is available on a device. It reads the
    // advertised capability list; it dispatches nothing, seeds nothing, and cannot fire an action.
    // Moved into the shared compliance_gather_signals() gatherer (lib/compliance.php) so the page
    // and the CSV export can no longer build two independent, divergent signal bags — the check
    // itself is unchanged, only its one-and-only location moved.
    'portal/lib/compliance.php',
    // i2 agent side: the Worker job branch, the firewall manager, and the harness legitimately
    // name the job types (handling them / pinning the boundaries) — never firing them.
    'agent/EightWestAgent/Worker.cs',
    'agent/EightWestAgent/IsolationManager.cs',
    'agent/EightWestAgent.Tests/Program.cs',
    // T-SR drill seed — FIXTURE ONLY. It re-creates the two seeded governed tool_actions rows in a
    // throwaway drill database so the two-tenant leak drill exercises the registry surface. Loaded
    // by hand into a disposable DB, never by production code; it dispatches nothing and cannot fire.
    'docs/PHASE_7_TSR_SEED.sql',
  ]);
  for (const [file, clause] of [
    ['portal/lib/tenancy.php', "AND j.job_type NOT IN ('host_isolate','host_isolate_lift')"],
    ['portal/tests/queue_expiry_mysql_test.php', "920=>'host_isolate',921=>'host_isolate_lift'"],
  ]) {
    const source = readN(file);
    assert.ok(source.includes(clause), file);
    assert.doesNotMatch(source.replace(clause, ''), /host_isolate/, file);
  }
  const out = execSync('git grep -l -E "host_isolate" -- .', { cwd: REPO_ROOT, encoding: 'utf8' });
  const files = out.split('\n').map((s) => s.trim()).filter(Boolean);
  assert.ok(files.length > 0, 'the pin found nothing — enumeration is broken, failing rather than passing vacuously');
  for (const f of files) {
    assert.ok(ALLOWED.has(f), `host_isolate appears in NON-WHITELISTED file: ${f} — wire it through the governed gate or update this guard deliberately`);
  }
  // And the inverse: the places autonomy WOULD live must be clean.
  for (const f of ['portal/lib/alerts.php', 'portal/lib/automation.php', 'portal/cron/alerts_dispatch.php']) {
    const p = path.join(REPO_ROOT, f);
    if (fs.existsSync(p)) assert.ok(!/host_isolate/.test(readN(f)), `${f} must never reference the isolation actions`);
  }
});


test('i2 AGENT: firewall access is confined to IsolationManager.cs — no shelling, nowhere else', () => {
  // The design §9 hard boundary, pinned statically exactly as 6.1a's were (spec §3.4):
  // the native firewall API name may appear ONLY inside IsolationManager.cs, and the firewall
  // CLI may appear NOWHERE in agent code — containment logic never leaves the guard's reach.
  const AGENT = readN('agent/EightWestAgent/IsolationManager.cs');
  const out = gitGrepFiles('INetFwPolicy2|FwPolicy2|HNetCfg');
  const apiFiles = out.split('\n').map((s) => s.trim()).filter(Boolean);
  assert.deepEqual(apiFiles, ['agent/EightWestAgent/IsolationManager.cs'],
    `the firewall COM API is referenced outside IsolationManager.cs: ${apiFiles.join(', ')}`);
  // "netsh" as a command word only: the Win32 name NetShareGetInfo (LAN install v2) is not the firewall CLI.
  const sh = gitGrepFiles('netsh([^a-z]|$)|advfirewall');
  const shFiles = sh.split('\n').map((s) => s.trim()).filter(Boolean);
  assert.deepEqual(shFiles, [], `the firewall CLI must appear NOWHERE in agent code: ${shFiles.join(', ')}`);
  // The manager itself must never spawn a process (no shell, ever) — comments stripped, the
  // doctrine narration lives in comments and may say "no process spawning" freely.
  const CODE = AGENT.replace(/\/\/[^\n]*/g, '').replace(/\/\*[\s\S]*?\*\//g, '');
  for (const forbidden of [/Process\.Start/, /ProcessStartInfo/, /cmd\.exe/, /powershell/i]) {
    assert.doesNotMatch(CODE, forbidden, `IsolationManager.cs code must not match ${forbidden} — native API only, no shell`);
  }
  // The ruled constants and the owned group are pinned where a drift would fail loudly.
  assert.match(AGENT, /public const string RuleGroup = "Milepost Isolation";/, 'the agent owns exactly the one named group');
  assert.match(AGENT, /public const int DeadManWindowMinutes = 15;/, 'D1: the ruled 15-minute dead-man window');
  assert.match(AGENT, /public const int ReResolveMinutes = 5;/, 'D4: the ruled 5-minute re-resolve cadence');
  for (const sig of ['public static List<RuleSpec> BuildRuleSet(', 'public static bool DeadManDue(',
    'public static bool AllowlistChanged(', 'public static bool SelfCheckPassed(',
    'public static string ParseReason(', 'public static bool Apply(', 'public static bool Remove(',
    'public static bool Reconcile(', 'public static bool GroupPresent(',
    'public static IpSanitizeResult SanitizeIpTokens(', 'public static bool AddressSetMatches(',
    'public static List<string> ParseWfasAddressSet(', 'public static bool CommitCheckPassed(',
    'public static byte[] BuildDnsQuery(', 'public static bool DnsResponseOk(',
    'public static string SerializeOutboundActions(', 'public static Dictionary<int, int> ParseOutboundActions(',
    'public static Dictionary<int, int> CaptureDefaultOutboundActions(']) {
    assert.ok(AGENT.includes(sig), `IsolationManager missing seam: ${sig}`);
  }
  // i3 drill-2 repairs (2026-08-01): every rule address must be one WFAS accepts, and a refusal
  // must name the rule + the unwrapped HRESULT — never "target of an invocation" again.
  assert.match(AGENT, /SanitizeIpTokens\(ips\)\.Kept/, 'endpoint pins route through the sanitizer');
  assert.match(AGENT, /SanitizeIpTokens\(dnsResolvers\)\.Kept/, 'the resolver inventory routes through the sanitizer');
  assert.match(AGENT, /b\[0\] == 0xFE && \(b\[1\] & 0xC0\) == 0xC0/, 'the fec0::/10 site-local drop exists (drill-2 root cause)');
  assert.match(AGENT, /sanitized=/, 'the success receipt reports dropped tokens by name');
  assert.match(AGENT, /rex\.InnerException != null \? rex\.InnerException\.Message/, 'late-bound COM refusals unwrap to the real HRESULT detail');
  // i3 take-three repairs (2026-08-01): verify compares CANONICAL sets (WFAS may re-render the
  // string) and a verify refusal names the rule, the check, and live-vs-want in the receipt.
  assert.match(AGENT, /AddressSetMatches\(live, spec\.RemoteAddresses\)/, 'verify + reconcile compare canonical address sets, never raw strings');
  assert.match(AGENT, /Verify\(object policy, List<RuleSpec> specs, out string detail\)/, 'verify reports the first failing check');
  assert.match(AGENT, /address mismatch: live=\[/, 'a verify refusal shows live-vs-want addresses in the receipt');
  // i4 take-five repairs (2026-08-01): the apply may only COMMIT behind a management plane that
  // provably survives the live rules — TCP re-probe + a raw DNS wire query that bypasses the
  // Windows DNS client cache (the cache masked a dead UDP/53 for ~6 minutes in take-five) —
  // else roll back within seconds. A host is NEVER stranded behind its own isolation again.
  assert.match(AGENT, /CommitCheckPassed\(portalLive, rtLive, dnsLive\)/, 'the post-write commit verdict gates the apply (§6.5)');
  assert.match(AGENT, /DnsWireProbe\(DnsProbeHost\(endpoints\), SanitizeIpTokens\(dns\)\.Kept, 3000\)/, 'the DNS wire probe runs through the live rules against the sanitized resolvers');
  assert.match(AGENT, /post-write commit check failed after writing /, 'a commit-check refusal is self-describing in the receipt');
  assert.match(AGENT, /the host was isolated for seconds, never stranded/, 'the rollback receipt says the strand promise out loud');
  assert.match(AGENT, /ProbeManagementPlane\(endpoints, pins, out portalOk, out rtOk\)/, 'pre- and post-write probes share the one code path');
  // i5 take-six repairs (2026-08-01): WFAS precedence is block-beats-allow — an explicit
  // outbound block RULE silently nullified the whole allowlist (take-five strand; take-six
  // commit check measured portal/rt/dns all dead). The default-deny is the PROFILE default
  // action, captured-before-flip, restored-first on every lift path.
  assert.ok(!AGENT.includes('"MP-ISO Block All Outbound"'), 'NO outbound block RULE may ever return — block beats allow in WFAS (take-six root cause)');
  assert.match(AGENT, /DefaultOutboundAction/, 'the profile default-outbound flip exists (the correct default-deny)');
  assert.match(AGENT, /SetOutboundDefaultBlock\(policy, capturedOutbound, out fdetail\)/, 'the flip runs only after the allowlist verifies, with a read-back');
  assert.match(AGENT, /RestoreDefaultOutbound\(policy, capturedOutbound\);   \/\/ fail-open FIRST \(i5\)/, 'the commit-check rollback restores profiles BEFORE removing rules (fail-open)');
  assert.match(AGENT, /int restored = RestoreDefaultOutbound\(policy, capturedOutbound\);   \/\/ fail-open FIRST/, 'every lift restores the captured profiles FIRST');
  assert.match(AGENT, /every profile's DefaultOutboundAction to Allow/, 'the break-glass text restores outbound defaults too');
});

test('i2 AGENT: the Worker wires the governed path and nothing autonomous exists', () => {
  const WORKER = readN('agent/EightWestAgent/Worker.cs');
  const HARNESS = readN('agent/EightWestAgent.Tests/Program.cs');
  const STATE = readN('agent/EightWestAgent/AgentState.cs');
  const CSPROJ = readN('agent/EightWestAgent/EightWestAgent.csproj');
  // The job branch: both dedicated types, MarkJobSeen BEFORE execution (idempotency is
  // load-bearing), background thread, the Worker handles them (never the generic shell runner).
  assert.match(WORKER, /if \(type == "host_isolate" \|\| type == "host_isolate_lift"\)/, 'the dedicated job branch must exist');
  const branchAt = WORKER.indexOf('if (type == "host_isolate" || type == "host_isolate_lift")');
  assert.ok(WORKER.indexOf('if (id != 0) _state.MarkJobSeen(id);', branchAt) < WORKER.indexOf('RunHostIsolate(ipayload)', branchAt) + 200
    && WORKER.indexOf('MarkJobSeen', branchAt) < WORKER.indexOf('RunHostIsolate(ipayload)'),
    'MarkJobSeen must precede execution in the isolation branch (a twice-applied isolation is a no-op)');
  assert.match(WORKER, /itype == "host_isolate" \? RunHostIsolate\(ipayload\) : RunHostIsolateLift\(ipayload\)/,
    'the branch dispatches to the two dedicated handlers');
  // Heartbeat: measured state always sent; the event only when pending (spec §3.3).
  assert.match(WORKER, /\["isolated"\] = _state\.Isolated \? 1 : 0,/, 'the heartbeat carries the measured isolated boolean');
  assert.match(WORKER, /body\["isolation_event"\] = _state\.IsolationEvent;/, 'the event rides the heartbeat only when pending');
  // Capability 13 ships the action; the build that ships it is 1.11.0.
  assert.match(WORKER, /"action_host_isolate",/, 'the advertised set carries the i2 capability');
  assert.ok(WORKER.indexOf('"action_host_isolate",') > WORKER.indexOf('"sensor_av_posture",'),
    'the capability appends after the existing set (additive, ordered)');
<<<<<<< HEAD
  assert.match(CSPROJ, /<Version>1\.36\.0<\/Version>/, 'the build is 1.36.0; the isolation registry minimum stays 1.11.0 because the capability shipped there');
=======
  assert.match(CSPROJ, /<Version>1\.34\.0<\/Version>/, 'the build is 1.34.0; the isolation registry minimum stays 1.11.0 because the capability shipped there');
>>>>>>> claude/frontera-140s-agent-78442df3
  // The ONLY agent-initiated firewall changes are lifts: the dead-man self-lift, the i4
  // report-or-rollback self-lift, the wedged-apply watchdog, and the orphan fail-open sweep.
  assert.match(WORKER, /_state\.IsolationEvent = "self_lift_deadman";/, 'the dead-man self-lift event kind');
  assert.match(WORKER, /_state\.IsolationEvent = "lift_external";/, 'the external-removal (break-glass/tamper) event kind');
  assert.match(WORKER, /_state\.IsolationEvent = "self_lift_unreportable";/, 'the i4 report-or-rollback self-lift event kind');
  assert.match(WORKER, /_state\.IsolationEvent = "self_lift_apply_wedged";/, 'the i4 wedged-apply watchdog event kind');
  assert.match(WORKER, /_state\.IsolationEvent = "self_lift_orphan_rules";/, 'the i4 orphan fail-open sweep event kind');
  const removals = WORKER.match(/IsolationManager\.Remove\(out receipt, captured\)/g) || [];
  assert.equal(removals.length, 2, 'Remove(out receipt, captured) appears exactly 2x: governed lift job + report-or-rollback');
  assert.equal((WORKER.match(/IsolationManager\.Remove\(out receipt, dcaptured\)/g) || []).length, 1, 'the dead-man lifts through Remove(out receipt, dcaptured)');
  assert.equal((WORKER.match(/IsolationManager\.Remove\(out wreceipt, wcaptured\)/g) || []).length, 1, 'the wedged-apply watchdog lifts through Remove(out wreceipt, wcaptured)');
  assert.equal((WORKER.match(/IsolationManager\.Remove\(out oreceipt, ocaptured\)/g) || []).length, 1, 'the orphan fail-open sweep lifts through Remove(out oreceipt, ocaptured)');
  // i4 ARM-BEFORE-APPLY: the in-memory watchdog arms BEFORE the first firewall call and disarms
  // when the apply returns — a wedged apply can never leave live rules without a watchdog.
  // Arming also closes the door for Frontera, in the same lock, so it has a method of its own.
  assert.ok(WORKER.indexOf('            BeginIsolationApply();') > 0
    && WORKER.indexOf('            BeginIsolationApply();') < WORKER.indexOf('IsolationManager.Apply(ManagementPlaneEndpoints(), captured, out receipt)'),
    'the watchdog arms BEFORE IsolationManager.Apply runs');
  assert.match(readN('agent/EightWestAgent/WorkerFrontera.cs'), /private void BeginIsolationApply\(\)\s*\{\s*lock \(_fronteraGate\)\s*\{\s*_isolationApplyInFlight = true;/,
    'arming sets the watchdog first');
  assert.match(WORKER, /finally\s*\{\s*if \(ok\) _state\.Isolated = true;\s*_isolationApplyInFlight = false;\s*\}/, 'the watchdog disarms when the apply returns, success or not');
  // i4 REPORT-OR-ROLLBACK: an unreportable isolation gets one bounded confirm, then self-lifts.
  assert.match(WORKER, /private void ConfirmIsolationOrLift\(\)/, 'the report-or-rollback helper exists');
  assert.match(WORKER, /if \(itype == "host_isolate" && ir\.Success\)/, 'only a successful isolate reports-or-rolls-back (a refused apply changed nothing)');
  // i4 ORPHAN SWEEP: fail-open when rules exist with no state behind them; two sightings required.
  assert.match(WORKER, /private bool OrphanedRulesPresent\(\)/, 'the fail-open orphan detector exists');
  assert.match(WORKER, /OrphanCheckMinutes/, 'the orphan sweep runs on the ruled cadence');
  assert.match(WORKER, /IsolationManager\.DeadManDue\(/, 'the dead-man routes through the pure predicate');
  // i5 CAPTURE-BEFORE-FLIP: the pre-isolation profile actions are captured and persisted
  // BEFORE the watchdog arms and BEFORE Apply runs — a kill mid-apply still has a receipt.
  assert.match(WORKER, /IsolationManager\.CaptureDefaultOutboundActions\(\)/, 'the Worker captures the live profile actions');
  assert.ok(WORKER.indexOf('SaveStateQuiet();   // the receipt survives even a kill mid-apply') > 0
    && WORKER.indexOf('SaveStateQuiet();   // the receipt survives even a kill mid-apply') < WORKER.indexOf('            BeginIsolationApply();'),
    'the captured profile state is persisted BEFORE the apply arms the watchdog');
  assert.match(WORKER, /_state\.IsolationCapturedOutbound = IsolationManager\.SerializeOutboundActions\(captured\);/, 'the capture rides AgentState');
  assert.match(WORKER, /_state\.IsolationCapturedOutbound\.Length > 0/, 'the orphan sweep also fires on a lingering profile flip (rules or not)');
  assert.match(WORKER, /ParseOutboundActions\(_state\.IsolationCapturedOutbound\)/, 'every lift path parses the persisted capture');
  assert.match(WORKER, /IsolationManager\.GroupPresent\(\)/, 'the external-removal watch exists');
  assert.match(WORKER, /IsolationManager\.Reconcile\(ManagementPlaneEndpoints\(\), out note\)/, 'the D4 re-resolve runs on cadence');
  // State survives reboot (spec §3.1); the harness pins the pure seams at the moved count.
  assert.match(STATE, /public bool Isolated \{ get; set; \} = false;/, 'the isolated flag persists in AgentState');
  assert.match(STATE, /public string IsolationEvent \{ get; set; \} = "";/, 'the pending event persists (survives a crash before the next heartbeat)');
  assert.match(STATE, /public string IsolationCapturedOutbound \{ get; set; \} = "";/, 'the captured profile actions persist (i5 — restorable after any crash)');
  assert.match(HARNESS, /caps\.Length == 30 && caps\.Contains\("rustdesk_inbound_watch_v1"\)/,
    'the harness pins exactly 30 Windows capabilities including rustdesk_inbound_watch_v1');
  assertWindowsCapabilityBaseline(WORKER, HARNESS);
  assert.match(HARNESS, /IsolationManager\.BuildRuleSet\(/, 'the harness exercises the rule-set builder');
  assert.match(HARNESS, /IsolationManager\.DeadManDue\(/, 'the harness exercises the dead-man boundary');
  assert.match(HARNESS, /IsolationManager\.AllowlistChanged\(/, 'the harness exercises the re-resolve differ');
  assert.match(HARNESS, /IsolationManager\.SanitizeIpTokens\(/, 'the harness exercises the i3 IP sanitizer (drill-2 repair)');
  assert.match(HARNESS, /IsolationManager\.AddressSetMatches\(/, 'the harness exercises the canonical comparator (take-three repair)');
  assert.match(HARNESS, /IsolationManager\.ParseWfasAddressSet\(/, 'the harness exercises the WFAS read-back parser (take-four repair)');
  assert.match(HARNESS, /255\.255\.255\.255/, 'the harness pins the dotquad-mask dialect WFAS actually returns');
  assert.match(HARNESS, /IsolationManager\.CommitCheckPassed\(/, 'the harness exercises the §6.5 commit verdict (take-five repair)');
  assert.match(HARNESS, /IsolationManager\.BuildDnsQuery\(/, 'the harness exercises the DNS wire-query builder (take-five repair)');
  assert.match(HARNESS, /IsolationManager\.DnsResponseOk\(/, 'the harness exercises the DNS response verdict (take-five repair)');
  assert.match(HARNESS, /IsolationManager\.SerializeOutboundActions\(/, 'the harness exercises the capture serializer (take-six repair)');
  assert.match(HARNESS, /IsolationManager\.ParseOutboundActions\(/, 'the harness exercises the capture parser (take-six repair)');
  assert.match(HARNESS, /NO outbound block RULE/, 'the harness pins the take-six root cause: an outbound block rule beats every allow');
});

test('i4: the reason rides the job as inert audit text, and the MSI stamps the real version', () => {
  const REASON_MIG = readN('portal/db/migrations/2026-08-01_phase6_1c_reason_payload.sql');
  assert.match(REASON_MIG, /SET payload_tmpl = '\{"reason":\{\{reason\}\}\}'/,
    'the i4 migration puts the operator reason into the job payload (agent-side audit line)');
  assert.match(REASON_MIG, /WHERE id IN \('host_isolate', 'host_isolate_lift'\)/, 'only the two governed rows change');
  // The original applied migration keeps its EMPTY payload_tmpl — doctrine is amended by the new
  // migration, never by rewriting an applied one.
  assert.ok(MIG.includes("'host_isolate', ''"), 'the original seed stays byte-stable (empty tmpl at birth)');
  // tool_escape: a JSON string literal for the two isolation job types — shell quoting would
  // produce invalid JSON; the agent reads the reason for its local audit line ONLY (§9 unchanged).
  assert.match(TOOLS, /if \(\$jobType === 'host_isolate' \|\| \$jobType === 'host_isolate_lift'\)/, 'the JSON escape branch exists for the two governed job types');
  assert.match(TOOLS, /return json_encode\(\$s, JSON_UNESCAPED_SLASHES \| JSON_UNESCAPED_UNICODE\);/,
    'the reason is JSON-encoded, never shell-quoted');
  // MSI version stamping (2026-08-01): Version pinned at 1.8.0.0 + a fresh ProductCode per build
  // meant MajorUpgrade never matched — Add/Remove Programs stacked an entry per auto-update (7 on
  // FRANKIE_DESKTOP). The stamped version makes the next update a true major upgrade that sweeps
  // every stale entry in one pass.
  const WXS = readN('agent/installer/Product.wxs');
  const TPL = readN('agent/build-templates.ps1');
  assert.match(WXS, /Version="\$\(var\.AgentVersion\)"/, 'the MSI package version comes from the build — never hard-coded again');
  assert.match(TPL, /"-d" "AgentVersion=\$msiVer"/, 'the template build stamps the real agent version into the MSI');
  assert.match(TPL, /\$msiVer -notmatch '\^\\d\+\\\.\\d\+\\\.\\d\+\\\.\\d\+\$'/, 'a non-numeric version fails the template build closed');
});
