'use strict';

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { REPO_ROOT } = require('./_helpers');

const readN = (rel) => fs.readFileSync(path.join(REPO_ROOT, rel), 'utf8').replace(/\r\n/g, '\n');
const PATCH = readN('agent/EightWestAgent/PatchManager.cs');
const WINGET = readN('agent/EightWestAgent/WingetManager.cs');
const WORKER = readN('agent/EightWestAgent/Worker.cs');
const AGENT_PAGE = readN('portal/public/agent.php');
const PATCH_LIB = readN('portal/lib/patch.php');
const CAPS = readN('portal/lib/capabilities.php');
const ACTION = readN('portal/public/patches_action.php');
const CRON = readN('portal/cron/patch_rollout.php');
const CSPROJ = readN('agent/EightWestAgent/EightWestAgent.csproj');
const WIX = readN('agent/installer/Product.wxs');
const STATE = readN('agent/EightWestAgent/AgentState.cs');
const RUNNER = readN('agent/EightWestAgent/JobRunner.cs');
const DATA = readN('portal/public/patches_data.php');
const UI = readN('portal/public/patches.php');
const MIGRATION = readN('portal/db/migrations/2026-08-12_phase3_recurring_patch_plans.sql');
const SCHEDULE = readN('portal/lib/patch_schedule.php');

test('patch managers return truthful JobResult values and failed scans cannot report empty compliance', () => {
  for (const signature of [
    'public static JobResult ScanAndReport()',
    'public static JobResult Install(string kbCsv)',
    'public static JobResult Rollback(string kbCsv)',
  ]) assert.ok(PATCH.includes(signature), `missing patch contract: ${signature}`);
  assert.match(PATCH, /TryScan\(out var report, out var error\)/);
  assert.doesNotMatch(PATCH, /private static Dictionary<string, object> Empty\(/,
    'scan failures must not become an empty compliant report');
  assert.match(PATCH, /if \(p\.ExitCode != 0\)/, 'PowerShell nonzero exit always fails');

  assert.match(WINGET, /public static JobResult ScanAndReport\(\)/);
  assert.match(WINGET, /public static JobResult Install\(string idCsv\)/);
  assert.match(WINGET, /unrecognized output; compliance was not changed/,
    'unknown winget output fails closed instead of reporting zero upgrades');
});

test('the worker preserves manager outcomes, durably queues results, and keeps scans off the heartbeat thread', () => {
  assert.match(WORKER, /pr = ptype == "patch_rollback" \? PatchManager\.Rollback\(kb\) : PatchManager\.Install\(kb\);/);
  assert.match(WORKER, /wr = WingetManager\.Install\(ids\);/);
  assert.doesNotMatch(WORKER, /Success = true[^\n]*(PatchManager|WingetManager)/,
    'the worker must not wrap a manager failure as success');
  assert.match(WORKER, /_state\.EnqueueResult\(pending\);/,
    'a completed polling job is persisted before delivery');
  assert.match(WORKER, /else DrainResultOutboxViaRest\(\);/,
    'poll-only agents retry their durable result outbox');
  assert.match(WORKER, /BackgroundWork\.Start\("PatchScan"/,
    'patch scans use the exception-contained background runner');
  assert.match(WORKER, /BackgroundWork\.Start\("WingetScan"/,
    'winget scans use the exception-contained background runner');
});

test('manual and automated dispatch enforce master switches and install capabilities', () => {
  for (const fragment of [
    "!patch_enabled()",
    "!winget_enabled()",
    "mp_agent_has_capability($agent, 'action_patch_install')",
    "mp_agent_has_capability($agent, 'action_winget_install')",
  ]) assert.ok(AGENT_PAGE.includes(fragment), `agent action gate missing: ${fragment}`);

  assert.match(PATCH_LIB, /function winget_auto_upgrade_ids[\s\S]*?if \(!winget_enabled\(\)\) return \[\];/);
  assert.match(ACTION, /rollout_create', 'schedule_create', 'rollout_rollback', 'prule_save'/);
  assert.match(ACTION, /\$to === 'running' && !patch_enabled\(\)/);
  assert.match(CRON, /patch_agent_supports_action\(\$pdo, \$aid, 'action_patch_install'\)/);
  assert.match(CRON, /patch_agent_supports_action\(\$pdo, \$aid, 'action_winget_install'\)/);
});

test('only app upgrades wait for a window on an online, pending target', () => {
  const pending = CRON.slice(CRON.indexOf("if ($state === 'pending')"), CRON.indexOf("if ($state === 'installing')"));
  assert.match(pending, /if \(!rollout_online\(\$pdo, \$aid, \$nowTs\)\) \{\s*\$hold = patch_hold_make\('offline'\);\s*return;\s*\}/);
  const appWindow = /if \(\$apps && !rollout_in_window\(\$pdo, \$ro, \$aid, \$nowTs\)\) \{\s*if \(!\$kbs\) \{\s*\$hold = patch_hold_make\('apps_window'\);\s*return;\s*\}\s*\$apps = \[\];\s*\}/;
  assert.match(pending, appWindow, 'apps alone must wait, while a mixed target can send just its KBs');
  assert.doesNotMatch(pending.replace(appWindow, ''), /\b(?:\w*window\w*|maintenance_active_for_agent|mw_is_active_now)\s*\(/i,
    'a second window check must not block the Windows update job');
  assert.strictEqual((CRON.match(/\brollout_in_window\s*\(/g) || []).length, 2, 'one call and its definition');
});

test('agent 1.31.0 retains the 1.16.0 capability boundary for patch installation', () => {
  for (const key of ['action_patch_install', 'action_winget_install', 'action_patch_reboot']) {
    assert.match(CAPS, new RegExp(`'${key}'[^\\n]*'min_version' => '1\\.16\\.0'`));
    assert.match(WORKER, new RegExp(`"${key}"`));
  }
  assert.match(CSPROJ, /<Version>1\.31\.0<\/Version>/);
  assert.match(WIX, /AgentVersion = "1\.31\.0\.0"/);
  assert.match(WORKER, /return "1\.31\.0";/, 'the assembly-version fallback moves with the release');
});

test('periodic scan cadence persists and controlled restart is bounded', () => {
  assert.match(STATE, /public string PatchLastScanAtUtc \{ get; set; \} = "";/);
  assert.match(STATE, /public string WingetLastScanAtUtc \{ get; set; \} = "";/);
  assert.match(WORKER, /PeriodicScanDue\(_state\.PatchLastScanAtUtc/);
  assert.match(WORKER, /PeriodicScanDue\(_state\.WingetLastScanAtUtc/);
  assert.match(RUNNER, /Math\.Max\(30, Math\.Min\(900,/,
    'restart warning is bounded from 30 seconds to 15 minutes');
  assert.match(RUNNER, /var result = RunShell\("shutdown\.exe"/,
    'restart success means shutdown.exe accepted the controlled restart request');
  assert.match(CRON, /reboot_scan_job_id/);
  assert.match(CRON, /computer did not return after controlled restart/);
  assert.match(CRON, /post-restart patch scan failed/);
});

test('only a person-started rollout can select the server stage', () => {
  const manual = ACTION.slice(ACTION.indexOf("if ($action === 'rollout_create')"), ACTION.indexOf("if ($action === 'rollout_status')"));
  const recurring = ACTION.slice(ACTION.indexOf("if ($action === 'schedule_create')"), ACTION.indexOf("if ($action === 'schedule_toggle')"));
  assert.match(manual, /\$known = \['canary', 'early', 'broad', 'server'\]/);
  assert.match(recurring, /\$known = \['canary', 'early', 'broad'\]/);
  assert.match(recurring, /in_array\(\$ring, \$known, true\).*\$rings\[\] = \$ring/);
  assert.doesNotMatch(recurring, /'server'/);
  const rule = ACTION.slice(ACTION.indexOf("if ($action === 'prule_save')"));
  assert.match(rule, /in_array\(\(\$_POST\['ring'\] \?\? ''\), \['canary', 'early', 'broad', 'server', 'exclude'\], true\)/);
  assert.match(UI, /value="server">Servers: monthly, an admin starts it</);
  const preview = readN('portal/public/policy_preview.php');
  assert.match(preview, /'server' => 'Servers'/);
  assert.match(preview, /patch_is_server_os\(\$agent\)[\s\S]*?patch_ring_for\(/, 'the preview must also apply the OS override');
});

test('the rule editor and effective preview explain the server restart override', () => {
  const editor = UI.slice(UI.indexOf('id="pr-editor"'), UI.indexOf('</form>', UI.indexOf('id="pr-editor"')));
  assert.match(editor, /Milepost installs; a person restarts\./);
  assert.match(editor, /Workstation restart/);
  const rule = 'Milepost restarts a computer by itself only when it is sure it is a Windows 10 or 11 workstation. Otherwise a person restarts it.';
  assert.ok(editor.includes(rule));
  assert.ok(UI.slice(UI.indexOf('<h3>Update rules</h3>'), UI.indexOf('id="pr-editor"')).includes(rule));
  assert.match(readN('portal/public/policy_preview.php'), /patch_restart_requires_person\(\$agent\)[\s\S]*?\$leaves\['patch_settings\.reboot\.policy'\] = 'never'/);
});

test('the agent fallback is isolated to patch enrollment and the restart gate', () => {
  const patch = readN('portal/lib/patch.php');
  const ring = patch.slice(patch.indexOf('function patch_is_server_os('), patch.indexOf('function patch_ring_for('));
  assert.match(ring, /strcasecmp\(trim\(\$os\), 'Windows'\) === 0/);
  assert.match(ring, /mp_agent_platform\(\$agentRow\) === 'windows'[\s\S]*mp_os_name_is_server\(\$os\)/);
  assert.doesNotMatch(ring, /patch_restart_requires_person|inventory_os/);
  assert.match(DATA, /\$agent\['windows'\] = mp_agent_platform\(\$agent\) === 'windows'/);
  assert.match(DATA, /\$agent\['server_ring'\] = patch_is_server_os\(\$agent\)/);
});

test('automatic restarts require both captions and read inventory without locking it', () => {
  const gate = readN('portal/lib/patch_restart_gate.php');
  const lookup = gate.split('function patch_restart_inventory_captions(')[1]?.split('\n}')[0] || '';
  assert.match(lookup, /FROM inventory i JOIN agents a ON a\.id=i\.agent_id/);
  assert.match(lookup, /a\.tenant_id=\? AND a\.is_archived=0/);
  assert.match(lookup, /\$\.system\.os/);
  assert.doesNotMatch(lookup, /FOR UPDATE|FOR SHARE|LOCK IN SHARE MODE/i);
  assert.match(gate, /!patch_restart_workstation_caption\(\$agent\['os_name'\] \?\? null\)[\s\S]*?\|\| !patch_restart_workstation_caption\(\$agent\['inventory_os'\] \?\? null\)/);
  for (const fn of ['patch_restart_mint', 'patch_restart_claim_allowed']) {
    const code = gate.split('function ' + fn + '(')[1].split('\n}')[0];
    assert.match(code, /FOR UPDATE[\s\S]*patch_restart_needs_person_now\(\$pdo, \$agentId,/);
  }
  assert.match(readN('portal/lib/patch.php'), /function patch_allows_overdue_restart[\s\S]*?FOR UPDATE[\s\S]*?patch_restart_needs_person_now\(\$pdo, \$agentId,/);
  const waiting = gate.split('function patch_restart_waiting_count(')[1].split('\n}')[0];
  assert.match(waiting, /patch_restart_needs_person_now\([\s\S]*?patch_settings_for_agent\(/, 'a cached rule cannot override a change in either caption');
});

test('the automatic warning is fixed at five minutes even for old opt-outs', () => {
  assert.match(readN('portal/lib/westy_adaptive.php'), /\$restart\['prompt_user'\]\s*=\s*true;[\s\S]*?json_encode\(\$restart,/);
  assert.doesNotMatch(UI, /pr-prompt|30-second warning/);
  assert.match(UI, /always get a 5-minute warning/);
  assert.match(ACTION, /'prompt_user' => true/);
  assert.doesNotMatch(CRON, /prompt_user|\? 300 : 30/);
  const gate = readN('portal/lib/patch_restart_gate.php');
  assert.doesNotMatch(gate, /prompt_user|\? 300 : 30/);
  assert.match(gate, /const PATCH_RESTART_WARNING = 300;/);
  assert.match(gate, /\$warning === PATCH_RESTART_WARNING/);
});

test('client update holds precede new installs and restarts on the target computer', () => {
  const target = CRON.slice(CRON.indexOf('function patch_target_step('), CRON.indexOf('function rollout_install_failed('));
  const pending = target.slice(target.indexOf("if ($state === 'pending')"), target.indexOf("if ($state === 'installing')"));
  assert.match(pending.slice(0, pending.indexOf('mp_job_insert(')), /if \(\(\$hold = \$clientBlocked\(\(int\)\$t\['client_id'\]\)\) !== null\) return;/);
  assert.match(target.slice(0, target.indexOf('patch_restart_mint(')), /if \(\$needBoot && \(int\)\$t\['reboot_job_id'\] === 0\) \{\s*(?:\/\/[^\n]*\n\s*)?if \(\(\$hold = \$clientBlocked\(\(int\)\$t\['client_id'\]\)\) !== null\) return;/);
  assert.ok(pending.includes('mp_job_insert(') && target.includes('patch_restart_mint('));
  assert.doesNotMatch(target, /if \(\$clientBlocked\(/);
  const tick = CRON.slice(CRON.indexOf('function patch_rollout_tick('), CRON.indexOf('function patch_target_step('));
  assert.match(tick, /\$blocks = \[\];\s*\$clientBlocked = static function \(int \$clientId\) use \(\$pdo, \$nowTs, &\$blocks\): \?array \{\s*if \(!array_key_exists\(\$clientId, \$blocks\)\) \$blocks\[\$clientId\] = patch_client_block\(\$pdo, \$clientId, \$nowTs\);\s*return \$blocks\[\$clientId\];\s*\};/);
});

test('each new scheduled run replaces only its own running predecessors and keeps workstation rings', () => {
  const expand = SCHEDULE.slice(SCHEDULE.indexOf('function patch_schedule_expand('));
  assert.match(expand, /\['canary', 'early', 'broad'\]/);
  assert.match(expand, /WHERE tenant_id=\? AND schedule_id=\? AND status='running'[^"]*FOR UPDATE/);
  assert.ok(expand.indexOf("'patch_rollout_superseded'") >= 0
    && expand.indexOf("'patch_rollout_superseded'") < expand.indexOf('INSERT INTO patch_rollouts'));
});

test('a pending target waits for either open install track before minting a job', () => {
  const pending = CRON.slice(CRON.indexOf("if ($state === 'pending')"), CRON.indexOf("if ($state === 'installing')"));
  assert.match(pending, /SELECT j\.id FROM jobs j JOIN agents a ON a\.id=j\.agent_id WHERE a\.tenant_id=\? AND a\.id=\?\s+AND j\.job_type IN \('patch_install','winget_install'\) AND j\.status IN \('queued','running'\) LIMIT 1"\)/,
    'checking for an open install must leave the job and computer available for delivery');
  assert.match(pending, /job_type IN \('patch_install','winget_install'\)[\s\S]*status IN \('queued','running'\)[\s\S]*return;[\s\S]*mp_job_insert\(/);
});

test('staff-created templates start off and enabled schedules expand once per tenant and slot', () => {
  assert.match(MIGRATION, /CREATE TABLE IF NOT EXISTS patch_rollout_schedules/);
  assert.match(MIGRATION, /is_enabled\s+TINYINT\(1\) NOT NULL DEFAULT 0/);
  assert.match(MIGRATION, /enabled_at\s+DATETIME NULL/);
  assert.match(MIGRATION, /UNIQUE KEY uq_prollout_schedule_slot \(schedule_id, scheduled_for\)/);
  assert.match(SCHEDULE, /^function patch_schedule_due_slot\(array \$schedule, int \$nowTs, \?string \$zone = null\): \?string$/m);
  const expand = SCHEDULE.slice(SCHEDULE.indexOf('function patch_schedule_expand(')).split('\n}')[0];
  assert.match(expand, /\$slot = patch_schedule_due_slot\(\$schedule, \$nowTs, patch_schedule_zone\(\$pdo, \$schedule\)\);/);
  const zone = SCHEDULE.slice(SCHEDULE.indexOf('function patch_schedule_zone(')).split('\n}')[0];
  const lookups = [...zone.matchAll(/'(\w+)'\s*=>\s*tenant_query\(\$pdo,\s*'([^']+)',\s*\[\$tenant,\s*\$id\]\)/g)];
  assert.deepStrictEqual(lookups.map(match => match[1]).sort(), ['client', 'device', 'group', 'site']);
  assert.strictEqual(lookups.length, (zone.match(/\bSELECT\b/gi) || []).length, 'check every zone lookup');
  assert.strictEqual(lookups.length, (zone.match(/\btenant_query\s*\(/g) || []).length, 'every lookup binds the tenant and scope ID');
  assert.doesNotMatch(zone, /\$pdo->(?:query|prepare|exec)\s*\(/, 'zone lookups use the tenant query helper');
  for (const [, scope, sql] of lookups) {
    assert.match(sql, /\b(?:WHERE|AND)\s+(?:[ca]\.)?tenant_id\s*=\s*\?/i, scope + ' must bind the tenant in its own query');
  }
  assert.match(CRON, /SELECT \* FROM patch_rollout_schedules[\s\S]*FOR UPDATE/);
  assert.match(CRON, /SELECT \* FROM patch_rollout_schedules[^']*FOR UPDATE[\s\S]*?patch_schedule_expand\(\$transactionPdo, \$schedule, \$nowTs\)/);
  assert.match(SCHEDULE, /INSERT INTO patch_rollouts[\s\S]*'running'/);
  assert.match(ACTION, /VALUES \(\?,\?,\?,\?,\?,\?,\?,\?,\?,\?,\?,\?,0,\?\)/,
    'a staff-created recurring template starts off at insert');
  assert.match(ACTION, /enabled_at=CASE WHEN \?=1 THEN UTC_TIMESTAMP\(\) ELSE NULL END/,
    'enabling a schedule establishes a boundary so an old slot cannot run immediately');
  assert.match(DATA, /'schedules'=> \$schedules/);
  assert.match(UI, /Recurring plan saved off/);
});

test('rollout restarts require one covering occurrence at mint and at both delivery paths', () => {
  assert.doesNotMatch(CRON, /\(\s*\$policy\s*===\s*'force'\s*\)\s*\|\|/);
  const gate = readN('portal/lib/patch_restart_gate.php');
  assert.match(gate, /return \$start \+ \$warningSeconds \+ 600;/);
  assert.match(gate, /\$covers\(\$nowTs, patch_restart_through\(\$nowTs, \$warningSeconds\)\)/);
  assert.match(gate, /mw_is_active_now\(\$window, \$now, patch_restart_through\(\$now, \$warning\), 'restart'\)/);
  assert.match(gate, /patch_restart_window_covers\(\$pdo, \$agentId, \$windowId, \$now, patch_restart_through\(\$now, \$warning\)/);
  for (const fn of ['patch_restart_mint', 'patch_restart_claim_allowed']) {
    const body = gate.slice(gate.indexOf('function ' + fn + '(')).split('\nfunction ')[0];
    assert.match(body, /patch_restart_busy\(/, fn + ' checks other work under the computer lock');
  }
  assert.doesNotMatch(gate, /\(\s*\$policy\s*===\s*'force'\s*\)\s*\|\|/);
  assert.match(CRON, /patch_restart_mint\(/);
  assert.match(gate, /maintenance_active_for_agent\(\$agentId, \$start, \$through, 'restart'\)/);
  assert.match(gate, /mw_is_active_now\(\$window, \$start, \$through, 'restart'\)/);
  assert.match(CRON, /maintenance_active_for_agent\(\$agentId, \$nowTs, null, 'restart'\)/);
  assert.match(CRON, /mw_is_active_now\(\$win, \$nowTs, null, 'restart'\)/);
  assert.match(readN('portal/public/api/jobs.php'), /patch_restart_claim_allowed\(/);
  assert.match(readN('portal/lib/job_rt_claim.php'), /patch_restart_claim_allowed\(/);
  const create = ACTION.slice(ACTION.indexOf("if ($action === 'rollout_create')"), ACTION.indexOf("if ($action === 'rollout_status')"));
  assert.match(create, /if \(\$window->fetch\(\) === false\) return null;[\s\S]*INSERT INTO patch_rollouts/);
  assert.match(create, /if \(\$rid === null\) json_err\('scope or maintenance window not found', 404\)/);
  assert.doesNotMatch(UI, /Restart any time/);
  assert.match(UI, /waiting for a maintenance window/i);
});

test('installed target reads and changes use the target computer and tenant', () => {
  const installed = CRON.slice(CRON.indexOf("if ($state === 'installed')"), CRON.indexOf('function rollout_online'));
  assert.doesNotMatch(installed, /FROM jobs WHERE id=\?|UPDATE patch_rollout_targets SET/);
  assert.match(installed, /j\.agent_id=\? AND j\.id=\? AND j\.job_type=\?/);
  assert.match(installed, /JOIN agents a ON a\.id=j\.agent_id[\s\S]*a\.tenant_id=\?/);
  assert.match(CRON.slice(CRON.indexOf('function rollout_online')), /FROM agents WHERE id=\? AND tenant_id=\?/);
  assert.match(readN('portal/lib/winget.php').split('function winget_status(')[1], /a\.tenant_id=\? AND s\.agent_id=\?/);
});

test('restart checks read the queue under the existing lock without locking the job history', () => {
  const gate = readN('portal/lib/patch_restart_gate.php');
  const busy = gate.slice(gate.indexOf('function patch_restart_busy('), gate.indexOf('function patch_restart_allowed('));
  assert.doesNotMatch(busy, /FOR UPDATE/);
  assert.match(busy, /j\.status='queued'[\s\S]*j\.created_at/);
  assert.match(busy, /j\.id<>\?/);
  const claim = gate.slice(gate.indexOf('function patch_restart_claim_allowed('));
  assert.match(claim, /patch_restart_claim_evidence\([^;]*\$installDone\);[\s\S]*?patch_restart_busy\([^;]*installDone: \$installDone/);
  const pending = CRON.slice(CRON.indexOf("if ($state === 'pending')"), CRON.indexOf("if ($state === 'installing')"));
  assert.match(pending.slice(0, pending.indexOf('mp_job_insert(')), /patch_restart_busy\(.*restartsOnly: true/);
});

test('an evidence wait preserves the restart and allows the next poll candidate', () => {
  const gate = readN('portal/lib/patch_restart_gate.php');
  assert.match(gate, /\$boot\['sample_ts'\] > \$createdTs/);
  assert.match(gate, /\$scanTs > \$createdTs/);
  assert.match(gate, /mp_job_demote_to_poll\(\$pdo, \$jobId\)/);
  const poll = readN('portal/public/api/jobs.php');
  assert.match(poll.slice(poll.indexOf('while ($next ='), poll.indexOf('$candidate = $next; break;')), /patch_restart_claim_allowed\([\s\S]*continue;/);
  assert.match(CRON, /rollout_restart_evidence_scan\(/);
});

test('app-only installs require a fresh patch report and a failed confirmation can still receive a report', () => {
  const installed = CRON.slice(CRON.indexOf("if ($state === 'installed')"), CRON.indexOf('function rollout_online'));
  assert.match(installed, /\$scanTs > \$app\['start'\]/);
  assert.match(installed, /\$report > \$scan\['done'\]/);
});

test('Quiet hours and Updates show which kind of window is selected', () => {
  const alerts = readN('portal/public/alerts.php');
  assert.match(alerts, /<option value="quiet_hours">Quiet hours \(pause alerts and fixes\)<\/option>/);
  assert.match(alerts, /<option value="restarts_only">Restarts only \(alerts and fixes keep running\)<\/option>/);
  assert.match(alerts, /Quiet hours pause computer alerts and automatic fixes\./);
  assert.match(alerts, /w\.purpose === 'restarts_only' \? 'Restarts only' : 'Quiet hours'/);
  assert.match(alerts, /const columns = \['Name', 'Kind', 'Scope', 'When', 'Repeat', 'Status', ''\]/);
  assert.match(alerts, /columns\.forEach\(\(label, i\) => \{ tr\.children\[i\]\.dataset\.label = label \|\| 'Actions'/);
  assert.match(alerts, /purpose: \$\('mw-purpose'\)\.value/);
  assert.match(readN('portal/public/alerts_data.php'), /'purpose'\s*=> \$w\['purpose'\] \?\? 'quiet_hours'/);
  assert.match(DATA, /'purpose' => \$w\['purpose'\] \?\? 'quiet_hours'/);
  assert.match(UI, /w\.purpose === 'restarts_only' \? 'restarts only' : 'quiet hours'/);
  assert.match(UI, /el\('option', null, w\.name \+ ' \(' \+ kind \+ '\)'\)/);
});

test('the pure recurring-schedule decision suite passes', (t) => {
  try {
    const out = execFileSync('php', ['portal/tests/patch_schedule_test.php'], { cwd: REPO_ROOT, encoding: 'utf8' });
    assert.match(out, /PATCH SCHEDULE TESTS PASSED/);
  } catch (e) {
    if (e && (e.code === 'ENOENT' || e.code === 'EPERM' || /Access is denied/i.test(String(e.message || ''))) && process.env.GITHUB_ACTIONS !== 'true') {
      t.skip('php CLI unavailable in the local sandbox'); return;
    }
    throw e;
  }
});
