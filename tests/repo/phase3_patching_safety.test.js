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

<<<<<<< HEAD
test('agent 1.36.0 retains the 1.16.0 capability boundary for patch installation', () => {
=======
test('agent 1.34.0 retains the 1.16.0 capability boundary for patch installation', () => {
>>>>>>> claude/frontera-140s-agent-78442df3
  for (const key of ['action_patch_install', 'action_winget_install', 'action_patch_reboot']) {
    assert.match(CAPS, new RegExp(`'${key}'[^\\n]*'min_version' => '1\\.16\\.0'`));
    assert.match(WORKER, new RegExp(`"${key}"`));
  }
<<<<<<< HEAD
  assert.match(CSPROJ, /<Version>1\.36\.0<\/Version>/);
  assert.match(WIX, /AgentVersion = "1\.36\.0\.0"/);
  assert.match(WORKER, /return "1\.36\.0";/, 'the assembly-version fallback moves with the release');
=======
  assert.match(CSPROJ, /<Version>1\.34\.0<\/Version>/);
  assert.match(WIX, /AgentVersion = "1\.34\.0\.0"/);
  assert.match(WORKER, /return "1\.34\.0";/, 'the assembly-version fallback moves with the release');
>>>>>>> claude/frontera-140s-agent-78442df3
});

test('periodic scan cadence persists and the manual restart remains bounded', () => {
  assert.match(STATE, /public string PatchLastScanAtUtc \{ get; set; \} = "";/);
  assert.match(STATE, /public string WingetLastScanAtUtc \{ get; set; \} = "";/);
  assert.match(WORKER, /PeriodicScanDue\(_state\.PatchLastScanAtUtc/);
  assert.match(WORKER, /PeriodicScanDue\(_state\.WingetLastScanAtUtc/);
  assert.match(RUNNER, /Math\.Max\(30, Math\.Min\(900,/,
    'restart warning is bounded from 30 seconds to 15 minutes');
  assert.match(RUNNER, /var result = RunShell\("shutdown\.exe"/,
    'restart success means shutdown.exe accepted the controlled restart request');
  assert.match(CRON, /reboot_scan_job_id/);
  assert.doesNotMatch(CRON, /computer did not return after controlled restart|post-restart patch scan failed|no patch scan received after the computer was restarted/);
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

test('a rule cannot enable or promise automatic restarts', () => {
  assert.doesNotMatch(UI, /pr-reboot|pr-grace|pr-prompt|reboot_policy|Restart in a maintenance window/);
  assert.match(UI, /The update finishes the next time the computer is restarted\./);
  assert.doesNotMatch(ACTION, /reboot_policy|grace_min|prompt_user/);
  assert.doesNotMatch(DATA, /restart_requires_person|inventory_os/);
  assert.match(readN('portal/public/policy_preview.php'), /patch_settings\.reboot/);
  assert.doesNotMatch(readN('portal/lib/script_catalog.php'), /Schedules a restart in five minutes to finish updates/);
  assert.match(readN('portal/lib/audit_trail.php'), /because the maintenance window was closed/);
  assert.doesNotMatch(PATCH_LIB, /patch_allows_overdue_restart/);
  assert.match(readN('portal/lib/repair_recipes.php'), /if \(\$recipe\['catalog_key'\] === 'fix_restart_overdue'\) return false;/);
  assert.match(readN('portal/lib/westy_capability_policy.php'), /'computer_restart'.*not used.*no effect/i);
  assert.match(readN('portal/lib/westy_queue_policy.php'), /'custom_restart_overdue_days:Windows'.*A person must restart this computer\./);
  assert.doesNotMatch(readN('portal/lib/westy_alert_guides.php'), /fix_restart_overdue/);
  assert.doesNotMatch(readN('portal/lib/westy_adaptive.php'), /outside its restart window/);
});

test('the mobile rule labels follow the six visible columns', () => {
  const css = readN('portal/public/assets/css/updates.css');
  assert.match(css, /\.upd-t-rules td:nth-child\(5\)\{--fs-label:"On"\}/);
  assert.match(css, /\.upd-t-rules tbody td:nth-child\(6\)::before\{content:none\}/);
  assert.doesNotMatch(css, /\.upd-t-rules .*?(?:nth-child\(7\)|"Restart")/);
});


test('the fallback stays out of workstation enrollment', () => {
  const patch = readN('portal/lib/patch.php');
  const ring = patch.slice(patch.indexOf('function patch_is_server_os('), patch.indexOf('function patch_ring_for('));
  assert.match(ring, /strcasecmp\(trim\(\$os\), 'Windows'\) === 0/);
  assert.match(ring, /mp_agent_platform\(\$agentRow\) === 'windows'[\s\S]*mp_os_name_is_server\(\$os\)/);
  assert.doesNotMatch(ring, /inventory_os/);
  assert.match(DATA, /\$agent\['windows'\] = mp_agent_platform\(\$agent\) === 'windows'/);
  assert.match(DATA, /\$agent\['server_ring'\] = patch_is_server_os\(\$agent\)/);
});

test('client update holds precede new installs on the target computer', () => {
  const target = CRON.slice(CRON.indexOf('function patch_target_step('), CRON.indexOf('function rollout_install_failed('));
  const pending = target.slice(target.indexOf("if ($state === 'pending')"), target.indexOf("if ($state === 'installing')"));
  assert.match(pending.slice(0, pending.indexOf('mp_job_insert(')), /if \(\(\$hold = \$clientBlocked\(\(int\)\$t\['client_id'\]\)\) !== null\) return;/);
  assert.ok(pending.includes('mp_job_insert('));
  assert.doesNotMatch(target.slice(target.indexOf("if ($state === 'installed')")), /\$clientBlocked\(/);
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

test('both delivery paths retire old plan restarts and only app installs consult windows', () => {
  const gate = readN('portal/lib/patch_restart_gate.php');
  assert.match(gate, /PATCH_RESTART_OFF/);
  assert.match(gate, /created_by[\s\S]*patch_rollout_target_id/);
  assert.match(gate, /\(int\).*\['created_by'\] > 0/);
  assert.match(gate, /fix_restart_deferred/);
  for (const path of ['portal/lib/job_rt_claim.php', 'portal/public/api/jobs.php']) {
    assert.match(readN(path), /(?:powershell|shutdown\.exe)[^{}]*\{\s*require_once [^;]*patch_restart_gate\.php';\s*if \(!patch_restart_claim_allowed/);
  }
  assert.match(gate, /SET t\.reboot_job_id=NULL/);
  assert.match(readN('portal/lib/job_rt_claim.php'), /restart_refused/);
  assert.doesNotMatch(gate, /maintenance_active_for_agent|mw_is_active_now|mp_job_insert/);
  assert.match(CRON, /maintenance_active_for_agent\(\$agentId, \$nowTs, null, 'restart'\)/);
  assert.match(CRON, /mw_is_active_now\(\$win, \$nowTs, null, 'restart'\)/);
  assert.match(readN('portal/public/api/jobs.php'), /patch_restart_claim_allowed\(/);
  assert.match(readN('portal/lib/job_rt_claim.php'), /patch_restart_claim_allowed\(/);
  const create = ACTION.slice(ACTION.indexOf("if ($action === 'rollout_create')"), ACTION.indexOf("if ($action === 'rollout_status')"));
  assert.match(create, /if \(\$window->fetch\(\) === false\) return null;[\s\S]*INSERT INTO patch_rollouts/);
  assert.match(create, /if \(\$rid === null\) json_err\('scope or maintenance window not found', 404\)/);
  assert.doesNotMatch(UI, /Restart any time/);
  assert.match(UI, /waiting for a restart/i);
});

test('installed target reads and changes use the target computer and tenant', () => {
  const installed = CRON.slice(CRON.indexOf("if ($state === 'installed')"), CRON.indexOf('function rollout_online'));
  assert.doesNotMatch(installed, /FROM jobs WHERE id=\?|UPDATE patch_rollout_targets SET/);
  assert.match(installed, /j\.agent_id=\? AND j\.id=\? AND j\.job_type=\?/);
  assert.match(installed, /JOIN agents a ON a\.id=j\.agent_id[\s\S]*a\.tenant_id=\?/);
  assert.match(CRON.slice(CRON.indexOf('function rollout_online')), /FROM agents WHERE id=\? AND tenant_id=\?/);
  assert.match(readN('portal/lib/winget.php').split('function winget_status(')[1], /a\.tenant_id=\? AND s\.agent_id=\?/);
});

test('the plan explains online installs and separates unknown restart dates from long waits', () => {
  assert.match(UI, /Windows updates install when the computer is online and finish the next time it is restarted\./);
  assert.match(UI, /already waiting for a restart, further Windows updates wait until then\./);
  assert.match(UI, /App upgrades wait for a maintenance window\./);
  assert.match(UI, /Start date unknown/);
  assert.match(PATCH_LIB, /s\.reboot_pending_since IS NULL/);
});

test('a pending Windows restart defers Windows updates but preserves app upgrades', () => {
  const pending = CRON.slice(CRON.indexOf("if ($state === 'pending')"), CRON.indexOf("if ($state === 'installing')"));
  assert.match(pending, /patch_auto_approve_kbs\([^)]*\$report\)[\s\S]*?\$restartPending = !empty\(\$report\['reboot_pending'\]\)[\s\S]*?if \(\$kbs && \$restartPending\)[\s\S]*?\$kbs = \[\]/);
  assert.doesNotMatch(pending, /patch_status\(/, 'the Windows offers and restart flag must come from the same read');
  assert.match(pending, /rollout_restart_in_progress\(/);
  const busy = CRON.split('function rollout_restart_in_progress(')[1].split('\n}')[0];
  assert.match(busy, /'queued','running'[\s\S]*?\$nowTs - 86400/);
  assert.match(busy, /'done'[\s\S]*?\$nowTs - 900/);
  assert.match(pending, /reboot_pending_since[\s\S]*?updated_at[\s\S]*?PATCH_RESTART_BOOT_MARGIN/);
  assert.match(pending, /\$scanTs > \$boot\['boot_ts'\]/);
  assert.match(CRON, /if \(!\$kbList && patch_auto_approve_kbs\([\s\S]*?SET t\.state='pending'[\s\S]*?if \(!\$kbList && !\$freshPatch\)/, 'a deferred Windows install returns to pending before app-only scan handling');
  assert.match(CRON, /rollout_release_restart\(\$pdo, \$t\)/);
  assert.match(CRON, /patch_hold_make\('restart_scan'\)/);
  const poll = readN('portal/public/api/jobs.php');
  assert.match(poll.slice(poll.indexOf('while ($next ='), poll.indexOf('$candidate = $next; break;')), /patch_restart_claim_allowed\([\s\S]*continue;/);
});

test('app-only installs require a fresh patch report and a failed confirmation can still receive a report', () => {
  const installed = CRON.slice(CRON.indexOf("if ($state === 'installed')"), CRON.indexOf('function rollout_online'));
  assert.match(installed, /\$scanTs > \$app\['start'\]/);
  assert.match(installed, /\$report > \$scan\['done'\]/);
});

test('Quiet hours and Updates show which kind of window is selected', () => {
  const alerts = readN('portal/public/alerts.php');
  assert.match(readN('portal/public/alerts_action.php'), /Update the database before saving a window for app updates/);
  assert.match(alerts, /<option value="quiet_hours">Quiet hours \(pause alerts and fixes\)<\/option>/);
  assert.match(alerts, /<option value="restarts_only">App updates only \(alerts and fixes keep running\)<\/option>/);
  assert.match(alerts, /Quiet hours pause computer alerts and automatic fixes\./);
  assert.match(alerts, /w\.purpose === 'restarts_only' \? 'App updates only' : 'Quiet hours'/);
  assert.match(alerts, /const columns = \['Name', 'Kind', 'Scope', 'When', 'Repeat', 'Status', ''\]/);
  assert.match(alerts, /columns\.forEach\(\(label, i\) => \{ tr\.children\[i\]\.dataset\.label = label \|\| 'Actions'/);
  assert.match(alerts, /purpose: \$\('mw-purpose'\)\.value/);
  assert.match(readN('portal/public/alerts_data.php'), /'purpose'\s*=> \$w\['purpose'\] \?\? 'quiet_hours'/);
  assert.match(DATA, /'purpose' => \$w\['purpose'\] \?\? 'quiet_hours'/);
  assert.match(UI, /w\.purpose === 'restarts_only' \? 'app updates only' : 'quiet hours'/);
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
