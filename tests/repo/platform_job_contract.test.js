'use strict';

/**
 * macOS/Linux foundation guard: closed platform vocabulary plus fail-closed dispatch boundaries.
 * File-only and hermetic; the behavioral decisions are exercised by the PHP suites this guard pins.
 */
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { REPO_ROOT } = require('./_helpers');

const readN = (rel) => fs.readFileSync(path.join(REPO_ROOT, rel), 'utf8').replace(/\r\n/g, '\n');
const CAP = readN('portal/lib/capabilities.php');
const JOBS = readN('portal/lib/jobs.php');
const POLL = readN('portal/public/api/jobs.php');
const REQUEUE = readN('portal/public/api/svc/job_requeue.php');
const HEARTBEAT = readN('portal/public/api/heartbeat.php');
const ENROLL = readN('portal/public/api/enroll.php');
const AGENT = readN('portal/public/agent.php');
const WORKSPACE = readN('portal/lib/agent_workspace.php');
const RENDER = readN('portal/lib/render.php');
const REMOTE = readN('portal/public/remote.php');
const STATUS = readN('portal/public/status.php');
const WORK_QUEUE = readN('portal/lib/work_queue.php');
const WORK_QUEUE_PAGE = readN('portal/public/work_queue.php');
const INDEX = readN('portal/public/computers.php');
const CLIENT = readN('portal/public/client.php');
const RT = readN('realtime/backend/src/dispatch.js');

test('the closed contract covers every current jobs enum type and never defaults to Windows', () => {
  assert.match(CAP, /return \['windows', 'macos', 'linux', 'android', 'unknown'\];/,
    'platform vocabulary must remain closed and include explicit quarantine');
  assert.match(CAP, /return count\(\$families\) === 1 \? \$families\[0\] : 'unknown';/,
    'zero or ambiguous family matches must quarantine, never inherit Windows');
  assert.doesNotMatch(CAP, /return 'windows';\s*\/\/.*default/i,
    'the classifier must not carry a default-Windows escape hatch');

  // The CURRENT jobs ENUM lives in the most recent migration that widened it. Phase 6.1c i3
  // proved why this pin matters: the application knew a job type the dispatch table could not
  // store, and the first mint died at "Data truncated for column 'job_type'". Point this at the
  // newest widen whenever a job type is added.
  const migration = readN('portal/db/migrations/2026-12-22_computer_rename.sql');
  const match = migration.match(/job_type enum\(([^)]+)\)/i);
  assert.ok(match, 'current jobs enum must be readable');
  const enumTypes = [...match[1].matchAll(/'([^']+)'/g)].map((m) => m[1]);
  const contract = CAP.slice(CAP.indexOf('function mp_job_requirements'), CAP.indexOf('function mp_agent_job_decision'));
  const mapped = [...contract.matchAll(/^\s*'([^']+)'\s*=>/gm)].map((m) => m[1]);
  assert.deepStrictEqual(mapped, enumTypes, 'each current jobs enum type must have exactly one requirement');
  for (const type of enumTypes) {
    const native = {linux_operation:['linux','native_jobs_linux','0.2.0'],macos_operation:['macos','native_jobs_macos','0.5.0']}[type];
    const platform = native ? native[0] : 'windows';
    assert.match(contract, new RegExp(`'${type}'\\s*=> \\['platforms' => \\['${platform}'\\], 'capability' => '[a-z][a-z0-9_]*'(?:, 'min_agent_version' => '[0-9.]+')?\\]`),
      `${type} must explicitly name its one platform plus one registered capability`);
    if (native) assert.ok(contract.includes(`'${type}' => ['platforms' => ['${native[0]}'], 'capability' => '${native[1]}', 'min_agent_version' => '${native[2]}']`),'native operation requires its own capability and minimum version');
  }
  assert.match(contract, /'rustdesk_refresh'\s*=>[^\n]*'min_agent_version' => '1\.21\.3'/,
    'verified repair minimum must be part of the shared job contract');
  const decision = CAP.slice(CAP.indexOf('function mp_agent_job_decision'), CAP.indexOf('function mp_agent_allowed_job_types'));
  assert.match(decision, /\$req\['min_agent_version'\]/);
  assert.match(decision, /'reason' => 'agent_version_unsupported'/,
    'all contract consumers must receive the same fail-closed version decision');
});
test('mint and real-time delivery both revalidate the platform/capability snapshot under locks', () => {
  const mint = JOBS.slice(JOBS.indexOf('function mp_job_insert'), JOBS.indexOf('function mp_job_active_tenant_effect'));
  const mintAgent = mint.indexOf('FROM agents');
  const mintDecision = mint.indexOf('mp_agent_job_decision($agentRow, $jobType)');
  const insert = mint.indexOf("$sql = 'INSERT INTO jobs (");
  assert.ok(mintAgent >= 0 && mintDecision > mintAgent && insert > mintDecision,
    'mint must decide from the locked current agent before INSERT');
  assert.match(mint, /SELECT id, os_name, capabilities_json, agent_version, client_id\s+FROM agents\s+WHERE id = \? AND tenant_id = \? AND is_archived = 0 FOR UPDATE/,
    'mint authorization must use the explicit installed-schema contract fields');
  assert.match(mint, /throw new MpJobContractRefused\('mp_job_insert: agent job contract refused '/,
    'mint contract loss must be distinguishable from infrastructure failures');

  const effect = JOBS.slice(JOBS.indexOf('function mp_job_active_tenant_effect'), JOBS.indexOf('function mp_job_demote_to_poll'));
  const jobLock = effect.indexOf("status = 'running'/*script_run_legacy*/ FOR UPDATE");
  const effectDecision = effect.indexOf('mp_agent_job_decision($agentRow');
  const refusal = effect.indexOf("status='expired'", effectDecision);
  const push = effect.indexOf('$result = $effect($pdo)');
  assert.ok(jobLock >= 0 && effectDecision > jobLock && refusal > effectDecision && push > refusal,
    'RT delivery must terminalize incompatibility before any external push');
  assert.match(effect, /throw new MpJobContractRefused/,
    'RT contract loss must be distinguishable from an ordinary delivery failure');
  assert.match(effect, /SELECT id, os_name, capabilities_json, agent_version[\s\S]*FOR UPDATE/,
    'RT pre-push authorization must include the current locked version');
});

test('poll claim locks active tenant, authenticated agent, and eligible job before payload exposure', () => {
  const begin = POLL.indexOf('$pdo->beginTransaction()');
  const tenant = POLL.indexOf('SELECT status FROM tenants WHERE id=? FOR UPDATE');
  const agent = POLL.indexOf('AND auth_token_hash=? FOR UPDATE');
  const version = POLL.indexOf('agent_version', POLL.indexOf('SELECT id, os_name'));
  const allowed = POLL.indexOf('mp_agent_allowed_job_types($claimAgent)');
  const quarantine = POLL.indexOf('job_type NOT IN (', allowed);
  const claim = POLL.indexOf('ORDER BY id ASC FOR UPDATE');
  const commit = POLL.indexOf('$pdo->commit()');
  const credential = POLL.indexOf('ld_cred_decrypt_for(');
  assert.ok(begin >= 0 && tenant > begin && version > tenant && version < agent && agent > tenant && allowed > agent
    && quarantine > allowed && claim > quarantine && commit > claim && credential > commit,
  'claim order must be tenant -> current token/agent -> contract -> quarantine -> locked job -> commit -> credential');
  assert.match(POLL, /UPDATE jobs SET status="running"[\s\S]*WHERE id=\? AND status="queued"/,
    'the locked candidate still needs the queued-state compare-and-set');
  assert.match(POLL, /self_healing_v2_job_completion_update\([\s\S]*\$refusedJobId/,
    'contract-quarantined work must close any linked self-healing ledger before claim continues');
});

test('requeue locks tenant first and either returns to poll or expires and closes governed work', () => {
  const tenant = REQUEUE.indexOf('SELECT status FROM tenants WHERE id=? FOR UPDATE');
  const target = REQUEUE.indexOf('FROM agents a JOIN jobs j');
  const decision = REQUEUE.indexOf('mp_agent_job_decision($row');
  const requeue = REQUEUE.indexOf("status='queued'", decision);
  const expire = REQUEUE.indexOf("status='expired'", requeue);
  const commit = REQUEUE.indexOf('$pdo->commit()', expire);
  const closeTool = REQUEUE.indexOf('tool_invocation_expire_for_job($pdo, $jobId)', commit);
  assert.ok(tenant >= 0 && target > tenant && decision > target && requeue > decision
    && expire > requeue && commit > expire && closeTool > commit,
  'requeue must commit its disposition before the exact governed-ledger close');
  assert.match(REQUEUE, /json_out\(\['ok' => true, 'requeued' => \$requeued, 'refused' => \$refused\]\)/);
  assert.match(REQUEUE, /SELECT a\.os_name, a\.capabilities_json, a\.agent_version, j\.job_type[\s\S]*FOR UPDATE/,
    'requeue must decide from the current locked version and terminalize a downgraded repair');
  for (const disposition of ['resp.refused === true', 'resp.requeued === true', 'job requeue no longer applicable']) {
    assert.ok(RT.includes(disposition), `realtime backend must recognize ${disposition}`);
  }
});

test('enrollment and heartbeat cannot retain a prior installation execution surface accidentally', () => {
  // Hello v2 (docs/TERMINAL_USER_SHELL_DESIGN.md §6.1): the cell is still cleared of every claimed capability;
  // it holds either NULL or only the server-only token-rotation marker, never an execution surface.
  assert.match(ENROLL, /agent_version=\?, capabilities_json=\?, rustdesk_status_json=NULL,\s*client_id=COALESCE/,
    're-attachment must clear the prior binary capability set and remote-readiness generation');
  assert.match(ENROLL, /\$enrollCaps = mp_enroll_capabilities_json\(\$ver, mp_platform_from_os_name\(\$osName\)\);/, 'the stored value comes from the enrolling version and its platform floor');
  const lib = fs.readFileSync(path.join(REPO_ROOT, 'portal/lib/rt_hello.php'), 'utf8');
  assert.match(lib, /return json_encode\(\[MP_TOKEN_ROTATED_MARKER\]\);/, 'which is NULL or the rotation marker alone');
  assert.match(HEARTBEAT, /isset\(\$in\['capabilities'\]\) && is_array\(\$in\['capabilities'\]\)/);
  assert.match(HEARTBEAT, /json_encode\(array_values\(\$capSet\)/,
    'an explicit empty list must encode to [] rather than mean absent');
  assert.doesNotMatch(HEARTBEAT, /if \(\$capSet !== \[\]\)/,
    'explicit [] must not preserve stale capabilities');
  assert.match(HEARTBEAT, /capabilities_json\s+= CASE WHEN \? <> \\'\\' THEN \? ELSE capabilities_json\s+END/,
    'an absent capabilities key must preserve storage for legacy agents');
  assert.equal((HEARTBEAT.match(/\bmp_agent_platform\(/g) || []).length, 1, 'derive the heartbeat platform once');
  assert.match(HEARTBEAT, /\$heartbeatPlatform = mp_agent_platform\(\$agent\);[\s\S]*\$windowsV3Heartbeat = \$heartbeatPlatform === 'windows'[\s\S]*rustdesk_readiness_repair_supported\(\$ver\)[\s\S]*rustdesk_readiness_repair_supported\(\(string\)\(\$agent\['agent_version'\]/,
    'current Windows v3 detection must use either incoming or authenticated prior version');
  assert.match(HEARTBEAT, /if \(\$rdStatusReported \|\| \$windowsV3Heartbeat\)[\s\S]*mp_remote_status_sanitize\(/,
    'a Windows v3 status omission must overwrite stale readiness with a current receipt');
});

test('macOS Remote In is readiness-gated while Linux keeps only explicit revocation and no job surface', () => {
  assert.match(AGENT, /\$agentPlatform = mp_agent_platform\(\$agent\);/);
  assert.match(AGENT, /if \(\$isRestrictedPlatform\) \$WS_TAB_ALLOW = \['overview', 'timeline'\];/);
  assert.match(AGENT, /\$restrictedActions = \['update_agent', 'archive'\];/,
    'restricted POSTs start with only platform-neutral metadata and archive');
  assert.match(AGENT, /if \(\$agentPlatform === 'linux'\) \$restrictedActions\[\] = 'reset_token';/,
    'only Linux adds its durable local-block token revocation action');
  assert.match(AGENT, /\$canWake = mp_agent_job_decision\(\$agent, 'wol_send'\)\['ok'\];/,
    'Wake presentation must use the same job contract');
  assert.match(AGENT, /\$remoteDecision = mp_remote_access_decision\(\$agent, \$remoteReceipt, \$online\)/,
    'the device page must use central readiness plus the latest receipt');
  // The computer head (lib/computer_head.php, shared with the Mac and Linux page) renders Connect, from the
  // decision the page hands it.
  assert.match(AGENT, /mp_computer_head\(\[[^\]]*'remoteDecision' => \$remoteDecision,/,
    'the device page hands the head its central launch verdict');
  assert.match(readN('portal/lib/computer_head.php'), /if \(!empty\(\$remoteDecision\['launch_allowed'\]\)\)/,
    'the device-page Remote In link must render only from the central launch verdict');
  assert.match(AGENT, /\$rdRepairDecision = mp_agent_job_decision\(\$agent, 'rustdesk_refresh'\);[\s\S]*\$rdRepairAgentOk = \$rdRepairDecision\['ok'\];/,
    'Repair presentation must use the same current capability/version job decision');
  assert.match(AGENT, /catch \(MpRustDeskRepairRefused \$e\)[\s\S]*no password was rotated/,
    'a locked-row Repair contract change must become useful flash instead of a 500');
  assert.match(AGENT, /if \(\$isWindows && \$isAdmin && \$rdRepairAgentOk/,
    'job-backed RustDesk repair controls remain Windows-only and contract-gated');
  assert.doesNotMatch(AGENT, /\$isWindows && \$isAdmin && \$agent\['rustdesk_id'\]/,
    'a brand-new Windows endpoint with no ID must still be able to request repair');
  assert.match(AGENT, /\$isWindows \? \$patch : null/);
  assert.match(AGENT, /\$isWindows \? array_map\('mp_event_from_job', \$jobRows\) : \[\]/,
    'restricted summaries must not link to hidden Software or Console tabs');
  assert.match(AGENT, /<summary>Reset agent token<\/summary>/,
    'credential reset remains available for supported Windows and Linux recovery flows');
  assert.match(AGENT, /if \(\$agentPlatform === 'windows' \|\| \$agentPlatform === 'linux'\):/,
    'Mac and unknown platforms must not render the token reset control');

  assert.ok(WORKSPACE.includes("$windowsSurface = !empty($ctx['windowsSurface']);"));
  assert.doesNotMatch(WORKSPACE, /\$isMac|\['isMac'\]/,
    'workspace presentation must use the same closed Windows-surface flag');
  assert.match(WORKSPACE, /if \(\$windowsSurface\): \/\/ Windows-only panels/);

  assert.match(RENDER, /mp_remote_access_decision\(\$agent, \$receipt, \$online\)/,
    'shared dashboard/client/work-queue actions must use the central remote decision');
  assert.match(RENDER, /if \(!empty\(\$remote\['launch_allowed'\]\)\)/,
    'the shared action renderer must never infer launchability from platform + ID');
  assert.match(REMOTE, /tenant_prepare\([\s\S]*FROM agents a JOIN clients c[\s\S]*a\.is_archived = 0[\s\S]*a\.tenant_id = \?/,
    'direct remote.php access must resolve a current tenant-owned non-archived row');
  assert.match(REMOTE, /mp_remote_access_decision\(\$agent, \$receipt, agent_is_online\(\$agent\)\)/,
    'direct remote.php POST and GET paths must recompute central readiness');
  assert.match(STATUS, /'can_remote'=> !empty\(\$remote\['launch_allowed'\]\)/,
    'live dashboard repaint must expose only the central launch verdict');
  assert.match(WORK_QUEUE, /a\.hostname, a\.display_name, a\.os_name, a\.rustdesk_id/,
    'work-queue rows must carry the platform field used by the shared action renderer');
  for (const [name, source] of [['dashboard', INDEX], ['client dashboard', CLIENT]]) {
    assert.match(source, /mp_remote_latest_receipts\(/, `${name} must batch-load tenant-scoped verification receipts`);
    assert.match(source, /_remote_receipt/, `${name} must attach the receipt consumed by the shared renderer`);
  }
  assert.doesNotMatch(WORK_QUEUE_PAGE, /render_agent_operator_action|href="remote\.php/,
    'Needs attention uses review destinations without offering remote execution');
});
