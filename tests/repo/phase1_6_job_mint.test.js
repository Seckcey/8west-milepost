'use strict';
/**
 * Phase 1.6 job-mint behavioural and repository guard.
 *
 * jobs.php is the only production jobs-row mint. It must lock the bound tenant, prove that the
 * tenant is active, lock the still-owned agent, and only then insert. Every source caller,
 * including the script engine, must route through that helper.
 */
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { REPO_ROOT } = require('./_helpers');

const IN_CI = process.env.GITHUB_ACTIONS === 'true';
function readN(rel) { return fs.readFileSync(path.join(REPO_ROOT, rel), 'utf8').replace(/\r\n/g, '\n'); }

/** PHP source with block and line comments removed, so prose never satisfies a code pin. */
function stripPhpComments(src) {
  return src.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/[^\n]*/g, '').replace(/^\s*#[^\n]*/gm, '');
}

const LIB = readN('portal/lib/jobs.php');
const LIB_CODE = stripPhpComments(LIB);
const LIB_FLAT = LIB_CODE.replace(/\s+/g, ' ');

function runPhpSuite(t, rel, marker) {
  let stdout;
  try {
    stdout = execFileSync('php', [rel], { cwd: REPO_ROOT, encoding: 'utf8' });
  } catch (e) {
    if (e && e.code === 'ENOENT') {
      if (IN_CI) assert.fail(`php is unavailable in CI - ${rel} must not skip`);
      t.skip('php CLI not available locally');
      return;
    }
    assert.fail(`PHP suite failed (${rel}):\n${(e.stdout || '') + (e.stderr || '')}`);
  }
  assert.match(stdout, marker, stdout);
}

test('the hermetic job-mint suite passes', (t) => {
  runPhpSuite(t, 'portal/tests/jobs_lib_test.php', /PHASE 1\.6\.2 JOB-MINT TESTS PASSED/);
});

test('the hermetic dispatch-orchestration suite passes', (t) => {
  runPhpSuite(t, 'portal/tests/job_dispatch_test.php', /PHASE 1\.6\.3 DISPATCH TESTS PASSED/);
});

test('isolation wait notices and the queued job watcher pass', (t) => {
  runPhpSuite(t, 'portal/tests/isolation_test.php', /\d+ passed, 0 failed/);
  runPhpSuite(t, 'portal/tests/isolation_wait_notice_page_test.php', /Isolation wait notice page checks passed/);
});

test('jobs.php locks active tenant then current agent before minting', () => {
  const mintCode = LIB_CODE.slice(
    LIB_CODE.indexOf('function mp_job_insert'),
    LIB_CODE.indexOf('function mp_job_active_tenant_effect')
  );
  assert.ok(LIB.includes('function mp_job_insert(PDO $pdo, int $agentId, ?int $createdBy, string $jobType, string $payload, array $opts = []): int'),
    'mp_job_insert must take an injected PDO and return the minted id');
  assert.ok(LIB.includes('function mp_job_demote_to_poll(PDO $pdo, int $jobId): void'),
    'mp_job_demote_to_poll must exist');
  assert.doesNotMatch(LIB_CODE, /\bdb\(\)|\bcfg\(\)|require.*bootstrap/,
    'the mint helper must stay injectable and must not load portal globals itself');
  assert.match(LIB_CODE, /\$tenantId\s*=\s*tenant_require\(\)/,
    'the current bound tenant must be authoritative');
  assert.match(LIB_CODE, /beginTransaction\(\)/,
    'the helper must own a transaction when its caller does not');
  assert.match(LIB_CODE, /fetchColumn\(\)\s*!==\s*'active'/,
    'the locked tenant row must be rechecked as exactly active');

  const tenantLock = LIB_FLAT.indexOf('SELECT status FROM tenants WHERE id = ? FOR UPDATE');
  const agentLock = LIB_FLAT.indexOf('SELECT id, os_name, capabilities_json, agent_version, client_id FROM agents WHERE id = ? AND tenant_id = ? AND is_archived = 0 FOR UPDATE');
  const repairContract = LIB_FLAT.indexOf('mp_agent_job_decision($agentRow, $jobType)', agentLock);
  const repairBranch = LIB_FLAT.indexOf("if ($jobType === 'rustdesk_refresh')", repairContract);
  const repairDedupe = LIB_FLAT.indexOf("SELECT id FROM jobs WHERE agent_id = ? AND job_type = 'rustdesk_refresh' AND status IN ('queued','running') ORDER BY id ASC LIMIT 1 FOR UPDATE", repairBranch);
  const insert = LIB_FLAT.indexOf("$sql = 'INSERT INTO jobs (");
  assert.ok(tenantLock >= 0 && agentLock > tenantLock && insert > agentLock,
    'required order is tenant lock, then owned-agent lock, then INSERT');
  assert.ok(repairContract > agentLock && repairBranch > repairContract && repairDedupe > repairBranch && insert > repairDedupe,
    'RustDesk repair must apply the locked shared contract then dedupe active rotations before INSERT');
  assert.ok(LIB_FLAT.includes("$types = array_keys(mp_isolation_actions());"));
  assert.ok(LIB_FLAT.includes("$marks = implode(',', array_fill(0, count($types), '?'));"));
  const isolation = LIB_FLAT.indexOf("SELECT id FROM jobs WHERE agent_id = ? AND job_type IN ($marks) AND status IN ('queued','running') LIMIT 1 FOR UPDATE");
  assert.ok(isolation > repairContract && isolation < insert, 'check unfinished isolation under the owned agent lock');
  assert.equal((mintCode.match(/\bSELECT\b/gi) || []).length, 5,
    'only tenant, agent, isolation, RustDesk, and canonical Westy probe locking SELECTs may exist in this helper');
  assert.match(LIB_CODE, /WHERE id=\? AND status='running'/,
    "demotion must keep its no-double-run AND status='running' guard");
  assert.match(LIB_CODE, /throw new InvalidArgumentException/,
    'invalid input must throw rather than mint an unreviewed shape');

  for (const forbidden of [/DELETE\s+FROM/i, /CREATE\s+TABLE/i, /INSERT INTO (?!jobs)/i]) {
    assert.doesNotMatch(LIB_CODE, forbidden, `jobs.php contains forbidden statement ${forbidden}`);
  }
});

const ROUTED = {
  'portal/public/agent.php':           { requires: "require_once __DIR__ . '/../lib/job_dispatch.php'", mints: 8, dispatches: 1 },
  'portal/lib/tools.php':              { requires: "require_once __DIR__ . '/job_dispatch.php'", mints: 0, dispatches: 1 },
  'portal/public/patches_action.php':  { requires: "require_once __DIR__ . '/../lib/jobs.php'", mints: 1, dispatches: 0 },
  'portal/cron/patch_rollout.php':     { requires: "require_once __DIR__ . '/../lib/jobs.php'", mints: 3, dispatches: 0 },
  'portal/lib/patch_restart_gate.php': { requires: null, mints: 0, dispatches: 0 },
  'portal/lib/lan_install.php':        { requires: "require_once __DIR__ . '/jobs.php'", mints: 1, dispatches: 0 },
  'portal/lib/file_transfer.php':      { requires: "require_once __DIR__ . '/jobs.php'", mints: 1, dispatches: 0 },
  'portal/lib/job_dispatch.php':       { requires: "require_once __DIR__ . '/jobs.php'", mints: 3, dispatches: 0 },
  'portal/lib/scripts.php':            { requires: "require_once __DIR__ . '/jobs.php'", mints: 2, dispatches: 0 },
};

test('every reviewed caller routes job creation through the helpers', () => {
  for (const [rel, want] of Object.entries(ROUTED)) {
    const raw = readN(rel);
    const src = stripPhpComments(raw);
    if (want.requires !== null) {
      assert.ok(raw.includes(want.requires), `${rel} must require ${want.requires}`);
    }
    assert.doesNotMatch(src, /INSERT INTO jobs/i, `${rel} must not hand-inline a jobs INSERT`);
    assert.equal((src.match(/mp_job_insert\(/g) || []).length, want.mints,
      `${rel} must call mp_job_insert exactly ${want.mints} time(s)`);
    const dispatches = (src.match(/(?<!function )mp_job_dispatch_rt\(/g) || []).length;
    assert.equal(dispatches, want.dispatches,
      `${rel} must call mp_job_dispatch_rt exactly ${want.dispatches} time(s)`);
    if (rel === 'portal/lib/patch_restart_gate.php') {
      assert.match(src, /UPDATE jobs SET status='expired'/);
      assert.doesNotMatch(src, /UPDATE jobs SET status=(?!'expired')/i, 'the gate may only expire a held restart');
    } else {
      assert.doesNotMatch(src, /UPDATE jobs SET status=/i,
        `${rel} must not hand-inline the guarded demotion`);
    }
  }

  const dispatcher = stripPhpComments(readN('portal/lib/job_dispatch.php'));
  assert.match(dispatcher, /mp_job_demote_to_poll\(\$transactionPdo, \$jobId\)/,
    'the dispatcher must demote through the guarded helper');
  for (const rel of ['portal/public/agent.php', 'portal/lib/tools.php']) {
    assert.doesNotMatch(stripPhpComments(readN(rel)), /mp_job_demote_to_poll\(/,
      `${rel} must leave fallback ownership to the dispatcher`);
  }
});

test('the RT-first mint remains born claimed', () => {
  const dispatcher = stripPhpComments(readN('portal/lib/job_dispatch.php'));
  assert.match(dispatcher, /'status'\s*=>\s*'running',\s*'delivered_via'\s*=>\s*'realtime'/,
    'RT mint must be running + realtime before the push');
  assert.match(dispatcher, /'path'\s*=>\s*'rt_fallback'/,
    'the guarded polling fallback must survive');
});

function phpFilesUnder(relRoot) {
  const out = [];
  const walk = (abs, rel) => {
    for (const entry of fs.readdirSync(abs, { withFileTypes: true })) {
      if (entry.name === 'node_modules' || entry.name === '.git') continue;
      const childAbs = path.join(abs, entry.name);
      const childRel = `${rel}/${entry.name}`;
      if (entry.isDirectory()) walk(childAbs, childRel);
      else if (entry.name.endsWith('.php')) out.push(childRel);
    }
  };
  walk(path.join(REPO_ROOT, relRoot), relRoot);
  return out;
}

// The PHP suites contain expected SQL literals; jobs.php is the one production mint site.
const RAW_INSERT_ALLOWLIST = new Set([
  'portal/lib/jobs.php',
  'portal/tests/jobs_lib_test.php',
  'portal/tests/job_dispatch_test.php',
  // CLI-only synthetic completed/queued evidence in SQLite or an explicitly opted-in scratch DB.
  'portal/tests/westy_hardware_test.php',
  'portal/tests/customer_device_operations_mysql_test.php',
  'portal/tests/tool_lifecycle_guard_test.php',
  'portal/tests/tenancy_db_test.php',
  // The executed Bitdefender 2D migration proof inserts two job rows into a SCRATCH CI schema
  // (no bootstrap, no tenant seam, no mp_job_insert reachable) solely to show the widened
  // jobs.job_type ENUM stores the new value and still stores the last pre-existing one.
  'portal/tests/bitdefender_deployments_migration_mysql_test.php',
  // Seeds every old job type and the appended type in private migration-test databases.
  'portal/tests/lan_install_migration_mysql_test.php',
  'portal/tests/file_transfer_migration_mysql_test.php',
  // Seeds running jobs only in the private database of its synthetic portal, to receive their results.
  'portal/tests/job_launch_mysql_test.php',
  // Slice 1 schema proof seeds legacy/linked rows only in its CI-only, randomly named scratch DBs.
  'portal/tests/script_runs_mysql_test.php',
  // Settlement fixtures seed prior delivery only in a random, guarded CI schema.
  'portal/tests/script_run_lifecycle_mysql_test.php',
  // Admission fixtures are included only by the same guarded scratch suite.
  'portal/tests/script_run_admission_mysql_cases.php',
  'portal/tests/script_run_admission_review_mysql_cases.php',
  'portal/tests/script_run_controls_mysql_cases.php',
  // Historical synthetic evidence only in the private copied gallery, pinned below.
  'portal/tests/script_run_gallery_seed.php',
  // Included only by the CI-only disposable realtime claim fixture; no computer executes it.
  'portal/tests/script_runs_legacy_mysql_cases.php',
  'portal/tests/job_delivery_mysql_fixture.php',
  // The case-recall fixture has only an in-memory SQLite connection and no portal bootstrap.
  // Its synthetic completed jobs are historical evidence, not production job creation.
  'portal/tests/westy_workflow_learning_test.php',
  'portal/tests/westy_diag_test.php', // CLI-only, private config, in-memory projection fixture; pinned below.
  // The Needs attention page test seeds three already-failed commands into in-memory SQLite so the
  // page has a Command row to render. CLI-only, no portal bootstrap, no config, no real database.
  'portal/tests/work_queue_page_test.php',
  // A threat is compared with jobs that finished days ago, which the live queue can't mint. Same disposable schema.
  'portal/tests/westy_threat_mysql_test.php',
  // Legacy reconciliation must seed already-delivered jobs, which cannot be minted through
  // the live queue. This CLI suite creates a new synthetic MySQL schema and copied config.
  'portal/tests/repair_execution_mysql_test.php',
  // Runs inside that same disposable schema. It seeds one second job for the daily-cap check, which
  // the live queue would refuse while the first repair job is still held.
  'portal/tests/repair_prestate_mysql_test.php',
  // In-memory SQLite only, no portal bootstrap: one job row whose payload the recipe matcher reads.
  'portal/tests/repair_prestate_test.php',
  // Included only by that guarded disposable suite; seeds a historical unknown, never a live job.
  'portal/tests/manual_admin_command_mysql_cases.php',
  // Native ownership tests seed an already-running Windows job in a scratch MySQL schema
  // to prove the generic result path stays usable while native job types remain fenced.
  'portal/tests/native_operations_mysql_test.php',
  // Pre-existing work across a key change, seeded only in the two disposable schemas pinned below.
  'portal/tests/key_change_job_hold_mysql_test.php',
  'portal/tests/linux_rotation_mysql_cases.php',
  'portal/tests/agent_update_policy_mysql_test.php',
  // Desktop conflict proof seeds a delivered SYSTEM job only in its guarded
  // disposable database; the native input protocol never mints real jobs.
  'portal/tests/desktop_sessions_mysql_test.php',
  // Native queue no-starvation uses only the existing explicitly disposable alert fixture.
  'portal/tests/endpoint_terminal_alert_mysql_test.php',
  // The security-order suite deliberately attempts a competing raw job to prove the DB
  // installation fence rejects it, inside the guarded repair suite's disposable database.
  'portal/tests/customer_security_orders_mysql_test.php',
  // The self-healing v2 runtime proof seeds historical queued jobs only in its guarded disposable
  // MySQL schema, to show automation runs bind to them; it never mints a live job.
  'portal/tests/self_healing_v2_runtime_mysql_test.php',
  // S3 migration preservation proof seeds one legacy row in a random CI-only scratch schema.
  'portal/tests/ai_staff_migration_mysql_test.php',
]);

test('key-change job seeds stay in the CLI-only disposable enrollment fixtures', () => {
  const hold = readN('portal/tests/key_change_job_hold_mysql_test.php');
  const linux = readN('portal/tests/linux_rotation_mysql_cases.php');
  for (const source of [hold, linux]) {
    const code = stripPhpComments(source);
    assert.match(code, /if \(PHP_SAPI !== 'cli'[^;]*\) exit\(2\);/);
    assert.equal((code.match(/INSERT INTO jobs/gi) || []).length, 1);
    assert.match(code, /\$p->prepare\("INSERT INTO jobs\(agent_id,job_type,payload/);
  }
  assert.match(hold, /require __DIR__\.'\/rt_hello_mysql_test\.php';/);
  assert.match(linux, /!isset\(\$post, \$resetWindow, \$accepted\)/);
  const exchange = readN('portal/tests/enroll_exchange_mysql_test.php');
  assert.match(exchange, /require __DIR__\.'\/customer_portal_mysql_test\.php';/);
  assert.match(exchange, /require __DIR__\.'\/enroll_exchange_http_cases\.php';/);
  assert.match(readN('portal/tests/enroll_exchange_http_cases.php'), /require __DIR__\.'\/linux_rotation_mysql_cases\.php';/);
  for (const name of ['rt_hello_mysql_test', 'customer_portal_mysql_test']) {
    const fixture = readN('portal/tests/' + name + '.php');
    assert.match(fixture, /getenv\('MILEPOST_TEST_DB_ALLOW_DROP'\)\s*!==\s*'YES'/);
    assert.match(fixture, /\^milepost_\[a-z0-9_\]\*test\[a-z0-9_\]\*\$/);
    assert.match(fixture, /\$schema\s*=\s*\$base\s*\.\s*'_(?:rth|cp)_'\s*\.\s*bin2hex\(random_bytes\(3\)\)/);
    assert.match(fixture, /CREATE DATABASE[\s\S]*register_shutdown_function[\s\S]*DROP DATABASE IF EXISTS/);
  }
});

test('S3 migration seed cannot create work outside disposable CI MySQL', () => {
  const source = stripPhpComments(readN('portal/tests/ai_staff_migration_mysql_test.php'));
  assert.match(source, /PHP_SAPI!=='cli'/);
  assert.match(source, /getenv\('CI'\)!=='true'/);
  assert.match(source, /\['127\.0\.0\.1','localhost'\]/);
  assert.match(source, /getenv\('MILEPOST_TEST_DB_ALLOW_DROP'\)!=='YES'/);
  assert.match(source, /bin2hex\(random_bytes\(3\)\)/);
  assert.match(source, /CREATE DATABASE/);
  assert.match(source, /finally\{\$admin->exec\('DROP DATABASE/);
  assert.equal((source.match(/INSERT INTO jobs/gi) || []).length, 1);
  assert.doesNotMatch(source, /require.*(?:bootstrap|config)\.php/);
});

test('script-run storage fixtures cannot connect outside disposable CI MySQL', () => {
  const source = readN('portal/tests/script_runs_mysql_test.php');
  assert.match(source, /PHP_SAPI !== 'cli'/);
  assert.match(source, /getenv\('CI'\) !== 'true'/);
  assert.match(source, /\['127\.0\.0\.1', 'localhost'\]/);
  assert.match(source, /getenv\('MILEPOST_TEST_DB_ALLOW_DROP'\) !== 'YES'/);
  assert.match(source, /bin2hex\(random_bytes\(6\)\)/);
  assert.match(source, /CREATE DATABASE/);
  assert.match(source, /foreach \(\$ownedSchemas as \$name\).*DROP DATABASE/);
  assert.equal((stripPhpComments(source).match(/INSERT INTO jobs/gi) || []).length, 2);
  assert.doesNotMatch(stripPhpComments(source), /\bmp_job_insert\s*\(|\bmp_job_dispatch_rt\s*\(/);
});

test('script-run settlement fixtures never create work outside disposable CI MySQL', () => {
  const source = readN('portal/tests/script_run_lifecycle_mysql_test.php');
  assert.match(source, /PHP_SAPI !== 'cli'/);
  assert.match(source, /getenv\('CI'\) !== 'true'/);
  assert.match(source, /\['127\.0\.0\.1', 'localhost'\]/);
  assert.match(source, /getenv\('MILEPOST_TEST_DB_ALLOW_DROP'\) !== 'YES'/);
  assert.match(source, /milepost_run_settlement_test_/);
  assert.match(source, /bin2hex\(random_bytes\(6\)\)/);
  assert.match(source, /CREATE DATABASE/);
  assert.match(source, /DROP DATABASE IF EXISTS/);
  assert.doesNotMatch(stripPhpComments(source), /\bmp_job_insert\s*\(|\bmp_job_dispatch_rt\s*\(/);
});

test('script-run writer fixtures stay inside the guarded CI controller schema', () => {
  const source = readN('portal/tests/script_runs_legacy_mysql_cases.php');
  assert.match(source, /PHP_SAPI !== 'cli'/);
  assert.match(source, /getenv\('CI'\) !== 'true'/);
  assert.match(source, /\['127\.0\.0\.1', 'localhost'\]/);
  assert.match(source, /getenv\('MILEPOST_TEST_DB_ALLOW_DROP'\) !== 'YES'/);
  assert.match(source, /!isset\(\$root, \$schema, \$p\)/);
  const host = readN('portal/tests/job_rt_claim_mysql_test.php');
  const fixture = readN('portal/tests/job_delivery_mysql_fixture.php');
  for (const suite of [host, readN('portal/tests/isolation_queue_order_mysql_test.php')]) {
    assert.match(suite, /require __DIR__ \. '\/job_delivery_mysql_fixture\.php'/);
  }
  assert.match(fixture, /getenv\('CI'\)!=='true'/);
  assert.match(fixture, /\['127\.0\.0\.1','localhost'\]/);
  assert.match(fixture, /getenv\('MILEPOST_TEST_DB_ALLOW_DROP'\)!=='YES'/);
  assert.match(fixture, /CREATE DATABASE/);
  assert.match(fixture, /DROP DATABASE IF EXISTS/);
  assert.equal((stripPhpComments(fixture).match(/INSERT INTO jobs/gi) || []).length, 1);
  assert.match(host, /require __DIR__ \. '\/script_runs_legacy_mysql_cases\.php'/);
});

test('security-order raw job refusal uses the guarded disposable repair fixture', () => {
  const source = readN('portal/tests/customer_security_orders_mysql_test.php');
  assert.match(source, /^<\?php\s*\/\*\*[^]*?\*\/\s*declare\(strict_types=1\);\s*define\('WESTY_QUEUE_TEST_BOOTSTRAP',true\);\s*require __DIR__\.'\/repair_execution_mysql_test.php';/);
  assert.match(source, /check\(denied\(fn\(\)=>\$p->prepare\("INSERT INTO jobs/);
  assert.equal((stripPhpComments(source).match(/INSERT INTO jobs/gi) || []).length, 1);
});

test('native result fixtures require explicit disposable MySQL configuration', () => {
  const source = readN('portal/tests/native_operations_mysql_test.php');
  assert.match(source, /PHP_SAPI !== 'cli'/);
  assert.match(source, /MILEPOST_TEST_DB_ALLOW_DROP/);
  assert.match(source, /\$allow!==\s*'YES'/);
  assert.match(source, /\^\[A-Za-z0-9_\]\*test\[A-Za-z0-9_\]\*\$/);
  assert.match(source, /CREATE DATABASE/);
  assert.match(source, /DROP DATABASE IF EXISTS/);
  assert.match(source, /\$root\.'\/config\/config.php'/);
});

test('terminal no-starvation seed stays inside the guarded disposable alert fixture', () => {
  const source = readN('portal/tests/endpoint_terminal_alert_mysql_test.php');
  assert.match(source, /require __DIR__\.'\/endpoint_shell_alert_mysql_test.php';/);
  assert.match(readN('portal/tests/endpoint_shell_alert_mysql_test.php'), /require __DIR__\.'\/westy_alert_queue_mysql_test.php';/);
  assert.equal((stripPhpComments(source).match(/INSERT INTO jobs/gi) || []).length, 1);
  assert.match(source, /INSERT INTO jobs\(agent_id,job_type,payload\) VALUES\(3,'winget_scan','\{\}'\)/);
});

test('desktop conflict job seed is confined to its disposable CLI database', () => {
  const source = readN('portal/tests/desktop_sessions_mysql_test.php');
  assert.match(source, /PHP_SAPI!=='cli'/);
  assert.ok(source.includes("getenv('MILEPOST_TEST_DB_ALLOW_DROP')!=='YES'"));
  assert.ok(source.includes("preg_match('/\\Amilepost_[a-z0-9_]*test[a-z0-9_]*\\z/D'"));
  assert.match(source, /CREATE DATABASE/);
  assert.match(source, /DROP DATABASE IF EXISTS/);
  assert.match(source, /\$root\.'\/config\/config.php'/);
  assert.equal((stripPhpComments(source).match(/INSERT INTO jobs/gi) || []).length, 1);
});

test('repair closeout fixtures are confined to an explicitly allowed synthetic database', () => {
  const source = readN('portal/tests/repair_execution_mysql_test.php');
  assert.match(source, /PHP_SAPI!=='cli'/);
  assert.match(source, /MILEPOST_TEST_DB_ALLOW_DROP/);
  assert.match(source, /\^milepost_\[a-z0-9_\]\*test\[a-z0-9_\]\*\$/);
  assert.match(source, /CREATE DATABASE/);
  assert.match(source, /DROP DATABASE IF EXISTS/);
  assert.match(source, /\$root\.'\/config\/config.php'/);
});

test('the case-recall job fixture remains CLI-only and in-memory', () => {
  const source = readN('portal/tests/westy_workflow_learning_test.php');
  assert.match(source, /PHP_SAPI !== 'cli'/);
  assert.match(source, /new PDO\('sqlite::memory:'/);
  assert.doesNotMatch(source, /require[^;]*(?:bootstrap|config)|\bdb\(/);
});

test('manual admin unknown-history fixtures remain inside the guarded repair database', () => {
  const source = readN('portal/tests/manual_admin_command_mysql_cases.php');
  assert.match(readN('portal/tests/repair_execution_mysql_test.php'), /require __DIR__\.'\/manual_admin_command_mysql_cases.php';/);
  assert.match(source, /PHP_SAPI!=='cli'/);
  assert.match(source, /MILEPOST_TEST_DB_ALLOW_DROP/);
  assert.match(source, /\^milepost_\[a-z0-9_\]\*test\[a-z0-9_\]\*\$/);
  assert.equal((stripPhpComments(source).match(/INSERT INTO jobs/gi) || []).length, 1);
  assert.match(source, /mp_job_dispatch_rt\(/);
  assert.match(source, /repair_execution_claim\(/);
});

test('diagnostic outcome job fixtures stay CLI-only, private-config and in-memory', () => {
  const source = readN('portal/tests/westy_diag_test.php');
  assert.match(source, /PHP_SAPI !== 'cli'/);
  assert.match(source, /new PDO\('sqlite::memory:'/);
  assert.match(source, /file_put_contents\(\$root \. '\/portal\/config\/config.php', \$fixture\)/);
  assert.match(source, /require_once \$root \. '\/portal\/lib\/westy_diag.php'/);
  assert.doesNotMatch(stripPhpComments(source), /\bdb\s*\(/);
  assert.equal((stripPhpComments(source).match(/INSERT INTO jobs/gi) || []).length, 1);
});

test('Needs attention page job fixtures stay CLI-only, in-memory and without a portal bootstrap', () => {
  const source = readN('portal/tests/work_queue_page_test.php');
  assert.match(source, /PHP_SAPI !== 'cli'/);
  assert.match(source, /new PDO\('sqlite::memory:'/);
  // The page under test runs behind stubs written into a temp folder: no bootstrap, no config file,
  // no MySQL. Its three seeded rows are already-failed commands, never a job an agent could receive.
  assert.doesNotMatch(stripPhpComments(source), /(?:bootstrap|config)\.php|mysql:/i);
  assert.match(source, /sys_get_temp_dir\(\) \. '\/mp-work-queue-page-'/);
  assert.equal((stripPhpComments(source).match(/INSERT INTO jobs/gi) || []).length, 1);
  assert.doesNotMatch(stripPhpComments(source), /INSERT INTO jobs[^;]*'(?:queued|running)'/i,
    'the fixture seeds finished failures only');
});

test('script run gallery evidence requires the private copied portal', () => {
  const source = readN('portal/tests/script_run_gallery_seed.php');
  assert.match(source, /!defined\('MP_SCRIPT_RUN_GALLERY_COPY'\)\|\|MP_SCRIPT_RUN_GALLERY_COPY!==true/);
  assert.match(source, /http_response_code\(404\);exit/);
  assert.match(source, /script_run_web_user\(\)/);
  assert.match(source, /mp_gallery_dataset.*approvals_done/);
  assert.match(readN('portal/tests/screens_gallery.mjs'), /define\('MP_SCRIPT_RUN_GALLERY_COPY',true\)/);
  assert.equal((stripPhpComments(source).match(/INSERT INTO jobs/gi) || []).length, 1);
});

test('only the administrator button can request a restart', () => {
  assert.match(LIB_CODE, /\$jobType === 'restart' && \(\$createdBy \?\? 0\) < 1[\s\S]*?throw/);
  for (const rel of phpFilesUnder('portal')) {
    if (rel.includes('/tests/')) continue;
    const src = stripPhpComments(readN(rel));
    assert.doesNotMatch(src, /\bpatch_restart_(?:mint|through|busy|allowed|window_covers|evidence|claim_evidence|workstation_caption|waiting_count|wait_for_sample|hold_unclaimable|inventory_captions|requires_person|needs_person_now)\s*\(/, rel);
    assert.doesNotMatch(src, /\b(?:patch_(?:hold_restart_outcome|rollout_restart_expiries|overdue_restart_assignments)|rollout_(?:restart_already_done|restart_evidence_scan|agent_seen_after))\s*\(/, rel);
    if (rel !== 'portal/public/agent.php') {
      assert.doesNotMatch(src, /mp_job_(?:insert|dispatch_rt)(?:_scoped)?\s*\([^;]*?,\s*['"]restart['"]\s*,/s, rel);
    }
  }
});

test('no production PHP outside jobs.php contains a raw jobs INSERT', () => {
  const offenders = [];
  for (const rel of phpFilesUnder('portal')) {
    if (RAW_INSERT_ALLOWLIST.has(rel)) continue;
    if (/INSERT INTO jobs/i.test(stripPhpComments(readN(rel)))) offenders.push(rel);
  }
  assert.deepEqual(offenders, [],
    'Route every jobs INSERT through mp_job_insert instead:\n  ' + offenders.join('\n  '));
});

test('the script engine has no lifecycle-bypassing raw job mint', () => {
  const raw = readN('portal/lib/scripts.php');
  const src = stripPhpComments(raw);
  assert.ok(raw.includes("require_once __DIR__ . '/jobs.php'"),
    'scripts.php must load the canonical mint helper');
  assert.doesNotMatch(src, /INSERT INTO jobs/i,
    'scripts.php must never bypass active-tenant and current-agent locks');
  assert.equal((src.match(/mp_job_insert\(/g) || []).length, 2,
    'both script enqueue paths must call mp_job_insert');
});
