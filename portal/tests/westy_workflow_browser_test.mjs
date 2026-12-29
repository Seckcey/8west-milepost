/**
 * Hermetic browser regression coverage for alert-linked Westy troubleshooting.
 *
 * Renders the ACTUAL westy_diag.php in a private PHP fixture tree, then serves
 * that markup and the real diagnostic JavaScript/CSS to Playwright. Only the
 * PHP shell dependencies and API responses are fixtures. This test does not
 * read application config, contact a provider, run commands, or use production.
 * Tenant/storage denial coverage remains in westy_workflow_test.php.
 *
 * NODE_PATH=<existing modules> MP_REQUIRE_PLAYWRIGHT=1 node portal/tests/westy_workflow_browser_test.mjs
 * Optional: MP_PHP_BINARY and MP_WESTY_WORKFLOW_SCREENSHOT_DIR.
 */
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdir, mkdtemp, readFile, realpath, rm, writeFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { copyPageHelp } from './help_browser_fixture.mjs';

const require = createRequire(import.meta.url);
let chromium;
try {
  ({ chromium } = require('playwright'));
} catch (error) {
  if (process.env.MP_REQUIRE_PLAYWRIGHT === '1') throw error;
  console.log('SKIP  Playwright is not installed; set MP_REQUIRE_PLAYWRIGHT=1 to require browser coverage.');
  process.exit(0);
}

const PORTAL = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const PUBLIC = path.join(PORTAL, 'public');
const PHP = process.env.MP_PHP_BINARY || 'php';
const SCREENSHOTS = process.env.MP_WESTY_WORKFLOW_SCREENSHOT_DIR
  ? path.resolve(process.env.MP_WESTY_WORKFLOW_SCREENSHOT_DIR)
  : path.join(os.tmpdir(), 'milepost-westy-workflow-browser');
const tempParent = await realpath(os.tmpdir());
const fixtureRoot = await mkdtemp(path.join(tempParent, 'mp-westy-workflow-browser-'));
const errors = [];
const unexpectedRequests = [];
const checks = [];
let browser;

function check(name, condition, detail = '') {
  assert.ok(condition, name + (detail ? `: ${detail}` : ''));
  checks.push(name);
  console.log(`PASS  ${name}`);
}

const phpShell = `<?php
declare(strict_types=1);
define('MP_ASSET_VER', 'fixture');
function db(): PDO {
    static $pdo;
    if ($pdo) return $pdo;
    $pdo = new PDO('sqlite::memory:',null,null,[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION,PDO::ATTR_DEFAULT_FETCH_MODE=>PDO::FETCH_ASSOC]);
    $open = '11111111-1111-4111-8111-111111111111';
    $sealed = '22222222-2222-4222-8222-222222222222';
    // Seed a valid one-entry chain before the real page loads the work-log reader.
    $summary = 'Checked <em>disk</em> & memory.';
    $entry = [1,'2026-11-17T12:00:00Z','system:milepost','note',$summary,'unknown',null,'alert:42',false];
    $genesis = hash('sha256',"milepost-westy-case-log-v1\\n".$sealed);
    $hash = hash('sha256',$genesis."\\n".json_encode($entry,JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR));
    $pdo->exec("CREATE TABLE clients(id INTEGER,tenant_id INTEGER,name TEXT);
      CREATE TABLE agents(id INTEGER,tenant_id INTEGER,client_id INTEGER,is_archived INTEGER,hostname TEXT,display_name TEXT,
        os_name TEXT,capabilities_json TEXT,last_seen_at TEXT,heartbeat_secs INTEGER);
      INSERT INTO clients VALUES(1,7,'Demo MSP client');
      INSERT INTO agents VALUES(71,7,1,0,'CLIENT-PC-01','Front desk computer','Windows 11','{}',NULL,60),
        (72,7,1,0,'CLIENT-PC-02','Offline computer','Windows 11','{}',NULL,60);
      CREATE TABLE westy_diag_sessions(id INTEGER,tenant_id INTEGER,workflow_key TEXT);
      CREATE TABLE westy_alert_workflows(id TEXT,tenant_id INTEGER,session_id INTEGER,remote_state TEXT,
        log_sha256 TEXT,log_sealed_seq INTEGER,log_sealed_at TEXT,qa_state TEXT);
      CREATE TABLE westy_case_log_outbox(tenant_id INTEGER,payload TEXT);
      CREATE TABLE westy_case_log_entries(tenant_id INTEGER,case_id TEXT,seq INTEGER,occurred_at TEXT,actor_type TEXT,
        actor_key TEXT,kind TEXT,summary TEXT,cause_code TEXT,milepost_ref TEXT,customer_visible INTEGER,entry_sha256 TEXT);
      INSERT INTO westy_diag_sessions VALUES(101,7,'$open'),(102,7,'$sealed');
      INSERT INTO westy_alert_workflows VALUES('$open',7,101,'working',NULL,NULL,NULL,NULL),
        ('$sealed',7,102,'resolved','$hash',1,'2026-11-17 12:00:00',NULL);");
    $pdo->prepare("INSERT INTO westy_case_log_entries VALUES(7,?,1,'2026-11-17 12:00:00','system','system:milepost',
        'note',?,'unknown','alert:42',0,?)")->execute([$sealed,$summary,$hash]);
    return $pdo;
}
function enforce_https(): void {}
function require_login(): array { return ['id'=>9,'role'=>($_GET['fixture_role'] ?? 'tech'),'westy_permission'=>'yolo']; }
function tenant_require(): int { return 7; }
function tenant_prepare(PDO $pdo, string $sql): PDOStatement { return $pdo->prepare($sql); }
function tenant_query(PDO $pdo, string $sql, array $args): PDOStatement {
    $q = tenant_prepare($pdo,$sql); $q->execute($args); return $q;
}
function mp_agent_supports_capability(array $agent, string $capability): bool { return true; }
function agent_is_online(array $agent): bool { return (int)$agent['id']===71; }
function e(mixed $value): string { return htmlspecialchars((string)$value, ENT_QUOTES, 'UTF-8'); }
require_once ${JSON.stringify(path.join(PORTAL,'tests','page_head_standin.php'))};eval(page_head_source());   // the real page head (lib/render.php)
function csrf_token(): string { return 'browser-fixture-csrf'; }
require_once __DIR__.'/westy_workflow_policy.php';
function westy_workflow_available(PDO $pdo): bool { return true; }
function westy_queue_item_for_session(PDO $pdo,int $sid): ?array { return isset($_GET['fixture_queue']) ? ['queue_id'=>'11111111-1111-4111-8111-111111111111'] : null; }
function westy_queue_open_for(PDO $pdo,array $user): ?string { return isset($_GET['fixture_queue_open']) ? '11111111-1111-4111-8111-111111111111' : null; }
function westy_workflow_config(): array { return []; }
function westy_workflow_managed_admitted(PDO $pdo,array $alert): bool { return false; }
function westy_workflow_readiness(array $a,array $c,bool $s,bool $managedAdmitted=false): array { return ($_GET['fixture_enabled'] ?? '1')==='1'?[]:['client_not_enabled']; }
function westy_queue_reason(string $r): string { return 'This client is not in the approved Westy scope.'; }
function westy_workflow_allowed(array $alert,?PDO $pdo=null): bool { return ($_GET['fixture_enabled'] ?? '1') === '1'; }
function westy_workflow_snapshot(PDO $pdo, int $session): ?array {
    $w = tenant_query($pdo,'SELECT id,remote_state AS state FROM westy_alert_workflows WHERE tenant_id=? AND session_id=?',[tenant_require(),$session])->fetch();
    if (!$w) return null;
    if (isset($_GET['fixture_continued'])) $w['state']='continued';
    if (isset($_GET['fixture_reset'])) $w['state']='reset';
    return $w;
}
function westy_workflow_alert(PDO $pdo, int $alert): ?array {
    return $alert === 42 ? ['agent_id'=>71,'message'=>'Storage usage is above the warning threshold.'] : null;
}
function layout_header(string $title, array $user): void {
    echo '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>'.e($title).' - Milepost</title><link rel="stylesheet" href="assets/w365/w365.css"><link rel="stylesheet" href="assets/css/app.css"><link rel="stylesheet" href="assets/css/experience.css"></head><body><main class="container">';
}
function layout_footer(): void { echo '</main></body></html>'; }
`;

/* Actual hub page and query functions; only authentication/shell/service dependencies are synthetic. */
const hubPhpShell = `<?php
declare(strict_types=1);
function enforce_https(): void {}
function require_login(): array { return ['id'=>9,'role'=>($_GET['fixture_role'] ?? 'tech')]; }
function csrf_token(): string { return 'browser-fixture-csrf'; }
function tenant_require(): int { return 7; }
function tenant_prepare(PDO $pdo,string $sql,?int $tenant=null): PDOStatement { return $pdo->prepare($sql); }
function tenant_query(PDO $pdo,string $sql,array $args=[],?int $tenant=null): PDOStatement { $q=$pdo->prepare($sql); $q->execute($args); return $q; }
function time_ago(?string $utc): string { return $utc ? 'a while ago' : 'never'; }
function db(): PDO {
    static $pdo;
    if ($pdo) return $pdo;
    $pdo=new PDO('sqlite::memory:',null,null,[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION,PDO::ATTR_DEFAULT_FETCH_MODE=>PDO::FETCH_ASSOC]);
    $pdo->exec("CREATE TABLE clients(id INTEGER,tenant_id INTEGER,name TEXT);
      CREATE TABLE agents(id INTEGER,tenant_id INTEGER,client_id INTEGER,is_archived INTEGER,hostname TEXT,display_name TEXT,
        os_name TEXT,capabilities_json TEXT,last_seen_at TEXT,heartbeat_secs INTEGER);
      CREATE TABLE westy_diag_sessions(id INTEGER,tenant_id INTEGER,user_id INTEGER,agent_id INTEGER,problem TEXT,status TEXT,created_at TEXT,closed_at TEXT);
      CREATE TABLE jobs(id INTEGER,agent_id INTEGER,job_type TEXT,status TEXT,exit_code INTEGER,created_at TEXT);
      INSERT INTO clients VALUES(1,7,'Demo client'),(2,8,'Other tenant');
      CREATE TABLE users(id INTEGER,tenant_id INTEGER,username TEXT);
      CREATE TABLE help_health_marks(tenant_id INTEGER,row_kind TEXT,row_key TEXT,state TEXT,metric INTEGER,user_id INTEGER,updated_at TEXT);
      CREATE TABLE help_gap_questions(tenant_id INTEGER,surface TEXT,question TEXT,created_at TEXT,expires_at TEXT);
      CREATE TABLE help_article_votes(tenant_id INTEGER,article_id TEXT,helpful INTEGER,updated_at TEXT,expires_at TEXT);
      INSERT INTO help_gap_questions VALUES(7,'technician','Where is the fixture guide?',datetime('now'),datetime('now','+90 days')),
        (8,'technician','Private foreign gap',datetime('now'),datetime('now','+90 days'));
      INSERT INTO agents VALUES
        (71,7,1,0,'DEMO-01','Front desk computer','Windows 11','{}',NULL,60),
        (72,7,1,0,'DEMO-02','Offline computer','Windows 11','{}',NULL,60),
        (73,8,2,0,'OTHER','Other tenant computer','Windows 11','{}',NULL,60),
        (74,7,1,1,'RETIRED','Retired computer','Windows 11','{}',NULL,60);
      INSERT INTO westy_diag_sessions VALUES
        (101,7,9,71,'Printer question <img src=x onerror=alert(1)>','aborted','2026-10-10 12:00:00',NULL),
        (102,7,8,71,'Another operator question','done','2026-10-10 12:00:00',NULL),
        (103,7,9,72,'Offline question','error','2026-10-10 12:00:00',NULL),
        (104,8,9,73,'Other tenant question','done','2026-10-10 12:00:00',NULL),
        (105,7,9,74,'Retired question','done','2026-10-10 12:00:00',NULL);
      INSERT INTO jobs VALUES(1,71,'powershell','unknown',NULL,'2026-10-10 12:00:00'),
        (2,72,'patch_scan','error',1,'2026-10-10 12:00:00'),
        (3,73,'powershell','done',0,'2026-10-10 12:00:00'),
        (4,74,'powershell','done',0,'2026-10-10 12:00:00');");
    $pdo->prepare('UPDATE westy_diag_sessions SET problem=problem || ? WHERE id=101')->execute([' '.str_repeat('LongReference',20)]);
    if (isset($_GET['fixture_missing_storage'])) $pdo->exec('DROP TABLE westy_diag_sessions; DROP TABLE jobs');
    if (isset($_GET['fixture_no_sessions'])) $pdo->exec('DELETE FROM westy_diag_sessions');
    return $pdo;
}
function e($s): string { return htmlspecialchars((string)$s,ENT_QUOTES,'UTF-8'); }
require_once ${JSON.stringify(path.join(PORTAL,'tests','page_head_standin.php'))};eval(page_head_source());   // the real page head (lib/render.php)
function client_dashboard_positive_id($id): ?int { return is_string($id)&&preg_match('/^[1-9][0-9]*$/D',$id)?(int)$id:null; }
function agent_is_online(array $a): bool { return (int)$a['id']===71; }
function mp_agent_supports_capability(array $a,string $capability): bool { return true; }
function alerts_list(string $status,int $limit,bool $attention): array {
    return [['id'=>42,'agent_id'=>71,'display_name'=>'Front desk computer','hostname'=>'DEMO-01',
        'message'=>'Printer warning <img src=x onerror=alert(1)>','severity'=>'warning','status'=>'open']];
}
function layout_header(string $title,array $user): void {
    echo '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Westy hub synthetic fixture</title><link rel="stylesheet" href="assets/w365/w365.css"><link rel="stylesheet" href="assets/css/app.css"><link rel="stylesheet" href="assets/css/experience.css"></head><body><main class="container">';
}
function layout_footer(): void { echo '</main></body></html>'; }
`;

function probe(classification = 'read_only') {
  const script = classification === 'read_only'
    ? "Get-Service -Name Spooler | Select-Object Name,Status # <img src=x onerror=alert(1)>"
    : "Restart-Service -Name Spooler\n# " + 'Exact approved command text '.repeat(20);
  return { probe_id: 501, seq: 1, hypothesis: 'Investigate the stalled print service.',
    explanation: 'Restarting the print service briefly pauses printing. A technician can restart it again or stop it if recovery fails.',
    script, script_sha256: createHash('sha256').update(script).digest('hex'), class: classification };
}

const BUSY = 'Westy is busy right now. Nothing was changed. Try again in a moment.';

function snapshot(overrides = {}) {
  return {
    ok: true, session_id: 101, status: 'awaiting_approval', permission: 'yolo',
    agent: { id: 71, name: 'Front desk computer' }, probes: [], pending: probe(),
    report: null, followups: [], followups_left: 3,
    workflow: {
      state: 'working', handoff_pending: false, needs_operator: false,
      approval_policy: 'Only reviewed checks run automatically. Every other command needs approval.',
      ticket_url: 'https://safeharbor.8westit.com/ticket.php?id=301',
    },
    ...overrides,
  };
}

const mime = { '.css':'text/css; charset=utf-8', '.js':'text/javascript; charset=utf-8',
  '.png':'image/png', '.svg':'image/svg+xml', '.woff2':'font/woff2' };

function renderPage(query, renderer = 'render.php') {
  const rendered = spawnSync(PHP, [path.join(fixtureRoot, renderer), query], {
    encoding: 'utf8', cwd: fixtureRoot, timeout: 15000,
    env: { ...process.env, MP_BROWSER_FIXTURE: '1' },
  });
  if (rendered.error) throw rendered.error;
  assert.equal(rendered.status, 0, `Fixture PHP failed: ${rendered.stderr || rendered.stdout}`);
  assert.equal(rendered.stderr, '', 'The actual page must render without PHP warnings.');
  assert.ok(!/Fatal error|Warning:|Deprecated:/.test(rendered.stdout), rendered.stdout);
  return rendered.stdout;
}

async function newFixture({ width = 1440, query = 'alert_id=42', initial = snapshot(), afterApprove = snapshot({status:'active',pending:null}), refusedPoll = false, busy = false, busyClick = false, hub = false } = {}) {
  const context = await browser.newContext({ viewport: { width, height: 900 } });
  const page = await context.newPage();
  await page.clock.install();
  const requests = [];
  let current = initial;
  let busyNow = busy, releaseClick = null;
  page.on('pageerror', error => errors.push(error.message));
  page.on('console', message => {
    if (!['error','warning'].includes(message.type())) return;
    // A deliberately refused API response is a tested HTTP error, not a JS defect.
    if (refusedPoll && message.text().includes(refusedPoll === 409 ? '409 (Conflict)' : '404 (Not Found)')
      && message.location().url.endsWith('/api/assistant_diag.php')) return;
    if ((busy || busyClick) && message.text().includes('409 (Conflict)')
      && message.location().url.endsWith('/api/assistant_diag.php')) return;
    errors.push(message.text());
  });
  const html = renderPage(query, hub ? 'hub-render.php' : 'render.php');
  await page.route('**/*', async route => {
    const request = route.request();
    const url = new URL(request.url());
    if (url.origin !== 'http://milepost.fixture') {
      unexpectedRequests.push(`${request.method()} ${url.origin}${url.pathname}`);
      return route.fulfill({status:404,body:''});
    }
    if (url.pathname === '/westy_diag.php' && request.method() === 'GET') {
      return route.fulfill({contentType:'text/html; charset=utf-8',body:html});
    }
    if (hub && url.pathname === '/westy.php' && request.method() === 'GET') {
      return route.fulfill({contentType:'text/html; charset=utf-8',body:renderPage(url.search.slice(1),'hub-render.php')});
    }
    if (url.pathname === '/api/assistant_diag.php' && request.method() === 'POST') {
      const body = new URLSearchParams(request.postData() || '');
      requests.push(Object.fromEntries(body));
      const action = body.get('action');
      if (refusedPoll && action === 'poll') {
        return route.fulfill({status:refusedPoll,contentType:'application/json',body:JSON.stringify({ok:false,error:'Session not found.'})});
      }
      if (busyNow && action === 'poll') {
        return route.fulfill({status:409,contentType:'application/json',body:JSON.stringify({ok:false,reason:'busy',error:BUSY})});
      }
      if (busyClick && action !== 'poll') {
        await new Promise(resolve => { releaseClick = resolve; });
        return route.fulfill({status:409,contentType:'application/json',body:JSON.stringify({ok:false,reason:'busy',error:BUSY})});
      }
      if (action === 'approve') current = afterApprove;
      if (!['start','poll','snapshot','approve','deny','abort','followup'].includes(action)) unexpectedRequests.push(action);
      return route.fulfill({contentType:'application/json',body:JSON.stringify(current)});
    }
    if (url.pathname.startsWith('/assets/') && request.method() === 'GET') {
      const file = path.resolve(PUBLIC, decodeURIComponent(url.pathname).replace(/^\/+/, ''));
      if (file.startsWith(PUBLIC + path.sep)) {
        try { return route.fulfill({contentType:mime[path.extname(file)] || 'application/octet-stream',body:await readFile(file)}); }
        catch { /* Missing source assets are reported as unexpected, not silently ignored. */ }
      }
    }
    unexpectedRequests.push(`${request.method()} ${url.pathname}`);
    return route.fulfill({status:404,body:''});
  });
  await page.goto(`http://milepost.fixture/${hub ? 'westy' : 'westy_diag'}.php?${query}`);
  return { context, page, requests, setSnapshot: value => { current = value; }, setBusy: value => { busyNow = value; },
    answerClick: async () => { while (!releaseClick) await page.waitForTimeout(20); releaseClick(); releaseClick = null; } };
}

async function nextPoll(fixture) {
  const before = fixture.requests.filter(request => request.action === 'poll').length;
  await fixture.page.clock.runFor(2600);
  await fixture.page.waitForFunction(() => document.querySelector('#wd-session-card')?.hidden === false);
  assert.ok(fixture.requests.filter(request => request.action === 'poll').length > before, 'The workflow must continue polling.');
}

try {
  await mkdir(path.join(fixtureRoot,'portal','lib'),{recursive:true});
  await mkdir(path.join(fixtureRoot,'portal','public'),{recursive:true});
  await copyPageHelp(PORTAL, path.join(fixtureRoot, 'portal'));
  await mkdir(SCREENSHOTS,{recursive:true});
  await writeFile(path.join(fixtureRoot,'portal','lib','render.php'),phpShell);
  await writeFile(path.join(fixtureRoot,'portal','lib','tenancy.php'),'<?php');
  await writeFile(path.join(fixtureRoot,'portal','lib','westy_workflow.php'),'<?php');
  await writeFile(path.join(fixtureRoot,'portal','lib','westy_alert_queue.php'),'<?php');
  for (const file of ['westy_case_log.php','westy_workflow_learning.php','westy_workflow_policy.php','endpoint_shell_policy.php',
    'westy_lesson_sources.php','westy_routes.php','repair_recipes.php','westy_case_check_parser.php','script_catalog.php']) {
    await writeFile(path.join(fixtureRoot,'portal','lib',file),await readFile(path.join(PORTAL,'lib',file)));
  }
  await writeFile(path.join(fixtureRoot,'portal','public','westy_diag.php'),await readFile(path.join(PUBLIC,'westy_diag.php')));
  await writeFile(path.join(fixtureRoot,'render.php'),"<?php parse_str($argv[1] ?? '', $_GET); $_SERVER['REQUEST_METHOD']='GET'; $_SESSION=[]; require __DIR__.'/portal/public/westy_diag.php';");

  await mkdir(path.join(fixtureRoot,'hub','lib'),{recursive:true});
  await mkdir(path.join(fixtureRoot,'hub','public'),{recursive:true});
  await copyPageHelp(PORTAL, path.join(fixtureRoot, 'hub'));
  await writeFile(path.join(fixtureRoot,'hub','lib','render.php'),hubPhpShell);
  for (const file of ['bootstrap.php','tenancy.php']) {
    await writeFile(path.join(fixtureRoot,'hub','lib',file),"<?php require_once __DIR__.'/render.php';");
  }
  await writeFile(path.join(fixtureRoot,'hub','lib','native_management.php'),"<?php function mp_native_job_visibility_sql(): string { return '1=1'; }");
  for (const file of ['westy_hub.php','westy_runbook_queue.php','activity_events.php','westy_feedback.php','westy_feedback_render.php',
    'westy_help_health.php','westy_help_health_render.php','westy_intake_notice.php','westy_stop.php','westy_workflow.php','westy_self_recovery.php','terminal_grant.php',
    'westy_workflow_policy.php','westy_workflow_learning.php','endpoint_shell_policy.php','westy_capability_policy.php','westy_workflow_continuation.php','westy_repair_continuation.php','westy_takeback.php',
    'westy_lesson_sources.php','westy_routes.php','repair_recipes.php','script_catalog.php',
    'westy_automatic_retry.php','repair_execution.php','repair_settlement.php','execution_review.php',
    'westy_opportunities_render.php','westy_adaptive.php','endpoint_terminal_policy.php','westy_alert_queue.php','westy_queue_policy.php','script_runs.php']) {
    await writeFile(path.join(fixtureRoot,'hub','lib',file),await readFile(path.join(PORTAL,'lib',file)));
  }
  await writeFile(path.join(fixtureRoot,'hub','public','westy.php'),await readFile(path.join(PUBLIC,'westy.php')));
  await writeFile(path.join(fixtureRoot,'hub-render.php'),"<?php parse_str($argv[1] ?? '', $_GET); $_SERVER['REQUEST_METHOD']='GET'; require __DIR__.'/hub/public/westy.php';");
  check('actual hub refuses customer roles before device/history reads',renderPage('fixture_role=client_staff','hub-render.php')==='Westy is available only to authorized support staff.');
  for (const id of ['73','74','999','-1','71x']) {
    check('actual hub refuses unavailable direct computer '+id,renderPage('agent_id='+id,'hub-render.php')==='Computer not found.');
  }
  const missing = renderPage('fixture_missing_storage=1','hub-render.php');
  check('the runbook queue renders its pre-migration message on the actual hub',
    missing.includes('id="westy-runbooks"') && missing.includes('Lessons and runbooks are not set up yet.'));
  check('missing history storage renders unavailable instead of empty success',missing.includes('Saved diagnostics are unavailable')&&missing.includes('Task history is unavailable')&&!missing.includes('No saved diagnostic sessions found'));
  check('missing recommendation storage renders unavailable instead of an empty assessment',missing.includes('Saved recommendations are unavailable'));
  // Every jump on the hub lands on something that is on the page, whatever the page has to show.
  const jumpsThatMiss = html => [...html.matchAll(/href="(?:westy\.php(?:\?[^"#]*)?)?#([A-Za-z0-9_-]+)"/g)].map(m => m[1]).filter(id => !html.includes(' id="'+id+'"'));
  const withSessions = renderPage('','hub-render.php');
  check('hub with saved sessions: In progress and Finished are offered, and both land',withSessions.includes('href="#westy-progress"')&&withSessions.includes('href="#westy-finished"')
    &&withSessions.includes('<h4 id="westy-progress">')&&withSessions.includes('<h4 id="westy-finished">')&&!withSessions.includes('href="#westy-queries"'));
  check('hub with saved sessions: no jump misses',jumpsThatMiss(withSessions).length===0);
  check('hub without readable sessions: the two lists are not there, so neither is offered',!missing.includes('id="westy-progress"')&&!missing.includes('id="westy-finished"')
    &&!missing.includes('href="#westy-progress"')&&!missing.includes('href="#westy-finished"'));
  check('hub without readable sessions: one jump goes to the section itself',missing.includes('<a class="btn-sm btn-ghost" href="#westy-queries">Saved diagnostics</a>')&&missing.includes('id="westy-queries"'));
  check('hub without readable sessions: no jump misses',jumpsThatMiss(missing).length===0);
  // A computer nobody has asked Westy about: its filtered view has no saved sessions at all.
  const noneYet = renderPage('agent_id=72&fixture_role=admin&q=zzz','hub-render.php');
  const quiet = renderPage('agent_id=71&fixture_no_sessions=1','hub-render.php');
  check('hub with no saved sessions at all: says so, offers the section, and no jump misses',quiet.includes("Westy hasn't looked into anything yet. Choose a computer above to start.")
    &&!quiet.includes('href="#westy-progress"')&&quiet.includes('href="#westy-queries"')&&jumpsThatMiss(quiet).length===0&&jumpsThatMiss(noneYet).length===0);

  const denied = renderPage('fixture_role=viewer&alert_id=42');
  check('the actual page refuses customer roles before rendering controls',denied.includes('only to authorized support staff')&&!denied.includes('wd-start-form'));
  const unknownAlert = renderPage('alert_id=99');
  check('an unavailable alert does not render a device or troubleshooting controls',unknownAlert==='Alert not found.');
  check('an unknown session stops before its work log is rendered',renderPage('session=999')==='Session not found.');
  // Westy's row of tabs (mp_tab_family('westy')): each page marked as itself, the Alert queue only while one is open to this person.
  const troubleshooting = renderPage('');
  check('Westy Troubleshooting links to its guide for a technician', troubleshooting.includes('href="help.php#mp-westy-troubleshoot"'));
  check('Westy Troubleshooting draws Westy\'s row, marked as itself, with no Alert queue when none is open',
    troubleshooting.includes('<nav class="seg mp-tabs" aria-label="Westy"><a class="seg-btn" href="westy.php">Overview</a><a class="seg-btn is-on" href="westy_diag.php" aria-current="page">Troubleshooting</a></nav>'));
  check('and the Alert queue tab while one is open to this person',
    renderPage('fixture_queue_open=1').includes('<a class="seg-btn is-on" href="westy_diag.php" aria-current="page">Troubleshooting</a><a class="seg-btn" href="westy_queue.php?id=11111111-1111-4111-8111-111111111111">Alert queue</a></nav>'));
  check('the Westy hub draws the same row, on Overview (the real queue lib finds no queue here)',
    quiet.includes('<nav class="seg mp-tabs" aria-label="Westy"><a class="seg-btn is-on" href="westy.php" aria-current="page">Overview</a><a class="seg-btn" href="westy_diag.php">Troubleshooting</a></nav>'));

  browser = await chromium.launch({headless:true});
  const sealed = await newFixture({query:'session=102',initial:snapshot({session_id:102,status:'done',pending:null,
    workflow:{...snapshot().workflow,state:'resolved'}})});
  const workLog = sealed.page.locator('section.card').filter({has:sealed.page.getByRole('heading',{name:'Work log',level:3,exact:true})});
  check('the saved workflow shows a Work log card',await workLog.isVisible());
  check('the stored summary displays its literal markup and ampersand',
    await workLog.getByText('Checked <em>disk</em> & memory.',{exact:true}).isVisible() && await workLog.locator('li em').count()===0);
  check('the card reports a matching seal for the stored entry',await workLog.getByText('Seal matches',{exact:true}).isVisible());
  await sealed.context.close();
  for (const width of [1440,390]) {
    const hub = await newFixture({hub:true,width,query:''});
    await hub.page.getByRole('heading',{name:'Saved diagnostics',exact:true}).waitFor();
    const body = await hub.page.locator('main').innerText();
    check('hub '+width+' shows own sessions and truthful stopped/unknown states',body.includes('Stopped')&&body.includes('Unknown')&&!body.includes('Another operator question'));
    // The page leads with the question, and each computer row offers the one next thing.
    check('hub '+width+' leads with the question',(await hub.page.locator('main h3').first().innerText())==='What should Westy look into?');
    check('hub '+width+' sends an online computer straight to asking',await hub.page.getByRole('link',{name:'Ask Westy about Front desk computer',exact:true}).getAttribute('href')==='westy_diag.php?agent_id=71');
    check('hub '+width+' opens an offline computer instead of asking',await hub.page.getByRole('link',{name:'Open Offline computer',exact:true}).getAttribute('href')==='agent.php?id=72'
      &&await hub.page.getByRole('link',{name:'Ask Westy about Offline computer'}).count()===0);
    check('hub '+width+' lists only permitted computers to ask about',await hub.page.locator('.westy-ask-list > li').count()===2);
    // Saved sessions in plain words, in two lists, with a time a person can read.
    const saved = await hub.page.locator('#westy-queries').innerText();
    check('hub '+width+' says states in plain words',saved.includes('Stopped')&&saved.includes("Couldn't finish")&&!/\b(aborted|error)\b/.test(saved));
    check('hub '+width+' splits in progress from finished',saved.includes('Nothing is in progress.')&&saved.indexOf('Finished')<saved.indexOf('Stopped'));
    check('hub '+width+' shows when, with the stored time on it',await hub.page.locator('#westy-queries time').first().getAttribute('title')==='2026-10-10 12:00:00 UTC'
      &&await hub.page.locator('#westy-queries time').first().getAttribute('datetime')==='2026-10-10T12:00:00Z'&&!saved.includes('2026-10-10 12:00:00'));
    check('hub '+width+' shows no approval reminder when no queue is waiting',await hub.page.locator('[data-westy-waiting]').count()===0);
    check('hub '+width+' has no script and no form that changes anything',await hub.page.locator('main script').count()===0&&await hub.page.locator('main form[method=post]').count()===0);
    check('hub '+width+' excludes other tenants and retired devices',!body.includes('Other tenant')&&!body.includes('Retired'));
    check('hub '+width+' treats alert/query markup as text',await hub.page.locator('main img').count()===0&&body.includes('<img src=x onerror=alert(1)>'));
    check('hub '+width+' fits the viewport',await hub.page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
    await hub.page.screenshot({path:path.join(SCREENSHOTS,'westy-hub-'+width+'.png'),fullPage:true});
    await hub.page.getByRole('link',{name:'Front desk computer',exact:true}).click();
    await hub.page.locator('#westy-selected').waitFor();
    check('hub '+width+' selection filters recent histories',!(await hub.page.locator('#westy-queries').innerText()).includes('Offline question'));
    check('hub '+width+' links the selected existing diagnostics route',await hub.page.getByRole('link',{name:'Ask Westy about this computer'}).getAttribute('href')==='westy_diag.php?agent_id=71');
    await hub.page.locator('#westy-search').fill('No matching computer');
    await hub.page.getByRole('button',{name:'Search',exact:true}).click();
    await hub.page.getByText('No permitted computers match this search.').waitFor();
    check('hub '+width+' search does not dispatch a command',hub.requests.length===0);
    await hub.context.close();
  }
  const adminHub = renderPage('fixture_role=admin','hub-render.php');
  check('the ordinary admin hub offers local Help health and a link to load customer portal data',
    adminHub.includes('href="westy.php?hh_days=7&amp;hh_page=1#westy-help-health"') && adminHub.includes('Load customer portal data')
    && adminHub.includes('Where is the fixture guide?') && !adminHub.includes('Customer portal data is unavailable right now')
    && adminHub.includes('Mark for fixing')
    && !adminHub.includes('Private foreign gap') && !renderPage('fixture_role=tech','hub-render.php').includes('westy-help-health'));
  const offlineHub = renderPage('fixture_role=admin&hh_days=7&hh_page=1','hub-render.php');
  check('opening Help health during an outage keeps local actions and shows the outage notice',
    offlineHub.includes('Customer portal data is unavailable right now') && offlineHub.includes('Where is the fixture guide?')
    && offlineHub.includes('Mark for fixing') && !offlineHub.includes('Load customer portal data'));
  const afterLocalAction = renderPage('fixture_role=admin&hh_days=30&hh_page=2&hh_local=1','hub-render.php');
  check('the return from a local action keeps its window without waiting for the customer portal',
    afterLocalAction.includes('value="30" selected') && afterLocalAction.includes('Load customer portal data')
    && !afterLocalAction.includes('Customer portal data is unavailable right now') && !afterLocalAction.includes('Previous disliked answers'));
  check('hub administrator retains existing permitted session visibility',adminHub.includes('Another operator question')&&!adminHub.includes('Other tenant question'));
  const disabled = await newFixture({query:'alert_id=42&fixture_enabled=0'});
  await disabled.page.getByText(/This client is not in the approved Westy scope\./).waitFor();
  check('a disabled client integration cannot start a workflow',await disabled.page.locator('#wd-start').isDisabled()&&disabled.requests.length===0);
  check('a disabled client integration offers standalone diagnostics',await disabled.page.getByRole('link',{name:'Open standalone diagnostics'}).getAttribute('href')==='westy_diag.php?agent_id=71');
  await disabled.context.close();
  const start = await newFixture();
  check('the actual alert page selects the alerting computer',await start.page.locator('#wd-agent').inputValue()==='71');
  check('the actual alert page prefills the problem',/Storage usage/.test(await start.page.locator('#wd-problem').inputValue()));
  check('offline computers stay unavailable',await start.page.locator('#wd-agent option[value="72"]').getAttribute('disabled')!==null,
    await start.page.locator('#wd-agent option[value="72"]').evaluate(option=>option.outerHTML));
  check('no diagnostic starts on page load',start.requests.length===0);
  await start.page.getByRole('button',{name:'Ask Westy to troubleshoot this alert',exact:true}).click();
  await start.page.getByRole('heading',{name:'Westy wants your approval for this check',exact:true}).waitFor();
  const started = start.requests.find(request=>request.action==='start');
  check('start binds the visible alert, computer and CSRF token',started?.alert_id==='42'&&started.agent_id==='71'&&started.csrf==='browser-fixture-csrf');
  check('the report URL resumes the same server session',new URL(start.page.url()).searchParams.get('session')==='101');
  check('the read-only approval label does not call the check a device change',!(await start.page.locator('#wd-approval').innerText()).includes('changes this computer'));
  // The same approval card as the alert queue: a tag, Why and What happens, the script in full, one filled button.
  const sessionCard=start.page.locator('#wd-approval .wd-approval-card');
  check('the session uses the shared approval card',(await sessionCard.getAttribute('class')).split(' ').includes('mp-approval')&&(await sessionCard.locator('.mp-approval-head .tag').textContent())==='Needs your approval');
  check('why and what happens are a short list',(await sessionCard.locator('dl dt').allTextContents()).join('|')==='Why|What happens'&&(await sessionCard.locator('dl dd').last().textContent())===probe().explanation);
  check('the session script reads in full without sideways scrolling',await sessionCard.locator('pre').evaluate(e=>e.scrollWidth<=e.clientWidth+1&&getComputedStyle(e.querySelector('code')).whiteSpace==='pre-wrap'));
  check('approve is the one filled button, and the other choice is Decline',await sessionCard.locator('button.btn-primary').count()===1
    &&(await sessionCard.locator('button').allTextContents()).join('|')==='Approve and run|Decline');
  check('the session card says what approving does',(await sessionCard.innerText()).includes('Approving runs exactly this script, once, as you'));
  check('approval shows the proposed impact and recovery explanation', (await start.page.locator('#wd-approval').innerText()).includes(probe().explanation));
  check('the exact probe renders as text and cannot inject markup',await start.page.locator('#wd-approval code').textContent()===probe().script&&await start.page.locator('#wd-approval img').count()===0);
  check('the workflow shows its Safeharbor ticket',await start.page.getByRole('link',{name:'Open Safeharbor ticket'}).getAttribute('href')==='https://safeharbor.8westit.com/ticket.php?id=301');
  check('workflow mode removes the misleading account permission picker', await start.page.locator('#wd-level').count() === 0);
  check('workflow mode hides the account YOLO risk banner',!(await start.page.locator('#wd-yolo-banner').isVisible()));

  check('displaying the exact command sends no approval',!start.requests.some(request=>request.action==='approve'));
  let approvalDialogs = 0;
  start.page.on('dialog',dialog=>{approvalDialogs++;return dialog.dismiss();});
  await start.page.getByRole('button',{name:'Approve and run',exact:true}).click();
  check('the explicit approval button needs no second browser dialog',approvalDialogs===0);
  await start.page.locator('#wd-approval').getByRole('button',{name:'Approve and run'}).waitFor({state:'hidden'});
  const approval = start.requests.find(request=>request.action==='approve');
  check('approval carries the displayed command hash and exact probe/session',approval?.script_sha256===probe().script_sha256&&approval.probe_id==='501'&&approval.session_id==='101');
  check('approval is sent only once',start.requests.filter(request=>request.action==='approve').length===1);
  await start.context.close();

  const abort = await newFixture({query:'session=101'});
  await abort.page.getByRole('button',{name:'Stop',exact:true}).waitFor();
  let abortDialogs = 0;
  abort.page.on('dialog',dialog=>{abortDialogs++;return dialog.dismiss();});
  abort.setSnapshot(snapshot({status:'aborted',pending:null}));
  await abort.page.getByRole('button',{name:'Stop',exact:true}).click();
  check('the explicit Abort button needs no second browser dialog',abortDialogs===0);
  await abort.page.getByText('stopped',{exact:true}).waitFor();
  const aborts = abort.requests.filter(request=>request.action==='abort');
  check('Abort is sent once for the visible session and CSRF token',
    aborts.length===1&&aborts[0].session_id==='101'&&aborts[0].csrf==='browser-fixture-csrf');
  check('Abort never approves the pending command',!abort.requests.some(request=>request.action==='approve'));
  check('Abort retains the truthful in-flight command notice',
    (await abort.page.locator('#wd-session-card').innerText()).includes('A command already sent may finish; Westy will send no new commands'));
  await abort.context.close();

  for (const width of [1440,390]) {
    const dangerous = await newFixture({width,query:'session=101',initial:snapshot({pending:probe('mutating')})});
    await dangerous.page.getByRole('heading',{name:'Westy wants to run a script that changes this computer',exact:true}).waitFor();
    const buttons=await dangerous.page.locator('#wd-approval .mp-approval-actions button').evaluateAll(list=>list.map(b=>Math.round(b.getBoundingClientRect().height)));
    check(`approve and decline are full-height buttons at ${width}px`,buttons.length===2&&buttons.every(h=>h>=(width<=600?44:36)),JSON.stringify(buttons));
    check(`dangerous approval is explicit at ${width}px`,await dangerous.page.getByRole('button',{name:'Approve and run'}).isVisible());
    const layout = await dangerous.page.evaluate(()=>({width:innerWidth,scrollWidth:document.documentElement.scrollWidth}));
    check(`the workflow page has no horizontal overflow at ${width}px`,layout.scrollWidth<=layout.width+1,JSON.stringify(layout));
    await dangerous.page.screenshot({path:path.join(SCREENSHOTS,`westy-workflow-approval-${width}.png`),fullPage:true});
    const human = snapshot({workflow:{...snapshot().workflow,state:'human_owned'},pending:probe('mutating')});
    dangerous.setSnapshot(human);
    await nextPoll(dangerous);
    await dangerous.page.getByText(/^A technician took over this ticket\./).waitFor();
    check(`human takeover removes every approval control at ${width}px`,await dangerous.page.locator('#wd-approval button').count()===0);
    check(`human takeover never sends an automatic command at ${width}px`,dangerous.requests.every(request=>request.action==='poll'));
    await dangerous.context.close();
  }

  for (const width of [1440,390]) {
    const expiredProbe = {...probe('mutating'),id:9,decision:'auto',job_id:501,
      execution:{status:'expired',exit_code:null},result_excerpt:'[job status: expired, exit code: unknown]'};
    const expired = await newFixture({width,query:'session=101',initial:snapshot({status:'done',diagnostic_outcome:'inconclusive',
      pending:null,probes:[expiredProbe],report:'Untrusted report prose says recovery verified.'})});
    await expired.page.getByText('diagnosis inconclusive',{exact:true}).waitFor();
    check(`expired diagnostic ${width}px loads the intended nonblank page`,
      new URL(expired.page.url()).pathname==='/westy_diag.php' && (await expired.page.title()).includes('Milepost')
      && await expired.page.getByRole('heading',{name:'Westy Troubleshooting',exact:true}).count()===1);
    check(`expired diagnostic ${width}px labels authorization, not execution`,
      (await expired.page.locator('#wd-feed').textContent()).includes('authorized automatically')
      && !(await expired.page.locator('#wd-feed').textContent()).includes('ran automatically'));
    check(`expired diagnostic ${width}px preserves typed outcome and exact history`,
      (await expired.page.locator('#wd-feed').textContent()).includes('expired — no confirmed completion')
      && await expired.page.locator('.wd-result').textContent()===expiredProbe.result_excerpt);
    check(`expired diagnostic ${width}px never promotes prose to recovery`,
      (await expired.page.locator('#wd-workflow-status').innerText()).includes('Diagnostic report is inconclusive. These checks do not verify a repair or recovery. Review the saved checks below.')
      && !(await expired.page.locator('#wd-workflow-status').innerText()).includes('Waiting for fresh monitoring'));
    check(`expired diagnostic ${width}px retains the same ticket`,
      await expired.page.getByRole('link',{name:'Open Safeharbor ticket'}).getAttribute('href')==='https://safeharbor.8westit.com/ticket.php?id=301');
    await expired.page.getByText('The exact probe script',{exact:true}).click();
    check(`expired diagnostic ${width}px script disclosure preserves exact bytes`,await expired.page.locator('.wd-script code').textContent()===expiredProbe.script);
    check(`expired diagnostic ${width}px fits the viewport`,await expired.page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
    await expired.page.screenshot({path:path.join(SCREENSHOTS,`westy-workflow-inconclusive-${width}.png`),fullPage:true});
    await nextPoll(expired);
    check(`expired diagnostic ${width}px does not replay or change a job`,expired.requests.every(request=>request.action==='poll'));
    await expired.context.close();
  }
  for (const status of ['active','awaiting_approval','aborted','error']) {
    const state = await newFixture({query:'session=101',initial:snapshot({status,diagnostic_outcome:null,pending:null,
      probes:[{...probe(),decision:'denied',execution:null}],workflow:null,error:status==='error'?'Saved diagnostic error':null})});
    await state.page.getByText('you denied',{exact:true}).waitFor();
    check(`${status} keeps its session label and denial`,await state.page.locator('#wd-status').textContent()===
      ({active:'working',awaiting_approval:'needs your approval',aborted:'stopped',error:'needs a technician'})[status]);
    await state.context.close();
  }
  const legacy = await newFixture({query:'session=101',initial:snapshot({status:'done',pending:null,report:'Saved report without outcome metadata.'})});
  await legacy.page.getByText('Report ready. Recovery has not been verified.',{exact:true}).waitFor();
  check('missing outcome metadata makes no successful-check claim',await legacy.page.locator('#wd-status').textContent()==='report ready');
  await legacy.context.close();

  for (const probes of [[], [{...probe(),decision:'auto',execution:{status:'expired',exit_code:null}}]]) {
    const resolved = await newFixture({query:'session=101',initial:snapshot({status:'done',diagnostic_outcome:'inconclusive',pending:null,
      probes,report:'Saved inconclusive diagnostic report.',workflow:{...snapshot().workflow,state:'resolved'}})});
    await resolved.page.getByText('diagnosis inconclusive',{exact:true}).waitFor();
    check(`independent resolution with ${probes.length?'expired':'missing'} result retains authoritative workflow truth`,
      (await resolved.page.locator('#wd-workflow-status').innerText()).includes('Monitoring verified recovery and Safeharbor closed the ticket.'));
    check(`inconclusive ${probes.length?'expired':'missing'} result scopes uncertainty to these checks`,
      (await resolved.page.locator('#wd-report').innerText()).includes('These diagnostic results do not establish whether a repair or recovery occurred.')
      && !(await resolved.page.locator('#wd-report').innerText()).includes('No repair or recovery is verified'));
    check('resolved diagnostic retains the separate ticket link',await resolved.page.getByRole('link',{name:'Open Safeharbor ticket'}).count()===1);
    await resolved.context.close();
  }

  const nothing = await newFixture({query:'session=101',initial:snapshot({status:'done',diagnostic_outcome:'completed',pending:null,
    probes:[{...probe(),decision:'auto',execution:{status:'error',exit_code:1,found_nothing:true}}],report:'Saved report.'})});
  await nothing.page.getByText('completed · nothing found',{exact:true}).waitFor();
  check('a check that found nothing is no failed check',!/reported error|exit 1/.test(await nothing.page.locator('#wd-feed').textContent())
    && !(await nothing.page.locator('#wd-report').innerText()).includes('did not all return a successful result'));
  await nothing.context.close();

  const done = await newFixture({query:'session=101',initial:snapshot({status:'done',diagnostic_outcome:'completed',pending:null,
    probes:[{...probe(),decision:'approved',execution:{status:'done',exit_code:0}}],report:'The approved repair finished. Fresh monitoring is still required.'})});
  await done.page.getByText('Report ready. Waiting for fresh monitoring to verify recovery.',{exact:true}).waitFor();
  check('diagnostic completion is labelled report ready',await done.page.locator('#wd-status').textContent()==='report ready');
  check('a report alone does not claim the ticket is resolved',!(await done.page.locator('#wd-workflow-status').innerText()).includes('closed the ticket'));
  await nextPoll(done);
  check('a completed diagnostic keeps polling its unfinished workflow',done.requests.filter(request=>request.action==='poll').length>=2);
  done.setSnapshot(snapshot({status:'done',pending:null,report:'Recovery verified.',workflow:{...snapshot().workflow,state:'resolved'}}));
  await nextPoll(done);
  await done.page.getByText('Monitoring verified recovery and Safeharbor closed the ticket. Review approved time and billing in Coastmark.',{exact:true}).waitFor();
  const resolvedPolls = done.requests.length;
  await done.page.clock.runFor(8000);
  check('polling stops after verified workflow resolution',done.requests.length===resolvedPolls);
  await done.page.screenshot({path:path.join(SCREENSHOTS,'westy-workflow-recovery-1440.png'),fullPage:true});
  await done.context.close();

  const blocked = await newFixture({query:'session=101',initial:snapshot({workflow:{...snapshot().workflow,needs_operator:true,ticket_url:'https://safeharbor.8westit.com.evil.example/ticket.php?id=301'}})});
  await blocked.page.getByText('The ticket handoff needs an administrator. No new command will run until it is reconciled.',{exact:true}).waitFor();
  check('a reconciliation hold removes approval controls',await blocked.page.locator('#wd-approval button').count()===0);
  check('an untrusted ticket URL is never offered as navigation',await blocked.page.getByRole('link',{name:'Open Safeharbor ticket'}).count()===0);
  await blocked.context.close();

  for (const [state, message] of [
    ['ticket_handled', 'Safeharbor did not give this ticket to Westy. The ticket is already closed, or a person or another Westy case has it. Westy did not start work on this alert.'],
    ['claim_conflict', "Safeharbor refused Westy's ticket claim because its records for this alert do not match Milepost's. An administrator needs to check the ticket and the client link in Safeharbor. Westy did not start work on this alert."]
  ]) {
    const ended = await newFixture({query:'session=101',initial:snapshot({status:'error',
      workflow:{...snapshot().workflow,state,handoff_pending:false,needs_operator:state==='claim_conflict',ticket_url:null}})});
    await ended.page.locator('#wd-workflow-status').getByText(message,{exact:true}).waitFor();
    check(state+' clears stale approval controls',await ended.page.locator('#wd-approval button').count()===0);
    const count=ended.requests.length;
    await ended.page.clock.runFor(8000);
    check(state+' stops polling',ended.requests.length===count);
    await ended.context.close();
  }

  const saved = await newFixture({query:'session=101&fixture_queue=1',initial:snapshot({read_only:true,status:'done',pending:null,report:'Saved queue evidence'})});
  await saved.page.getByText('Saved queue evidence',{exact:true}).waitFor();
  check('queue evidence uses read-only snapshot requests',saved.requests.length>0&&saved.requests.every(r=>r.action==='snapshot'));
  check('queue evidence hides command and abort controls',!(await saved.page.locator('#wd-abort').isVisible())&&await saved.page.locator('#wd-approval button').count()===0);
  await saved.context.close();
  for (const status of ['error','aborted']) {
    const history = await newFixture({width:390,query:'session=101&fixture_reset=1',initial:snapshot({read_only:true,status,pending:null,
      workflow:{state:'reset',handoff_pending:false,needs_operator:false,ticket_url:null,approval_policy:'Historical ticket handoff reset. Original session evidence is retained.'}})});
    await history.page.getByText('Historical ticket handoff reset. Original session evidence is retained.',{exact:true}).waitFor();
    check(`reset ${status} history uses only snapshot requests`,history.requests.length>0&&history.requests.every(r=>r.action==='snapshot'));
    check(`reset ${status} history exposes no command or stale ticket controls`,!(await history.page.locator('#wd-abort').isVisible())&&await history.page.locator('#wd-approval button').count()===0&&await history.page.getByRole('link',{name:'Open Safeharbor ticket'}).count()===0);
    check(`reset ${status} history shows an explicit historical disposition`,(await history.page.locator('#wd-workflow-status').innerText()).includes('saved history from a ticket handoff reset'));
    const initialRequests=history.requests.length;await history.page.clock.runFor(8000);
    check(`reset ${status} history does not keep polling`,history.requests.length===initialRequests);
    await history.context.close();
  }
  for (const status of ['done','error','aborted']) {
    const history = await newFixture({width:390,query:'session=101&fixture_continued=1',initial:snapshot({read_only:true,status,pending:null,
      workflow:{state:'continued',archived:true,handoff_pending:false,needs_operator:false,ticket_url:'https://safeharbor.8westit.com/ticket.php?id=88',approval_policy:'Saved continuation history.'}})});
    await history.page.getByText('Saved continuation history.',{exact:true}).waitFor();
    check(`continued ${status} history uses only snapshot requests`,history.requests.length>0&&history.requests.every(r=>r.action==='snapshot'));
    check(`continued ${status} history has no command controls`,!(await history.page.locator('#wd-abort').isVisible())&&await history.page.locator('#wd-approval button').count()===0);
    check(`continued ${status} history makes no execution or recovery claim`,(await history.page.locator('#wd-workflow-status').innerText()).includes('These old commands were never dispatched. No repair or recovery is claimed.'));
    check(`continued ${status} history retains its real case link`,await history.page.getByRole('link',{name:'Open Safeharbor ticket'}).getAttribute('href')==='https://safeharbor.8westit.com/ticket.php?id=88');
    const count=history.requests.length;await history.page.clock.runFor(8000);
    check(`continued ${status} history stops polling`,history.requests.length===count);
    await history.context.close();
  }
  // Only a busy answer brings the page back. A real refusal stops it, with the same status code or another.
  for (const status of [404, 409]) {
    const refused = await newFixture({query:'session=101',refusedPoll:status});
    await refused.page.getByText('Session not found.',{exact:true}).waitFor();
    const refusedCount = refused.requests.length;
    await refused.page.clock.runFor(8000);
    check(`a session refused with ${status} stops polling and exposes no approval`,refused.requests.length===refusedCount&&await refused.page.locator('#wd-approval button').count()===0);
    await refused.context.close();
  }
  // Westy's minute job holds the queue for a moment. The page must come back by itself instead of stopping on it.
  const working = snapshot({status:'active',pending:null,probes:[{...probe(),decision:'auto',execution:{status:'running',exit_code:null}}]});
  const busy = await newFixture({query:'session=101',initial:working,busy:true});
  // The page sets its next check-in only after it has read the answer, so move its clock on until the check-in is there.
  const checkIns = async count => {
    for (let step = 0; step < 200 && busy.requests.length < count; step++) {
      await busy.page.clock.runFor(500);
      await busy.page.waitForTimeout(20);
    }
  };
  await checkIns(3);
  check('a busy queue keeps the page checking in',busy.requests.length>=3&&busy.requests.every(request=>request.action==='poll'));
  check('a busy queue shows no error',!(await busy.page.locator('#wd-session-card').innerText()).includes('Try again in a moment'));
  busy.setBusy(false);
  busy.setSnapshot(snapshot({status:'done',diagnostic_outcome:'completed',pending:null,workflow:null,report:'The restarts come from a graphics driver.'}));
  await checkIns(busy.requests.length + 2);
  await busy.page.getByText('The restarts come from a graphics driver.',{exact:true}).waitFor();
  check('the report appears after the busy moment without a refresh',true);
  await busy.context.close();
  // A click that finds Westy busy says it is waiting, then leaves the card, its script and both buttons for another try.
  const clicked = await newFixture({query:'session=101',busyClick:true});
  const slot = clicked.page.locator('#wd-approval'), told = clicked.page.locator('#wd-action-err');
  for (const [name, waiting] of [['Approve and run','Approving…'],['Decline','Declining…']]) {
    await slot.getByRole('button',{name,exact:true}).click();
    await slot.getByRole('button',{name:waiting,exact:true}).waitFor();
    const during = clicked.requests.length;
    await clicked.page.clock.runFor(8000);
    check(`${name} says it is waiting and no check-in redraws the card`,clicked.requests.length===during&&await slot.getByRole('button',{name:waiting,exact:true}).isDisabled());
    await clicked.answerClick();
    await told.getByText(BUSY,{exact:true}).waitFor();
    check(`a busy answer to ${name} keeps the script and the buttons`,(await slot.locator('pre').innerText()).includes('Spooler')&&await slot.getByRole('button',{name:'Approve and run',exact:true}).isEnabled()&&await slot.getByRole('button',{name:'Decline',exact:true}).isEnabled());
  }
  await nextPoll(clicked);
  check('the message stays through the next check-in',await told.getByText(BUSY,{exact:true}).isVisible());
  await clicked.page.locator('#wd-abort').click();
  await clicked.answerClick();
  await told.getByText(BUSY,{exact:true}).waitFor();
  check('a busy answer to Stop keeps the card too',await slot.getByRole('button',{name:'Approve and run',exact:true}).isEnabled()&&await clicked.page.locator('#wd-abort').innerText()==='Stop');
  clicked.setSnapshot(snapshot({status:'done',diagnostic_outcome:'completed',pending:null,workflow:null,report:'Finished.'}));
  for (let step = 0; step < 100 && await told.innerText() !== ''; step++) { await clicked.page.clock.runFor(500); await clicked.page.waitForTimeout(20); }
  check('the message goes when the session is over',await told.innerText()==='');
  await clicked.context.close();
  check('no request escaped the isolated fixture origin',unexpectedRequests.length===0,JSON.stringify(unexpectedRequests));
  check('the real diagnostic script had no unexpected browser errors',errors.length===0,JSON.stringify(errors));
  console.log(`Westy workflow browser: ${checks.length} passed. Screenshots: ${SCREENSHOTS}`);
} finally {
  if (browser) await browser.close();
  const resolved = await realpath(fixtureRoot);
  if (path.dirname(resolved)!==tempParent||!path.basename(resolved).startsWith('mp-westy-workflow-browser-')) {
    throw new Error('Refusing to clean an unexpected fixture directory.');
  }
  await rm(resolved,{recursive:true,force:true});
}
