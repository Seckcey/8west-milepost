<?php
/**
 * Needs attention (work_queue.php) puts the work first.
 *
 * Runs the real page in a child process behind a synthetic signed-in session. The real work-queue
 * model, plain-language helper and ignore rules are used (lib/work_queue.php, operator_language.php,
 * activity_events.php, alert_ignore.php); layout, tenancy, presence, update and Westy readers are
 * stubbed; SQLite in memory. Client-wide ignore denials exercise the real attention_action.php POST.
 */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') exit(2);
require_once __DIR__.'/fixtures/alert_functions.php';
$count = 0;
function queue_check(bool $ok, string $why): void { global $count; if (!$ok) throw new RuntimeException($why); ++$count; }

$root = sys_get_temp_dir() . '/mp-work-queue-page-' . bin2hex(random_bytes(8));
mkdir($root . '/public', 0700, true); mkdir($root . '/lib', 0700);
copy(__DIR__ . '/../public/work_queue.php', $root . '/public/work_queue.php');
copy(__DIR__ . '/../public/attention_action.php', $root . '/public/attention_action.php');
copy(__DIR__ . '/../public/agent.php', $root . '/public/agent.php');
file_put_contents($root.'/lib/alerts.php', "<?php\n".alert_test_functions(['alert_human_resolve_only','alert_resolve','alerts_resolve_archived']));
copy(__DIR__ . '/../public/westy.php', $root . '/public/westy.php');
foreach (['work_queue', 'operator_language', 'activity_events', 'alert_ignore', 'freshness', 'suite_preferences','westy_intake_notice','westy_stop','westy_desk_findings'] as $lib) copy(__DIR__ . "/../lib/$lib.php", $root . "/lib/$lib.php");
$written = ['public/work_queue.php', 'lib/work_queue.php', 'lib/operator_language.php', 'lib/activity_events.php', 'lib/alert_ignore.php', 'lib/freshness.php', 'lib/suite_preferences.php',
    'lib/render.php', 'lib/tenancy.php', 'lib/realtime.php', 'lib/patch.php', 'lib/westy_workflow.php', 'lib/westy_alert_queue.php', 'lib/ai.php', 'run.php',
    'public/westy.php','lib/westy_intake_notice.php','lib/westy_stop.php','lib/westy_hub.php','lib/westy_desk_findings.php',
    'lib/auth.php', 'public/attention_action.php', 'lib/alerts.php', 'public/agent.php', 'lib/bitdefender_threat_alerts.php'];
file_put_contents($root . '/lib/bitdefender_threat_alerts.php', <<<'PHP'
<?php
function mp_bd_threat_alert_notes(PDO $p, array $raw): array { return [['text' => 'Two <threats> need a look.', 'href' => 'bitdefender.php?tab=threats&client_id=1']]; }
PHP);
file_put_contents($root . '/lib/auth.php', "<?php require_once __DIR__ . '/render.php';");
foreach(['westy_runbook_queue','westy_opportunities_render','westy_feedback','westy_feedback_render','westy_help_health','westy_help_health_render','native_management',
    'agent_modules','jobs','job_dispatch','update_policy_view','winget','scripts','tools','isolation','rustdesk','lan','bitdefender_deploy_panel','bitdefender_isolation','bitdefender_agent_view'] as $edge){
    $written[]='lib/'.$edge.'.php';
    file_put_contents($root.'/lib/'.$edge.'.php',"<?php\n");
}
file_put_contents($root.'/lib/westy_hub.php',<<<'PHP'
<?php
function mp_westy_hub_devices(){return [];}
function mp_westy_hub_alerts(){return [];}
function mp_westy_hub_sessions(){return [];}
function mp_westy_hub_jobs(){return [];}
function mp_westy_hub_opportunities(){return [];}
function mp_westy_hub_waiting(){return null;}
function mp_westy_hub_queue_open(){return null;}
function mp_feedback_query(){return [];}
function mp_feedback_render(){}
function mp_westy_runbook_queue_render(){}
function mp_westy_opportunities_render(){}
function mp_page_head(){}
function mp_tab_family(){return [];}
function mp_tabs(){return '';}
PHP);
register_shutdown_function(static function () use ($root, $written): void {
    foreach ($written as $file) @unlink($root . '/' . $file);
    @rmdir($root . '/public'); @rmdir($root . '/lib'); @rmdir($root);
});
file_put_contents($root . '/lib/render.php', <<<'PHP'
<?php
require_once __DIR__.'/tenancy.php';
require_once __DIR__.'/alert_ignore.php';
require_once __DIR__.'/alerts.php';
const MP_ASSET_VER = 'synthetic';
function cfg(string $key, mixed $default = null): mixed { return $GLOBALS['test_cfg'][$key] ?? $default; }
function enforce_https(): void {}
function require_login(): array { return $GLOBALS['test_user']; }
function tools_enabled(): bool { return false; }
function mp_agent_platform(array $agent): string { return 'windows'; }
function mp_agent_job_decision(array $agent,string $job): array { return ['ok'=>false]; }
function e(mixed $v): string { return htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8'); }
function csrf_token(): string { return 'synthetic-csrf'; }
function csrf_check(): void { if (($_POST['csrf'] ?? '') !== csrf_token()) throw new RuntimeException('Invalid fixture CSRF'); }
function audit(...$args): void { $GLOBALS['test_audits'][] = $args; }
function db(): PDO {
    static $p;
    if ($p) return $p;
    $p = new PDO('sqlite::memory:', null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]);
    $p->exec($GLOBALS['test_sql']);
    return $p;
}
function agent_is_online_with_presence(array $a, array $presence): bool { return !empty($a['test_online']); }
function alert_dependency_reason(PDO $p,int $agentId,?bool &$available=null): ?string { ++$GLOBALS['desk_gateway_reads'];$available=true;return null; }
/** The page's alert reader, reduced to the seeded rows of the signed-in workspace. */
function alerts_list(string $status = 'active', int $limit = 200, bool $attentionOnly = false): array {
    $rows = [];
    foreach ($GLOBALS['test_alerts'] as $alert) if ((int)$alert['tenant_id'] === tenant_require()) $rows[] = $alert;
    $rows = alert_ignore_attach(db(), tenant_require(), $rows);
    return array_values(array_filter($rows, static fn(array $a): bool => empty($a['is_ignored'])));
}
function layout_header(string $title, ?array $user): void { echo '<title>' . e($title) . '</title>'; }
/** Home's two network alert counters, reduced to the signed-in workspace's seeded numbers. */
function test_network_count(int $which): int {
    $mine = $GLOBALS['test_network'][(string)tenant_require()] ?? [0, 0];
    if ($mine === 'unavailable') throw new RuntimeException('network alert count unavailable');
    return (int)$mine[$which];
}
function snmp_network_alerts_open_count(): int { return test_network_count(0); }
function snmp_network_rule_alerts_open_count(): int { return test_network_count(1); }
function layout_footer(): void {}
PHP);
file_put_contents($root . '/lib/tenancy.php', <<<'PHP'
<?php
class TenantScopeMissing extends RuntimeException {}
class TenantNotScoped extends LogicException {}
function tenant_require(): int { return (int)$GLOBALS['test_user']['tenant_id']; }
function tenant_effective(): ?int { return tenant_require(); }
function tenant_prepare(PDO $p, string $sql, ?int $tenantId = null): PDOStatement { return $p->prepare($sql); }
function mp_active_tenant_write(PDO $p, int $tenantId, callable $write): mixed {
    $p->beginTransaction();
    try { $result = $write($p); $p->commit(); return $result; }
    catch (Throwable $e) { $p->rollBack(); throw $e; }
}
function tenant_query(PDO $p, string $sql, array $args = [], ?int $tenantId = null): PDOStatement { $s = $p->prepare($sql); $s->execute($args); return $s; }
PHP);
file_put_contents($root . '/lib/realtime.php', "<?php\nfunction rt_enabled(): bool { return false; }\nfunction rt_presence(array \$ids, ?int \$tenantId = null): array { return []; }\n");
file_put_contents($root . '/lib/patch.php', "<?php\nfunction patch_enabled(): bool { return \$GLOBALS['test_patch'] !== null; }\nfunction patch_fleet(): array { return \$GLOBALS['test_patch'] ?? []; }\n");
file_put_contents($root . '/lib/westy_workflow.php', <<<'PHP'
<?php
function westy_workflow_alert(PDO $p, int $alertId): ?array { return ['alert_id' => $alertId]; }
function westy_workflow_current_readiness(PDO $p, array $context): array { return $context['alert_id'] === 101 ? ['device_offline'] : []; }
PHP);
file_put_contents($root . '/lib/westy_alert_queue.php', <<<'PHP'
<?php
class WestyQueueRefused extends RuntimeException {}
function westy_policy_read(PDO $p): ?array {
    if (empty($GLOBALS['test_westy'])) return null;
    return ['capabilities' => ['diagnostics' => true, 'automatic_diagnostics' => true, 'alert_automation' => true]];
}
function westy_intake_state(PDO $p): array { return ['stopped' => false]; }
function westy_queue_enabled(): bool { return !empty($GLOBALS['test_westy']); }
function westy_queue_installed(PDO $p): bool { return !empty($GLOBALS['test_westy']); }
function westy_queue_active(PDO $p): ?array { return ($GLOBALS['test_westy'] ?? false) === 'running' ? ['id' => 'synthetic-queue', 'status' => 'running'] : null; }
function westy_queue_client_paused(PDO $p,int $id):bool{return $GLOBALS['test_westy']==='intake'&&$id===1;}
function westy_queue_reason(string $reason): string { return match($reason){'device_offline'=>'This computer is offline, so Westy will wait.',
    'client_stopped'=>"Westy is paused for this client. An administrator can resume it on the client's Autonomy page.",default=>$reason}; }
function westy_intake_block(PDO $p,?int $now=null):?array{
    if($GLOBALS['test_westy']==='blocker_unavailable')throw new PDOException('Synthetic unavailable blocker');
    return $GLOBALS['test_westy']==='intake'
        ?['reason'=>'device_busy','kind'=>'stuck','since'=>'2026-11-30 19:22:16','session_id'=>94,'job_id'=>30964,'alarm'=>true]:null;
}
PHP);
file_put_contents($root . '/lib/ai.php', "<?php\nfunction ai_tenant_readiness(int \$tenantId): array { return ['ready' => true]; }\n");
file_put_contents($root . '/run.php', <<<'PHP'
<?php
$input = json_decode(stream_get_contents(STDIN), true, 16, JSON_THROW_ON_ERROR);   // stdin: a long fixture does not fit a command line
$GLOBALS['test_user'] = $input['user'] + ['id' => 1, 'username' => 'synthetic'];
$GLOBALS['test_sql'] = $input['sql']; $GLOBALS['test_alerts'] = $input['alerts']; $GLOBALS['test_westy'] = $input['westy'];
$GLOBALS['test_patch'] = null; $GLOBALS['test_network'] = $input['network']; $GLOBALS['test_cfg'] = $input['cfg'];
if (is_array($input['patch'])) { $GLOBALS['test_patch'] = []; foreach ($input['patch'] as $id => $row) $GLOBALS['test_patch'][(int)$id] = $row; }
$_SESSION = []; $_GET = $input['get']; $_POST = $input['post'] ?? [];
$_SERVER['REQUEST_METHOD'] = $input['post'] === null ? 'GET' : 'POST';
require_once __DIR__.'/lib/render.php';
db();$GLOBALS['desk_gateway_reads']=0;$started=hrtime(true);
if (($_POST['action'] ?? '') === 'archive') {
    register_shutdown_function(static function (): void {
        echo "\n__TEST_STATE__".json_encode(['status'=>http_response_code() ?: 200, 'flash'=>$_SESSION['mp_flash'] ?? null,
            'agents'=>db()->query('SELECT id,is_archived FROM agents')->fetchAll(PDO::FETCH_KEY_PAIR),
            'statuses'=>db()->query('SELECT id,status FROM alerts ORDER BY id')->fetchAll(PDO::FETCH_KEY_PAIR),
            'dated'=>(int)db()->query("SELECT COUNT(*) FROM alerts WHERE status='resolved' AND resolved_at IS NOT NULL")->fetchColumn(),
            'audits'=>$GLOBALS['test_audits'] ?? []]);
    });
    try { require __DIR__.'/public/agent.php'; }
    catch (PDOException $e) { if (!str_contains($e->getMessage(),'fixture resolve failure')) throw $e; http_response_code(500); }
    return;
}
register_shutdown_function(static function ()use($started): void { echo "\n__TEST_STATE__" . json_encode(['status' => http_response_code() ?: 200,
    'gateway_reads'=>$GLOBALS['desk_gateway_reads'],'page_ms'=>(hrtime(true)-$started)/1e6,
    'ignore_count'=>$_SERVER['REQUEST_METHOD'] === 'POST' ? (int)db()->query('SELECT COUNT(*) FROM alert_ignores')->fetchColumn() : null,
    'audits'=>$GLOBALS['test_audits'] ?? []]); });
if ($input['post'] !== null) { require __DIR__ . '/public/attention_action.php'; return; }
require __DIR__ . ($input['overview']?'/public/westy.php':'/public/work_queue.php');
PHP);
$run = static function (array $user, string $sql, array $alerts, ?array $patch = [], bool|string $westy = false, array $get = [], array $network = [],bool $overview=false, ?array $post=null, array $cfg=[]) use ($root): array {
    $input = json_encode(compact('user', 'sql', 'alerts', 'patch', 'westy', 'get', 'network','overview','post','cfg'), JSON_THROW_ON_ERROR);
    $pipes = [];
    $proc = proc_open([PHP_BINARY, $root . '/run.php'], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
    if (!is_resource($proc)) throw new RuntimeException('Child process unavailable');
    for ($written=0;$written<strlen($input);$written+=$bytes) {
        $bytes=fwrite($pipes[0],substr($input,$written));
        if (!$bytes) throw new RuntimeException('Child process input unavailable');
    }
    fclose($pipes[0]); $html = stream_get_contents($pipes[1]); fclose($pipes[1]); $err = stream_get_contents($pipes[2]); fclose($pipes[2]);
    proc_close($proc);
    if ($err !== '' || !str_contains($html, '__TEST_STATE__')) throw new RuntimeException('Page failed: ' . $err . $html);
    [$html, $state] = explode('__TEST_STATE__', $html, 2);
    return ['html' => $html] + json_decode($state, true, 16, JSON_THROW_ON_ERROR);
};

// Two workspaces; every name is made up. Timestamps are relative to now so ages stay current.
$ago = static fn(int $secs): string => gmdate('Y-m-d H:i:s', time() - $secs);
$schema = "
CREATE TABLE clients (id INTEGER PRIMARY KEY, tenant_id INTEGER, name TEXT);
CREATE TABLE agents (id INTEGER PRIMARY KEY, tenant_id INTEGER, client_id INTEGER, is_archived INTEGER DEFAULT 0, hostname TEXT,
  display_name TEXT DEFAULT '', os_name TEXT DEFAULT 'Microsoft Windows 11 Pro', rustdesk_id TEXT DEFAULT '', last_seen_at TEXT,
  heartbeat_secs INTEGER DEFAULT 60, test_online INTEGER DEFAULT 1);
CREATE TABLE jobs (id INTEGER PRIMARY KEY, agent_id INTEGER, job_type TEXT, status TEXT, created_at TEXT, finished_at TEXT);
CREATE TABLE alerts (id INTEGER PRIMARY KEY, agent_id INTEGER, rule_key TEXT, status TEXT);
CREATE TABLE alert_ignores (id INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id INTEGER, scope TEXT, agent_id INTEGER, client_id INTEGER,
  alert_id INTEGER, rule_key TEXT, created_by INTEGER, created_at TEXT DEFAULT CURRENT_TIMESTAMP, restored_by INTEGER, restored_at TEXT);
INSERT INTO clients VALUES (1,1,'Harbor Dental'),(3,1,'Tanner Engineering'),(2,2,'Bayside Realty');
";
$sql = $schema . "INSERT INTO agents (id,tenant_id,client_id,hostname,display_name,last_seen_at,test_online) VALUES
 (10,1,1,'HD-FD-02','FRONTDESK-02','" . $ago(30) . "',1),
 (11,1,3,'TANNER-SRV-01','','" . $ago(4 * 3600) . "',0),
 (14,1,3,'TANNER-WS-04','','" . $ago(40) . "',1),
 (20,2,2,'BAYSIDE-LT-01','','" . $ago(20) . "',1);
INSERT INTO jobs VALUES (601,14,'powershell','error','" . $ago(7200) . "','" . $ago(7100) . "'),(602,14,'powershell','error','" . $ago(40 * 86400) . "','" . $ago(40 * 86400) . "'),
 (700,20,'powershell','error','" . $ago(600) . "','" . $ago(500) . "');
";
$alerts = [
    ['id' => 100, 'agent_id' => 10, 'tenant_id' => 1, 'client_id' => 1, 'rule_key' => 'disk_pct:C:', 'metric_key' => 'disk_pct', 'instance' => 'C:',
     'severity' => 'critical', 'status' => 'open', 'message' => 'Disk C: 6% free (<10%)', 'opened_at' => $ago(3 * 3600)],
    ['id' => 101, 'agent_id' => 14, 'tenant_id' => 1, 'client_id' => 3, 'rule_key' => 'cpu', 'metric_key' => 'cpu', 'instance' => '',
     'severity' => 'warning', 'status' => 'acked', 'message' => 'CPU 97% for 15 min', 'opened_at' => $ago(86400)],
    ['id' => 200, 'agent_id' => 20, 'tenant_id' => 2, 'client_id' => 2, 'rule_key' => 'mem', 'metric_key' => 'mem', 'instance' => '',
     'severity' => 'critical', 'status' => 'open', 'message' => 'Memory 99%', 'opened_at' => $ago(60)],
];
$patch = [14 => ['pending_count' => 3, 'critical_count' => 0, 'reboot_pending' => 0, 'last_scan_at' => $ago(3600)]];
$tech = ['tenant_id' => 1, 'role' => 'tech'];
$deskSql=$sql."ALTER TABLE alerts ADD COLUMN opened_at TEXT;
    ALTER TABLE alerts ADD COLUMN last_val REAL;
    ALTER TABLE jobs ADD COLUMN picked_at TEXT;
    ALTER TABLE jobs ADD COLUMN delivered_via TEXT;
    ALTER TABLE jobs ADD COLUMN exit_code INTEGER;
    ALTER TABLE jobs ADD COLUMN payload TEXT;
    CREATE TABLE agent_metrics_latest(agent_id INTEGER,uptime_secs INTEGER);
    INSERT INTO alerts VALUES(301,11,'offline','open',CURRENT_TIMESTAMP,NULL);";
$deskAlert=array_replace($alerts[0],['id'=>301,'agent_id'=>11,'client_id'=>3,'rule_key'=>'offline','metric_key'=>'offline','instance'=>'']);
$deskHtml=$run($tech,$deskSql,[$deskAlert])['html'];
queue_check(str_contains($deskHtml,'<p class="attention-item-note">Only this computer appears to have stopped checking in around this time.</p>'),
    'the actual Needs attention page renders an offline finding inside the alert row');
$outageSql=$deskSql;$outageAlerts=[];
for($n=1;$n<=200;++$n){
    $id=1000+$n;
    $outageSql.="INSERT INTO agents(id,tenant_id,client_id,hostname,display_name,last_seen_at,test_online) VALUES($id,1,1,'OUTAGE-$n','','".$ago(3600)."',0);";
    $outageSql.="INSERT INTO alerts VALUES($id,$id,'offline','open',CURRENT_TIMESTAMP,NULL);";
    $outageAlerts[]=array_replace($deskAlert,['id'=>$id,'agent_id'=>$id,'client_id'=>1,'opened_at'=>$ago(600)]);
}
$outage=$run($tech,$outageSql,$outageAlerts);
queue_check(substr_count($outage['html'],'Other computers for this client stopped checking in around the same time.')===200
    && $outage['gateway_reads']>0 && $outage['gateway_reads']<=12,'all 200 offline alert rows have evidence with at most twelve detailed lookups');
printf("Synthetic 200-alert outage: %d gateway lookups, %.2f ms page time.\n",$outage['gateway_reads'],$outage['page_ms']);

$pausedSql=$sql."CREATE TABLE users(id INTEGER PRIMARY KEY,tenant_id INTEGER,full_name TEXT,username TEXT);
    CREATE TABLE client_autonomy_policies(tenant_id INTEGER,client_id INTEGER,stopped_at TEXT,stopped_by INTEGER);
    UPDATE clients SET name='Harbor <Clinic>' WHERE tenant_id=1 AND id=1;
    INSERT INTO client_autonomy_policies VALUES(1,1,'2026-11-20 00:00:00',NULL),(1,3,'2026-11-21 00:00:00',NULL),(2,2,'2026-11-20 00:00:00',NULL);";
$pauseOnly=$run($tech,$pausedSql,$alerts,[],'blocker_unavailable')['html'];
queue_check(str_contains($pauseOnly,'paused for 2 clients')&&!str_contains($pauseOnly,'session 94'),
    'a failed blocker read leaves the paused-client notice visible');
$brokenPauses=str_replace('full_name TEXT','unavailable_name TEXT',$pausedSql);
$blockOnly=$run($tech,$brokenPauses,$alerts,[],'intake')['html'];
queue_check(str_contains($blockOnly,'session 94')&&!str_contains($blockOnly,'paused for 2 clients'),
    'a failed pause read leaves the blocking-case notice visible');
foreach([false,true] as $overview){
    $page=$overview?'Westy Overview':'Needs attention';
    $html=$run($tech,$pausedSql,$alerts,[],'intake',[],[],$overview)['html'];
    queue_check(str_contains($html,'session 94')&&str_contains($html,'no confirmed result')&&str_contains($html,'westy_diag.php?session=94'),"$page renders the blocking case");
    queue_check(str_contains($html,'Harbor &lt;Clinic&gt;')&&str_contains($html,'the AI Supervisor')&&str_contains($html,'client_autonomy.php?id=1')
        &&!str_contains($html,'Harbor <Clinic>')&&!str_contains($html,'client_autonomy.php?id=2'),"$page escapes the paused name and links only its workspace");
    $doc=new DOMDocument();
    $doc->loadHTML($html,LIBXML_NONET|LIBXML_NOERROR|LIBXML_NOWARNING);
    $links=new DOMXPath($doc);
    queue_check($links->query('//div[@role="status"]/p[contains(.,"paused for 2 clients")]/following-sibling::*[contains(concat(" ",@class," ")," row-actions ")]/a')->length===2,
        "$page displays both autonomy links together on a separate row");
    $viewer=$run(['tenant_id'=>1,'role'=>'viewer'],$pausedSql,$alerts,[],'intake',[],[],$overview);
    queue_check(!str_contains($viewer['html'],'session 94')&&!str_contains($viewer['html'],'client_autonomy.php?id=1')
        &&(!$overview||$viewer['status']===403),"$page keeps intake notices within the admin and tech roles");
    if(!$overview)queue_check(str_contains($html,'Westy is paused for this client.'),'staff selection shows the client Stop sentence');
}

// A threat Bitdefender found: its row leads to the threat, it cannot be ticked for Westy, and what cannot be an alert has its line.
$threat = array_replace($alerts[0], ['id' => 102, 'rule_key' => 'bitdefender_threat:1:00000001:inc_' . str_repeat('a', 32), 'metric_key' => 'bitdefender_threat', 'instance' => 'inc_' . str_repeat('a', 32),
    'message' => 'Bitdefender found a threat on this computer. Severity High, not blocked. Incident 7 in GravityZone.']);
$on = ['security_gateway' => ['incident_alerts_since' => '2026-12-24T18:00:00Z']];
$seen = $run($tech, $sql, [$threat, $alerts[1]], [], true, cfg: $on)['html'];
queue_check(substr_count($seen, 'href="bitdefender_threat.php?client_id=1&amp;incident=inc_' . str_repeat('a', 32) . '"') === 2, 'title and Review of a threat lead to its page');
queue_check(substr_count($seen, 'class="westy-alert-select"') === 1 && !str_contains($seen, 'class="westy-alert-select" value="102"'), 'a threat cannot be ticked for a Westy queue');
queue_check(str_contains($seen, '<p>Two &lt;threats&gt; need a look.</p>') && str_contains($seen, 'href="bitdefender.php?tab=threats&amp;client_id=1">Show threats</a>'), 'the lines about other threats lead to the Threats tab');
queue_check(!str_contains($run($tech, $sql, $alerts, [], cfg: $on, get: ['view' => 'history'])['html'], 'need a look.</p>'), 'they stand with the current work only');
queue_check(!str_contains($run($tech, $sql, $alerts, [])['html'], 'Two &lt;threats'), 'and nowhere while alerts for threats are off');
$viewer = $run(['tenant_id' => 1, 'role' => 'viewer'], $sql, [$threat], [], cfg: $on)['html'];
queue_check(!str_contains($viewer, 'bitdefender_threat.php') && !str_contains($viewer, 'bitdefender.php') && str_contains($viewer, 'Incident 7 in GravityZone.'), 'someone who may not open the Protection pages gets no link to them');

// ── Checks ──
// A technician in workspace 1, Westy queue not set up: five things, most urgent first.
$r = $run($tech, $sql, $alerts, $patch);
$h = $r['html'];
queue_check($r['status'] === 200 && str_contains($h, '<title>Needs attention</title>'), 'The page title is the page name, the one the browser tests rely on');
queue_check(str_contains($h, '<h2>Needs attention</h2>') && !str_contains($h, 'attention-eyebrow'), 'One heading, no eyebrow above it');
queue_check(str_contains($h, '<p class="attention-summary-line">5 things need a look. 1 is urgent.</p>'), 'One summary sentence: ' . (preg_match('/attention-summary-line">[^<]*/', $h, $m) ? $m[0] : 'missing'));
queue_check(preg_match('~<span class="attention-updated" data-fresh-line>Based on reports received by <time datetime="\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ" data-fresh-time>\d{1,2}:\d\d (am|pm)</time>\.</span>\s*<button type="button" id="wq-refresh" class="btn-sm btn-ghost">Refresh</button>~', $h) === 1, 'One line beside Refresh says what the page is based on, with a machine-readable time');
queue_check(str_contains($h, 'id="wq-refresh"') && str_contains($h, 'href="alerts.php">View all alerts</a>'), 'Refresh and View all alerts stay in the page head');
queue_check(substr_count($h, '<tr data-kind=') === 5 && substr_count($h, '<tr data-kind="alert"') === 2, 'Five rows, two of them alerts');
foreach (['offline' => 1, 'patch' => 1, 'job' => 1] as $kind => $n) queue_check(substr_count($h, '<tr data-kind="' . $kind . '"') === $n, "One $kind row");
queue_check(!str_contains($h, 'BAYSIDE') && !str_contains($h, 'Bayside Realty') && !str_contains($h, 'Memory use needs a check'), "Nothing of workspace 2 is on workspace 1's page");

// Work first: nothing long stands between the head and the list.
$table = strpos($h, '<table class="grid" id="wq-table">');
queue_check($table !== false && $table < strpos($h, 'What is shown here') && $table < strpos($h, 'attention-view-tabs'), 'The list comes before the explanation and the view links');
queue_check(!str_contains($h, 'Start here') && !str_contains($h, 'class="mp-next'), 'No "Start here" banner: the first row is where to start');
queue_check(preg_match('/<details class="attention-more attention-scope"><summary>What is shown here<\/summary>/', $h) === 1
    && str_contains($h, 'Unresolved alerts stay here regardless of age.') && str_contains($h, 'This view refreshes every minute'), 'The scope text is kept, folded away');
foreach (['all' => 5, 'alert' => 2, 'offline' => 1, 'patch' => 1, 'job' => 1] as $kind => $n) {
    queue_check(preg_match('/data-filter="' . $kind . '"[^>]*>[A-Za-z]+ <small>' . $n . '<\/small>/', $h) === 1, "Segment $kind shows $n");
}
queue_check(str_contains($h, 'id="wq-search" placeholder="Filter by computer, client or issue"'), 'The filter field keeps its id');

// One filled button, on the most urgent row; every other row has a secondary Review.
queue_check(substr_count($h, 'btn-primary') === 1, 'Exactly one filled button on the page');
$first = substr($h, strpos($h, '<tr data-kind='), 4000);
queue_check(str_contains($first, 'tag-sev-critical">Urgent</span>') && str_contains($first, 'Storage space needs a check (C:)'), 'The urgent alert is first and says "Urgent"');
queue_check(preg_match('/<a class="btn-sm btn-primary" href="agent\.php\?id=10&amp;tab=timeline" aria-label="Review alert: FRONTDESK-02">Review<\/a>/', $first) === 1, 'Its Review is the filled button and still names what it reviews');
queue_check(substr_count($h, '>Review</a>') === 5 && substr_count($h, 'class="btn-sm btn-ghost" href="agent.php?id=') === 4, 'Every row has Review');
queue_check(str_contains($h, 'tag-sev-warning">Can wait</span>') && !str_contains($h, '>Critical<') && !str_contains($h, '>Warning<'), 'Priority is in plain words');
queue_check(str_contains($h, 'tag-st-acked">Being reviewed</span>') && str_contains($h, 'tag-st-open">Open</span>'), 'Alert status tags');
queue_check(str_contains($h, '<a href="agent.php?id=10">FRONTDESK-02</a><span class="attention-client">Harbor Dental</span>'), 'Computer and client');
queue_check(str_contains($h, 'Command #601') && !str_contains($h, 'Command #602'), 'A recent failed command is current work; a 40-day-old one is not');
queue_check(str_contains($h, '<summary>Technical details</summary><p>Disk C: 6% free (&lt;10%)'), 'The original reading stays one click away');
queue_check(str_contains($h, 'aria-label="Review updates: TANNER-WS-04"') && str_contains($h, 'href="agent.php?id=14&amp;tab=software"'), 'Update rows go to the updates section');

// Row menu: the same actions as before, behind one button.
queue_check(substr_count($h, '<details class="attention-menu attention-ignore">') === 2, 'Only alert rows get a menu');
queue_check(str_contains($h, '<summary aria-label="More actions for FRONTDESK-02">') && str_contains($h, '<summary aria-label="More actions for TANNER-WS-04">'), 'Each menu button names its computer');
// Asking Westy is one click, as it was: a visible quiet button under Review on every alert row, outside the menu.
queue_check(substr_count($h, 'class="btn-sm btn-ghost attention-westy-link" href="westy_diag.php?alert_id=') === 2
    && str_contains($h, 'href="westy_diag.php?alert_id=100">Troubleshoot with Westy<span class="attention-sr">: FRONTDESK-02</span></a>'), 'Troubleshoot with Westy is a visible button on each alert row');
queue_check(preg_match('/<div class="attention-menu-panel">[\s\S]*?<\/details>/', $h, $panel) === 1 && !str_contains($panel[0], 'westy_diag.php'), 'It is not inside the menu, which holds the Ignore choices only');
queue_check(substr_count($h, '<form method="post" action="attention_action.php">') === 2 && substr_count($h, 'name="csrf" value="synthetic-csrf"') === 2, 'The ignore forms still post to attention_action.php with the token');
foreach (['>Ignore once<', '>Ignore for this computer<'] as $label) queue_check(substr_count($h, $label) === 2, "Technician ignore button $label");
queue_check(!str_contains($h, 'name="scope" value="client"'), 'The technician menu omits client-wide ignore');
$actorSql = $sql . "CREATE TABLE users(id INTEGER PRIMARY KEY,tenant_id INTEGER,is_active INTEGER,role TEXT);
    INSERT INTO users VALUES(1,1,1,'tech'),(2,1,1,'admin'),(3,1,1,'viewer');
    ALTER TABLE alerts ADD metric_key TEXT DEFAULT 'disk_pct';
    ALTER TABLE alerts ADD last_val REAL;
    ALTER TABLE alerts ADD resolved_at TEXT;
    INSERT INTO alerts(id,agent_id,rule_key,status) VALUES(100,10,'disk_pct:C:','open'),(120,10,'disk_pct:C:','acked');";
$post = ['action'=>'ignore', 'scope'=>'client', 'id'=>100, 'csrf'=>'synthetic-csrf'];
foreach ([[1,'tech'], [1,'admin'], [2,'tech'], [3,'viewer']] as [$actorId, $sessionRole]) {
    $denied = $run(['id'=>$actorId,'tenant_id'=>1,'role'=>$sessionRole], $actorSql, $alerts, post: $post);
    queue_check($denied['status'] === 403 && strip_tags($denied['html']) === $denied['html']
        && str_contains(strtolower($denied['html']), 'administrator'),
        "Client ignore POST returns a plain refusal for actor $actorId with a $sessionRole session");
    queue_check($denied['ignore_count'] === 0, "Refused client ignore writes no rule for actor $actorId with a $sessionRole session");
    queue_check($denied['audits'] === [[$actorId, null, 'alert_ignore_denied', 'id=100 scope=client']],
        "Refused client ignore records exactly one denial for actor $actorId with a $sessionRole session");
}
$saved = $run(['id'=>2,'tenant_id'=>1,'role'=>'admin'], $actorSql, $alerts, post: $post);
queue_check($saved['status'] === 303 && $saved['ignore_count'] === 1, 'A current administrator saves one client ignore and receives a redirect');
queue_check($saved['audits'] === [[2, null, 'alert_ignore_ignore', 'id=100 scope=client closed=2']], 'A saved client ignore records exactly one success audit with the number closed');
$once = $run($tech, $actorSql, $alerts, post: array_replace($post,['scope'=>'once']));
queue_check($once['audits'] === [[1,null,'alert_ignore_ignore','id=100 scope=once closed=0']], 'Ignore once audits zero closures');
queue_check(str_contains($h, 'name="action" value="ignore"><input type="hidden" name="id" value="100">'), 'Same form fields');

$restoreSql = $actorSql . "INSERT INTO alert_ignores (id,tenant_id,scope,agent_id,client_id,alert_id,rule_key,created_by) VALUES
    (71,1,'once',10,NULL,100,'disk_pct:C:',2),(72,1,'device',10,NULL,NULL,'disk_pct:C:',2),(73,1,'client',NULL,1,NULL,'disk_pct:C:',2);";
foreach ([
    [71, ['scope' => 'once'], 'id=71 scope=once'],
    [72, ['scope' => 'device'], 'id=72 scope=device'],
    [73, ['scope' => 'client'], 'id=73 scope=client'],
    [73, ['scope' => 'client extra=untrusted'], 'id=73'],
    [73, [], 'id=73'],
    [73, ['scope' => ['client']], 'id=73'],
] as [$ignoreId, $fields, $expectedDetail]) {
    $restorePost = ['action' => 'restore', 'id' => $ignoreId, 'csrf' => 'synthetic-csrf'] + $fields;
    $restored = $run($tech, $restoreSql, $alerts, post: $restorePost);
    queue_check($restored['status'] === 303 && $restored['audits'] === [[1, null, 'alert_ignore_restore', $expectedDetail]],
        'Restore audit records only the ignore id and a recognized scope for ' . json_encode($fields));
}

eval(alert_test_functions(['alert_default_thresholds','alert_human_resolve_only']));
$humanMetric = alert_test_human_metric();
$archiveSql = $actorSql . "INSERT INTO alerts(id,agent_id,rule_key,status,metric_key) VALUES
    (121,10,'isolated_device_silent','open','host_isolation'),(122,10,'$humanMetric','acked','$humanMetric'),
    (123,11,'cpu','open','cpu'),(124,20,'cpu','open','cpu'),(125,14,'cpu','acked','cpu');
    UPDATE agents SET is_archived=1 WHERE id=14;";
$admin = ['id'=>2,'tenant_id'=>1,'role'=>'admin'];
$archive = ['action'=>'archive','csrf'=>'synthetic-csrf'];
$removed = $run($admin,$archiveSql,[],get:['id'=>10],post:$archive);
queue_check($removed['agents'][10]===1 && $removed['dated']===4
    && $removed['statuses']===[100=>'resolved',120=>'resolved',121=>'resolved',122=>'resolved',123=>'open',124=>'open',125=>'acked'],
    'Archive closes ordinary and human-only alerts in this request and leaves every other computer alone');
queue_check($removed['audits']===[[2,10,'archive','alerts_resolved=4']], 'Archive audits exactly the number it resolved');
$noAlerts = $run($admin,$archiveSql."DELETE FROM alerts WHERE agent_id=10",[],get:['id'=>10],post:$archive);
queue_check($noAlerts['agents'][10]===1 && $noAlerts['audits']===[[2,10,'archive','alerts_resolved=0']], 'An empty computer can be archived');
foreach ([[$tech,10],[$admin,20]] as [$actor,$target]) {
    $denied = $run($actor,$archiveSql,[],get:['id'=>$target],post:$archive);
    queue_check($denied['agents'][$target]===0 && $denied['dated']===0 && $denied['statuses'][120]==='acked'
        && $denied['audits']===[], 'Refused archive changes no computer or incident');
    queue_check($target===20 ? $denied['status']===404 : str_contains($denied['flash'][1],'Only admins'), 'Foreign and non-admin archive refusals remain explicit');
}
$noChange = $run($admin,$archiveSql."CREATE TRIGGER no_archive BEFORE UPDATE OF is_archived ON agents BEGIN SELECT RAISE(IGNORE); END;",[],get:['id'=>10],post:$archive);
queue_check(str_contains($noChange['flash'][1],'changed ownership') && $noChange['dated']===0 && $noChange['audits']===[], 'A zero-row archive refuses without resolving anything');
$rolledBack = $run($admin,$archiveSql."CREATE TRIGGER fail_resolve BEFORE UPDATE OF status ON alerts WHEN OLD.id=120 BEGIN SELECT RAISE(ABORT,'fixture resolve failure'); END;",[],get:['id'=>10],post:$archive);
queue_check($rolledBack['status']===500 && $rolledBack['agents'][10]===0 && $rolledBack['dated']===0 && $rolledBack['audits']===[], 'A failed resolve rolls back the archive and all closures');

// The view links sit under the list and keep their names.
queue_check(substr_count($h, 'aria-current="page"') === 1 && preg_match('/<a href="work_queue\.php" aria-current="page">Current work <span>5<\/span><\/a>/', $h) === 1, 'Current work is the current view');
queue_check(str_contains($h, '<a href="work_queue.php?view=history">Older command history <span>1</span></a>') && str_contains($h, '<a href="work_queue.php?view=ignored">Manage ignored alerts <span>0</span></a>'), 'History and Ignored links with counts');
queue_check(!str_contains($h, 'id="westy-selection"') && !str_contains($h, 'Automatic alert investigation is') && !str_contains($h, 'class="westy-alert-select"'), 'No Westy controls where Westy is not set up');
queue_check(stripos($h, 'innerHTML') === false && !str_contains($h, 'fetch(') && !str_contains($h, 'href="remote.php'), 'No network request and no remote launch from this page');
queue_check(str_contains($h, 'assets/css/attention.css?v=synthetic-workfirst5'), 'The stylesheet link carries its own version suffix');

// A customer-side viewer may read but not ignore: no form is offered.
$r = $run(['tenant_id' => 1, 'role' => 'viewer'], $sql, $alerts, $patch);
queue_check(substr_count($r['html'], '<tr data-kind=') === 5 && !str_contains($r['html'], 'attention_action.php') && !str_contains($r['html'], 'Ignore once'), 'A role that cannot ignore is offered no ignore form');
queue_check(substr_count($r['html'], 'Troubleshoot with Westy') === 2 && !str_contains($r['html'], 'attention-menu-panel'), 'It keeps the Westy button and gets no empty menu');

// Westy queue set up: one quiet bar above the list, tick boxes in the list, every id the queue script needs.
$r = $run(['tenant_id' => 1, 'role' => 'admin'], $sql, $alerts, $patch, true);
$h = $r['html'];
foreach (['>Ignore once<', '>Ignore for this computer<', '>Ignore for this client<'] as $label) queue_check(substr_count($h, $label) === 2, "Administrator ignore button $label");
queue_check(preg_match('/<section class="attention-westy westy-selection" id="westy-selection" data-csrf="synthetic-csrf" data-scope="1:1"/', $h) === 1, 'The selection section keeps its id and data');
foreach (['id="westy-select-visible">Select visible alerts<', 'id="westy-clear-selection">Clear selection<', 'id="westy-selected-count"', 'id="westy-start-queue" disabled>Start Westy<',
          'id="westy-selection-list"', 'id="westy-selection-error"'] as $needle) queue_check(str_contains($h, $needle), "Queue control: $needle");
queue_check(strpos($h, 'id="westy-selection"') < strpos($h, 'id="wq-table"'), 'The Westy bar is above the list it selects from');
queue_check(preg_match('/<input type="checkbox" class="westy-alert-select" value="100" data-summary="Harbor Dental · FRONTDESK-02 \(computer #10\) · Storage space needs a check \(C:\)"><span class="attention-sr">Select alert 100<\/span>/', $h) === 1, 'Alert rows carry a tick box named "Select alert <id>"');
queue_check(substr_count($h, 'class="westy-alert-select"') === 2 && str_contains($h, '<table class="grid has-select" id="wq-table">'), 'Only alerts can be ticked');
queue_check(str_contains($h, '<td colspan="6"'), 'The no-match row spans the extra column');
queue_check(str_contains($h, 'This computer is offline, so Westy will wait.'), 'A reason Westy would defer an alert is shown on its row');
queue_check(str_contains($h, '<b>Automatic alert investigation is enabled.</b>') && str_contains($h, '<summary>How this works</summary>'), 'Automatic investigation: one line, details folded away');
queue_check(str_contains($h, 'href="westy_settings.php">Manage Westy settings</a>'), 'An administrator keeps the settings link');
queue_check(substr_count($h, 'btn-primary') === 2, 'With a queue available the filled buttons are Review and Start Westy');
$r = $run($tech, $sql, $alerts, $patch, true);
queue_check(str_contains($r['html'], 'Automatic alert investigation is enabled.') && !str_contains($r['html'], 'westy_settings.php'), 'A technician sees the status without the settings link');

// A queue that is already running is information, not an error, and it takes the place of the selection controls.
$r = $run($tech, $sql, $alerts, $patch, 'running');
queue_check(str_contains($r['html'], '<p class="alert alert-info" role="status">A Westy queue is running and reserves this team.')
    && str_contains($r['html'], 'href="westy_queue.php?id=synthetic-queue"') && !str_contains($r['html'], 'id="westy-selection"'), 'A running queue is shown as information with its link, without the selection bar');

// History: the way back comes first; nothing here is a filled button.
$r = $run($tech, $sql, $alerts, $patch, true, ['view' => 'history']);
$h = $r['html'];
queue_check(str_contains($h, 'This is history, not a sign that a computer still has a problem.') && str_contains($h, 'Command #602'), 'History says what it is and lists the old failure');
queue_check(substr_count($h, 'aria-current="page"') === 1 && str_contains($h, '<a href="work_queue.php?view=history" aria-current="page">Older command history'), 'History is the current view');
queue_check(strpos($h, 'attention-view-tabs is-first') < strpos($h, 'id="wq-table"'), 'On History the view links come first');
queue_check(str_contains($h, 'tag-sev-info">History</span>') && !str_contains($h, 'btn-primary') && !str_contains($h, 'id="westy-selection"'), 'History rows are marked; no filled button and no queue controls');

// Ignored alerts: plain names, whose decision it covers, and Restore.
$ignored = $sql . "INSERT INTO alert_ignores (tenant_id,scope,agent_id,client_id,alert_id,rule_key,created_by,created_at) VALUES
 (1,'device',10,NULL,NULL,'disk_pct:C:',1,'2026-11-01 12:00:00'),(1,'client',NULL,3,NULL,'custom_backup_age_hours',1,'2026-11-02 08:30:00'),
 (2,'device',20,NULL,NULL,'mem',9,'2026-11-03 09:00:00');";
$r = $run($tech, $ignored, $alerts, $patch, false, ['view' => 'ignored']);
$h = $r['html'];
queue_check(str_contains($h, 'Decisions apply to everyone on your team.') && !str_contains($h, 'tenant'), 'The ignored list speaks of the team, not the tenant');
queue_check(str_contains($h,'closes matching alerts') && str_contains($h,'until you restore') && str_contains($h,'until it clears'), 'The ignored view explains the standing and one-time choices');
queue_check(str_contains($h, '<strong title="Rule: disk_pct:C:">Storage space needs a check (C:)</strong>') && str_contains($h, '<span>FRONTDESK-02, this computer</span>'), 'A known alert type has a plain name and a named computer');
queue_check(str_contains($h, '<strong title="Rule: custom_backup_age_hours">custom_backup_age_hours</strong>') && str_contains($h, '<span>Tanner Engineering, every computer of this client</span>'), 'A custom rule keeps its own name; a client decision names the client');
queue_check(substr_count($h, 'attention-ignored-rule') === 2 && !str_contains($h, 'BAYSIDE'), "Workspace 2's decision is not listed");
queue_check(str_contains($h, 'Ignored <span data-utc="2026-11-01 12:00:00">2026-11-01 12:00:00 UTC</span>'), 'The decision time is marked up for local display');
queue_check(substr_count($h, 'name="action" value="restore"') === 2 && substr_count($h, '<button class="btn-sm btn-ghost" type="submit">Restore</button>') === 2, 'Restore forms are unchanged');
queue_check(substr_count($h, 'aria-current="page"') === 1 && str_contains($h, '>Current work <span>4</span></a>'), 'One current view; the ignored alert has left Current work');

// Nothing open: says so plainly and offers one way on. It does not claim that everything is healthy.
$quiet = $schema . "INSERT INTO agents (id,tenant_id,client_id,hostname,last_seen_at,test_online) VALUES (10,1,1,'HD-FD-02','" . $ago(30) . "',1);";
$r = $run($tech, $quiet, [], []);
$h = $r['html'];
queue_check(str_contains($h, '<h3>Nothing needs a look right now</h3>') && str_contains($h, 'If you are expecting an issue, check the computer or the Alerts page: a report may not have arrived yet.'), 'The quiet state says the plain thing and keeps the honest caveat');
queue_check(substr_count($h, 'Based on reports received by') === 1 && !str_contains($h, 'temporarily unavailable') && !str_contains($h, 'available reports'), 'It is said once, with no other hedge on the page');
queue_check(!str_contains($h, 'id="wq-table"') && substr_count($h, 'href="clients.php">View clients &amp; computers</a>') === 1 && !str_contains($h, 'btn-primary'), 'One secondary button, no empty table');
queue_check(stripos($h, 'healthy') === false && stripos($h, 'all clear') === false, 'No healthy verdict');
$r = $run($tech, $quiet, [], null);
queue_check(str_contains($r['html'], 'Update reporting is off, so this page cannot show outstanding updates.'), 'Update reporting off is said');

// More work than the page shows: said once, above the list.
$many = $schema;
for ($i = 1; $i <= 251; $i++) $many .= "INSERT INTO agents (id,tenant_id,client_id,hostname,last_seen_at,test_online) VALUES ($i,1,1,'PC-$i','" . $ago(86400) . "',0);";
$r = $run($tech, $many, [], []);
queue_check(str_contains($r['html'], 'class="mp-next attention-next"') && str_contains($r['html'], 'Showing the 250 most urgent of 251'), 'A capped list says how much it is showing');
queue_check(substr_count($r['html'], '<tr data-kind=') === 250, 'And shows the cap');
queue_check(str_contains($r['html'], '<p class="attention-summary-line">251 things need a look.</p>') && !str_contains($r['html'], '250 things'), 'The headline counts all the work, not the rows that fit');
queue_check(str_contains($r['html'], '>Current work <span>251</span></a>'), 'So does the Current work link');

// Home's total also counts open network alerts, which this list does not show. The headline names them,
// with a link to where they are handled, so the two numbers add up. Only this workspace's are counted.
$net = static fn(array $mine): array => ['1' => $mine, '2' => [40, 2]];
$r = $run($tech, $sql, $alerts, $patch, false, [], $net([1, 0]));
$h = $r['html'];
queue_check(str_contains($h, '<p class="attention-summary-line">5 things on computers need a look. 1 is urgent. <a href="alerts.php">1 network alert is open</a>.</p>'),
    'One open network alert is named and linked: ' . (preg_match('/attention-summary-line">(.*?)<\/p>/s', $h, $m) ? $m[1] : 'no line'));
queue_check(!str_contains($h, '42 network') && !str_contains($h, '43 network'), "Another workspace's network alerts are not counted");
queue_check(str_contains($h, '>Current work <span>5</span></a>') && substr_count($h, '<tr data-kind=') === 5, 'The list and its count are unchanged by network alerts');
$r = $run($tech, $sql, $alerts, $patch, false, [], $net([1, 2]));
queue_check(str_contains($r['html'], ' are urgent.') === false && str_contains($r['html'], '1 is urgent. <a href="alerts.php">3 network alerts are open</a>.</p>'), 'Availability and interface-rule alerts are added together, in the plural');
$r = $run($tech, $sql, $alerts, $patch, false, [], ['1' => 'unavailable']);
queue_check($r['status'] === 200 && str_contains($r['html'], '<p class="attention-summary-line">5 things need a look. 1 is urgent.</p>'), 'A network count that cannot be read is left out; the page still loads');
$r = $run($tech, $sql, $alerts, $patch, false, ['view' => 'history'], $net([1, 0]));
queue_check(!str_contains($r['html'], 'network alert'), 'History does not mention network alerts');
$r = $run($tech, $sql, $alerts, $patch, false, ['view' => 'ignored'], $net([1, 0]));
queue_check(!str_contains($r['html'], 'network alert'), 'Nor does the ignored-alerts view');
$r = $run($tech, $quiet, [], [], false, [], $net([2, 0]));
$h = $r['html'];
queue_check(str_contains($h, '<p class="attention-summary-line">Nothing on a computer needs a look right now. <a href="alerts.php">2 network alerts are open</a>.</p>'), 'A quiet list with network alerts open says both');
queue_check(str_contains($h, '<h3>Nothing on a computer needs a look right now</h3>') && !str_contains($h, '<h3>Nothing needs a look right now</h3>'), 'And the quiet card does not claim nothing needs a look');
$one = $schema . "INSERT INTO agents (id,tenant_id,client_id,hostname,last_seen_at,test_online) VALUES (10,1,1,'HD-FD-02','" . $ago(86400) . "',0);";
$r = $run($tech, $one, [], [], false, [], $net([1, 0]));
queue_check(str_contains($r['html'], '<p class="attention-summary-line">1 thing on a computer needs a look.'), 'One thing is singular: ' . (preg_match('/attention-summary-line">(.*?)<\/p>/s', $r['html'], $m) ? $m[1] : 'no line'));

// Columns fit their content: no fixed pixel width for Priority, When or the actions, and no text in them may wrap.
$css = str_replace("\r\n", "\n", (string)file_get_contents(__DIR__ . '/../public/assets/css/attention.css'));
queue_check(str_contains($css, '.experience-shell .attention-list .grid{display:table;table-layout:auto;width:100%;'), 'The list table sizes its columns from their content');
queue_check(preg_match('/th\.attention-c-(priority|when|action)\{width:\d+px\}/', $css) === 0, 'No pixel width on Priority, When or the actions');
queue_check(str_contains($css, '.attention-westy-link{display:flex;width:100%;min-height:36px;margin-top:6px;white-space:nowrap}')
    && str_contains($css, '.attention-age span,.attention-age time{display:block;white-space:nowrap}')
    && str_contains($css, '.attention-list .grid td.attention-c-priority{white-space:nowrap}'), 'The Westy button, the When values and the priority label do not wrap');

// The page source keeps what the repository guards pin.
$source = file_get_contents(__DIR__ . '/../public/work_queue.php');
// History cannot reach the cap through this page today (its reader returns the latest 40 failures), so the
// wording for a capped History is checked in the source: old failures are listed newest first, not by urgency.
queue_check(str_contains($source, '<?= $historyView ? \'most recent\' : \'most urgent\' ?>'), 'A capped History would say "most recent", not "most urgent"');
queue_check(stripos($source, 'mission') === false, 'No word containing "mission" in the page source (the guard matches the substring)');
queue_check(preg_match('/href="<\?= e\(\$it\[\'href\'\]\) \?>">[\s\S]*?\$it\[\'review_label\'\]/', $source) === 1, 'Review still comes from the item href and review label');

echo "Needs attention page: $count checks passed\n";
