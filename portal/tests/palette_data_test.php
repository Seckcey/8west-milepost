<?php
/**
 * Milepost — the search palette's data endpoint, EXECUTED. CLI only. SQLite in memory; no MySQL.
 *
 *   php portal/tests/palette_data_test.php
 *
 * Runs the real portal/public/palette_data.php in a child process behind a synthetic signed-in
 * boundary: the real mp_nav_pages() and agent_is_online() lifted from their libraries, the real
 * lib/settings_access.php, and a small tenant seam over SQLite holding two MSPs. It proves what the
 * search field hands the browser:
 *
 *   - 401 with no session;
 *   - pages by the rail's names, admin pages only for an administrator;
 *   - clients and computers of the signed-in person's MSP only, archived computers left out;
 *   - a computer carries its client, who is signed in, whether it is online, and its host name only
 *     when it was renamed; online means what it means on the lists (real-time presence, read once for
 *     all rows, or a recent check-in);
 *   - both lists say whether they were cut;
 *   - names and status only: no address, key, credential or job content.
 *
 * `php -l` cannot catch a JSON endpoint that fatals at run time, so this calls it.
 */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }

$PASS = 0; $FAIL = 0;
function t(string $name, bool $cond): void
{
    global $PASS, $FAIL;
    if ($cond) { $PASS++; echo "  ok  $name\n"; }
    else { $FAIL++; echo "FAIL  $name\n"; }
}

function lift_function(string $src, string $name): string
{
    $at = strpos($src, "function $name(");
    if ($at === false) { throw new RuntimeException("Missing function $name"); }
    $open = strpos($src, '{', $at);
    $depth = 0;
    for ($i = $open, $n = strlen($src); $i < $n; $i++) {
        if ($src[$i] === '{') { $depth++; }
        elseif ($src[$i] === '}') { $depth--; if ($depth === 0) { break; } }
    }
    return substr($src, $at, $i - $at + 1);
}

$root = sys_get_temp_dir() . '/mp-palette-data-' . bin2hex(random_bytes(8));
mkdir($root . '/public', 0700, true); mkdir($root . '/lib', 0700);
register_shutdown_function(static function () use ($root): void {
    foreach (['public/palette_data.php', 'lib/render.php', 'lib/tenancy.php', 'lib/realtime.php', 'lib/settings_access.php', 'lib/screens.php', 'lib/home.php', 'run.php'] as $file) { @unlink($root . '/' . $file); }
    @rmdir($root . '/public'); @rmdir($root . '/lib'); @rmdir($root);
});
copy(__DIR__ . '/../public/palette_data.php', $root . '/public/palette_data.php');
copy(__DIR__ . '/../lib/settings_access.php', $root . '/lib/settings_access.php');
copy(__DIR__ . '/../lib/screens.php', $root . '/lib/screens.php');   // the one list of screens, as render.php loads it
copy(__DIR__ . '/../lib/home.php', $root . '/lib/home.php');         // Home's own recent-computers read, run against SQLite

$render = (string)file_get_contents(__DIR__ . '/../lib/render.php');
$stub = <<<'PHP'
<?php
declare(strict_types=1);
const MP_SINGLE_TENANT_ID = 1;
require_once __DIR__ . '/settings_access.php';
require_once __DIR__ . '/screens.php';
class TenantScopeMissing extends RuntimeException {}
class TenantNotScoped extends RuntimeException {}
function enforce_https(): void {}
function current_user(): ?array { return $GLOBALS['test_user']; }
function tenant_require(): int { return (int)$GLOBALS['test_user']['tenant_id']; }
function tenant_effective(): ?int { return tenant_require(); }
// Real-time presence: off unless the run asks for it; when on, it reports one renamed computer as
// connected although its last check-in is a day old, and records how it was asked.
function rt_enabled(): bool { return !empty($GLOBALS['test_realtime']); }
function rt_presence(array $agentIds, ?int $tenantId = null): array
{
    $GLOBALS['rt_calls'][] = ['ids' => array_map('intval', $agentIds), 'tenant' => $tenantId];
    return [101 => ['online' => true], 102 => ['online' => false]];
}
function json_out($data, int $code = 200): void { http_response_code($code); echo json_encode($data, JSON_UNESCAPED_SLASHES); exit; }
function json_err(string $msg, int $code = 400): void { json_out(['ok' => false, 'error' => $msg], $code); }
function tenant_query(PDO $pdo, string $sql, array $params = []): PDOStatement { $st = $pdo->prepare($sql); $st->execute($params); return $st; }
function cfg(string $key, $default = null) { return $default; }
function db(): PDO
{
    static $pdo = null;
    if ($pdo !== null) { return $pdo; }
    $pdo = new PDO('sqlite::memory:');
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    $pdo->setAttribute(PDO::ATTR_DEFAULT_FETCH_MODE, PDO::FETCH_ASSOC);
    $pdo->exec('CREATE TABLE clients (id INTEGER PRIMARY KEY, tenant_id INTEGER, name TEXT)');
    $pdo->exec('CREATE TABLE agents (id INTEGER PRIMARY KEY, tenant_id INTEGER, client_id INTEGER, hostname TEXT, display_name TEXT,
        last_user TEXT, last_seen_at TEXT, heartbeat_secs INTEGER, is_archived INTEGER, local_ip TEXT, rustdesk_secret TEXT)');
    $now = gmdate('Y-m-d H:i:s'); $old = gmdate('Y-m-d H:i:s', time() - 86400);
    $pdo->exec("INSERT INTO clients VALUES (10, 2, 'Pelican Dental'), (11, 2, 'Juniper Bakery'), (20, 3, 'Other MSP Client')");
    $rows = [
        [100, 2, 10, 'PELICAN-SRV-01', '', 'r.okafor', $now, 60, 0],
        [101, 2, 10, 'PELICAN-FD-02', 'Front desk 2', 'dana.w', $old, 60, 0],
        [102, 2, 11, 'OFFICE-PC', null, null, null, 0, 0],
        [103, 2, 11, 'RETIRED-PC', '', 'gone', $now, 60, 1],
        [200, 3, 20, 'OTHER-MSP-PC', '', 'someone.else', $now, 60, 0],
    ];
    $ins = $pdo->prepare("INSERT INTO agents VALUES (?,?,?,?,?,?,?,?,?, '10.0.0.9', 'do-not-send')");
    foreach ($rows as $row) { $ins->execute($row); }
    // Remote handoffs, as Home reads them: technician 7 of MSP 2 opened 101, then 100 (newest), then the
    // archived 103; administrator 8 opened 102; and a row of the other MSP names technician 7 and its computer.
    $pdo->exec('CREATE TABLE audit_log (id INTEGER PRIMARY KEY, tenant_id INTEGER, user_id INTEGER, agent_id INTEGER, action TEXT, created_at TEXT)');
    $pdo->exec("INSERT INTO audit_log VALUES
        (1, 2, 7, 101, 'remote_open', '2026-11-14 09:00:00'), (2, 2, 7, 100, 'remote_open', '2026-11-15 09:00:00'),
        (3, 2, 7, 103, 'remote_open', '2026-11-15 10:00:00'), (4, 2, 8, 102, 'remote_open', '2026-11-15 11:00:00'),
        (5, 2, 7, 102, 'agent_rename', '2026-11-15 12:00:00'), (6, 3, 7, 200, 'remote_open', '2026-11-15 13:00:00')");
    return $pdo;
}
PHP;
$clientDashboard = (string)file_get_contents(__DIR__ . '/../lib/client_dashboard.php');
$presence = (string)file_get_contents(__DIR__ . '/../lib/agent_presence.php');
file_put_contents($root . '/lib/render.php', $stub . "\n" . lift_function($presence, 'agent_is_online') . "\n"
    . lift_function($render, 'agent_is_online_with_presence') . "\n" . lift_function($render, 'mp_nav_pages') . "\n"
    . lift_function($render, 'mp_tab_family') . "\n" . lift_function($clientDashboard, 'client_dashboard_tab_family') . "\n");
file_put_contents($root . '/lib/tenancy.php', "<?php\n");
file_put_contents($root . '/lib/realtime.php', "<?php\n");
file_put_contents($root . '/run.php', <<<'PHP'
<?php
$input = json_decode(base64_decode($argv[1]), true);
$GLOBALS['test_user'] = $input['user'];
$GLOBALS['test_realtime'] = $input['realtime'];
$GLOBALS['rt_calls'] = [];
register_shutdown_function(static function (): void {
    echo "\n__STATUS__" . json_encode(['status' => http_response_code() ?: 200, 'rt_calls' => $GLOBALS['rt_calls']]);
});
require __DIR__ . '/public/palette_data.php';
PHP);

$run = static function (?array $user, bool $realtime = false) use ($root): array {
    $pipes = [];
    $proc = proc_open([PHP_BINARY, $root . '/run.php', base64_encode(json_encode(['user' => $user, 'realtime' => $realtime]))], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
    if (!is_resource($proc)) { throw new RuntimeException('Child process unavailable'); }
    fclose($pipes[0]);
    $out = (string)stream_get_contents($pipes[1]); fclose($pipes[1]);
    $err = (string)stream_get_contents($pipes[2]); fclose($pipes[2]);
    proc_close($proc);
    if ($err !== '' || !str_contains($out, '__STATUS__')) { throw new RuntimeException('palette_data.php failed: ' . $err . $out); }
    [$json, $state] = explode("\n__STATUS__", $out, 2);
    $state = json_decode($state, true);
    return ['status' => (int)$state['status'], 'rt_calls' => $state['rt_calls'], 'raw' => $json, 'data' => json_decode($json, true)];
};

/* ── 1. No session. ──────────────────────────────────────────────────────────────────────────── */
$anon = $run(null);
t('A: no session is refused with 401 and no rows', $anon['status'] === 401 && ($anon['data']['ok'] ?? null) === false && !isset($anon['data']['devices']));

/* ── 2. A technician of MSP 2. ───────────────────────────────────────────────────────────────── */
$tech = $run(['id' => 7, 'tenant_id' => 2, 'role' => 'tech']);
$d = $tech['data'];
t('B: a technician gets a 200 with pages, clients and computers', $tech['status'] === 200 && ($d['ok'] ?? false) === true && isset($d['pages'], $d['clients'], $d['devices']));
$pageNames = array_column($d['pages'], 'label', 'href');
t('B: pages carry the rail names',
    ($pageNames['index.php'] ?? '') === 'Home' && ($pageNames['work_queue.php'] ?? '') === 'Needs attention'
    && ($pageNames['clients.php'] ?? '') === 'Clients & computers' && ($pageNames['computers.php'] ?? '') === 'All computers'
    && ($pageNames['noc.php'] ?? '') === 'Health board' && ($pageNames['account.php'] ?? '') === 'My preferences'
    && ($pageNames['bitdefender.php'] ?? '') === 'Protection' && ($pageNames['automation.php'] ?? '') === 'Scripts and fixes'
    && ($pageNames['deploy.php'] ?? '') === 'Add computer');
t('B: a technician is offered no admin page', !isset($pageNames['users.php']) && !isset($pageNames['msp_settings.php']) && !isset($pageNames['script_library.php']) && !isset($pageNames['tenants.php']));
t('B: tool pages name their rail group', array_column($d['pages'], 'group', 'href')['alerts.php'] === 'Technician tools');
t('B: clients are this MSP\'s only, by name', $d['clients'] === [['id' => 11, 'label' => 'Juniper Bakery'], ['id' => 10, 'label' => 'Pelican Dental']]);
$byId = array_column($d['devices'], null, 'id');
t('B: computers are this MSP\'s only and archived ones are left out', array_keys($byId) === [102, 101, 100] || (count($byId) === 3 && isset($byId[100], $byId[101], $byId[102])));
t('B: a computer that kept its host name sends no second name',
    ($byId[100] ?? null) === ['id' => 100, 'label' => 'PELICAN-SRV-01', 'host' => '', 'client' => 'Pelican Dental', 'user' => 'r.okafor', 'online' => true]);
t('B: a renamed computer sends its host name too, so either name finds it',
    ($byId[101] ?? null) === ['id' => 101, 'label' => 'Front desk 2', 'host' => 'PELICAN-FD-02', 'client' => 'Pelican Dental', 'user' => 'dana.w', 'online' => false]);
t('B: a computer that never checked in is offline with no signed-in person',
    ($byId[102] ?? null) === ['id' => 102, 'label' => 'OFFICE-PC', 'host' => '', 'client' => 'Juniper Bakery', 'user' => '', 'online' => false]);
t('B: both lists say they were not cut', ($d['devices_capped'] ?? null) === false && ($d['clients_capped'] ?? null) === false);
t('B: with real-time off, presence is never asked', $tech['rt_calls'] === []);
t('B: nothing of another MSP, no address and no secret reaches the browser',
    !str_contains($tech['raw'], 'OTHER-MSP') && !str_contains($tech['raw'], 'Other MSP') && !str_contains($tech['raw'], 'someone.else')
    && !str_contains($tech['raw'], '10.0.0.9') && !str_contains($tech['raw'], 'do-not-send') && !str_contains($tech['raw'], 'RETIRED-PC'));

/* ── 3. Online means what it means on the lists: real-time presence, or a recent check-in. ─────── */
$live = $run(['id' => 7, 'tenant_id' => 2, 'role' => 'tech'], true);
$liveById = array_column($live['data']['devices'], null, 'id');
t('C: presence is read once for all rows, for this MSP, never once per computer',
    count($live['rt_calls']) === 1 && $live['rt_calls'][0]['tenant'] === 2
    && array_diff([100, 101, 102], $live['rt_calls'][0]['ids']) === [] && count($live['rt_calls'][0]['ids']) === 3);
t('C: a computer connected in real time is online although its last check-in is old', ($liveById[101]['online'] ?? null) === true);
t('C: a computer with a recent check-in stays online without presence', ($liveById[100]['online'] ?? null) === true);
t('C: a computer that is neither connected nor recently seen is offline', ($liveById[102]['online'] ?? null) === false);

/* ── 4. A viewer (no session can hold this role today; the list is pinned for it anyway). ──────── */
$viewerRun = $run(['id' => 9, 'tenant_id' => 2, 'role' => 'viewer']);
$viewerPages = array_column($viewerRun['data']['pages'], 'label', 'href');
t('D: a viewer gets a 200 and the pages drawn for every signed-in person',
    $viewerRun['status'] === 200 && isset($viewerPages['index.php'], $viewerPages['work_queue.php'], $viewerPages['clients.php'], $viewerPages['reports.php'], $viewerPages['account.php']));
t('D: a viewer is offered no staff-only page and no admin page',
    !isset($viewerPages['mobile_devices.php']) && !isset($viewerPages['bitdefender.php']) && !isset($viewerPages['westy.php'])
    && !isset($viewerPages['users.php']) && !isset($viewerPages['msp_settings.php']) && !isset($viewerPages['script_library.php']) && !isset($viewerPages['tenants.php']));

/* ── 5. Administrators. ──────────────────────────────────────────────────────────────────────── */
$admin = array_column($run(['id' => 8, 'tenant_id' => 2, 'role' => 'admin'])['data']['pages'], 'label', 'href');
t('E: an administrator also gets MSP Admin pages and the script library',
    ($admin['users.php'] ?? '') === 'Team' && ($admin['msp_settings.php'] ?? '') === 'MSP settings' && ($admin['script_library.php'] ?? '') === 'Fix library' && !isset($admin['tenants.php']));
$houseRun = $run(['id' => 1, 'tenant_id' => 1, 'role' => 'admin']);
$house = array_column($houseRun['data']['pages'], 'label', 'href');
t('E: only a house administrator gets Platform operations', ($house['tenants.php'] ?? '') === 'Platform operations');
t('E: an MSP with no clients or computers gets empty lists, not an error',
    $houseRun['status'] === 200 && $houseRun['data']['clients'] === [] && $houseRun['data']['devices'] === []);

/* ── 6. Search's second version (D10): recent computers, a computer's parts, a client's tabs. ────── */
t('F: recent is the computers this technician connected to, newest first, by id only, never an archived one, another person\'s or another MSP\'s',
    ($d['recent'] ?? null) === [100, 101]);
t('F: recent is apart for each person', $run(['id' => 8, 'tenant_id' => 2, 'role' => 'admin'])['data']['recent'] === [102]);
t('F: who this is comes back as MSP and person, so this browser keeps each person\'s picks apart', ($d['me'] ?? null) === ['tenant' => 2, 'user' => 7]);
t('F: a technician is staff, offered Connect, a computer\'s parts and Add computer for a client', ($d['staff'] ?? null) === true);
t('F: a computer\'s parts are its five tabs by their names, with agent.php\'s own keys',
    array_map(static fn(array $t): string => $t['label'] . '=' . $t['tab'], $d['computer_tabs'] ?? [])
        === ['Overview=overview', 'Updates and software=software', 'Run=actions', 'Activity=timeline', 'Details=details']);
$tabsOf = static fn(array $data): array => array_map(static fn(array $t): string => $t['label'] . ' ' . $t['href'], $data['client_tabs'] ?? []);
t('F: a technician gets a client\'s tabs as its pages draw them for a technician, the id left as {id}',
    $tabsOf($d) === ['Computers client.php?id={id}', 'Alerts alerts.php?client={id}', 'Updates patches.php?client={id}',
                     'Protection bitdefender.php?tab=computers&client_id={id}', 'Autonomy client_autonomy.php?id={id}', 'Report client_report.php?id={id}']);
$adminData = $run(['id' => 8, 'tenant_id' => 2, 'role' => 'admin'])['data'];
t('F: an administrator also gets the client\'s Network and Monitoring settings tabs',
    $tabsOf($adminData) === ['Computers client.php?id={id}', 'Alerts alerts.php?client={id}', 'Updates patches.php?client={id}',
                             'Network network_integrations.php?id={id}', 'Protection bitdefender.php?tab=computers&client_id={id}',
                             'Autonomy client_autonomy.php?id={id}', 'Monitoring settings customer_monitoring.php?id={id}', 'Report client_report.php?id={id}']);
$viewerData = $viewerRun['data'];
t('F: a viewer is not staff: no computer parts, and only the client tabs drawn for everyone',
    ($viewerData['staff'] ?? null) === false && ($viewerData['computer_tabs'] ?? null) === [] && ($viewerData['recent'] ?? null) === []
    && ($viewerData['me'] ?? null) === ['tenant' => 2, 'user' => 9]
    && $tabsOf($viewerData) === ['Computers client.php?id={id}', 'Alerts alerts.php?client={id}', 'Updates patches.php?client={id}', 'Report client_report.php?id={id}']);
t('F: no tab address carries the stand-in id', !str_contains($tech['raw'], (string)PHP_INT_MAX) && !str_contains(json_encode($adminData), (string)PHP_INT_MAX));

echo "\n$PASS passed, $FAIL failed\n";
exit($FAIL === 0 ? 0 : 1);
