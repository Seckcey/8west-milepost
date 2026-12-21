<?php
/** CLI fixture shared by the map page tests and Playwright. Run each real page in a fresh process. */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }

function nmp_call(string $page, string $role = 'admin', int $id = 30, bool $fragment = false, bool $overLimit = false): array
{
    $payload = base64_encode(json_encode(compact('page', 'role', 'id', 'fragment', 'overLimit'), JSON_THROW_ON_ERROR));
    $raw = shell_exec(escapeshellarg(PHP_BINARY) . ' -d display_errors=stderr ' . escapeshellarg(__FILE__) . ' ' . escapeshellarg($payload));
    return json_decode((string)$raw, true, 16, JSON_THROW_ON_ERROR);
}

function nmp_check(string $name, bool $ok): void
{
    global $passed, $failed;
    if ($ok) { $passed++; echo "ok $name\n"; } else { $failed++; fwrite(STDERR, "FAIL $name\n"); }
}

function nmp_xpath(string $html): DOMXPath
{
    $doc = new DOMDocument();
    libxml_use_internal_errors(true);
    $doc->loadHTML('<?xml encoding="UTF-8"><body>' . $html . '</body>');
    libxml_clear_errors();
    return new DOMXPath($doc);
}

if (realpath($_SERVER['SCRIPT_FILENAME']) !== __FILE__) return;

$input = json_decode(base64_decode($argv[1]), true, 32, JSON_THROW_ON_ERROR);
$page = $input['page'];
if (!in_array($page, ['network_map_view.php', 'network_map_designer.php', 'card'], true)) exit(2);
$root = sys_get_temp_dir() . '/mp-map-page-' . bin2hex(random_bytes(8));
mkdir($root . '/lib', 0700, true); mkdir($root . '/public', 0700);
register_shutdown_function(static function () use ($root): void {
    foreach (['lib', 'public'] as $dir) {
        foreach (glob($root . '/' . $dir . '/*') ?: [] as $file) @unlink($file);
        @rmdir($root . '/' . $dir);
    }
    @rmdir($root);
});
$portal = dirname(__DIR__);
require_once __DIR__ . '/page_head_standin.php';
install_page_help_fixture($root);
foreach (['snmp_foundation','tenancy','capabilities','snmp_collector_contract','snmp_polling','snmp_network_alerts',
    'snmp_health_monitoring','snmp_health_pilot_stop','snmp_health_pilot','snmp_health_assignment','snmp_interface_history',
    'snmp_network_rules','snmp_interfaces','snmp_lldp_topology','snmp_client_secrets','snmp_network_topology',
    'snmp_topology_presentation','network_map_types','network_map_build','network_map_edits','network_map_presentation',
    'client_dashboard','network_navigation','snmp_client_presentation','asset_version'] as $file) {
    if (!copy("$portal/lib/$file.php", "$root/lib/$file.php")) exit(2);
}
if ($page !== 'card' && !copy("$portal/public/$page", "$root/public/$page")) exit(2);
foreach (['bootstrap','render','network_map_store','network_map_edits_store'] as $file) {
    file_put_contents("$root/lib/$file.php", "<?php\n");
}
require_once "$root/lib/asset_version.php";
require_once "$root/lib/tenancy.php";
require_once "$root/lib/client_dashboard.php";
require_once "$root/lib/network_map_presentation.php";
tenant_bind(7);
$_SESSION = [];
$_GET = ['id' => (string)$input['id']];
if ($input['fragment'] ?? false) $_GET['part'] = 'canvas';
$_SERVER['REQUEST_METHOD'] = 'GET';
$_SERVER['SCRIPT_NAME'] = '/' . $page;
$_SERVER['QUERY_STRING'] = http_build_query($_GET);
$_SERVER['REQUEST_URI'] = '/' . $page . '?' . $_SERVER['QUERY_STRING'];
function cfg(string $key, mixed $fallback = null): mixed { return $fallback; }
function enforce_https(): void {}
function security_headers(): void {}
function e(mixed $s): string { return htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8'); }
function time_ago(string $at): string { return 'moments ago'; }
function csrf_token(): string { return 'map-test-token'; }
function current_user(): array { return ['id' => 3, 'tenant_id' => 7, 'role' => $GLOBALS['input']['role']]; }
function require_admin(?string $returnTo = null): array {
    if (current_user()['role'] !== 'admin') { http_response_code(403); exit('Administrators only.'); }
    return current_user();
}
function layout_header(string $title, ?array $user, ...$options): void {
    echo '<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">',
        '<link rel="stylesheet" href="assets/css/app.css"><link rel="stylesheet" href="assets/css/experience.css">',
        '<script src="assets/js/confirm.js"></script></head><body class="experience-shell">',
        '<a class="skip-link" href="#main-content">Skip to main content</a>',
        '<header class="topbar"></header><div class="workspace-bar"></div>',
        '<main class="container" id="main-content" tabindex="-1">';
}
function layout_footer(...$options): void { echo '</main><footer class="foot"></footer></body></html>'; }
function mp_page_head(string $title, array $options = []): void {
    echo '<div class="page-head"><div class="page-head-copy"><h1>', e($title), '</h1>';
    if (!empty($options['summary'])) echo '<p class="page-sub">', e($options['summary']), '</p>';
    echo '</div>';
    if (is_callable($options['actions'] ?? null)) {
        echo '<div class="page-head-actions">';
        $options['actions']();
        echo '</div>';
    }
    echo '</div>';
}
function db(): PDO {
    static $db;
    if ($db) return $db;
    $db = new PDO('sqlite::memory:', null, null, [PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]);
    $db->exec("CREATE TABLE clients (id INTEGER PRIMARY KEY, tenant_id INTEGER, name TEXT);
        INSERT INTO clients VALUES (30,7,'Studio'),(31,8,'Other tenant');");
    return $db;
}
function network_map_for_page(PDO $pdo, int $tenantId, int $clientId): array {
    if ([$tenantId, $clientId] !== [7, 30]) throw new LogicException('Map read outside client scope');
    $node = static fn(int $id): array => ['key' => "agent:$id", 'aliases' => [], 'type' => 'computer', 'name' => "Office $id",
        'detail' => '', 'ip' => '', 'mac' => '', 'status' => '', 'sources' => ['agent'], 'refs' => [], 'state' => 'present',
        'first_seen_at' => '2026-11-01T08:00:00Z', 'last_seen_at' => '2026-11-12T08:00:00Z', 'clients' => null];
    $link = ['key' => 'k0000000000000001', 'from' => 'agent:1', 'to' => 'agent:2', 'class' => 'reported', 'state' => 'present',
        'medium' => 'wired', 'sources' => ['lldp'], 'from_port' => '', 'to_port' => '', 'parent' => '', 'basis' => '', 'last_seen_at' => null];
    if (!empty($GLOBALS['input']['inferred'])) {
        $link['class'] = 'inferred';
        $link['sources'] = ['subnet'];
        $link['basis'] = 'Same subnet as the gateway.';
    }
    return ['state' => 'ready', 'map_version' => $GLOBALS['input']['version'] ?? 4, 'built_at' => '2026-11-12 08:00:00',
        'created_at' => '2026-11-01 08:00:00', 'map' => ['version' => 1, 'state' => 'links', 'nodes' => [$node(1), $node(2)],
        'links' => [$link], 'counts' => ['nodes' => 2, 'not_seen' => 0, 'links' => 1, 'inferred' => 0],
        'sources' => [], 'truncated' => false, 'changes' => []]];
}
if ($page === 'card') {
    // Exercise the Network tab's real bounded loader against a restored set of edits.
    if (!copy("$portal/lib/network_map_edits_store.php", "$root/lib/network_map_edits_store.php")) exit(2);
    require_once "$root/lib/network_map_edits_store.php";
    db()->exec('CREATE TABLE network_map_edits (id INTEGER PRIMARY KEY, tenant_id INTEGER, client_id INTEGER,
        edit_kind TEXT, subject_key TEXT, value_json TEXT, revision INTEGER, updated_by INTEGER, created_at TEXT, updated_at TEXT)');
    if (!empty($input['overLimit'])) {
        db()->exec('WITH RECURSIVE ids(id) AS (SELECT 1 UNION ALL SELECT id+1 FROM ids WHERE id<2001)
            INSERT INTO network_map_edits (id, tenant_id, client_id) SELECT id, 7, 30 FROM ids');
    }
} else {
    function network_map_edits_for_page(PDO $pdo, int $tenantId, int $clientId): array {
        if ([$tenantId, $clientId] !== [7, 30]) throw new LogicException('Edits read outside client scope');
        return $GLOBALS['input']['edits'] ?? [];
    }
}

// Playwright uses the real edit planner, with an in-memory stand-in for the database.
if (isset($input['post'])) {
    $post = $input['post'];
    $map = network_map_for_page(db(), 7, 30)['map'];
    $positions = $post['action'] === 'lock' ? network_map_layout_positions(network_map_apply_edits($map, $input['edits']), MP_NETWORK_MAP_VIEW_WIDE) : [];
    $ops = network_map_edit_plan($map, $input['edits'], $post['action'], $post, time(), $positions);
    echo json_encode($ops, JSON_THROW_ON_ERROR);
    exit;
}
ob_start();
register_shutdown_function(static function (): void {
    echo json_encode(['status' => http_response_code() ?: 200, 'body' => ob_get_clean(),
        'types' => array_keys(MP_NETWORK_MAP_NODE_TYPES)], JSON_THROW_ON_ERROR);
});
if ($page === 'card') {
    require_once "$root/lib/snmp_client_presentation.php";
    render_snmp_client_page(['id' => 30, 'name' => 'Studio'], 30, network_map_card_data(db(), 7, 30), csrf_token(), false, null);
} else {
    require "$root/public/$page";
}
