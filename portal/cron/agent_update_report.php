<?php
/** Operator inventory. Every device read is bounded by its stored tenant owner. */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }
$appRoot = null;
$json = false;
foreach (array_slice($argv, 1) as $arg) {
    if ($arg === '--json' && !$json) {
        $json = true;
    } elseif ($appRoot === null && str_starts_with($arg, '--app-root=') && $arg !== '--app-root=') {
        $appRoot = substr($arg, strlen('--app-root='));
    } else {
        fwrite(STDERR, "Usage: agent_update_report.php [--app-root=<portal-directory>] [--json]\n");
        exit(2);
    }
}
$portal = realpath($appRoot ?? dirname(__DIR__));
if ($portal === false || !is_file($portal . '/lib/update_policy.php')) {
    fwrite(STDERR, "Portal root must contain lib/update_policy.php.\n");
    exit(1);
}
$lib = $portal . '/lib';
define('MP_BOOTSTRAP_THROW_ON_MISSING_CONFIG', true);

/** The old single-MSI resolver audits failed pins. Project just that case without calling the audit path. */
function report_v1_target(array $row, array $au, array $raw): ?string
{
    if (array_key_exists('package_catalog_sha256', $raw)) return resolve_agent_update($row)['target_version'] ?? null;
    $target = trim((string)($au['target_version'] ?? ''));
    $current = (string)$row['agent_version'];
    if ($target === '' || !version_compare($target, $current === '' ? '0' : $current, '>')
        || (($au['fleet_wide'] ?? true) !== true && trim((string)$row['target_version']) !== $target)) return null;
    $variant = in_array($au['variant'] ?? '', ['lite','full'], true) ? $au['variant'] : 'lite';
    $pin = agent_update_pin($variant);
    $path = APP_ROOT . '/installers/agent-template-' . $variant . '.msi';
    return $pin !== '' && is_file($path) && @hash_file('sha256', $path) === $pin ? $target : null;
}

function report_count(array &$counts, string $key): void
{
    $counts[$key] = ($counts[$key] ?? 0) + 1;
}

function report_device(array &$report, array $row, bool $active, array $au, array $raw): void
{
    if (mp_agent_platform($row) !== 'windows') return;
    // With the core keys absent the staged report can also use the pre-S4 portal's libraries.
    $track = ($au['core_target_version'] ?? '') === '' || agent_update_core_target($row, $au) === null ? 'v1' : 'core';
    $policy = agent_update_policy_state($row);
    $gate = null;
    if (!$active) $gate = 'tenant_inactive';
    elseif (empty($row['has_identity'])) $gate = 'identity_unavailable';
    elseif (!$policy['available']) $gate = 'policy_unavailable';
    elseif ($policy['held']) $gate = 'held';
    elseif (empty($au['enabled'])) $gate = 'disabled';
    $target = null;
    $reason = null;
    if ($gate === null && $track === 'core') {
        $decision = agent_update_core_decision($row, $au);
        $reason = $decision['reason'];
        $target = $decision['directive']['target_version'] ?? null;
    } elseif ($gate === null) {
        $target = report_v1_target($row, $au, $raw);
    }
    $identity = ['tenant_id' => (int)$row['tenant_id'], 'agent_id' => (int)$row['id'], 'version' => (string)$row['agent_version']];
    if (isset($report['totals']['rustdesk_review']) && ($review = mp_remote_windows_password_review($row)) !== null) {
        $identity['rustdesk_review'] = $review;
        report_count($report['totals']['rustdesk_review'], $review);
    }
    $report['offers'][] = $identity + ['track' => $track, 'target' => $target, 'reason' => $reason, 'gate' => $gate];
    report_count($report['totals']['track'], $track);
    report_count($report['totals']['target'], $target ?? 'none');
    if ($reason !== null) report_count($report['totals']['reason'], $reason);
    if (isset($report['modules']['unavailable'])) return;
    $modules = mp_agent_modules_sanitize(json_decode((string)($row['modules_json'] ?? ''), true));
    foreach ($modules as $m) {
        $report['modules']['totals'][$m['name']] ??= [];
        report_count($report['modules']['totals'][$m['name']], $m['state']);
        if (in_array($m['state'], ['blocked','failed'], true)) {
            $report['modules']['computers'][] = $identity + ['computer' => ($row['display_name'] ?: $row['hostname']),
                'module' => $m['name'], 'state' => $m['state'], 'error' => $m['error'], 'last_seen' => $row['last_seen_at']];
        }
    }
}

try {
    require_once $lib . '/update_policy.php';
    $moduleLib = $lib . '/agent_modules.php';
    $modulesAvailable = is_file($moduleLib);
    if ($modulesAvailable) {
        require_once $moduleLib;
        $modulesAvailable = function_exists('mp_agent_modules_sanitize');
    }
    $au = cfg('agent_update', []); $au = is_array($au) ? $au : [];
    $raw = cfg('installer_delivery', []); $raw = is_array($raw) ? $raw : [];
    $shortPin = static fn($pin): ?string => is_string($pin) && preg_match('/\A[a-f0-9]{64}\z/', $pin) ? substr($pin, 0, 12) : null;
    $shownTarget = static fn($value): string => is_string($value) ? $value : 'invalid';
    $report = ['note' => 'Running jobs are not checked. The live resolver defers an offer while a job is running.',
        'settings' => ['enabled' => !empty($au['enabled']), 'target_version' => $shownTarget($au['target_version'] ?? ''),
            'core_target_version' => $shownTarget($au['core_target_version'] ?? ''),
            'mode' => ($au['fleet_wide'] ?? true) === true ? 'automatic' : 'canary',
            'v1_pin_prefix' => $shortPin($raw['package_catalog_sha256'] ?? null), 'core_pin_prefix' => $shortPin($raw['core_catalog_sha256'] ?? null)],
        'offers' => [], 'totals' => ['track' => ['v1' => 0, 'core' => 0], 'target' => [], 'reason' => []],
        'modules' => ['totals' => [], 'computers' => []]];
    if (!$modulesAvailable) $report['modules']['unavailable'] = 'Module section is not available on this version.';
    // db() initializes the session with SET. This inspection connection issues only SELECTs.
    $d = cfg('db');
    $port = empty($d['port']) ? '' : ';port=' . (int)$d['port'];
    $pdo = new PDO("mysql:host={$d['host']}$port;dbname={$d['name']};charset={$d['charset']}", $d['user'], $d['pass'],
        [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC, PDO::ATTR_EMULATE_PREPARES => false]);
    $columns = $pdo->query("SELECT COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='agents'")->fetchAll(PDO::FETCH_COLUMN);
    $optional = array_intersect(['platform','capabilities_json','modules_json','update_held','update_policy_revision'], $columns);
    $fields = $optional ? ', ' . implode(', ', $optional) : '';
    if (is_file($lib . '/remote_readiness.php')) require_once $lib . '/remote_readiness.php';
    if (function_exists('mp_remote_windows_password_review') && in_array('rustdesk_status_json', $columns, true)
        && in_array('rustdesk_pass', $columns, true)) {
        $fields .= ", rustdesk_status_json, (TRIM(rustdesk_pass)<>'') AS rustdesk_credential_present";
        $report['totals']['rustdesk_review'] = ['unknown' => 0, 'legacy' => 0];
    }
    // As in the fleet retention crons, enumerate registry IDs first, including suspended tenants.
    // agents is itself the ownership anchor. tenant_prepare accepts dependent tables (e.g. clients), not agents alone.
    $owners = $pdo->query('SELECT id, status FROM tenants ORDER BY id')->fetchAll();
    foreach ($owners as $owner) {
        tenant_scope((int)$owner['id'], static function () use ($pdo, $fields, $owner, $au, $raw, &$report): void {
            $q = $pdo->prepare("SELECT id, tenant_id, hostname, display_name, os_name, agent_version, target_version, last_seen_at,
                (auth_token_hash IS NOT NULL AND auth_token_hash <> '') AS has_identity $fields
                FROM agents WHERE tenant_id=? AND is_archived=0 ORDER BY id");
            $q->execute([tenant_require()]);
            while ($row = $q->fetch()) report_device($report, $row, $owner['status'] === 'active', $au, $raw);
        });
    }
    $flags = JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR;
    if ($json) { echo json_encode($report, $flags | JSON_PRETTY_PRINT), "\n"; exit; }
    echo $report['note'], "\n";
    // One escaped line per record keeps computer names and report values from injecting terminal lines.
    $line = static function (string $label, array $data) use ($flags): void {
        echo $label;
        foreach ($data as $key => $value) echo ' ', $key, '=', json_encode($value, $flags);
        echo "\n";
    };
    $line('settings', $report['settings']);
    foreach ($report['offers'] as $offer) $line('offer', $offer);
    foreach ($report['totals'] as $kind => $totals) {
        foreach ($totals as $value => $count) $line('totals', ['by' => $kind, 'value' => (string)$value, 'count' => $count]);
    }
    if (!$modulesAvailable) echo $report['modules']['unavailable'], "\n";
    foreach ($report['modules']['totals'] as $name => $totals) $line('modules ' . $name, $totals);
    foreach ($report['modules']['computers'] as $computer) $line('module', $computer);
} catch (Throwable $e) { fwrite(STDERR, "Windows update report unavailable. Check configuration and database access.\n"); exit(1); }
