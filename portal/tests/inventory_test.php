<?php
declare(strict_types=1);
/** Linux L1 inventory contract: pure normalization/rendering plus disposable SQLite write fencing. */

require_once __DIR__ . '/../lib/inventory.php';
require_once __DIR__ . '/../lib/capabilities.php';
require_once __DIR__ . '/../lib/inventory_view.php';

// inventory.php deliberately depends on the production tenancy seam without including bootstrap.php.
// This test supplies a minimal transaction-compatible seam over its disposable SQLite fixture; the
// production helper itself retains its dedicated pure and destructive-gated suites.
if (!class_exists('TenantLifecycleInvalid')) {
    class TenantLifecycleInvalid extends RuntimeException {}
}
if (!function_exists('mp_active_tenant_write')) {
    function mp_active_tenant_write(PDO $pdo, int $tenantId, callable $write): mixed
    {
        $pdo->beginTransaction();
        try {
            $tenant = $pdo->prepare('SELECT status FROM tenants WHERE id=?');
            $tenant->execute([$tenantId]);
            if ($tenant->fetchColumn() !== 'active') throw new TenantLifecycleInvalid('tenant is not active');
            $result = $write($pdo);
            $pdo->commit();
            return $result;
        } catch (Throwable $e) {
            if ($pdo->inTransaction()) $pdo->rollBack();
            throw $e;
        }
    }
}

$pass = 0; $fail = 0;
function inv_check(bool $condition, string $name): void
{
    global $pass, $fail;
    if ($condition) { $pass++; echo "ok   - $name\n"; }
    else { $fail++; echo "FAIL - $name\n"; }
}

function inv_throws(callable $call, string $class = InvalidArgumentException::class): bool
{
    try { $call(); } catch (Throwable $e) { return $e instanceof $class; }
    return false;
}

if (!function_exists('e')) {
    function e(mixed $value): string
    {
        return htmlspecialchars((string)$value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }
}

$linux = [
    'schema' => 'milepost.inventory.v1',
    'system' => [
        'manufacturer' => 'Example', 'model' => 'VM', 'serial' => 'abc', 'ram_gb' => 8.0,
        'os' => 'Ubuntu 24.04 LTS', 'os_build' => '6.8.0', 'uptime' => '1d 2h',
        'architecture' => 'amd64', 'kernel' => '6.8.0', 'invented' => 'drop me',
    ],
    'cpu' => ['name' => 'Example CPU', 'cores' => 4, 'load_1m' => 0.5, 'load_5m' => 0.4, 'load_15m' => 0.3],
    'disks' => [['drive' => '/', 'filesystem' => 'ext4', 'size_gb' => 64.0, 'free_gb' => 40.5]],
    'network' => [[
        'name' => 'eth0', 'ipv4' => '192.0.2.10', 'ipv6' => '2001:db8::10',
        'mac' => '00:11:22:33:44:55', 'mtu' => 1500, 'invented' => 'drop me',
    ]],
    'software' => [['name' => 'bash', 'version' => '5.2', 'publisher' => 'Debian']],
    'linux_health' => [
        'schema' => 'milepost.linux_health.v1',
        'architecture' => 'amd64',
        'kernel_release' => '6.8.0-1-generic',
        'uptime_seconds' => 93784,
        'load_1m' => 0.5, 'load_5m' => 0.4, 'load_15m' => 0.3,
        'memory_total_bytes' => 8589934592,
        'memory_available_bytes' => 4294967296,
        'systemd_state' => 'degraded',
        'failed_unit_count' => 2,
        'failed_units' => [['name' => 'example.service', 'active_state' => 'failed', 'sub_state' => 'failed']],
        'updates_available' => 7,
        'reboot_required' => false,
        'package_backend' => 'apt',
        'logged_in_users' => ['alice', 'alice', 'bob'],
        'logged_in_session_count' => 3,
        'collection_status' => ['hardware_partial', 'invented_status', 'hardware_partial'],
        'memory' => ['total_bytes' => 1],
        'os_release' => ['PRETTY_NAME' => 'must be discarded'],
        'invented' => 'drop me',
    ],
    'invented_root' => ['drop' => true],
];

$normalized = mp_inventory_normalize($linux, 'linux', true);
inv_check(($normalized['schema'] ?? '') === 'milepost.inventory.v1'
    && ($normalized['network'][0]['ipv6'] ?? '') === '2001:db8::10'
    && ($normalized['network'][0]['mtu'] ?? null) === 1500
    && ($normalized['cpu']['load_15m'] ?? null) === 0.3,
    'A1 generic Linux facts survive the closed bounded contract');
inv_check(!isset($normalized['invented_root'], $normalized['system']['invented'], $normalized['network'][0]['invented']),
    'A2 unknown generic fields are discarded');
inv_check(($normalized['linux_health']['failed_unit_count'] ?? null) === 2
    && ($normalized['linux_health']['logged_in_session_count'] ?? null) === 3
    && ($normalized['linux_health']['collection_status'] ?? null) === ['hardware_partial'],
    'A3 health counts and the status allowlist normalize exactly');
inv_check(!isset($normalized['linux_health']['memory'], $normalized['linux_health']['os_release'], $normalized['linux_health']['invented'])
    && ($normalized['linux_health']['memory_total_bytes'] ?? null) === 8589934592,
    'A4 nested/unlisted health fields are discarded in favor of the flat v1 fields');

$legacy = mp_inventory_normalize([
    'system' => ['os' => 'Windows 11 Pro', 'ram_gb' => 16],
    'cpu' => ['name' => 'CPU', 'cores' => 8],
    'disks' => [['drive' => 'C:', 'size_gb' => 100, 'free_gb' => 50]],
    'network' => [['name' => 'Ethernet', 'ipv4' => '192.0.2.20', 'subnet' => '255.255.255.0']],
    'software' => [['name' => 'Example', 'version' => '1', 'publisher' => 'Vendor']],
], 'windows', false);
inv_check(($legacy['network'][0]['subnet'] ?? '') === '255.255.255.0'
    && !array_key_exists('linux_health', $legacy),
    'A5 legacy Windows inventory remains accepted without Linux fields');

$renameSystem = static fn(array $fields) => mp_inventory_normalize(['system' => $fields], 'windows', false)['system'] ?? [];
foreach (['workgroup', 'domain', 'entra', 'hybrid'] as $join) {
    $report = ['hostname' => 'FRONT-2', 'pending_hostname' => str_repeat('X', 63), 'join' => $join];
    if (in_array($join, ['domain', 'hybrid'], true)) $report['domain'] = str_repeat('a', 255);
    inv_check(array_intersect_key($renameSystem($report), $report) == $report, "Windows system names and join survive: $join");
}
$longDomain = $renameSystem(['domain'=>str_repeat('a', 256)]);
inv_check(strlen($longDomain['domain'] ?? '') <= 255, 'overlong domain is dropped or limited to 255 characters');
foreach (['pc.example', 'pc 1', 'pc_1', str_repeat('a', 64)] as $badName) {
    $clean = $renameSystem(['hostname' => $badName, 'pending_hostname' => $badName, 'join' => 'unknown']);
    inv_check(!array_intersect_key($clean, array_flip(['hostname', 'pending_hostname', 'join'])),
        'drop invalid Windows names and join: ' . $badName);
}

$diskInventory = mp_inventory_normalize(['disks' => [
    ['drive' => '/Volumes/My Data é', 'label' => '<img src=x>', 'kind' => 'removable', 'size_gb' => 40, 'free_gb' => 10],
    ['drive' => '/data', 'label' => str_repeat('é', 65), 'kind' => str_repeat('a', 17)],
]], 'macos', false);
inv_check(($diskInventory['disks'][1]['label'] ?? null) === str_repeat('é', 64)
    && ($diskInventory['disks'][1]['kind'] ?? null) === str_repeat('a', 16),
    'disk labels and types survive at their character limits');
ob_start();
render_inventory($diskInventory, 'macos');
$diskHtml = ob_get_clean();
inv_check(str_contains($diskHtml, '/Volumes/My Data é') && str_contains($diskHtml, '&lt;img src=x&gt;')
    && !str_contains($diskHtml, '<img src=x>'), 'disk mount and hostile label render as text');
inv_check(str_contains($diskHtml, '>Label<') && str_contains($diskHtml, '>Type<') && str_contains($diskHtml, '>Used')
    && str_contains($diskHtml, 'removable') && preg_match('/75(?:\.0+)?%/', $diskHtml),
    'disk table has label, type and computed usage');

inv_check(inv_throws(fn() => mp_inventory_normalize($linux, 'windows', true)),
    'B1 Windows cannot persist a forged Linux health section');
inv_check(inv_throws(fn() => mp_inventory_normalize($linux, 'macos', true)),
    'B2 macOS cannot persist a forged Linux health section');
inv_check(inv_throws(fn() => mp_inventory_normalize($linux, 'linux', false)),
    'B3 Linux must advertise linux_host_health before persisting it');
inv_check(inv_throws(fn() => mp_inventory_normalize(['disks' => ['not' => 'a list']], 'linux', false)),
    'B4 malformed list shapes fail closed');

$bad = $linux;
$bad['linux_health']['updates_available'] = true;
inv_check(inv_throws(fn() => mp_inventory_normalize($bad, 'linux', true)),
    'B5 booleans cannot coerce into health integers');
$bad['linux_health']['updates_available'] = '7';
inv_check(inv_throws(fn() => mp_inventory_normalize($bad, 'linux', true)),
    'B6 numeric strings cannot coerce into health integers');
$bad = $linux;
$bad['linux_health']['load_1m'] = INF;
inv_check(inv_throws(fn() => mp_inventory_normalize($bad, 'linux', true)),
    'B7 non-finite health numbers fail closed');
$bad = $linux;
$bad['linux_health']['memory_available_bytes'] = $bad['linux_health']['memory_total_bytes'] + 1;
inv_check(inv_throws(fn() => mp_inventory_normalize($bad, 'linux', true)),
    'B8 available memory cannot exceed total memory');
$bad = $linux;
$bad['linux_health']['failed_unit_count'] = 0;
inv_check(inv_throws(fn() => mp_inventory_normalize($bad, 'linux', true)),
    'B9 reported failed-unit count cannot understate represented failures');
$bad = $linux;
$bad['linux_health']['architecture'] = 64;
inv_check(inv_throws(fn() => mp_inventory_normalize($bad, 'linux', true)),
    'B9a numeric architecture cannot coerce into a health string');
$bad = $linux;
$bad['linux_health']['logged_in_users'] = [true];
$bad['linux_health']['logged_in_session_count'] = 1;
inv_check(inv_throws(fn() => mp_inventory_normalize($bad, 'linux', true)),
    'B9b boolean usernames cannot coerce into health strings');
$bad = $linux;
$bad['linux_health']['failed_units'][0]['name'] = 123;
inv_check(inv_throws(fn() => mp_inventory_normalize($bad, 'linux', true)),
    'B9c failed-unit fields require literal bounded strings');
$bad = $linux;
$bad['linux_health']['failed_units'][0]['active_state'] = 'invented';
inv_check(inv_throws(fn() => mp_inventory_normalize($bad, 'linux', true)),
    'B9d failed-unit active state uses the closed systemd vocabulary');
$bad = $linux;
$bad['linux_health']['kernel_release'] = "kernel\nforged";
inv_check(inv_throws(fn() => mp_inventory_normalize($bad, 'linux', true)),
    'B9e control characters are refused in versioned health strings');
$bad = $linux;
$bad['linux_health']['failed_units'] = array_fill(0, MP_INVENTORY_MAX_FAILED_UNITS + 1, [
    'name' => 'failed.service', 'active_state' => 'failed', 'sub_state' => 'failed',
]);
$bad['linux_health']['failed_unit_count'] = MP_INVENTORY_MAX_FAILED_UNITS + 1;
inv_check(inv_throws(fn() => mp_inventory_normalize($bad, 'linux', true)),
    'B9f over-limit health lists fail closed rather than silently truncating');

$oversized = [
    'system' => [], 'cpu' => [], 'disks' => [], 'network' => [],
    'software' => array_fill(0, MP_INVENTORY_MAX_SOFTWARE, [
        'name' => str_repeat('n', 256), 'version' => str_repeat('v', 128), 'publisher' => str_repeat('p', 256),
    ]),
];
inv_check(inv_throws(fn() => mp_inventory_normalize($oversized, 'windows', false), LengthException::class),
    'B10 normalized payloads over the storage ceiling fail closed');

ob_start();
render_inventory($normalized, 'linux');
$html = (string)ob_get_clean();
inv_check(str_contains($html, 'Linux host health')
    && str_contains($html, 'Memory available')
    && str_contains($html, 'Available checks and actions depend on the installed agent')
    && str_contains($html, 'permissions set on this device'),
    'C1 Linux rendering distinguishes health evidence from version and permission-dependent actions');
ob_start();
render_inventory($normalized, 'windows');
$windowsHtml = (string)ob_get_clean();
inv_check(!str_contains($windowsHtml, 'Linux host health'),
    'C2 authoritative platform gating hides Linux health on Windows');

$hostile = $normalized;
$hostile['system']['model'] = '<script>alert(1)</script>';
$hostile['network'] = ['scalar', ['name' => ['nested']]];
$hostile['linux_health']['logged_in_users'] = [['nested'], '<img src=x onerror=alert(1)>'];
set_error_handler(static function (int $severity, string $message): never {
    throw new ErrorException($message, 0, $severity);
});
try {
    ob_start();
    render_inventory($hostile, 'linux');
    $hostileHtml = (string)ob_get_clean();
    $renderSafe = !str_contains($hostileHtml, '<script>') && !str_contains($hostileHtml, '<img');
} catch (Throwable $e) {
    if (ob_get_level() > 0) ob_end_clean();
    $renderSafe = false;
} finally {
    restore_error_handler();
}
inv_check($renderSafe, 'C3 renderer tolerates malformed legacy rows and escapes hostile strings');

// Disposable in-memory database: this exercises the same transaction/ownership/token predicates without
// any credential, network, migration, DROP, or possibility of touching Milepost data.
$pdo = new PDO('sqlite::memory:');
$pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
$pdo->setAttribute(PDO::ATTR_DEFAULT_FETCH_MODE, PDO::FETCH_ASSOC);
$pdo->exec('CREATE TABLE tenants (id INTEGER PRIMARY KEY, status TEXT NOT NULL)');
$pdo->exec('CREATE TABLE agents (
    id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL, is_archived INTEGER NOT NULL, auth_token_hash TEXT NOT NULL,
    os_name TEXT NOT NULL, capabilities_json TEXT NULL, agent_version TEXT NOT NULL DEFAULT \'\'
)');
$pdo->exec('CREATE TABLE inventory (agent_id INTEGER PRIMARY KEY, data_json TEXT NOT NULL, updated_at TEXT NOT NULL)');
$pdo->exec("INSERT INTO tenants (id,status) VALUES (1,'active'),(2,'active'),(3,'active')");
$tokenA = str_repeat('a', 64);
$tokenB = str_repeat('b', 64);
$pdo->prepare('INSERT INTO agents (id,tenant_id,is_archived,auth_token_hash,os_name,capabilities_json) VALUES (?,?,?,?,?,?)')
    ->execute([10, 2, 0, $tokenA, 'Ubuntu 24.04 LTS', '["heartbeat_presence","inventory","linux_host_health"]']);
$agent = [
    'id' => 10, 'tenant_id' => 2, 'is_archived' => 0, 'auth_token_hash' => $tokenA,
    'os_name' => 'Ubuntu 24.04 LTS',
    'capabilities_json' => '["heartbeat_presence","inventory","linux_host_health"]',
];
$clean = json_encode($normalized, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
mp_inventory_store($pdo, $agent, 2, $normalized);
inv_check($pdo->query('SELECT data_json FROM inventory WHERE agent_id=10')->fetchColumn() === $clean,
    'D1 active tenant + owned agent + current token commits one inventory snapshot');

$pdo->prepare('UPDATE agents SET auth_token_hash=? WHERE id=10')->execute([$tokenB]);
inv_check(inv_throws(fn() => mp_inventory_store($pdo, $agent, 2, []), TenantLifecycleInvalid::class)
    && $pdo->query('SELECT data_json FROM inventory WHERE agent_id=10')->fetchColumn() === $clean,
    'D2 a rotated token loses the write race and cannot replace stored inventory');
$agent['auth_token_hash'] = $tokenB;
$pdo->prepare('UPDATE agents SET capabilities_json=? WHERE id=10')->execute(['[]']);
inv_check(inv_throws(fn() => mp_inventory_store($pdo, $agent, 2, $normalized), TenantLifecycleInvalid::class)
    && $pdo->query('SELECT data_json FROM inventory WHERE agent_id=10')->fetchColumn() === $clean,
    'D3 locked-row capability clear wins the race and cannot persist stale-authorized Linux health');
$pdo->prepare('UPDATE agents SET capabilities_json=?, os_name=? WHERE id=10')
    ->execute(['["linux_host_health"]', 'Microsoft Windows 11 Pro']);
inv_check(inv_throws(fn() => mp_inventory_store($pdo, $agent, 2, $normalized), TenantLifecycleInvalid::class),
    'D4 locked-row platform change prevents forged Linux health');
$pdo->prepare('UPDATE agents SET os_name=? WHERE id=10')->execute(['Ubuntu 24.04 LTS']);
inv_check(inv_throws(fn() => mp_inventory_store($pdo, $agent, 3, []), TenantLifecycleInvalid::class),
    'D5 cross-tenant ownership mismatch is refused inside the transaction');
$pdo->prepare('UPDATE tenants SET status=? WHERE id=2')->execute(['suspended']);
inv_check(inv_throws(fn() => mp_inventory_store($pdo, $agent, 2, []), TenantLifecycleInvalid::class),
    'D6 a suspended tenant cannot store inventory');
$pdo->prepare('UPDATE tenants SET status=? WHERE id=2')->execute(['active']);
$pdo->prepare('UPDATE agents SET is_archived=1 WHERE id=10')->execute();
inv_check(inv_throws(fn() => mp_inventory_store($pdo, $agent, 2, []), TenantLifecycleInvalid::class),
    'D7 an archived agent cannot store inventory');

// Mac reports share the authenticated inventory route but have an independent capability.
$mac = ['macos_health' => ['schema' => 'milepost.macos_health.v1',
    'uptime_seconds' => 3600, 'memory_total_bytes' => 8589934592,
    'memory_available_bytes' => 4294967296, 'load_1m' => 0.5, 'load_5m' => 0.4,
    'load_15m' => 0.3, 'filevault_enabled' => true, 'sip_enabled' => null,
    'application_firewall_enabled' => false, 'collection_status' => [],
    'invented_private_data' => 'discard']];
$macNormalized = mp_inventory_normalize($mac, 'macos', false, true);
inv_check(!isset($macNormalized['macos_health']['invented_private_data'])
    && $macNormalized['macos_health']['filevault_enabled'] === true,
    'E1 authorized Mac health normalizes without retaining unknown fields');
foreach (['windows', 'linux', 'android', 'unknown'] as $wrongPlatform) {
    inv_check(inv_throws(fn() => mp_inventory_normalize($mac, $wrongPlatform, true, true)),
        'E2 other platforms cannot claim Mac health: ' . $wrongPlatform);
}
inv_check(inv_throws(fn() => mp_inventory_normalize($mac, 'macos', false, false)),
    'E3 Mac health without an advertised capability is refused');
ob_start(); render_inventory($macNormalized, 'macos'); $macHtml = ob_get_clean();
inv_check(str_contains($macHtml, 'Mac health snapshot') && str_contains($macHtml, 'Unknown')
    && str_contains($macHtml, '>Off<') && str_contains($macHtml, '>On<'),
    'E4 Mac renderer distinguishes enabled, disabled and unknown security facts');
ob_start(); render_inventory($macNormalized, 'linux'); $wrongHtml = ob_get_clean();
inv_check(!str_contains($wrongHtml, 'Mac health snapshot'),
    'E5 Mac section never appears on another platform');
$pdo->prepare('UPDATE agents SET is_archived=0, os_name=?, capabilities_json=?, agent_version=? WHERE id=10')
    ->execute(['macOS', '["macos_host_health"]', '0.4.0']);
mp_inventory_store($pdo, $agent, 2, $macNormalized);
$macStored = $pdo->query('SELECT data_json FROM inventory WHERE agent_id=10')->fetchColumn();
$pdo->exec("UPDATE agents SET agent_version='0.3.0' WHERE id=10");
inv_check(inv_throws(fn() => mp_inventory_store($pdo, $agent, 2, $macNormalized), TenantLifecycleInvalid::class)
    && $pdo->query('SELECT data_json FROM inventory WHERE agent_id=10')->fetchColumn() === $macStored,
    'E6a version rollback before the write cannot persist stale Mac health');
$pdo->exec("UPDATE agents SET agent_version='0.4.0' WHERE id=10");
$pdo->prepare('UPDATE agents SET capabilities_json=? WHERE id=10')->execute(['[]']);
inv_check(inv_throws(fn() => mp_inventory_store($pdo, $agent, 2, $macNormalized), TenantLifecycleInvalid::class)
    && $pdo->query('SELECT data_json FROM inventory WHERE agent_id=10')->fetchColumn() === $macStored,
    'E6 capability revocation before the write cannot persist stale Mac health');
$pdo->prepare('UPDATE agents SET capabilities_json=?, os_name=? WHERE id=10')
    ->execute(['["macos_host_health"]', 'Android 16']);
inv_check(inv_throws(fn() => mp_inventory_store($pdo, $agent, 2, $macNormalized), TenantLifecycleInvalid::class),
    'E7 platform changes before the write cannot persist stale Mac health');

$companion = mp_companion_inventory_normalize(['schema'=>'milepost.companion_inventory.v1',
    'installed_version'=>'0.1.16.0', 'installed_checked_at'=>1700000000, 'collected_at'=>1700000001,
    'user_sid'=>'private', 'running_state'=>'reported',
    'running'=>[['version'=>'0.1.15.0','reported_at'=>1700000000,'windows_session'=>2,'logon_sid'=>'private']]]);
inv_check($companion['installed_version'] === '0.1.16.0' && $companion['running'][0]['version'] === '0.1.15.0'
    && !isset($companion['user_sid']) && !isset($companion['running'][0]['logon_sid']), 'F1 installed and loaded versions stay separate; private pipe identities are removed');
$installedOnly = mp_companion_inventory_normalize(['schema'=>'milepost.companion_inventory.v1','installed_version'=>'0.1.16.0','running_state'=>'reported']);
inv_check($installedOnly['running_state'] === 'unknown' && $installedOnly['running'] === [], 'F2 installed version never manufactures a running process');
inv_check(mp_companion_inventory_normalize(null) === null, 'F3 old endpoints have no invented Companion report');
ob_start(); render_inventory(['companion_inventory'=>$companion], 'windows'); $companionHtml = ob_get_clean();
inv_check(str_contains($companionHtml, '0.1.16.0') && str_contains($companionHtml, 'Last reported: 0.1.15.0')
    && str_contains($companionHtml, 'Current running state needs a fresh live report'), 'F4 historical inventory version is labeled as a last report');
ob_start(); render_inventory([], 'windows'); $unknownCompanion = ob_get_clean();
inv_check(str_contains($unknownCompanion, 'Unknown — no fresh process report') && str_contains($unknownCompanion, 'Older agents'), 'F5 missing version report has useful older-agent state');

echo "\n" . ($fail === 0 ? 'INVENTORY TESTS PASSED' : 'INVENTORY TESTS FAILED')
    . " ($pass pass, $fail fail)\n";
exit($fail === 0 ? 0 : 1);
