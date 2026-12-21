<?php
/**
 * Closed, bounded inventory contract shared by every agent platform.
 *
 * Agent inventory is authenticated but still untrusted endpoint input. Normalize it before storage so
 * one compromised or malformed device cannot persist recursive/oversized shapes that later break the
 * detail renderer. The existing Windows/macOS field names remain accepted; Linux adds one versioned,
 * read-only health section.
 */
declare(strict_types=1);

require_once __DIR__ . '/capabilities.php';
require_once __DIR__ . '/macos_health.php';
require_once __DIR__ . '/native_telemetry.php';
require_once __DIR__ . '/computer_clock.php';

const MP_INVENTORY_MAX_ENCODED_BYTES = 1_500_000;
const MP_INVENTORY_MAX_DISKS = 256;
const MP_INVENTORY_MAX_NETWORK = 256;
const MP_INVENTORY_MAX_SOFTWARE = 10_000;
const MP_INVENTORY_MAX_FAILED_UNITS = 50;
const MP_INVENTORY_MAX_USERS = 32;
const MP_INVENTORY_MAX_STATUS_CODES = 32;
const MP_INVENTORY_MAX_UPTIME_SECONDS = 3_155_760_000; // 100 years; rejects absurd/corrupt samples.
const MP_INVENTORY_MAX_LOAD = 1_000_000;
const MP_INVENTORY_MAX_MEMORY_BYTES = 1_152_921_504_606_846_976; // 1 EiB, safely below PHP_INT_MAX.
const MP_INVENTORY_MAX_HEALTH_COUNT = 1_000_000;

/** Optional, endpoint-reported Companion versions; an installed file never proves a running version. */
function mp_companion_inventory_normalize(mixed $value): ?array
{
    if (!is_array($value) || ($value['schema'] ?? null) !== 'milepost.companion_inventory.v1') return null;
    $version = static fn(mixed $v): ?string => is_string($v)
        && preg_match('/^[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}(\.[0-9]{1,5})?$/D', $v) === 1 ? $v : null;
    $stamp = static fn(mixed $v): ?int => is_int($v) && $v > 0 && $v <= 253402300799 ? $v : null;
    $running = [];
    foreach (array_slice(is_array($value['running'] ?? null) ? $value['running'] : [], 0, 64) as $item) {
        if (!is_array($item)) continue;
        $v = $version($item['version'] ?? null); $at = $stamp($item['reported_at'] ?? null);
        $session = $item['windows_session'] ?? null;
        if ($v !== null && $at !== null && is_int($session) && $session > 0)
            $running[] = ['version'=>$v, 'reported_at'=>$at, 'windows_session'=>$session];
    }
    return ['schema'=>'milepost.companion_inventory.v1',
        'installed_version'=>$version($value['installed_version'] ?? null),
        'installed_checked_at'=>$stamp($value['installed_checked_at'] ?? null),
        'collected_at'=>$stamp($value['collected_at'] ?? null),
        'running_state'=>$running === [] ? 'unknown' : 'reported', 'running'=>$running];
}

/** @return array<int,string> */
function mp_linux_health_status_codes(): array
{
    return [
        'os_release_unavailable',
        'hardware_partial',
        'cpu_partial',
        'mounts_partial',
        'network_partial',
        'packages_unavailable',
        'packages_truncated',
        'systemd_unavailable',
        'failed_units_truncated',
        'updates_unknown',
        'reboot_status_unknown',
        'users_unavailable',
        'inventory_truncated',
    ];
}

/** Empty JSON objects decode as []; accept that one list-shaped value as an empty map. */
function mp_inventory_is_map(mixed $value): bool
{
    return is_array($value) && ($value === [] || !array_is_list($value));
}

function mp_inventory_text(mixed $value, int $max): string
{
    if (!is_string($value) && !is_int($value) && !is_float($value) && !is_bool($value)) return '';
    return mb_substr(trim((string)$value), 0, $max);
}

function mp_inventory_number(mixed $value): int|float|string|null
{
    if (is_int($value)) return $value;
    if (is_float($value)) return is_finite($value) ? $value : null;
    if (is_string($value)) {
        $v = trim($value);
        if ($v !== '' && strlen($v) <= 32 && is_numeric($v)) return $v;
    }
    return null;
}

/** Versioned Linux health strings are literal, bounded, valid UTF-8, and free of control bytes. */
function mp_inventory_strict_text(mixed $value, int $maximum, string $field, bool $allowEmpty = false): string
{
    if (!is_string($value) || !mb_check_encoding($value, 'UTF-8')) {
        throw new InvalidArgumentException("inventory $field is invalid");
    }
    if (preg_match('/[\p{Cc}\p{Cf}]/u', $value) === 1) {
        throw new InvalidArgumentException("inventory $field is invalid");
    }
    $text = trim($value);
    if ((!$allowEmpty && $text === '') || mb_strlen($text, 'UTF-8') > $maximum) {
        throw new InvalidArgumentException("inventory $field is invalid");
    }
    return $text;
}

/** Health facts use literal JSON numbers: booleans and numeric strings are not numbers. */
function mp_inventory_bounded_int(mixed $value, int $minimum, int $maximum, string $field): int
{
    if (!is_int($value) || $value < $minimum || $value > $maximum) {
        throw new InvalidArgumentException("inventory $field is invalid");
    }
    return $value;
}

/** @return int|float */
function mp_inventory_bounded_float(mixed $value, float $minimum, float $maximum, string $field): int|float
{
    if ((!is_int($value) && !is_float($value)) || !is_finite((float)$value)
        || (float)$value < $minimum || (float)$value > $maximum) {
        throw new InvalidArgumentException("inventory $field is invalid");
    }
    return $value;
}

/** @param array<string,int> $fields */
function mp_inventory_text_map(mixed $value, array $fields, string $section): array
{
    if (!mp_inventory_is_map($value)) throw new InvalidArgumentException("inventory $section must be an object");
    $out = [];
    foreach ($fields as $key => $max) {
        if (!array_key_exists($key, $value)) continue;
        $text = mp_inventory_text($value[$key], $max);
        if ($text !== '') $out[$key] = $text;
    }
    return $out;
}

/** @param array<string,int> $fields */
function mp_inventory_rows(mixed $value, array $fields, int $maxRows, string $section): array
{
    if (!is_array($value) || !array_is_list($value)) {
        throw new InvalidArgumentException("inventory $section must be a list");
    }
    $out = [];
    foreach (array_slice($value, 0, $maxRows) as $row) {
        if (!mp_inventory_is_map($row)) continue;
        $clean = [];
        foreach ($fields as $key => $max) {
            if (!array_key_exists($key, $row)) continue;
            $text = mp_inventory_text($row[$key], $max);
            if ($text !== '') $clean[$key] = $text;
        }
        foreach (['size_gb', 'free_gb', 'mtu'] as $key) {
            if (!array_key_exists($key, $row)) continue;
            $number = mp_inventory_number($row[$key]);
            if ($number !== null) $clean[$key] = $number;
        }
        if ($clean !== []) $out[] = $clean;
    }
    return $out;
}

/** @return array<string,mixed> */
function mp_linux_health_normalize(mixed $value): array
{
    if (!mp_inventory_is_map($value)) throw new InvalidArgumentException('inventory linux_health must be an object');
    if (($value['schema'] ?? null) !== 'milepost.linux_health.v1') {
        throw new InvalidArgumentException('inventory linux_health schema is unsupported');
    }

    $states = ['running', 'degraded', 'maintenance', 'starting', 'stopping', 'offline', 'unknown'];
    $state = $value['systemd_state'] ?? 'unknown';
    if (!is_string($state) || !in_array($state, $states, true)) {
        throw new InvalidArgumentException('inventory linux_health systemd_state is invalid');
    }

    $failedRaw = $value['failed_units'] ?? [];
    if (!is_array($failedRaw) || !array_is_list($failedRaw)
        || count($failedRaw) > MP_INVENTORY_MAX_FAILED_UNITS) {
        throw new InvalidArgumentException('inventory linux_health.failed_units must be a bounded list');
    }
    $unitStates = ['active', 'reloading', 'inactive', 'failed', 'activating', 'deactivating', 'maintenance', 'unknown'];
    $failedUnits = [];
    foreach ($failedRaw as $index => $row) {
        if (!mp_inventory_is_map($row)) {
            throw new InvalidArgumentException('inventory linux_health.failed_units row is invalid');
        }
        $name = mp_inventory_strict_text($row['name'] ?? null, 256, "linux_health.failed_units.$index.name");
        $active = mp_inventory_strict_text($row['active_state'] ?? null, 32, "linux_health.failed_units.$index.active_state");
        if (!in_array($active, $unitStates, true)) {
            throw new InvalidArgumentException('inventory linux_health failed-unit active state is invalid');
        }
        $failedUnits[] = [
            'name' => $name,
            'active_state' => $active,
            'sub_state' => mp_inventory_strict_text(
                $row['sub_state'] ?? null,
                64,
                "linux_health.failed_units.$index.sub_state",
                true
            ),
        ];
    }
    $reportedFailed = mp_inventory_bounded_int(
        $value['failed_unit_count'] ?? count($failedUnits),
        count($failedUnits),
        MP_INVENTORY_MAX_HEALTH_COUNT,
        'linux_health.failed_unit_count'
    );

    $updates = null;
    if (array_key_exists('updates_available', $value) && $value['updates_available'] !== null) {
        $updates = mp_inventory_bounded_int(
            $value['updates_available'],
            0,
            MP_INVENTORY_MAX_HEALTH_COUNT,
            'linux_health.updates_available'
        );
    }

    $reboot = null;
    if (array_key_exists('reboot_required', $value) && $value['reboot_required'] !== null) {
        if (!is_bool($value['reboot_required'])) {
            throw new InvalidArgumentException('inventory linux_health reboot_required is invalid');
        }
        $reboot = $value['reboot_required'];
    }

    $backend = $value['package_backend'] ?? 'unknown';
    if (!is_string($backend) || !in_array($backend, ['apt', 'unknown'], true)) {
        throw new InvalidArgumentException('inventory linux_health package_backend is invalid');
    }

    $usersRaw = $value['logged_in_users'] ?? [];
    if (!is_array($usersRaw) || !array_is_list($usersRaw) || count($usersRaw) > MP_INVENTORY_MAX_USERS) {
        throw new InvalidArgumentException('inventory linux_health logged_in_users must be a bounded list');
    }
    $users = [];
    foreach ($usersRaw as $index => $user) {
        $name = mp_inventory_strict_text($user, 128, "linux_health.logged_in_users.$index");
        if (!in_array($name, $users, true)) $users[] = $name;
    }

    $sessions = mp_inventory_bounded_int(
        $value['logged_in_session_count'] ?? count($users),
        count($users),
        MP_INVENTORY_MAX_HEALTH_COUNT,
        'linux_health.logged_in_session_count'
    );

    $statusRaw = $value['collection_status'] ?? [];
    if (!is_array($statusRaw) || !array_is_list($statusRaw)
        || count($statusRaw) > MP_INVENTORY_MAX_STATUS_CODES) {
        throw new InvalidArgumentException('inventory linux_health collection_status must be a bounded list');
    }
    $allowedStatus = mp_linux_health_status_codes();
    $status = [];
    foreach ($statusRaw as $index => $code) {
        $code = mp_inventory_strict_text($code, 64, "linux_health.collection_status.$index");
        if (in_array($code, $allowedStatus, true) && !in_array($code, $status, true)) {
            $status[] = $code;
        }
    }

    $out = [
        'schema' => 'milepost.linux_health.v1',
        'systemd_state' => $state,
        'failed_unit_count' => $reportedFailed,
        'failed_units' => $failedUnits,
        'updates_available' => $updates,
        'reboot_required' => $reboot,
        'package_backend' => $backend,
        'logged_in_users' => $users,
        'logged_in_session_count' => $sessions,
        'collection_status' => $status,
    ];

    foreach (['architecture' => 32, 'kernel_release' => 128] as $field => $maximum) {
        if (!array_key_exists($field, $value)) continue;
        $out[$field] = mp_inventory_strict_text($value[$field], $maximum, 'linux_health.' . $field);
    }
    if (array_key_exists('uptime_seconds', $value)) {
        $out['uptime_seconds'] = mp_inventory_bounded_int(
            $value['uptime_seconds'],
            0,
            MP_INVENTORY_MAX_UPTIME_SECONDS,
            'linux_health.uptime_seconds'
        );
    }
    foreach (['load_1m', 'load_5m', 'load_15m'] as $field) {
        if (array_key_exists($field, $value)) {
            $out[$field] = mp_inventory_bounded_float(
                $value[$field],
                0,
                MP_INVENTORY_MAX_LOAD,
                'linux_health.' . $field
            );
        }
    }
    foreach (['memory_total_bytes', 'memory_available_bytes'] as $field) {
        if (array_key_exists($field, $value)) {
            $out[$field] = mp_inventory_bounded_int(
                $value[$field],
                0,
                MP_INVENTORY_MAX_MEMORY_BYTES,
                'linux_health.' . $field
            );
        }
    }
    if (isset($out['memory_total_bytes'], $out['memory_available_bytes'])
        && $out['memory_available_bytes'] > $out['memory_total_bytes']) {
        throw new InvalidArgumentException('inventory linux_health memory availability is invalid');
    }
    return $out;
}

/**
 * Normalize one decoded inventory document. Unknown fields are deliberately discarded.
 *
 * @return array<string,mixed>
 */
function mp_inventory_normalize(
    array $data,
    string $platform = 'unknown',
    bool $linuxHealthAdvertised = false,
    bool $macosHealthAdvertised = false,
    bool $nativeTelemetryAdvertised = false
): array
{
    if (array_is_list($data) && $data !== []) {
        throw new InvalidArgumentException('inventory root must be an object');
    }
    if (isset($data['schema']) && $data['schema'] !== 'milepost.inventory.v1') {
        throw new InvalidArgumentException('inventory schema is unsupported');
    }

    $system = mp_inventory_text_map($data['system'] ?? [], [
        'manufacturer' => 256,
        'model' => 256,
        'serial' => 256,
        'os' => 256,
        'os_build' => 128,
        'uptime' => 64,
        'architecture' => 32,
        'kernel' => 128,
        'domain' => 255,
    ], 'system');
    // Check the complete report before any trimming or truncation could manufacture a valid name.
    foreach (['hostname', 'pending_hostname'] as $field) {
        $value = $data['system'][$field] ?? null;
        if (is_string($value) && preg_match('/\A[A-Za-z0-9-]{1,63}\z/', $value)) $system[$field] = $value;
    }
    $join = $data['system']['join'] ?? null;
    if (in_array($join, ['workgroup','domain','entra','hybrid'], true)) $system['join'] = $join;
    if (array_key_exists('ram_gb', (array)($data['system'] ?? []))) {
        $ram = mp_inventory_number($data['system']['ram_gb']);
        if ($ram !== null) $system['ram_gb'] = $ram;
    }

    $cpu = mp_inventory_text_map($data['cpu'] ?? [], ['name' => 256], 'cpu');
    if (array_key_exists('cores', (array)($data['cpu'] ?? []))) {
        $cores = mp_inventory_number($data['cpu']['cores']);
        if ($cores !== null) $cpu['cores'] = $cores;
    }
    foreach (['load_1m', 'load_5m', 'load_15m'] as $field) {
        if (!array_key_exists($field, (array)($data['cpu'] ?? []))) continue;
        $load = mp_inventory_number($data['cpu'][$field]);
        if ($load !== null) $cpu[$field] = $load;
    }

    $out = [
        'system' => $system,
        'cpu' => $cpu,
        'disks' => mp_inventory_rows(
            $data['disks'] ?? [],
            ['drive' => 256, 'filesystem' => 64, 'label' => 64, 'kind' => 16],
            MP_INVENTORY_MAX_DISKS,
            'disks'
        ),
        'network' => mp_inventory_rows(
            $data['network'] ?? [],
            ['name' => 256, 'ipv4' => 768, 'ipv6' => 1536, 'mac' => 32, 'subnet' => 45],
            MP_INVENTORY_MAX_NETWORK,
            'network'
        ),
        'software' => mp_inventory_rows(
            $data['software'] ?? [],
            ['name' => 256, 'version' => 128, 'publisher' => 256],
            MP_INVENTORY_MAX_SOFTWARE,
            'software'
        ),
    ];
    $clock = mp_computer_clock_normalize($data['computer_clock'] ?? null);
    $companion = mp_companion_inventory_normalize($data['companion_inventory'] ?? null);
    if ($companion !== null && $platform === 'windows') $out['companion_inventory'] = $companion;
    if ($clock !== null) $out['computer_clock'] = $clock;
    if (($data['schema'] ?? null) === 'milepost.inventory.v1') $out = ['schema' => 'milepost.inventory.v1'] + $out;
    if (array_key_exists('linux_health', $data)) {
        if ($platform !== 'linux' || !$linuxHealthAdvertised) {
            throw new InvalidArgumentException('inventory linux_health is not authorized for this agent');
        }
        $out['linux_health'] = mp_linux_health_normalize($data['linux_health']);
    }
    if (array_key_exists('macos_health', $data)) {
        if ($platform !== 'macos' || !$macosHealthAdvertised) {
            throw new InvalidArgumentException('inventory macos_health is not authorized for this agent');
        }
        $out['macos_health'] = mp_macos_health_normalize($data['macos_health']);
    }

    if (array_key_exists('native_telemetry', $data)) {
        if (!in_array($platform, ['linux', 'macos'], true) || !$nativeTelemetryAdvertised) {
            throw new InvalidArgumentException('inventory native telemetry is not authorized for this agent');
        }
        $out['native_telemetry'] = mp_native_telemetry_normalize($data['native_telemetry']);
    }
    $encoded = json_encode($out, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
    if (strlen($encoded) > MP_INVENTORY_MAX_ENCODED_BYTES) {
        throw new LengthException('normalized inventory exceeds storage limit');
    }
    return $out;
}

// Sync a validated reported hostname, preserving custom display names and auditing changes.
function mp_inventory_hostname_sync(PDO $pdo, array $agentRow, array $system): bool
{
    $name = $system['hostname'] ?? null;
    if (!is_string($name) || !preg_match('/\A[A-Za-z0-9-]{1,63}\z/', $name)) return false;
    $id = (int)$agentRow['id'];
    $tenant = tenant_require();
    // Ingest already holds the agent lock. Standalone callers lock only the agent.
    $standalone = !$pdo->inTransaction();
    $sync = static function (PDO $pdo) use ($tenant, $id, $name, $standalone): bool {
        $lock = $standalone && $pdo->getAttribute(PDO::ATTR_DRIVER_NAME) === 'mysql' ? ' FOR UPDATE' : '';
        $select = $pdo->prepare('SELECT hostname, display_name, enroll_key_id, client_id
            FROM agents WHERE id=? AND tenant_id=? AND is_archived=0' . $lock);
        $select->execute([$id, $tenant]);
        $row = $select->fetch(PDO::FETCH_ASSOC);
        if (!$row || strcasecmp($name, $row['hostname']) === 0) return false;
        $display = $row['display_name'];
        $prefix = '';
        if ($row['enroll_key_id'] !== null) {
            // Enrollment takes key then agent. A consistent read here avoids the reverse lock order.
            $key = $pdo->prepare('SELECT name_prefix FROM enrollment_keys WHERE id=? AND client_id=?');
            $key->execute([$row['enroll_key_id'], $row['client_id']]);
            $prefix = (string)$key->fetchColumn();
        }
        if ($display === $prefix . $row['hostname']) $display = $prefix . $name;
        $update = $pdo->prepare('UPDATE agents SET hostname=?, display_name=? WHERE id=? AND tenant_id=? AND is_archived=0');
        $update->execute([$name, $display, $id, $tenant]);
        if ($update->rowCount() !== 1) throw new TenantLifecycleInvalid('inventory agent ownership changed');
        mp_audit_write($pdo, $tenant, null, $id, 'computer_hostname_changed',
            "from={$row['hostname']} to=$name", client_ip(), true);
        return true;
    };
    return $standalone ? mp_active_tenant_write($pdo, $tenant, $sync) : $sync($pdo);
}

/**
 * Store inventory only while the tenant, endpoint ownership, archive state, and presented bearer
 * credential are still current. The lock order matches enrollment/heartbeat and tenant reclaim.
 */
function mp_inventory_store(PDO $pdo, array $agent, int $tenantId, array $normalized): void
{
    $agentId = (int)($agent['id'] ?? 0);
    $tokenHash = (string)($agent['auth_token_hash'] ?? '');
    if ($agentId <= 0 || $tenantId <= 0 || preg_match('/^[a-f0-9]{64}$/D', $tokenHash) !== 1) {
        throw new TenantLifecycleInvalid('inventory agent identity is invalid');
    }
    $cleanJson = json_encode($normalized, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
    if (strlen($cleanJson) > MP_INVENTORY_MAX_ENCODED_BYTES) {
        throw new LengthException('normalized inventory exceeds storage limit');
    }
    $containsLinuxHealth = array_key_exists('linux_health', $normalized);
    $containsMacosHealth = array_key_exists('macos_health', $normalized);
    $containsNativeTelemetry = array_key_exists('native_telemetry', $normalized);

    mp_active_tenant_write($pdo, $tenantId, static function (PDO $transactionPdo) use (
        $agentId, $tenantId, $tokenHash, $cleanJson, $containsLinuxHealth, $containsMacosHealth, $containsNativeTelemetry, $normalized
    ): void {
        // Minimum authorization projection only. Inventory never needs remote credentials or any other
        // secret-bearing agent columns in memory; current schema derives platform from os_name.
        if ((string)$transactionPdo->getAttribute(PDO::ATTR_DRIVER_NAME) === 'sqlite') {
            $owner = $transactionPdo->prepare(
                'SELECT id, os_name, capabilities_json, agent_version FROM agents
                 WHERE id = ? AND tenant_id = ? AND is_archived = 0 AND auth_token_hash = ?'
            );
        } else {
            $owner = $transactionPdo->prepare(
                'SELECT id, os_name, capabilities_json, agent_version FROM agents
                 WHERE id = ? AND tenant_id = ? AND is_archived = 0 AND auth_token_hash = ? FOR UPDATE'
            );
        }
        if (!$owner instanceof PDOStatement
            || $owner->execute([$agentId, $tenantId, $tokenHash]) !== true) {
            throw new TenantLifecycleInvalid('inventory agent ownership changed');
        }
        $currentAgent = $owner->fetch(PDO::FETCH_ASSOC);
        if (!is_array($currentAgent)) throw new TenantLifecycleInvalid('inventory agent ownership changed');
        if ($containsLinuxHealth && !mp_agent_supports_capability($currentAgent, 'linux_host_health')) {
            throw new TenantLifecycleInvalid('inventory Linux health authorization changed');
        }
        if ($containsMacosHealth && !mp_agent_supports_capability($currentAgent, 'macos_host_health')) {
            throw new TenantLifecycleInvalid('inventory Mac health authorization changed');
        }
        if ($containsNativeTelemetry && !mp_agent_supports_capability($currentAgent, 'native_telemetry_' . mp_agent_platform($currentAgent))) {
            throw new TenantLifecycleInvalid('inventory native telemetry authorization changed');
        }

        if ((string)$transactionPdo->getAttribute(PDO::ATTR_DRIVER_NAME) === 'sqlite') {
            $store = $transactionPdo->prepare(
                'INSERT INTO inventory (agent_id, data_json, updated_at) VALUES (?,?,CURRENT_TIMESTAMP)
                 ON CONFLICT(agent_id) DO UPDATE SET data_json=excluded.data_json, updated_at=CURRENT_TIMESTAMP'
            );
        } else {
            $store = $transactionPdo->prepare(
                'INSERT INTO inventory (agent_id, data_json, updated_at) VALUES (?,?,NOW())
                 ON DUPLICATE KEY UPDATE data_json = VALUES(data_json), updated_at = NOW()'
            );
        }
        if (!$store instanceof PDOStatement || $store->execute([$agentId, $cleanJson]) !== true) {
            throw new RuntimeException('inventory write failed');
        }
        if (isset($normalized['system']['hostname'])) {
            mp_inventory_hostname_sync($transactionPdo, $currentAgent, $normalized['system']);
        }
    });
}
