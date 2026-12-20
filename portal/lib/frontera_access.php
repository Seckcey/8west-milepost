<?php
declare(strict_types=1);

require_once __DIR__ . '/tenancy.php';
require_once __DIR__ . '/capabilities.php';

/**
 * Read managed support eligibility on the primary connection outside a caller transaction.
 * Supply the actor and tenant from the authenticated scope. This result is not a grant.
 *
 * @return array{tenant_id:int,client_id:int,agent_id:int,user_id:int,role:'admin'|'tech'}|null
 */
function mp_frontera_managed_access_eligibility(
    PDO $pdo,
    mixed $userId,
    mixed $tenantId,
    mixed $clientId,
    mixed $agentId
): ?array {
    foreach ([$userId, $tenantId, $clientId, $agentId] as $id) {
        if (!is_int($id) || $id < 1) {
            return null;
        }
    }

    $row = mp_frontera_staff_enrollment($pdo, $userId, $tenantId, $agentId, $clientId);
    return $row === null ? null : [
        'tenant_id' => $tenantId,
        'client_id' => $clientId,
        'agent_id' => $agentId,
        'user_id' => $userId,
        'role' => $row['staff_role'],
    ];
}

/**
 * Read the current staff and enrollment together. A null client asks the primary to resolve it
 * from the scoped computer. The returned row is server-side only.
 */
function mp_frontera_staff_enrollment(
    PDO $pdo,
    int $userId,
    int $tenantId,
    int $agentId,
    ?int $clientId = null,
    bool $liveFields = false,
    bool $supportFields = false
): ?array {
    // A caller transaction may hold a read view from before a suspension or reassignment.
    if ($userId < 1 || $tenantId < 1 || $agentId < 1 || ($clientId !== null && $clientId < 1)
        || $pdo->inTransaction()) {
        return null;
    }
    try {
        if (tenant_require() !== $tenantId) {
            return null;
        }
    } catch (TenantScopeMissing) {
        return null;
    }

    $fields = 'a.os_name, a.agent_uid, a.auth_token_hash, a.enrolled_at';
    if ($supportFields) {
        $fields .= ', a.agent_version, a.capabilities_json';
    }
    if ($liveFields) {
        $fields .= ', a.id, a.tenant_id, a.client_id, a.last_seen_at, a.heartbeat_secs, a.display_name, a.hostname';
    }
    $row = tenant_query($pdo,
        "SELECT $fields, u.role AS staff_role
           FROM agents a
           JOIN clients c ON c.id = a.client_id AND c.tenant_id = a.tenant_id
           JOIN tenants t ON t.id = a.tenant_id
           JOIN users u ON u.id = ? AND u.tenant_id = a.tenant_id
          WHERE a.tenant_id = ? AND a.id = ? AND a.client_id = COALESCE(?, a.client_id)
            AND t.status = 'active' AND u.is_active = 1 AND u.removed_at IS NULL
            AND a.is_archived = 0 AND a.isolated = 0",
        [$userId, $tenantId, $agentId, $clientId], $tenantId)->fetch(PDO::FETCH_ASSOC);
    if (!$row || !in_array($row['staff_role'], ['admin', 'tech'], true) || !mp_frontera_enrolled_windows($row)) {
        return null;
    }
    return $row;
}

/** The caller has already authenticated the bearer with require_agent() and bound its tenant. */
function mp_frontera_device_enrollment(PDO $pdo, int $tenantId, array $authenticated, bool $release = false): ?array
{
    $agentId = (int)($authenticated['id'] ?? 0);
    $tokenHash = $authenticated['auth_token_hash'] ?? null;
    if ($agentId < 1 || !is_string($tokenHash) || $pdo->inTransaction() || tenant_require() !== $tenantId) {
        return null;
    }
    $extra = $release ? ', a.agent_version, a.capabilities_json' : '';
    $row = tenant_query($pdo,
        "SELECT a.id, a.tenant_id, a.client_id, a.os_name, a.agent_uid, a.auth_token_hash,
                a.enrolled_at, a.last_seen_at, a.heartbeat_secs $extra
           FROM agents a
           JOIN clients c ON c.id = a.client_id AND c.tenant_id = a.tenant_id
           JOIN tenants t ON t.id = a.tenant_id
          WHERE a.tenant_id = ? AND a.id = ? AND a.auth_token_hash = ?
            AND t.status = 'active' AND a.is_archived = 0 AND a.isolated = 0",
        [$tenantId, $agentId, $tokenHash], $tenantId)->fetch(PDO::FETCH_ASSOC);
    return $row && mp_frontera_enrolled_windows($row) && hash_equals($tokenHash, $row['auth_token_hash'])
        ? $row : null;
}

function mp_frontera_enrolled_windows(array $row): bool
{
    if (mp_agent_platform($row) !== 'windows') {
        return false;
    }
    $uid = $row['agent_uid'] ?? null;
    $hash = $row['auth_token_hash'] ?? null;
    $enrolledAt = $row['enrolled_at'] ?? null;
    if (!is_string($uid) || preg_match('/\A[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\z/i', $uid) !== 1
        || $uid === '00000000-0000-0000-0000-000000000000'
        || !is_string($hash) || preg_match('/\A[0-9a-f]{64}\z/', $hash) !== 1 || $hash === str_repeat('0', 64)
        || !is_string($enrolledAt) || preg_match('/\A[1-9][0-9]{3}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}\z/', $enrolledAt) !== 1) {
        return false;
    }
    $enrolledTime = strtotime($enrolledAt . ' UTC');
    return $enrolledTime !== false && $enrolledTime <= time() && gmdate('Y-m-d H:i:s', $enrolledTime) === $enrolledAt;
}

/** Resolve the current binding from an eligible row. Nothing here grants or authenticates access. */
function mp_frontera_device_identity(array $row): ?array
{
    $tenantId = (int)($row['tenant_id'] ?? 0);
    $clientId = (int)($row['client_id'] ?? 0);
    $agentId = (int)($row['id'] ?? 0);
    if (PHP_INT_SIZE < 8 || min($tenantId, $clientId, $agentId) < 1) {
        return null;
    }
    // Reattachment and token resets both replace the credential, even when enrolled_at is unchanged.
    $digest = hash('sha256', implode("\n", [
        'milepost-frontera-generation-v1', $tenantId, $clientId, $agentId, $row['auth_token_hash'],
    ]));
    return [
        'tenant_id' => $tenantId,
        'client_id' => $clientId,
        'agent_id' => $agentId,
        'generation' => hexdec(substr($digest, 0, 15)) + 1,
    ];
}

function mp_frontera_staff_identity(array $row, int $userId): ?array
{
    $device = mp_frontera_device_identity($row);
    return $device === null ? null : $device + ['user_id' => $userId, 'role' => $row['staff_role']];
}

/** Reject a future or malformed heartbeat before applying Milepost's ordinary online window. */
function mp_frontera_agent_online(array $row): bool
{
    $seen = $row['last_seen_at'] ?? null;
    $seenAt = is_string($seen) ? strtotime($seen . ' UTC') : false;
    return $seenAt !== false && $seenAt <= time() && agent_is_online($row);
}

/** A pilot nominates exactly one enrolled destination and one staff actor. */
function mp_frontera_valid_nomination(mixed $pilot): bool
{
    if (!is_array($pilot) || count($pilot) !== 4) {
        return false;
    }
    foreach (['tenant_id', 'client_id', 'agent_id', 'staff_user_id'] as $field) {
        if (!is_int($pilot[$field] ?? null) || $pilot[$field] < 1) {
            return false;
        }
    }
    return true;
}

/** Null means the legacy bridge has no nomination. False means an explicit pilot is ineligible. */
function mp_frontera_staff_nomination(mixed $settings): array|false|null
{
    if (!is_array($settings)) {
        return null;
    }
    $key = array_key_exists('managed_pilot', $settings) ? 'managed_pilot' : 'session_pilot';
    if (!array_key_exists($key, $settings)) {
        return null;
    }
    $pilot = $settings[$key];
    return ($settings['managed_preview'] ?? null) === true && mp_frontera_valid_nomination($pilot) ? $pilot : false;
}

function mp_frontera_staff_nomination_matches(array|false|null $nomination, array $staff): bool
{
    return $nomination === null || (is_array($nomination)
        && $nomination['tenant_id'] === $staff['tenant_id'] && $nomination['client_id'] === $staff['client_id']
        && $nomination['agent_id'] === $staff['agent_id'] && $nomination['staff_user_id'] === $staff['user_id']);
}

/** The loaded settings and the on-disk revision must survive the same bridge exchange. */
function mp_frontera_staff_config_current(mixed $settings, ?string $revision): bool
{
    return $revision !== null && cfg('frontera', []) === $settings && mp_frontera_wfh_config_revision() === $revision;
}

/**
 * Build a discovery offer after a successful Windows core heartbeat for the nominated device.
 *
 * @return array{contract:'frontera-managed-v1',generation:int,ttl_seconds:90}|null
 */
function mp_frontera_heartbeat_offer(PDO $pdo, array $authenticated, array $pilot): ?array
{
    if (!mp_frontera_valid_nomination($pilot)) {
        return null;
    }
    if ((int)($authenticated['tenant_id'] ?? 0) !== $pilot['tenant_id']
        || (int)($authenticated['client_id'] ?? 0) !== $pilot['client_id']
        || (int)($authenticated['id'] ?? 0) !== $pilot['agent_id']
        || (int)($authenticated['isolated'] ?? 1) !== 0
        || !is_string($authenticated['auth_token_hash'] ?? null)) {
        return null;
    }

    // Read staff eligibility and the device together from the primary after the heartbeat commits.
    $current = mp_frontera_staff_enrollment($pdo, $pilot['staff_user_id'], $pilot['tenant_id'],
        $pilot['agent_id'], $pilot['client_id'], liveFields: true);
    if ($current === null || !hash_equals($authenticated['auth_token_hash'], $current['auth_token_hash'])
        || !mp_frontera_agent_online($current)) {
        return null;
    }
    $device = mp_frontera_device_identity($current);
    return $device === null ? null : [
        'contract' => 'frontera-managed-v1',
        'generation' => $device['generation'],
        'ttl_seconds' => 90,
    ];
}

/**
 * Advertise session support to the nominated device. A discovery offer carries no authorization.
 *
 * @return array{contract:'frontera-session-v1',generation:int,ttl_seconds:90,assigned_enabled:bool}|null
 */
function mp_frontera_session_heartbeat_offer(PDO $pdo, array $authenticated, array $settings): ?array
{
    $pilot = $settings['session_pilot'] ?? null;
    if (!is_array($pilot) || ($settings['managed_preview'] ?? null) !== true
        || array_key_exists('managed_pilot', $settings) || cfg('frontera', []) !== $settings) {
        return null;
    }
    $revision = mp_frontera_wfh_config_revision();
    $bridge = mp_frontera_bridge_config();
    if ($revision === null || ($bridge['managed_preview'] ?? null) !== true) {
        return null;
    }
    $assignedEnabled = mp_frontera_wfh_bridge_config() !== null;
    $offer = mp_frontera_heartbeat_offer($pdo, $authenticated, $pilot);
    if ($offer === null || cfg('frontera', []) !== $settings || mp_frontera_wfh_config_revision() !== $revision) {
        return null;
    }
    return [
        'contract' => 'frontera-session-v1',
        'generation' => $offer['generation'],
        'ttl_seconds' => $offer['ttl_seconds'],
        'assigned_enabled' => $assignedEnabled,
    ];
}

/** This browser value detects a change of selection. The server must still reauthorize the operation. */
function mp_frontera_staff_target(array $staff, string $origin, string $binding): string
{
    return hash('sha256', implode("\n", [
        'milepost-frontera-selection-v1', $staff['tenant_id'], $staff['client_id'], $staff['agent_id'],
        $staff['generation'], $staff['user_id'], $staff['role'], $origin, $binding,
    ]));
}

/** @return array{state:'ready'|'offline'|'unavailable'|'waiting',target:?string}|null */
function mp_frontera_staff_status(PDO $pdo, int $userId, int $tenantId, int $clientId, int $agentId): ?array
{
    require_once __DIR__ . '/frontera_bridge.php';
    $settings = cfg('frontera', []);
    $nomination = mp_frontera_staff_nomination($settings);
    if (!mp_frontera_staff_nomination_matches($nomination, [
        'tenant_id' => $tenantId, 'client_id' => $clientId, 'agent_id' => $agentId, 'user_id' => $userId,
    ])) {
        return null;
    }
    $revision = mp_frontera_wfh_config_revision();
    $config = mp_frontera_bridge_config();
    $unavailable = ['state' => 'unavailable', 'target' => null];
    if ($config === null || $revision === null) {
        return $unavailable;
    }
    try {
        $row = mp_frontera_staff_enrollment($pdo, $userId, $tenantId, $agentId, $clientId, liveFields: true);
        $staff = $row === null ? null : mp_frontera_staff_identity($row, $userId);
        if ($staff === null) {
            return $nomination === null ? $unavailable : null;
        }
        if (!mp_frontera_agent_online($row)) {
            return ['state' => 'offline', 'target' => null];
        }
        if (!mp_frontera_staff_config_current($settings, $revision)) {
            return $nomination === null ? $unavailable : null;
        }
        $reply = mp_frontera_bridge_call($config, 'status', $staff);
        $fresh = mp_frontera_staff_enrollment($pdo, $userId, $tenantId, $agentId, $clientId, liveFields: true);
        if ($fresh === null || mp_frontera_staff_identity($fresh, $userId) !== $staff
            || !mp_frontera_agent_online($fresh) || !mp_frontera_staff_config_current($settings, $revision)) {
            return $nomination === null ? $unavailable : null;
        }
        return [
            'state' => $reply['state'],
            'target' => $reply['state'] === 'ready'
                ? mp_frontera_staff_target($staff, $config['origin'], $reply['binding']) : null,
        ];
    } catch (PDOException | TenantScopeMissing) {
        // Optional Frontera readiness is independent of the computer page and RustDesk.
        return $unavailable;
    }
}

/** Optional outcome record. Audit storage cannot prevent a Stop or change an observed outcome. */
function mp_frontera_audit_outcome(PDO $pdo, int $tenantId, ?int $userId, int $agentId, string $action): void
{
    try {
        mp_audit_write($pdo, $tenantId, $userId, $agentId, $action, '', null, true);
    } catch (RuntimeException) {
        error_log('[milepost] Frontera audit unavailable for ' . $action);
    }
}

/** Same proxy-aware scheme convention as enforce_https(), with no redirect for a POST. */
function mp_frontera_is_https(): bool
{
    return (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
        || ($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https';
}
