<?php
declare(strict_types=1);

require_once __DIR__ . '/frontera_access.php';
require_once __DIR__ . '/frontera_tunnel_bridge.php';
require_once __DIR__ . '/frontera_fleet.php';

const MP_FRONTERA_TUNNEL_PROFILE_KEY = 'staff_tunnel_v2';
const MP_FRONTERA_TUNNEL_NOT_AVAILABLE = 'Frontera is not available on this computer right now.';
// The v1 Windows reader requires an integer even for a revocable standing approval.
const MP_FRONTERA_V1_TIME_CEILING = 253402300799;

/**
 * The one computer that may have sessions which follow its Windows screen. An operator writes it into the protected profile,
 * and no page can. It names a computer of the profile itself, so adding a computer never includes it. Anything missing or
 * wrong means off and leaves the rest of the profile as it is.
 *
 * @param array<int,int> $clients The client of each computer in the profile.
 */
function mp_frontera_tunnel_console_pilot(mixed $pilot, array $clients): ?array
{
    return is_array($pilot) && mp_frontera_tunnel_require_exact_fields($pilot, [
        'enabled', 'client_id', 'agent_id', 'enrollment_generation', 'candidate_sha256',
    ]) && $pilot['enabled'] === true
        && mp_frontera_tunnel_positive_id($pilot['agent_id'])
        && mp_frontera_tunnel_positive_id($pilot['client_id'])
        && ($clients[$pilot['agent_id']] ?? null) === $pilot['client_id']
        && mp_frontera_tunnel_positive_id($pilot['enrollment_generation'])
        && $pilot['enrollment_generation'] <= (1 << 60)
        && mp_frontera_tunnel_sha256_hex($pilot['candidate_sha256']) ? $pilot : null;
}

/**
 * Evaluate and normalize the frontera.staff_tunnel_v2 profile without global state.
 *
 * Status values:
 * - 'disabled': v2 is absent or explicitly enabled=false with no mixed v1 keys (existing v1 unaffected)
 * - 'mixed': staff_tunnel_v2 coexists with legacy/v1 frontera keys or credentials (fail closed)
 * - 'invalid': v2 is present/selected with malformed fields, bad endpoints, or mismatched base_url (fail closed)
 * - 'enabled': v2 is explicitly enabled and strictly valid
 *
 * @return array{status:'disabled'|'mixed'|'invalid'|'enabled',config:?array}
 */
function mp_frontera_tunnel_validate_profile(mixed $fronteraSettings, mixed $baseUrl): array
{
    if (!is_array($fronteraSettings)) {
        return ['status' => 'invalid', 'config' => null];
    }
    if (!array_key_exists(MP_FRONTERA_TUNNEL_PROFILE_KEY, $fronteraSettings)) {
        return ['status' => 'disabled', 'config' => null];
    }
    if (count($fronteraSettings) !== 1) {
        return ['status' => 'mixed', 'config' => null];
    }

    $v2 = $fronteraSettings[MP_FRONTERA_TUNNEL_PROFILE_KEY];
    if (!is_array($v2) || array_is_list($v2)
        || !array_key_exists('enabled', $v2) || !is_bool($v2['enabled'])) {
        return ['status' => 'invalid', 'config' => null];
    }

    $allowedKeys = [
        'enabled' => true,
        'tenant_id' => true,
        'client_id' => true,
        'agent_id' => true,
        'staff_user_id' => true,
        'additional_devices' => true,
        'support_approvals' => true,
        'console_pilot' => true,
        'fleet' => true,
        'viewer_origin' => true,
        'host_origin' => true,
        'host_socket_target' => true,
        'admin_origin' => true,
        'secret' => true,
        'asset_js_sha256' => true,
        'asset_css_sha256' => true,
    ];
    foreach (array_keys($v2) as $key) {
        if (!is_string($key) || !isset($allowedKeys[$key])) {
            return ['status' => 'invalid', 'config' => null];
        }
    }

    if ($v2['enabled'] === false) {
        return ['status' => 'disabled', 'config' => null];
    }

    if (array_key_exists('fleet', $v2) && !mp_fleet_valid_profile($v2['fleet'])) {
        return ['status' => 'invalid', 'config' => null];
    }
    $nomination = [
        'tenant_id' => $v2['tenant_id'] ?? null,
        'client_id' => $v2['client_id'] ?? null,
        'agent_id' => $v2['agent_id'] ?? null,
        'staff_user_id' => $v2['staff_user_id'] ?? null,
    ];
    if (PHP_INT_SIZE < 8 || !mp_frontera_valid_nomination($nomination)) {
        return ['status' => 'invalid', 'config' => null];
    }

    $devices = array_key_exists('additional_devices', $v2) ? $v2['additional_devices'] : [];
    if (!is_array($devices) || !array_is_list($devices) || count($devices) > 63) {
        return ['status' => 'invalid', 'config' => null];
    }
    $seen = [$nomination['agent_id'] => true];
    foreach ($devices as $device) {
        if (!is_array($device) || !mp_frontera_tunnel_require_exact_fields($device, ['client_id', 'agent_id'])
            || !mp_frontera_tunnel_positive_id($device['agent_id'])
            || !mp_frontera_tunnel_positive_id($device['client_id'])
            || isset($seen[$device['agent_id']])) {
            return ['status' => 'invalid', 'config' => null];
        }
        $seen[$device['agent_id']] = true;
    }

    // An operator records the reference to an explicit customer approval in the
    // protected profile. Neither the nomination nor an agent request can create one.
    $approvals = array_key_exists('support_approvals', $v2) ? $v2['support_approvals'] : [];
    if (!is_array($approvals) || !array_is_list($approvals) || count($approvals) > count($seen)) {
        return ['status' => 'invalid', 'config' => null];
    }
    $clients = [$nomination['agent_id'] => $nomination['client_id']];
    foreach ($devices as $device) {
        $clients[$device['agent_id']] = $device['client_id'];
    }
    $approved = [];
    foreach ($approvals as $approval) {
        if (!is_array($approval) || !mp_frontera_tunnel_require_exact_fields($approval, [
            'tenant_id', 'client_id', 'agent_id', 'enrollment_generation', 'staff_user_id', 'role',
            'scope', 'approval_ref', 'valid_from', 'expires_at',
        ]) || !mp_frontera_tunnel_positive_id($approval['agent_id'])
            || !isset($clients[$approval['agent_id']]) || isset($approved[$approval['agent_id']])
            || $approval['tenant_id'] !== $nomination['tenant_id']
            || $approval['client_id'] !== $clients[$approval['agent_id']]
            || $approval['staff_user_id'] !== $nomination['staff_user_id']
            || !mp_frontera_tunnel_positive_id($approval['enrollment_generation'])
            || $approval['enrollment_generation'] > (1 << 60)
            || !in_array($approval['role'], ['admin', 'tech'], true)
            || $approval['scope'] !== 'screen_and_control'
            || !is_string($approval['approval_ref'])
            || !preg_match('/\A[a-zA-Z0-9][a-zA-Z0-9_.-]{0,95}\z/', $approval['approval_ref'])
            || !mp_frontera_tunnel_positive_id($approval['valid_from'])
            || $approval['valid_from'] >= MP_FRONTERA_V1_TIME_CEILING
            || ($approval['expires_at'] !== 'until_revoked' && (
                !mp_frontera_tunnel_positive_id($approval['expires_at'])
                || $approval['expires_at'] <= $approval['valid_from']
                || $approval['expires_at'] > MP_FRONTERA_V1_TIME_CEILING))) {
            return ['status' => 'invalid', 'config' => null];
        }
        $approved[$approval['agent_id']] = true;
    }

    $normalizedBaseUrl = mp_frontera_tunnel_normalize_base_url($baseUrl);
    $endpoints = mp_frontera_tunnel_validate_endpoints($v2);
    $secret = $v2['secret'] ?? null;
    if ($normalizedBaseUrl === null || $endpoints === null
        || $endpoints['viewer_origin'] !== $normalizedBaseUrl
        || !mp_frontera_tunnel_sha256_hex($secret)) {
        return ['status' => 'invalid', 'config' => null];
    }

    $assetJs = $v2['asset_js_sha256'] ?? null;
    $assetCss = $v2['asset_css_sha256'] ?? null;
    if (($assetJs !== null && !mp_frontera_tunnel_sha256_hex($assetJs))
        || ($assetCss !== null && !mp_frontera_tunnel_sha256_hex($assetCss))) {
        return ['status' => 'invalid', 'config' => null];
    }

    $pilot = mp_frontera_tunnel_console_pilot($v2['console_pilot'] ?? null, $clients);
    return [
        'status' => 'enabled',
        'config' => [
            'enabled' => true,
            'tenant_id' => $nomination['tenant_id'],
            'client_id' => $nomination['client_id'],
            'agent_id' => $nomination['agent_id'],
            'staff_user_id' => $nomination['staff_user_id'],
            'viewer_origin' => $endpoints['viewer_origin'],
            'host_origin' => MP_FRONTERA_TUNNEL_HOST_ORIGIN,
            'host_socket_target' => $endpoints['host_socket_target'],
            'admin_origin' => $endpoints['admin_origin'],
            'secret' => $secret,
            'asset_js_sha256' => $assetJs,
            'asset_css_sha256' => $assetCss,
            ...($devices === [] ? [] : ['additional_devices' => $devices]),
            ...($approvals === [] ? [] : ['support_approvals' => $approvals]),
            ...(isset($v2['fleet']) ? ['fleet' => $v2['fleet']] : []),
            ...($pilot === null ? [] : ['console_pilot' => $pilot]),
        ],
    ];
}

/** @return array{status:'disabled'|'mixed'|'invalid'|'enabled',config:?array} */
function mp_frontera_tunnel_profile(): array
{
    if (!function_exists('cfg')) {
        return ['status' => 'invalid', 'config' => null];
    }
    return mp_frontera_tunnel_validate_profile(cfg('frontera', []), cfg('base_url', ''));
}

// Resolve only against a validated profile and the current primary-database
// enrollment, before deriving the registration generation. This is never a bearer.
function mp_frontera_tunnel_support_approval(array $config, array $staff, int $now): ?array
{
    foreach ($config['support_approvals'] ?? [] as $approval) {
        if ($approval['tenant_id'] === $staff['tenant_id'] && $approval['client_id'] === $staff['client_id']
            && $approval['agent_id'] === $staff['agent_id'] && $approval['staff_user_id'] === $staff['user_id']
            && $approval['enrollment_generation'] === $staff['generation'] && $approval['role'] === $staff['role']
            && $approval['valid_from'] <= $now
            && ($approval['expires_at'] === 'until_revoked' || $now < $approval['expires_at'])) {
            return $approval;
        }
    }
    return null;
}

function mp_frontera_tunnel_receipt_expiry(array $approval): int
{
    return $approval['expires_at'] === 'until_revoked' ? MP_FRONTERA_V1_TIME_CEILING : $approval['expires_at'];
}

// The device can independently reconstruct this commitment from the approved
// fields and its authenticated challenge without receiving the approval reference.
// A session that follows the Windows screen has a transcript of its own, with the payload and the approved installation.
function mp_frontera_tunnel_policy_digest(array $approval, ?array $console = null): string
{
    return hash('sha256', implode("\n", [
        $console === null ? 'frontera-staff-policy-v1' : 'frontera-staff-policy-console-v1',
        $approval['tenant_id'], $approval['client_id'], $approval['agent_id'],
        $approval['enrollment_generation'], $approval['staff_user_id'], $approval['role'], $approval['scope'],
        hash('sha256', $approval['approval_ref']), $approval['valid_from'], mp_frontera_tunnel_receipt_expiry($approval),
        ...($console === null ? [] : [$console['payload'], $console['candidate_sha256']]),
    ]));
}

function mp_frontera_tunnel_policy_generation(array $approval, ?array $console = null): int
{
    return hexdec(substr(mp_frontera_tunnel_policy_digest($approval, $console), 0, 15)) + 1;
}

/** The approval that counts for this enrollment right now, when the Agent can check it. */
function mp_frontera_tunnel_row_approval(array $config, array $row, array $staff): ?array
{
    return isset($config['support_approvals']) && mp_agent_supports_capability($row, 'frontera_support_v1')
        ? mp_frontera_tunnel_support_approval($config, $staff, time()) : null;
}

/**
 * Whether sessions on this computer follow its Windows screen. Null when nobody chose it for that, or its Agent cannot do it.
 * 'withdrawn' when the standing approval or the enrollment no longer fits. Both leave everything as it is without the pilot.
 * 'mismatch' when other parts are installed than the approved ones, or a retired payload is claimed. Then there is no
 * Frontera session of any kind.
 *
 * @param array $staff The identity with the enrollment's own generation.
 * @return array{payload:string,candidate_sha256:string}|'withdrawn'|'mismatch'|null
 */
function mp_frontera_tunnel_console_standing(array $config, array $row, array $staff): array|string|null
{
    $pilot = $config['console_pilot'] ?? null;
    if ($pilot === null) return null;
    $stored = json_decode((string)($row['capabilities_json'] ?? ''), true);
    if (is_array($stored) && (mp_frontera_console_retired($stored) || in_array(MP_FRONTERA_CONSOLE_REJECTED, $stored, true))) {
        return 'mismatch';
    }
    $payload = 'frontera_console_v2';
    if (!mp_agent_supports_capability($row, $payload)) return null;
    $approval = mp_frontera_tunnel_row_approval($config, $row, $staff);
    if ($approval === null || $approval['expires_at'] !== 'until_revoked'
        || $pilot['enrollment_generation'] !== $staff['generation']) {
        return 'withdrawn';
    }
    return mp_frontera_candidate_stored($row['capabilities_json'] ?? null) === $pilot['candidate_sha256']
        ? ['payload' => $payload, 'candidate_sha256' => $pilot['candidate_sha256']] : 'mismatch';
}

/** Whether somebody chose this computer for sessions on its Windows screen. The computer itself has no say in it. */
function mp_frontera_tunnel_console_chosen(?array $config, int $agentId): bool
{
    return $agentId > 0 && ($config['console_pilot']['agent_id'] ?? null) === $agentId;
}

function mp_frontera_tunnel_config(): ?array
{
    $profile = mp_frontera_tunnel_profile();
    return $profile['status'] === 'enabled' ? $profile['config'] : null;
}

// Resolve only a configured client/agent pair, preserving the tenant and staff nomination.
function mp_frontera_tunnel_for_agent(?array $config, int $agentId): ?array
{
    if ($config === null || $agentId < 1) {
        return null;
    }
    $devices = $config['additional_devices'] ?? [];
    unset($config['additional_devices']);
    if (($config['console_pilot']['agent_id'] ?? $agentId) !== $agentId) {
        unset($config['console_pilot']);
    }
    if ($config['agent_id'] === $agentId) {
        return $config;
    }
    foreach ($devices as $device) {
        if ($device['agent_id'] === $agentId) {
            $config['client_id'] = $device['client_id'];
            $config['agent_id'] = $agentId;
            return $config;
        }
    }
    return null;
}

function mp_frontera_tunnel_record_config(?array $config, ?array $actor, mixed $record): ?array
{
    $staff = is_array($record) ? ($record['staff'] ?? null) : null;
    if (isset($config['fleet'])) {
        if (!is_array($staff) || !mp_frontera_tunnel_valid_staff_identity($staff)
            || $staff['tenant_id'] !== $config['tenant_id'] || $staff['tenant_id'] !== ($actor['tenant_id'] ?? null)
            || $staff['user_id'] !== ($actor['user_id'] ?? null)) return null;
        return mp_fleet_target($config, $staff['client_id'], $staff['agent_id'], $staff['user_id']);
    }
    if ($config === null || $actor === null || !is_array($staff)
        || ($staff['user_id'] ?? null) !== $config['staff_user_id']
        || ($staff['tenant_id'] ?? null) !== $config['tenant_id']
        || ($actor['user_id'] ?? null) !== $config['staff_user_id']
        || ($actor['tenant_id'] ?? null) !== $config['tenant_id']
        || !mp_frontera_tunnel_positive_id($staff['agent_id'] ?? null)) {
        return null;
    }
    $selected = mp_frontera_tunnel_for_agent($config, $staff['agent_id']);
    return $selected !== null && $selected['client_id'] === ($staff['client_id'] ?? null) ? $selected : null;
}

function mp_frontera_tunnel_config_revision(): ?string
{
    if (!defined('APP_ROOT')) {
        return null;
    }
    $revision = mp_frontera_wfh_config_revision();
    return mp_frontera_tunnel_sha256_hex($revision) ? $revision : null;
}

function mp_frontera_tunnel_config_current(mixed $fronteraSettings, mixed $baseUrl, ?string $revision): bool
{
    return mp_frontera_tunnel_sha256_hex($revision)
        && function_exists('cfg')
        && cfg('frontera', []) === $fronteraSettings
        && cfg('base_url', '') === $baseUrl
        && mp_frontera_tunnel_config_revision() === $revision;
}

/** @return array{tenant_id:int,client_id:int,agent_id:int,staff_user_id:int} */
function mp_frontera_tunnel_nomination(array $config): array
{
    return [
        'tenant_id' => $config['tenant_id'],
        'client_id' => $config['client_id'],
        'agent_id' => $config['agent_id'],
        'staff_user_id' => $config['staff_user_id'],
    ];
}

/**
 * Determine staff-side v2 selection.
 * - selected=false, blocked=false: v2 disabled; legacy pilot/WFH flows remain untouched
 * - selected=true,  blocked=true:  v2 selected or mixed with v1, but misconfigured; fail closed
 * - selected=false, blocked=true:  v2 active on installation, actor/destination not nominated; fail closed
 * - selected=true,  blocked=false: v2 active and nominated for this exact staff actor and device
 *
 * @return array{selected:bool,blocked:bool,config:?array}
 */
function mp_frontera_tunnel_select_staff(
    mixed $userId,
    mixed $tenantId,
    mixed $clientId,
    mixed $agentId,
    ?array $profile = null
): array {
    $resolved = $profile ?? mp_frontera_tunnel_profile();
    $status = $resolved['status'] ?? 'invalid';
    if ($status === 'disabled') {
        return ['selected' => false, 'blocked' => false, 'config' => null];
    }
    $config = $resolved['config'] ?? null;
    if ($status !== 'enabled' || !is_array($config)) {
        return ['selected' => true, 'blocked' => true, 'config' => null];
    }
    foreach ([$userId, $tenantId, $clientId, $agentId] as $id) {
        if (!mp_frontera_tunnel_positive_id($id)) {
            return ['selected' => false, 'blocked' => true, 'config' => null];
        }
    }
    $config = isset($config['fleet']) ? mp_fleet_target($config, $clientId, $agentId, $userId)
        : mp_frontera_tunnel_for_agent($config, $agentId);
    $matches = $config !== null && mp_frontera_staff_nomination_matches(
        mp_frontera_tunnel_nomination($config),
        ['tenant_id' => $tenantId, 'client_id' => $clientId, 'agent_id' => $agentId, 'user_id' => $userId]
    );
    return $matches
        ? ['selected' => true, 'blocked' => false, 'config' => $config]
        : ['selected' => false, 'blocked' => true, 'config' => null];
}

/**
 * Determine device-side v2 selection for an already-authenticated Windows agent bearer row.
 *
 * @return array{selected:bool,blocked:bool,config:?array}
 */
function mp_frontera_tunnel_select_device(array $authenticated, ?array $profile = null): array
{
    $resolved = $profile ?? mp_frontera_tunnel_profile();
    $status = $resolved['status'] ?? 'invalid';
    if ($status === 'disabled') {
        return ['selected' => false, 'blocked' => false, 'config' => null];
    }
    $config = $resolved['config'] ?? null;
    if ($status !== 'enabled' || !is_array($config)) {
        return ['selected' => true, 'blocked' => true, 'config' => null];
    }
    $config = isset($config['fleet'])
        ? mp_fleet_target($config, (int)($authenticated['client_id'] ?? 0), (int)($authenticated['id'] ?? 0), null)
        : mp_frontera_tunnel_for_agent($config, (int)($authenticated['id'] ?? 0));
    $matches = $config !== null && (int)($authenticated['tenant_id'] ?? 0) === $config['tenant_id']
        && (int)($authenticated['client_id'] ?? 0) === $config['client_id']
        && (int)($authenticated['id'] ?? 0) === $config['agent_id']
        && (int)($authenticated['isolated'] ?? 1) === 0
        && mp_frontera_tunnel_sha256_hex($authenticated['auth_token_hash'] ?? null);
    return $matches
        ? ['selected' => true, 'blocked' => false, 'config' => $config]
        : ['selected' => false, 'blocked' => true, 'config' => null];
}

/**
 * Opaque v2 browser selection digest. Keeps int64 generation server-side and disjoint from v1 targets.
 * For a session that follows the Windows screen it also covers the payload, the approved installation and the number that the
 * computer offered it under, so a page from before a change selects nothing.
 */
function mp_frontera_tunnel_staff_target(array $staff, array $config, string $binding, ?array $console = null): ?string
{
    $endpoints = mp_frontera_tunnel_validate_endpoints($config);
    if ($endpoints === null || !mp_frontera_tunnel_sha256_hex($binding)
        || !mp_frontera_tunnel_valid_staff_identity($staff)) {
        return null;
    }
    return hash('sha256', implode("\n", [
        'milepost-frontera-staff-tunnel-selection-v2',
        $staff['tenant_id'],
        $staff['client_id'],
        $staff['agent_id'],
        $staff['generation'],
        $staff['user_id'],
        $staff['role'],
        $endpoints['viewer_origin'],
        $endpoints['host_origin'],
        $endpoints['host_socket_target'],
        $binding,
        ...($console === null ? [] : [$console['payload'], $console['candidate_sha256'], $console['admission_revision']]),
    ]));
}

function mp_frontera_tunnel_valid_staff_identity(array $staff): bool
{
    return mp_frontera_tunnel_require_exact_fields(
        $staff,
        ['tenant_id', 'client_id', 'agent_id', 'generation', 'user_id', 'role']
    )
        && mp_frontera_tunnel_positive_id($staff['tenant_id'])
        && mp_frontera_tunnel_positive_id($staff['client_id'])
        && mp_frontera_tunnel_positive_id($staff['agent_id'])
        && mp_frontera_tunnel_positive_id($staff['generation'])
        && mp_frontera_tunnel_positive_id($staff['user_id'])
        && in_array($staff['role'], ['admin', 'tech'], true);
}

/**
 * Build a validated authority snapshot from a normalized v2 config, on-disk revision, and
 * primary enrollment row using frontera_access.php's exact generation algorithm.
 */
function mp_frontera_tunnel_build_snapshot(
    array $config,
    string $revision,
    array $enrollmentRow,
    int $userId,
    bool $online,
    bool $requireOnline = true
): ?array {
    if (!mp_frontera_tunnel_sha256_hex($revision)
        || ($config['enabled'] ?? null) !== true
        || mp_frontera_tunnel_validate_endpoints($config) === null
        || !mp_frontera_tunnel_sha256_hex($config['secret'] ?? null)
        || !mp_frontera_valid_nomination([
            'tenant_id' => $config['tenant_id'] ?? null,
            'client_id' => $config['client_id'] ?? null,
            'agent_id' => $config['agent_id'] ?? null,
            'staff_user_id' => $config['staff_user_id'] ?? null,
        ])
        || $userId !== $config['staff_user_id']
        || !in_array($enrollmentRow['staff_role'] ?? null, ['admin', 'tech'], true)
        || !mp_frontera_enrolled_windows($enrollmentRow)) {
        return null;
    }
    if ($requireOnline && !$online) {
        return null;
    }
    $staff = mp_frontera_staff_identity($enrollmentRow, $userId);
    if ($staff === null
        || $staff['tenant_id'] !== $config['tenant_id']
        || $staff['client_id'] !== $config['client_id']
        || $staff['agent_id'] !== $config['agent_id']) {
        return null;
    }
    $standing = mp_frontera_tunnel_console_standing($config, $enrollmentRow, $staff);
    if ($standing === 'mismatch') {
        return null;
    }
    $console = is_array($standing) ? $standing : null;
    $approval = mp_frontera_tunnel_row_approval($config, $enrollmentRow, $staff);
    if ($approval !== null) {
        // Bind the live registration to the exact consent record. A removed,
        // replaced or expired policy cannot continue renewing under the old ID.
        $staff['generation'] = mp_frontera_tunnel_policy_generation($approval, $console);
    }
    return [
        'config' => $config,
        'revision' => $revision,
        'staff' => $staff,
        'enrollment_marker' => [
            'agent_uid' => strtolower((string)$enrollmentRow['agent_uid']),
            'auth_token_hash' => (string)$enrollmentRow['auth_token_hash'],
            'enrolled_at' => (string)$enrollmentRow['enrolled_at'],
        ],
        'online' => $online,
        ...($console === null ? [] : ['console' => $console]),
    ];
}

function mp_frontera_tunnel_valid_snapshot(?array $snapshot, bool $requireOnline = true): bool
{
    $fleet = isset($snapshot['fleet_policy']);
    $lease = $fleet && ($snapshot['config']['staff_user_id'] ?? null) === null;
    if (!is_array($snapshot)
        || ($fleet && (!isset($snapshot['config']['fleet'], $snapshot['console'])
            || !is_array($snapshot['fleet_revisions'] ?? null) || count($snapshot['fleet_revisions']) !== 3
            || !mp_frontera_tunnel_sha256_hex($snapshot['fleet_policy'])))
        || !mp_frontera_tunnel_require_exact_fields(
            $snapshot,
            ['config', 'revision', 'staff', 'enrollment_marker', 'online', ...(isset($snapshot['console']) ? ['console'] : []), ...($fleet ? ['fleet_policy', 'fleet_revisions'] : [])]
        )
        || !is_array($snapshot['config'])
        || !mp_frontera_tunnel_sha256_hex($snapshot['revision'])
        || !is_array($snapshot['staff'])
        || ($lease ? (!mp_frontera_tunnel_require_exact_fields($snapshot['staff'], ['tenant_id', 'client_id', 'agent_id', 'generation'])
            || count(array_filter($snapshot['staff'], 'mp_frontera_tunnel_positive_id')) !== 4)
            : !mp_frontera_tunnel_valid_staff_identity($snapshot['staff']))
        || !is_array($snapshot['enrollment_marker'])
        || !mp_frontera_tunnel_require_exact_fields(
            $snapshot['enrollment_marker'],
            ['agent_uid', 'auth_token_hash', 'enrolled_at']
        )
        || !is_string($snapshot['enrollment_marker']['agent_uid'])
        || !mp_frontera_tunnel_sha256_hex($snapshot['enrollment_marker']['auth_token_hash'])
        || !is_string($snapshot['enrollment_marker']['enrolled_at'])
        || !is_bool($snapshot['online'])) {
        return false;
    }
    if ($requireOnline && !$snapshot['online']) {
        return false;
    }
    return mp_frontera_tunnel_validate_endpoints($snapshot['config']) !== null
        && mp_frontera_tunnel_sha256_hex($snapshot['config']['secret'] ?? null)
        && ($snapshot['config']['tenant_id'] ?? null) === $snapshot['staff']['tenant_id']
        && ($snapshot['config']['client_id'] ?? null) === $snapshot['staff']['client_id']
        && ($snapshot['config']['agent_id'] ?? null) === $snapshot['staff']['agent_id']
        && ($snapshot['config']['staff_user_id'] ?? null) === ($snapshot['staff']['user_id'] ?? null);
}

function mp_frontera_tunnel_snapshots_match(?array $before, ?array $after, bool $requireOnline = true): bool
{
    if (!mp_frontera_tunnel_valid_snapshot($before, $requireOnline)
        || !mp_frontera_tunnel_valid_snapshot($after, $requireOnline)) {
        return false;
    }
    return hash_equals($before['revision'], $after['revision'])
        && $before['config'] === $after['config']
        && ($before['fleet_revisions'] ?? null) === ($after['fleet_revisions'] ?? null)
        && ($before['fleet_policy'] ?? null) === ($after['fleet_policy'] ?? null)
        && $before['staff'] === $after['staff']
        && ($before['console'] ?? null) === ($after['console'] ?? null)
        && $before['enrollment_marker'] === $after['enrollment_marker'];
}

/**
 * Capture a fresh non-transactional primary-DB snapshot for a staff tunnel action.
 */
function mp_frontera_tunnel_staff_snapshot(
    PDO $pdo,
    int $userId,
    int $tenantId,
    int $clientId,
    int $agentId,
    bool $requireOnline = true
): ?array {
    if ($pdo->inTransaction() || !function_exists('cfg')) {
        return null;
    }
    $rawFrontera = cfg('frontera', []);
    $rawBaseUrl = cfg('base_url', '');
    $revision = mp_frontera_tunnel_config_revision();
    $profile = mp_frontera_tunnel_validate_profile($rawFrontera, $rawBaseUrl);
    $selection = mp_frontera_tunnel_select_staff($userId, $tenantId, $clientId, $agentId, $profile);
    if (!$selection['selected'] || $selection['blocked'] || $selection['config'] === null || $revision === null) {
        return null;
    }
    try {
        $row = mp_frontera_staff_enrollment($pdo, $userId, $tenantId, $agentId, $clientId, liveFields: true,
            supportFields: isset($selection['config']['fleet']) || isset($selection['config']['support_approvals']));
    } catch (PDOException | TenantScopeMissing) {
        return null;
    }
    if ($row === null || !mp_frontera_tunnel_config_current($rawFrontera, $rawBaseUrl, $revision)) {
        return null;
    }
    if (isset($selection['config']['fleet'])) {
        return mp_fleet_snapshot($pdo, $selection['config'], $revision, $row, $requireOnline);
    }
    return mp_frontera_tunnel_build_snapshot(
        $selection['config'],
        $revision,
        $row,
        $userId,
        mp_frontera_agent_online($row),
        $requireOnline
    );
}

/**
 * Capture a fresh non-transactional primary-DB snapshot for an authenticated device tunnel action,
 * validating both the enrolled Windows device and the nominated staff actor's current role.
 */
function mp_frontera_tunnel_device_snapshot(
    PDO $pdo,
    array $authenticated,
    bool $requireOnline = true,
    ?string $attempt = null
): ?array {
    if ($pdo->inTransaction() || !function_exists('cfg')) {
        return null;
    }
    $rawFrontera = cfg('frontera', []);
    $rawBaseUrl = cfg('base_url', '');
    $revision = mp_frontera_tunnel_config_revision();
    $profile = mp_frontera_tunnel_validate_profile($rawFrontera, $rawBaseUrl);
    $selection = mp_frontera_tunnel_select_device($authenticated, $profile);
    $config = $selection['config'];
    if (!$selection['selected'] || $selection['blocked'] || $config === null || $revision === null) {
        return null;
    }
    if (isset($config['fleet'])) {
        $row = mp_frontera_device_enrollment($pdo, $config['tenant_id'], $authenticated, true);
        if (!$row || !mp_frontera_tunnel_config_current($rawFrontera, $rawBaseUrl, $revision)) return null;
        $snapshot = mp_fleet_snapshot($pdo, $config, $revision, $row, $requireOnline);
        // Only a renewable lease needs an actor from the attempt table. The
        // standing pilot already re-reads its nominated staff and approval.
        if ($attempt !== null && isset($snapshot['fleet_policy'])) {
            $actor = mp_fleet_attempt_actor($pdo, $snapshot['staff'], $attempt);
            if ($actor === null) return null;
            $snapshot['staff'] += $actor;
            $snapshot['config']['staff_user_id'] = $actor['user_id'];
        }
        return $snapshot;
    }
    try {
        $row = mp_frontera_staff_enrollment(
            $pdo,
            $config['staff_user_id'],
            $config['tenant_id'],
            $config['agent_id'],
            $config['client_id'],
            liveFields: true,
            supportFields: isset($config['support_approvals'])
        );
    } catch (PDOException | TenantScopeMissing) {
        return null;
    }
    if ($row === null
        || !hash_equals((string)$authenticated['auth_token_hash'], (string)$row['auth_token_hash'])
        || !mp_frontera_tunnel_config_current($rawFrontera, $rawBaseUrl, $revision)) {
        return null;
    }
    return mp_frontera_tunnel_build_snapshot(
        $config,
        $revision,
        $row,
        $config['staff_user_id'],
        mp_frontera_agent_online($row),
        $requireOnline
    );
}

/** Discovery after a committed Windows heartbeat does not register or authorize a device. */
function mp_frontera_tunnel_heartbeat_offer(PDO $pdo, array $authenticated): ?array
{
    $snapshot = mp_frontera_tunnel_device_snapshot($pdo, $authenticated);
    return $snapshot === null ? null : [
        'contract' => MP_FRONTERA_TUNNEL_PROTOCOL,
        'generation' => $snapshot['staff']['generation'],
        'ttl_seconds' => 90,
    ] + ($snapshot['console'] ?? []) + (isset($snapshot['fleet_policy']) ? [
        'fleet_policy' => $snapshot['fleet_policy'], 'idle_seconds' => 60,
    ] : []);
}

function mp_frontera_tunnel_best_effort_revoke(
    array $config,
    array $staff,
    string $binding,
    string $attempt,
    ?callable $transport = null
): void {
    if (!mp_frontera_tunnel_valid_staff_identity($staff)
        || !mp_frontera_tunnel_sha256_hex($binding)
        || !mp_frontera_attempt($attempt)) {
        return;
    }
    try {
        mp_frontera_tunnel_bridge_call(
            $config,
            'stop',
            $staff + ['binding' => $binding, 'attempt' => $attempt],
            $transport
        );
    } catch (Throwable) {
        // Best-effort revocation must never mask suppression of a stale result.
    }
}

/** A request is of the kind that the computer has right now, and for the approved installation. What cleans up fits both. */
function mp_frontera_tunnel_console_request_fits(array $snapshot, string $operation, array $fields): bool
{
    if (mp_frontera_tunnel_console_fields($operation) === null) {
        return !array_key_exists('payload', $fields);
    }
    $console = $snapshot['console'] ?? null;
    return ($console['payload'] ?? null) === ($fields['payload'] ?? null)
        && ($operation !== 'registration_open' || ($console['candidate_sha256'] ?? null) === ($fields['candidate_sha256'] ?? null));
}

/**
 * Guard a single /v2/milepost network action with immediate pre- and post-snapshot verification.
 * Suppresses the reply and best-effort revokes any known exact attempt if state shifts mid-call.
 */
function mp_frontera_tunnel_guarded_call(
    callable $snapshotReader,
    string $operation,
    array $operationFields = [],
    bool $deviceSide = false,
    ?callable $transport = null,
    ?FronteraTunnelDiagnostic $diagnostic = null
): array {
    $diagnostic ??= new FronteraTunnelDiagnostic();
    $unavailable = mp_frontera_tunnel_unavailable();
    if ($deviceSide) {
        $diagnostic->attempt = mp_frontera_attempt($operationFields['attempt'] ?? null) ? $operationFields['attempt'] : null;
        $deviceFields = mp_frontera_tunnel_device_fields($operation, $operationFields);
        if ($deviceFields === null) {
            return $diagnostic->refuse('device_operation');
        }
        if (array_key_exists('generation', $operationFields)) {
            $deviceFields[] = 'generation';
        }
        if (!mp_frontera_tunnel_require_exact_fields($operationFields, $deviceFields)) {
            return $diagnostic->refuse('device_fields');
        }
    } elseif (!in_array($operation, ['status', 'connect', 'progress', 'viewer', 'stop'], true)
        || array_key_exists('protocol', $operationFields) || array_key_exists('op', $operationFields)) {
        return $unavailable;
    }

    $requireOnline = !in_array($operation, ['stop', 'registration_status'], true);
    $diagnostic->code = 'snapshot_before';
    $before = $snapshotReader($requireOnline);
    if (!mp_frontera_tunnel_valid_snapshot($before, $requireOnline)) {
        return $unavailable;
    }

    if (!mp_frontera_tunnel_console_request_fits($before, $operation, $operationFields)) {
        return $diagnostic->refuse('console_payload');
    }

    $staff = $before['staff'];
    $identityKeys = mp_frontera_tunnel_lease_device_op($operation)
        ? ['tenant_id', 'client_id', 'agent_id', 'generation']
        : ['tenant_id', 'client_id', 'agent_id', 'generation', 'user_id', 'role'];
    $bridgeFields = [];
    foreach ($identityKeys as $idKey) {
        if (array_key_exists($idKey, $operationFields) && $operationFields[$idKey] !== $staff[$idKey]) {
            return $diagnostic->refuse('device_identity');
        }
        $bridgeFields[$idKey] = $staff[$idKey];
    }
    foreach ($operationFields as $fieldKey => $fieldValue) {
        if (!is_string($fieldKey)) {
            return $diagnostic->refuse('field_key');
        }
        if (!in_array($fieldKey, $identityKeys, true)) {
            $bridgeFields[$fieldKey] = $fieldValue;
        }
    }

    // Private registration metadata only. The public device parser rejects it.
    if ($operation === 'poll' && isset($before['fleet_policy'], $bridgeFields['payload'])) $bridgeFields['wake_hint'] = true;
    if ($operation === 'registration_open' && isset($before['fleet_policy'])) $bridgeFields['fleet'] = true;
    if (mp_frontera_tunnel_build_request($operation, $bridgeFields) === null) {
        return $diagnostic->refuse('request_shape');
    }

    $knownBinding = $deviceSide
        ? mp_frontera_tunnel_public_key_binding($bridgeFields['public_key'] ?? null)
        : (mp_frontera_tunnel_sha256_hex($bridgeFields['binding'] ?? null) ? $bridgeFields['binding'] : null);
    $knownAttempt = mp_frontera_attempt($bridgeFields['attempt'] ?? null) ? $bridgeFields['attempt'] : null;

    $reply = mp_frontera_tunnel_bridge_call($before['config'], $operation, $bridgeFields, $transport, isset($before['fleet_policy']), $diagnostic);
    if ($operation === 'status' && isset($reply['payload']) && !isset($before['console'])) {
        $reply = $unavailable;
    }
    if ($knownAttempt === null && mp_frontera_attempt($reply['attempt'] ?? null)) {
        $knownAttempt = $reply['attempt'];
    }
    $diagnostic->attempt = $knownAttempt;

    $isLaunch = $operation === 'poll' && $reply['state'] === 'launch';
    // Fleet polls have no nominated technician. The reply's actor is checked
    // against the portal's exact attempt before any launch leaves the portal.
    $fleetLaunch = $isLaunch && isset($before['fleet_policy']) && !isset($staff['user_id']);
    $actorMatches = !$isLaunch || $fleetLaunch || ($reply['user_id'] === $staff['user_id'] && $reply['role'] === $staff['role']);

    $relayCode = $diagnostic->code;
    $diagnostic->code = 'snapshot_after';
    $after = $snapshotReader($requireOnline);
    if (!$actorMatches || !mp_frontera_tunnel_snapshots_match($before, $after, $requireOnline)) {
        if ($operation !== 'stop' && $knownBinding !== null && $knownAttempt !== null) {
            $revokeStaff = $fleetLaunch ? $staff + ['user_id' => $reply['user_id'], 'role' => $reply['role']] : $staff;
            if ($isLaunch && !$actorMatches && $reply['user_id'] === $staff['user_id']) {
                // The broker binds Stop to the role on this validated launch. Use that
                // role for this exact cancellation only, leaving current staff authority intact.
                $revokeStaff['role'] = $reply['role'];
            }
            mp_frontera_tunnel_best_effort_revoke(
                $before['config'],
                $revokeStaff,
                $knownBinding,
                $knownAttempt,
                $transport
            );
        }
        return $diagnostic->refuse($actorMatches ? 'snapshot_changed' : 'launch_actor');
    }

    $diagnostic->code = $relayCode;
    return $reply;
}

/** Execute a guarded device-side tunnel operation against the primary DB and private forwarder. */
function mp_frontera_tunnel_device_call(
    PDO $pdo,
    array $authenticated,
    string $operation,
    array $operationFields,
    ?callable $transport = null,
    bool $supportV1 = false,
    ?FronteraTunnelDiagnostic $diagnostic = null
): array {
    $diagnostic ??= new FronteraTunnelDiagnostic();
    $snapshot = null;
    $attempt = mp_frontera_tunnel_lease_device_op($operation) ? null : ($operationFields['attempt'] ?? null);
    $reply = mp_frontera_tunnel_guarded_call(
        static function (bool $requireOnline) use ($pdo, $authenticated, &$snapshot, $attempt): ?array {
            return $snapshot = mp_frontera_tunnel_device_snapshot($pdo, $authenticated, $requireOnline, $attempt);
        },
        $operation,
        $operationFields,
        deviceSide: true,
        transport: $transport,
        diagnostic: $diagnostic
    );
    if ($operation === 'poll' && isset($snapshot['config']['fleet']) && $supportV1
        && in_array($reply['state'], ['registered', 'launch'], true)
        && ($operationFields['generation'] ?? null) === $snapshot['staff']['generation']) {
        // A telemetry failure must not interrupt an otherwise valid support session.
        try {
            mp_fleet_observe_poll($pdo, $snapshot['staff'], $operationFields['console_state'] ?? '');
        } catch (Throwable) {
            error_log('Frontera availability observation failed.');
        }
    }
    // Feature negotiation only affects the shape of an already authenticated
    // launch. Never forward the header, policy or reference through the broker.
    $console = $snapshot['console'] ?? null;
    if ($operation !== 'poll' || $reply['state'] !== 'launch') {
        return $reply;
    }
    if (isset($snapshot['fleet_policy'])) {
        return mp_fleet_launch($pdo, $snapshot, $reply, $operationFields, $supportV1, $transport, $diagnostic);
    }
    $diagnostic->code = 'pilot_receipt';
    if ($console !== null && !$supportV1) {
        // Nobody at a sign-in screen can be asked. Without the receipt there is no session.
        mp_frontera_tunnel_best_effort_revoke($snapshot['config'], $snapshot['staff'],
            mp_frontera_tunnel_public_key_binding($operationFields['public_key']), $reply['attempt'], $transport);
        return $diagnostic->refuse('console_support');
    }
    if (!$supportV1 || !isset($snapshot['config']['support_approvals'])) {
        return $reply;
    }
    $staff = $snapshot['staff'];
    $device = mp_frontera_device_identity([
        'tenant_id' => $staff['tenant_id'], 'client_id' => $staff['client_id'], 'id' => $staff['agent_id'],
        'auth_token_hash' => $snapshot['enrollment_marker']['auth_token_hash'],
    ]);
    if ($device === null || ($operationFields['generation'] ?? null) !== $staff['generation']) {
        return $diagnostic->refuse('pilot_generation');
    }
    if ($device['generation'] === $staff['generation']) {
        return $reply;
    }
    $approval = mp_frontera_tunnel_support_approval($snapshot['config'], $device + $staff, time());
    if ($approval === null || mp_frontera_tunnel_policy_generation($approval, $console) !== $staff['generation']) {
        mp_frontera_tunnel_best_effort_revoke($snapshot['config'], $staff,
            mp_frontera_tunnel_public_key_binding($operationFields['public_key']), $reply['attempt'], $transport);
        return $diagnostic->refuse('pilot_approval');
    }
    $reply['support'] = [
        'scope' => $approval['scope'], 'enrollment_generation' => $approval['enrollment_generation'],
        'reference_hash' => hash('sha256', $approval['approval_ref']),
        'valid_from' => $approval['valid_from'], 'expires_at' => mp_frontera_tunnel_receipt_expiry($approval),
        'binding' => hash('sha256', implode("\n", [
            'frontera-staff-launch-v1', mp_frontera_tunnel_policy_digest($approval, $console),
            $reply['attempt'], $reply['challenge'],
        ])),
    ] + ($console ?? []);
    return $reply;
}

/**
 * Evaluate staff-side v2 readiness for the nominated computer page.
 * Returns null when v2 is disabled, not nominated for this actor/device, or fails preflight/eligibility.
 * On the computer chosen for it, 'console' says what its Windows screen allows, and when it is ready 'payload' says what its viewer
 * has to speak. The number behind that stays here.
 *
 * @return array{state:'ready'|'waiting'|'locked'|'offline'|'unavailable',target:?string,binding:?string,console?:string,payload?:string}|null
 */
function mp_frontera_tunnel_staff_status(
    PDO $pdo,
    int $userId,
    int $tenantId,
    int $clientId,
    int $agentId,
    ?callable $transport = null,
    bool $prepare = false
): ?array {
    if ($pdo->inTransaction() || !function_exists('cfg')) {
        return null;
    }
    $rawFrontera = cfg('frontera', []);
    $rawBaseUrl = cfg('base_url', '');
    $profile = mp_frontera_tunnel_validate_profile($rawFrontera, $rawBaseUrl);
    $selection = mp_frontera_tunnel_select_staff($userId, $tenantId, $clientId, $agentId, $profile);
    if (!$selection['selected'] || $selection['blocked'] || $selection['config'] === null) {
        return null;
    }

    $unavailable = ['state' => 'unavailable', 'target' => null, 'binding' => null];
    $revision = mp_frontera_tunnel_config_revision();
    if ($revision === null) {
        return $unavailable;
    }

    try {
        $row = mp_frontera_staff_enrollment($pdo, $userId, $tenantId, $agentId, $clientId, liveFields: true,
            supportFields: isset($selection['config']['fleet']) || isset($selection['config']['support_approvals']) || isset($selection['config']['console_pilot']));
    } catch (PDOException | TenantScopeMissing) {
        return $unavailable;
    }
    if ($row === null || !mp_frontera_tunnel_config_current($rawFrontera, $rawBaseUrl, $revision)) {
        return null;
    }
    $enrolled = mp_frontera_staff_identity($row, $userId);
    $standing = $enrolled === null || isset($selection['config']['fleet']) ? null : mp_frontera_tunnel_console_standing($selection['config'], $row, $enrolled);
    if ($standing === 'mismatch') {
        return mp_frontera_agent_online($row) ? $unavailable + ['console' => 'unavailable']
            : ['state' => 'offline', 'target' => null, 'binding' => null];
    }
    $initial = isset($selection['config']['fleet']) ? mp_fleet_snapshot($pdo, $selection['config'], $revision, $row, false)
        : mp_frontera_tunnel_build_snapshot(
            $selection['config'],
            $revision,
            $row,
            $userId,
            mp_frontera_agent_online($row),
            requireOnline: false
        );
    if ($initial === null) {
        return isset($selection['config']['fleet']) ? $unavailable : null;
    }
    if (!$initial['online']) {
        return ['state' => 'offline', 'target' => null, 'binding' => null];
    }

    $afterSnapshot = null;
    $phase = 0;
    $reply = mp_frontera_tunnel_guarded_call(
        static function (bool $requireOnline) use (
            $pdo,
            $userId,
            $tenantId,
            $clientId,
            $agentId,
            $initial,
            &$afterSnapshot,
            &$phase
        ): ?array {
            $phase++;
            if ($phase === 1) {
                return (!$requireOnline || $initial['online']) ? $initial : null;
            }
            $afterSnapshot = mp_frontera_tunnel_staff_snapshot(
                $pdo,
                $userId,
                $tenantId,
                $clientId,
                $agentId,
                $requireOnline
            );
            return $afterSnapshot;
        },
        'status',
        $prepare && isset($initial['fleet_policy']) ? ['prepare' => true] : [],
        deviceSide: false,
        transport: $transport
    );
    if (!mp_frontera_tunnel_snapshots_match($initial, $afterSnapshot, requireOnline: true)) {
        return null;
    }
    if (isset($initial['console'])) {
        $status = mp_frontera_tunnel_console_status($afterSnapshot, $reply);
        if (isset($initial['fleet_policy'])) {
            $status['fleet_policy'] = true;
            if ($status['state'] === 'ready' || ($status['console'] ?? '') === 'checking') {
                // Bind a wait to this technician, enrollment, policy and admission.
                // Only a subsequent ready response supplies a real key and launch target.
                $status['payload'] = $initial['console']['payload'];
                $status['wait_target'] = hash('sha256', serialize(['fleet-wait-v1', $initial['revision'],
                    $initial['staff'], $initial['enrollment_marker'], $initial['fleet_policy'],
                    $initial['console'], $reply['admission_revision']]));
            }
        }
        return $status;
    }
    if ($reply['state'] === 'ready') {
        $target = mp_frontera_tunnel_staff_target($afterSnapshot['staff'], $afterSnapshot['config'], $reply['binding']);
        return $target === null
            ? $unavailable
            : ['state' => 'ready', 'target' => $target, 'binding' => $reply['binding']];
    }
    return [
        'state' => in_array($reply['state'], ['waiting', 'locked', 'unavailable'], true) ? $reply['state'] : 'unavailable',
        'target' => null,
        'binding' => null,
        ...($standing === 'withdrawn' && $reply['state'] === 'unavailable' ? ['console' => 'withdrawn'] : []),
    ];
}

/** What the broker's answer means on a computer whose sessions follow the Windows screen. */
function mp_frontera_tunnel_console_status(array $snapshot, array $reply): array
{
    $nothing = ['target' => null, 'binding' => null];
    if (!isset($reply['payload'])) {
        return match ($reply['state']) {
            // It has not registered yet. A lock report of the older kind says no more than that here.
            'waiting', 'locked' => ['state' => 'waiting'] + $nothing + ['console' => 'unregistered'],
            // Something here only knows sessions of the older kind.
            'ready' => ['state' => 'unavailable'] + $nothing + ['console' => 'update'],
            default => ['state' => 'unavailable'] + $nothing + ['console' => 'withdrawn'],
        };
    }
    if ($reply['payload'] !== $snapshot['console']['payload']) { // Its registration is of other parts than it has now.
        return ['state' => 'unavailable'] + $nothing + ['console' => 'update'];
    }
    if ($reply['state'] !== 'ready') {
        return ['state' => 'waiting'] + $nothing + ['console' => $reply['console_state']];
    }
    $target = mp_frontera_tunnel_staff_target($snapshot['staff'], $snapshot['config'],
        $reply['binding'], $snapshot['console'] + ['admission_revision' => $reply['admission_revision']]);
    return $target === null ? ['state' => 'unavailable'] + $nothing + ['console' => 'withdrawn']
        : ['state' => 'ready', 'target' => $target, 'binding' => $reply['binding'], 'console' => $reply['console_state'], 'payload' => $reply['payload']];
}

/**
 * The words for it, on the computer page and on the page of a refused start. Each has to hold for everything that leads to its
 * state, also for what passes by itself.
 */
function mp_frontera_tunnel_console_text(string $state): string
{
    // The computer is still putting away what the last session has used. That ends by itself.
    $clear = ' Refresh status in a minute. If this stays, report it.';
    return match ($state) {
        'prelogon' => 'Windows is at the sign-in screen. You sign in to Windows in the viewer.',
        'locked' => 'Windows is locked. You unlock it in the viewer.',
        'paused' => 'New Frontera sessions are paused. In the Westy menu on this computer, choose Allow Frontera sessions again.',
        'desktop' => 'Windows is unlocked. You go straight to the desktop.',
        'ordinary' => "Windows is unlocked, and this computer's approval settings don't allow Frontera on the open desktop.",
        'remote' => "Somebody is using this computer through Remote Desktop. Frontera shows only the computer's own screen.",
        'multiple' => 'Somebody is signed in to another Windows session on this computer, for example through Remote Desktop. Frontera has to wait until that session ends.',
        'unsupported' => "Frontera can't show this computer's display or its protected Windows screen.",
        'starting' => 'A Frontera session is already starting on this computer.',
        'active' => 'A Frontera session is in progress. Select Stop in the viewer or use the Stop tab on the local desktop when available.',
        'cleanup' => 'The last Frontera session has not finished on this computer.' . $clear,
        'unavailable' => 'The Frontera parts on this computer are not confirmed as the approved ones. After a start or an update that can take a few minutes. Refresh status. If this stays, report it.',
        'update' => 'Frontera needs an update before it can connect to this computer.',
        'viewer' => 'This computer needs an updated Frontera viewer. Refresh the page and try again.',
        'withdrawn' => MP_FRONTERA_TUNNEL_NOT_AVAILABLE,
        'stop_waiting' => 'Milepost could not confirm that your last Frontera session here ended. It is waiting for this computer to report again. Refresh status in a moment.',
        'stop_unfinished' => 'Milepost could not confirm that your last Frontera session here ended, and this computer has not finished it.' . $clear,
        default => 'Checking Windows session.',
    };
}

/** Minimal outcome audit wrapper that never records keys, bootstrap, transcripts, or credentials. */
function mp_frontera_tunnel_audit(PDO $pdo, int $tenantId, ?int $userId, int $agentId, string $action): void
{
    if ($tenantId < 1 || $agentId < 1 || ($userId !== null && $userId < 1)) {
        return;
    }
    switch ($action) {
        case 'frontera_tunnel_host_registered':
            mp_frontera_audit_outcome($pdo, $tenantId, $userId, $agentId, 'frontera_tunnel_host_registered');
            break;
        case 'frontera_tunnel_connect_pending':
            mp_frontera_audit_outcome($pdo, $tenantId, $userId, $agentId, 'frontera_tunnel_connect_pending');
            break;
        case 'frontera_tunnel_viewer_issued':
            mp_frontera_audit_outcome($pdo, $tenantId, $userId, $agentId, 'frontera_tunnel_viewer_issued');
            break;
        case 'frontera_tunnel_stopped':
            mp_frontera_audit_outcome($pdo, $tenantId, $userId, $agentId, 'frontera_tunnel_stopped');
            break;
        case 'frontera_tunnel_stop_confirmed':
            mp_frontera_audit_outcome($pdo, $tenantId, $userId, $agentId, 'frontera_tunnel_stop_confirmed');
            break;
        case 'frontera_tunnel_stop_unconfirmed':
            mp_frontera_audit_outcome($pdo, $tenantId, $userId, $agentId, 'frontera_tunnel_stop_unconfirmed');
            break;
    }
}
