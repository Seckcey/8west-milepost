<?php
declare(strict_types=1);

require_once __DIR__ . '/frontera_tunnel.php';

const MP_FRONTERA_TUNNEL_STAFF_SLOT = 'frontera_staff_tunnel_v2';
const MP_FRONTERA_TUNNEL_STAFF_OUTCOMES = 'frontera_staff_tunnel_v2_outcomes';
const MP_FRONTERA_TUNNEL_STAFF_OUTCOME_LIMIT = 8;
const MP_FRONTERA_TUNNEL_PREPARE_MS = 60_000;
const MP_FRONTERA_TUNNEL_CLEANUP_GRACE_MS = 7_000;
const MP_FRONTERA_TUNNEL_STAFF_PATH = '/frontera-v2.php';

function mp_frontera_tunnel_staff_form(string $body): ?array
{
    if ($body === '' || strlen($body) > 1024 || preg_match('/%(?![0-9a-f]{2})/i', $body)) {
        return null;
    }
    $input = [];
    foreach (explode('&', $body) as $pair) {
        $parts = explode('=', $pair, 2);
        if (count($parts) !== 2) {
            return null;
        }
        [$key, $value] = array_map('urldecode', $parts);
        if (array_key_exists($key, $input)) {
            return null;
        }
        $input[$key] = $value;
    }

    $required = match ($input['action'] ?? null) {
        'open' => ['action', 'csrf', 'id', 'target'],
        'sign_in' => ['action', 'csrf', 'id'],
        'connect', 'progress', 'stop' => ['action', 'csrf', 'handle'],
        'viewer' => ['action', 'csrf', 'handle', 'kx', 'sign'],
        default => null,
    };
    // Only a viewer that can follow the Windows screen says so. Its record decides whether the session is of that kind.
    if (array_key_exists('payload', $input)) {
        $required = in_array($input['payload'], MP_FRONTERA_CONSOLE_PAYLOADS, true)
            && in_array($input['action'] ?? null, ['connect', 'progress', 'viewer'], true) ? [...$required, 'payload'] : null;
    }
    if ($required === null || !mp_frontera_tunnel_require_exact_fields($input, $required)
        || !mp_frontera_tunnel_sha256_hex($input['csrf'])) {
        return null;
    }
    if (in_array($input['action'], ['open', 'sign_in'], true)) {
        if (!ctype_digit($input['id']) || (int)$input['id'] < 1 || (string)(int)$input['id'] !== $input['id']
            || ($input['action'] === 'open' && !mp_frontera_tunnel_sha256_hex($input['target']))) {
            return null;
        }
        $input['id'] = (int)$input['id'];
    } elseif (!mp_frontera_tunnel_sha256_hex($input['handle'])
        || ($input['action'] === 'viewer' && !mp_frontera_tunnel_distinct_keypair($input['kx'], $input['sign']))) {
        return null;
    }
    return $input;
}

function mp_frontera_tunnel_staff_request_matches(array $server, string $origin, string $path): bool
{
    return mp_frontera_tunnel_canonical_https_origin($origin) === $origin
        && ($server['HTTP_HOST'] ?? null) === substr($origin, 8)
        && ($server['REQUEST_URI'] ?? null) === $path
        && ($server['QUERY_STRING'] ?? '') === '';
}

function mp_frontera_tunnel_staff_post_origin(array $server, string $origin, bool $json): bool
{
    $site = $server['HTTP_SEC_FETCH_SITE'] ?? null;
    $postedOrigin = $server['HTTP_ORIGIN'] ?? null;
    if ($site !== null && $site !== 'same-origin') {
        return false;
    }
    if ($postedOrigin === $origin) {
        return true;
    }
    // A same-origin browser request can carry a null Origin under no-referrer.
    if (($postedOrigin !== null && $postedOrigin !== 'null') || $site !== 'same-origin') {
        return false;
    }
    $mode = $server['HTTP_SEC_FETCH_MODE'] ?? '';
    $destination = $server['HTTP_SEC_FETCH_DEST'] ?? '';
    return $json ? (in_array($mode, ['cors', 'same-origin'], true) && $destination === 'empty')
        : ($mode === 'navigate' && $destination === 'document');
}

function mp_frontera_tunnel_staff_headers(): void
{
    security_headers();
    header('Cache-Control: no-store, private, max-age=0');
    header('Referrer-Policy: no-referrer');
}

function mp_frontera_tunnel_staff_actor(?array $user): ?array
{
    $userId = (int)($user['id'] ?? 0);
    $role = $user['role'] ?? null;
    if ($userId < 1 || !in_array($role, ['admin', 'tech'], true)) {
        return null;
    }
    $tenantId = tenant_resolve($user, tenant_mode());
    return $tenantId === null ? null : ['user_id' => $userId, 'tenant_id' => $tenantId, 'role' => $role];
}

// current_user() checks the signed suite claims, subject, tenant, current role and revocation.
// A local Milepost login must never start a session on a profile with advance approvals.
function mp_frontera_tunnel_staff_origin_allowed(?array $config, ?string $origin): bool
{
    return !isset($config['support_approvals']) || $origin === 'sso';
}

/** Only the password-signed-in owner can choose the ID handoff for a nominated computer. */
function mp_frontera_tunnel_signin_required(?array $config, array $actor, ?string $origin): bool
{
    return $origin === 'local' && !mp_frontera_tunnel_staff_origin_allowed($config, $origin)
        && $config['staff_user_id'] === $actor['user_id'] && $config['tenant_id'] === $actor['tenant_id'];
}

function mp_frontera_tunnel_staff_session_matches(array $actor, string $csrf, string $sessionId): bool
{
    return session_status() === PHP_SESSION_ACTIVE && $sessionId !== '' && session_id() === $sessionId
        && (int)($_SESSION['uid'] ?? 0) === $actor['user_id']
        && is_string($_SESSION['csrf'] ?? null) && hash_equals($_SESSION['csrf'], $csrf);
}

/**
 * Pin the current primary enrollment and on-disk configuration without storing the enrollment or gateway credential.
 * A session that follows the Windows screen also pins the number that the computer offered it under.
 */
function mp_frontera_tunnel_staff_snapshot_pin(array $snapshot, ?array $console = null): string
{
    return hash('sha256', serialize([$snapshot['revision'], $snapshot['config'], $snapshot['staff'], $snapshot['enrollment_marker'],
        ...(isset($snapshot['console']) ? [$snapshot['console'], $console] : [])]));
}

/** Match the original transport for scoped cleanup even if the current deployment revision changed. */
function mp_frontera_tunnel_staff_transport_pin(array $config): string
{
    return hash('sha256', serialize([
        $config['admin_origin'], $config['viewer_origin'], $config['host_origin'], $config['host_socket_target'], $config['secret'],
    ]));
}

/** @param ?array $console The payload, the approved installation and the number, from a ready answer of the broker. */
function mp_frontera_tunnel_staff_record(array $snapshot, string $binding, int $now, ?array $console = null): array
{
    return [
        'handle' => bin2hex(random_bytes(32)),
        'staff' => $snapshot['staff'],
        'snapshot' => mp_frontera_tunnel_staff_snapshot_pin($snapshot, $console),
        'transport' => mp_frontera_tunnel_staff_transport_pin($snapshot['config']),
        'binding' => $binding,
        'attempt' => null,
        'phase' => 'prepared',
        'operation' => null,
        'operation_expires' => null,
        'version' => 0,
        'expires' => $now + MP_FRONTERA_TUNNEL_PREPARE_MS,
        'retain_until' => $now + MP_FRONTERA_TUNNEL_PREPARE_MS,
        ...($console === null ? [] : ['console' => $console]),
    ];
}

/** The private request of one staff action. The number goes along once, with the request to begin. */
function mp_frontera_tunnel_staff_request(array $record, string $action, array $input): array
{
    $fields = $record['staff'] + ['binding' => $record['binding']];
    if ($action !== 'connect') {
        $fields['attempt'] = $record['attempt'];
    }
    if ($action === 'viewer') {
        $fields += ['kx' => $input['kx'], 'sign' => $input['sign']];
    }
    if (isset($record['console'])) {
        $fields['payload'] = $record['console']['payload'];
        if ($action === 'connect') {
            $fields['admission_revision'] = $record['console']['admission_revision'];
        }
    }
    return $fields;
}

/**
 * Ask the broker whether exactly this selection may begin right now. When it may not, $why holds the reason, if there is one
 * that the technician can use.
 *
 * @return array{binding:string,console:?array}|null
 */
function mp_frontera_tunnel_staff_ready(?array $snapshot, string $target, ?string &$why = null, ?callable $transport = null): ?array
{
    $why = null;
    if ($snapshot === null) {
        return null;
    }
    $reply = mp_frontera_tunnel_bridge_call($snapshot['config'], 'status', $snapshot['staff'], $transport);
    $console = null;
    if (isset($snapshot['console'])) {
        $status = mp_frontera_tunnel_console_status($snapshot, $reply);
        if ($status['state'] !== 'ready') {
            $why = mp_frontera_tunnel_console_text($status['console']);
            return null;
        }
        $console = $snapshot['console'] + ['admission_revision' => $reply['admission_revision']];
    } elseif ($reply['state'] !== 'ready' || isset($reply['payload'])) {
        $why = $reply['state'] !== 'locked' ? null
            : 'Windows is locked. Frontera on this computer needs it unlocked first. Return to the computer and try again once it is.';
        return null;
    }
    $current = mp_frontera_tunnel_staff_target($snapshot['staff'], $snapshot['config'], $reply['binding'], $console);
    return $current !== null && hash_equals($current, $target) ? ['binding' => $reply['binding'], 'console' => $console] : null;
}

function mp_frontera_tunnel_staff_record_matches(?array $record, array $actor, string $handle): bool
{
    return $record !== null && hash_equals($record['handle'], $handle)
        && $record['staff']['user_id'] === $actor['user_id'] && $record['staff']['tenant_id'] === $actor['tenant_id'];
}

function mp_frontera_tunnel_staff_same_reservation(?array $current, array $expected): bool
{
    return $current !== null && $current['handle'] === $expected['handle'] && $current['version'] === $expected['version']
        && $current['phase'] === $expected['phase'] && $current['operation'] === $expected['operation'];
}

/** A v3 Stop owns one observation window, even if Connect is still in flight. */
function mp_frontera_tunnel_staff_stop_expired(array $record, int $now): bool
{
    if (($record['console']['payload'] ?? null) !== 'frontera_console_v3' || $record['phase'] !== 'stopping') {
        return false;
    }
    $started = $record['operation_expires'] ?? 0;
    return $now < $started || $now >= min($record['retain_until'], $started + 8000);
}

function mp_frontera_tunnel_staff_record_blocks_open(?array $record, int $now): bool
{
    if ($record === null || in_array($record['phase'], ['stopped', 'stop_confirmed', 'stop_unconfirmed'], true)) {
        return false;
    }
    if (($record['console']['payload'] ?? null) === 'frontera_console_v3' && $record['phase'] === 'stopping') {
        return !mp_frontera_tunnel_staff_stop_expired($record, $now);
    }
    if ($record['operation'] !== null || $record['phase'] === 'stopping') {
        return $now < ($record['operation_expires'] ?? $record['expires']) + MP_FRONTERA_TUNNEL_CLEANUP_GRACE_MS;
    }
    return $now < $record['expires'];
}

/** Called under the session lock, after validating the new selection and checking admission. */
function mp_frontera_tunnel_staff_install(array $record, int $now): void
{
    $previous = $_SESSION[MP_FRONTERA_TUNNEL_STAFF_SLOT] ?? null;
    $outcomes = array_filter($_SESSION[MP_FRONTERA_TUNNEL_STAFF_OUTCOMES] ?? [],
        static fn (array $outcome): bool => $outcome['retain_until'] > $now);
    if ($previous !== null && $previous['retain_until'] > $now) {
        $state = match ($previous['phase']) {
            'stopped', 'stop_confirmed' => $previous['phase'],
            'prepared' => $previous['operation'] === null ? 'stopped' : 'stop_unconfirmed',
            default => 'stop_unconfirmed',
        };
        $outcomes[$previous['handle']] = [
            'handle' => $previous['handle'],
            'staff' => array_intersect_key($previous['staff'], ['user_id' => true, 'tenant_id' => true, 'agent_id' => true]),
            'state' => $state,
            'retain_until' => $previous['retain_until'],
        ];
    }
    $_SESSION[MP_FRONTERA_TUNNEL_STAFF_OUTCOMES] = array_slice($outcomes, -MP_FRONTERA_TUNNEL_STAFF_OUTCOME_LIMIT, null, true);
    $_SESSION[MP_FRONTERA_TUNNEL_STAFF_SLOT] = $record;
}

/** A superseded handle can read its recent Stop outcome only. */
function mp_frontera_tunnel_staff_previous_outcome(array $actor, string $handle, int $now): ?array
{
    $outcome = $_SESSION[MP_FRONTERA_TUNNEL_STAFF_OUTCOMES][$handle] ?? null;
    return mp_frontera_tunnel_staff_record_matches($outcome, $actor, $handle) && $now < $outcome['retain_until']
        ? $outcome : null;
}

function mp_frontera_tunnel_staff_reserve(array $record, string $action, int $now): ?array
{
    if ($record['operation'] !== null || $now >= $record['expires']) {
        return null;
    }
    $permitted = match ($action) {
        'connect' => $record['phase'] === 'prepared',
        'progress' => in_array($record['phase'], ['pending', 'authorized', 'connected'], true),
        'viewer' => $record['phase'] === 'authorized',
        default => false,
    };
    if (!$permitted) {
        return null;
    }
    $record['operation'] = $action;
    $record['version']++;
    if ($action === 'connect') {
        $record['expires'] = $now + MP_FRONTERA_TUNNEL_PREPARE_MS;
        // The request can lose its reply after the broker accepts. Leave room for the
        // broker's full hard lifetime and the bounded in-flight exchange.
        $record['retain_until'] = $record['expires'] + MP_FRONTERA_TUNNEL_MAX_LIFETIME_MS + MP_FRONTERA_TUNNEL_CLEANUP_GRACE_MS;
    }
    $record['operation_expires'] = min($record['expires'], $now + MP_FRONTERA_TUNNEL_PREPARE_MS);
    return $record;
}

function mp_frontera_tunnel_staff_begin_stop(array $record, int $now): array
{
    $record['phase'] = 'stopping';
    $record['operation'] = null;
    $record['operation_expires'] = $now;
    return $record;
}

function mp_frontera_tunnel_staff_cancel(array $record, int $now): array
{
    if (($record['console']['payload'] ?? null) === 'frontera_console_v3') {
        if ($record['phase'] === 'stop_unconfirmed') return $record;
        // A vanished collector cannot leave a pending verdict forever. Invalidate
        // its reservation before retrying revocation, never its original scope.
        if (mp_frontera_tunnel_staff_stop_expired($record, $now)) {
            $record['version']++;
            return mp_frontera_tunnel_staff_finish_stop($record, 'stop_unconfirmed');
        }
    }
    if (in_array($record['phase'], ['stopped', 'stopping', 'stop_confirmed'], true)
        || ($now >= $record['retain_until'] && $record['phase'] !== 'prepared')) {
        return $record;
    }
    $record['version']++;
    if ($record['operation'] === 'connect') {
        // This worker may still receive a broker attempt. Leave cleanup to that worker.
        if (($record['console']['payload'] ?? null) === 'frontera_console_v3') {
            $record['operation_expires'] = $now;
        }
        $record['phase'] = 'stopping';
        return $record;
    }
    return $record['attempt'] !== null ? mp_frontera_tunnel_staff_begin_stop($record, $now)
        : mp_frontera_tunnel_staff_finish_stop($record, $record['phase'] === 'prepared' ? 'stopped' : 'stop_unconfirmed');
}

function mp_frontera_tunnel_staff_finish_stop(array $record, string $state): array
{
    if (($record['console']['payload'] ?? null) === 'frontera_console_v3' && $record['phase'] === 'stop_unconfirmed') return $record;
    $record['phase'] = in_array($state, ['stopped', 'stop_confirmed'], true) ? $state : 'stop_unconfirmed';
    $record['operation'] = null;
    $record['operation_expires'] = null;
    return $record;
}

/** The private reply was validated and the original session reservation is still held. */
function mp_frontera_tunnel_staff_accept(array $record, array $reply, int $now): ?array
{
    $state = $reply['state'];
    switch ($record['operation']) {
        case 'connect':
            if ($state !== 'pending' || !mp_frontera_attempt($reply['attempt'] ?? null)) {
                return null;
            }
            $record['attempt'] = $reply['attempt'];
            break;
        case 'progress':
            if ($state !== 'authorized' && ($state !== 'pending' || $record['phase'] !== 'pending')) {
                return null;
            }
            $state = $record['phase'] === 'connected' ? 'connected' : $state;
            break;
        case 'viewer':
            if ($state !== 'connected' || $reply['bootstrap']['hardExpiryMs'] <= $now) {
                return null;
            }
            $record['expires'] = $reply['bootstrap']['hardExpiryMs'];
            $record['retain_until'] = $record['expires'] + MP_FRONTERA_TUNNEL_CLEANUP_GRACE_MS;
            break;
        default:
            return null;
    }
    $record['phase'] = $state;
    $record['operation'] = null;
    $record['operation_expires'] = null;
    return $record;
}

/** Scoped best effort using the original private transport already authenticated in this request. */
function mp_frontera_tunnel_staff_stop_exact(array $config, array $record, ?callable $transport = null): string
{
    if (!mp_frontera_attempt($record['attempt'] ?? null)
        || !hash_equals($record['transport'], mp_frontera_tunnel_staff_transport_pin($config))) {
        return 'stop_unconfirmed';
    }
    try {
        $reply = mp_frontera_tunnel_bridge_call($config, 'stop', $record['staff'] + [
            'binding' => $record['binding'], 'attempt' => $record['attempt'],
        ], $transport);
        return $reply['state'] === 'unavailable' ? 'stop_unconfirmed' : $reply['state'];
    } catch (Throwable) {
        return 'stop_unconfirmed';
    }
}
