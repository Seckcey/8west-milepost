<?php
/**
 * Milepost — the agent's realtime hello v2 and the token-rotation marker (PURE, standalone-loadable).
 * docs/TERMINAL_USER_SHELL_DESIGN.md §6.1.
 *
 * Until hello v2, an agent sent its raw bearer token to the RT backend in `hello`, so the backend
 * held every agent's token and could act as any agent towards the portal (heartbeat, enrollment
 * repair, the terminal key). Hello v2 sends a credential DERIVED from the token instead:
 *
 *   rt_cred = lowercase-hex HMAC-SHA256(key: raw SHA-256(token)   (= hex2bin(agents.auth_token_hash)),
 *                                        msg: 'milepost-rt-hello-v1|' + agent_uid)
 *
 * The portal recomputes it from the stored auth_token_hash of the agent with that agent_uid and
 * compares with hash_equals. The credential proves the token is held without revealing it: nothing
 * that authenticates to the portal's agent endpoints (they all take the bearer token) can be built
 * from it. agent_uid is bound in because the agent knows its GUID, not its integer portal id.
 *
 * Tokens the backend captured before hello v2 are retired by ONE re-enrollment on the first start
 * of the new agent version (the agent presents its enrollment key, which the backend never sees).
 * enroll.php records that as the server-only marker below; no agent can claim it, and only an agent
 * that carries it may be handed the terminal key or a v2 terminal grant. Once it carries it, the
 * portal refuses the raw-token (v1) hello for it.
 */
declare(strict_types=1);

const MP_RT_HELLO_CONTEXT = 'milepost-rt-hello-v1|';
/** Server-only capability marker: written by enroll.php only, never accepted from an agent's claim. */
const MP_TOKEN_ROTATED_MARKER = 'token_rotated_v2';
/** Server-only, independent of hello v2. The replacement key has not checked in yet. */
const MP_KEY_CHANGED_MARKER = 'key_changed';
/** The first agent version that sends hello v2 and rotates its token on first start. */
const MP_RT_HELLO_V2_MIN_VERSION = '1.27.0';
const MP_LINUX_RT_HELLO_V2_MIN_VERSION = '0.3.0';
// Server-only receipt of the current terminal key ID, never accepted from capability advertisements.
const MP_LINUX_TERM_KEY_RECEIPT = 'linux_terminal_key_id:';

/** PURE: true for an agent_uid the portal will look up (the agent's GUID; at most 64 safe chars). */
function mp_rt_hello_uid_ok(string $uid): bool
{
    return preg_match('/^[A-Za-z0-9-]{1,64}$/D', $uid) === 1;
}

/** PURE: the hello v2 credential for a stored token hash and agent_uid, or '' for unusable input. */
function mp_rt_hello_cred(string $tokenDigestHex, string $agentUid): string
{
    if (preg_match('/^[a-f0-9]{64}$/D', $tokenDigestHex) !== 1 || !mp_rt_hello_uid_ok($agentUid)) return '';
    return hash_hmac('sha256', MP_RT_HELLO_CONTEXT . $agentUid, (string)hex2bin($tokenDigestHex));
}

/** PURE: constant-time check of a presented hello v2 credential. */
function mp_rt_hello_cred_ok(string $tokenDigestHex, string $agentUid, string $presented): bool
{
    $expected = mp_rt_hello_cred($tokenDigestHex, $agentUid);
    return $expected !== '' && preg_match('/^[a-f0-9]{64}$/D', $presented) === 1 && hash_equals($expected, $presented);
}

/** PURE: does a stored capabilities_json carry the server-only rotation marker? */
function mp_token_rotated(?string $capabilitiesJson): bool
{
    if ($capabilitiesJson === null || $capabilitiesJson === '') return false;
    $caps = json_decode($capabilitiesJson, true);
    return is_array($caps) && in_array(MP_TOKEN_ROTATED_MARKER, $caps, true);
}

/** Add the hold to the fresh enrollment list, never to the previous installation's claims. */
function mp_key_changed_add(?string $json): string
{
    $caps = json_decode($json ?? '[]', false, 512, JSON_THROW_ON_ERROR);
    if (!in_array(MP_KEY_CHANGED_MARKER, $caps, true)) $caps[] = MP_KEY_CHANGED_MARKER;
    return json_encode($caps, JSON_THROW_ON_ERROR);
}

function mp_key_changed_has(?string $json): bool
{
    if ($json === null || $json === '') return false;
    $caps = json_decode($json);
    return is_array($caps) && in_array(MP_KEY_CHANGED_MARKER, $caps, true);
}

function mp_key_changed_remove(?string $json): ?string
{
    $caps = json_decode((string)$json);
    if (!is_array($caps) || !in_array(MP_KEY_CHANGED_MARKER, $caps, true)) return $json;
    $caps = array_filter($caps, static fn($cap) => $cap !== MP_KEY_CHANGED_MARKER);
    return $caps === [] ? null : json_encode(array_values($caps), JSON_THROW_ON_ERROR);
}

/**
 * PURE: the base list before adding a reattachment hold. A (re-)enrollment clears the previous build's
 * claims (as before) and, for an agent version that sends hello v2, records the rotation marker:
 * the token just minted was never sent to the RT backend. Older versions get NULL, as before.
 */
function mp_enroll_capabilities_json(string $agentVersion, string $platform): ?string
{
    if (!mp_version_sends_hello_v2($agentVersion, $platform)) return null;
    return json_encode([MP_TOKEN_ROTATED_MARKER]);
}

function mp_hello_v2_min_version(string $platform): ?string
{
    return match ($platform) {
        'windows' => MP_RT_HELLO_V2_MIN_VERSION,
        'linux' => MP_LINUX_RT_HELLO_V2_MIN_VERSION,
        default => null,
    };
}

/** PURE: true for a parseable agent version below the first hello-v2 version. '' or junk is false. */
function mp_version_below_hello_v2(string $agentVersion, string $platform): bool
{
    $v = trim($agentVersion);
    $minimum = mp_hello_v2_min_version($platform);
    return $minimum !== null && preg_match('/^[0-9]+\.[0-9]+\.[0-9]+$/D', $v) === 1 && version_compare($v, $minimum, '<');
}

/** PURE: true for a parseable agent version that sends hello v2. '' or junk is false. */
function mp_version_sends_hello_v2(string $agentVersion, string $platform): bool
{
    $v = trim($agentVersion);
    $minimum = mp_hello_v2_min_version($platform);
    return $minimum !== null && preg_match('/^[0-9]+\.[0-9]+\.[0-9]+$/D', $v) === 1 && version_compare($v, $minimum, '>=');
}

/**
 * PURE: does this heartbeat still count as a rotated agent? A stored marker is honoured only for a
 * heartbeat that reports a stable version at the platform's hello-v2 floor or higher.
 * A missing, unparseable, prerelease or older version drops the marker.
 */
function mp_heartbeat_rotated(?string $storedJson, string $reportedVersion, string $platform): bool
{
    return mp_token_rotated($storedJson) && mp_version_sends_hello_v2($reportedVersion, $platform);
}

/** PURE: a fixed audit reason for a marker dropped by a heartbeat. */
function mp_heartbeat_revoke_reason(string $reportedVersion, string $platform): string
{
    if ($platform === 'unknown') return 'platform_unknown';
    return mp_version_below_hello_v2($reportedVersion, $platform) ? 'older_version' : 'version_unknown';
}

/**
 * PURE: the capability JSON to write, decided AGAIN from the row as it is under the heartbeat's
 * row lock. The first decision was made from a row read before the lock; a raw-token hello may
 * have revoked the marker in between (verify_agent.php). If the locked row no longer counts as
 * rotated, nothing this heartbeat computed may put the marker back or keep a v2 capability:
 * they are removed from what is written. An omitted Linux list also withdraws terminal readiness.
 */
function mp_heartbeat_caps_under_lock(string $capJson, ?string $lockedStoredJson, string $reportedVersion, string $platform): string
{
    // Linux readiness is dynamic. An omitted report cannot vouch for helper policy or key possession.
    if ($capJson === '' && $platform === 'linux' && $lockedStoredJson !== null) {
        $caps = json_decode($lockedStoredJson, true);
        if (is_array($caps)) {
            $kept = array_filter($caps, 'mp_not_linux_terminal_capability');
            if (count($kept) !== count($caps)) $capJson = json_encode(array_values($kept));
        }
    }
    if ($capJson === '' || mp_heartbeat_rotated($lockedStoredJson, $reportedVersion, $platform)) return $capJson;
    return mp_capabilities_revoked($capJson);
}

function mp_not_linux_terminal_capability(mixed $cap): bool
{
    return is_string($cap) && $cap !== 'linux_terminal' && $cap !== 'linux_terminal_key'
        && !str_starts_with($cap, MP_LINUX_TERM_KEY_RECEIPT);
}

/**
 * PURE: a capability list once the rotation marker no longer holds (canonical JSON list): without
 * the marker, and without the two capabilities that only a rotated agent may keep (terminal_v2 and
 * terminal_v2_capable). Used by both revocation writes (the heartbeat's locked re-check and the
 * raw-token hello in verify_agent.php) so they always leave the same list. A cell that is not a
 * JSON list becomes '[]'.
 */
function mp_capabilities_revoked(?string $json): string
{
    $caps = json_decode((string)$json, true);
    if (!is_array($caps)) return '[]';
    $drop = [MP_TOKEN_ROTATED_MARKER, 'terminal_v2', 'terminal_v2_capable'];
    $caps = array_values(array_filter($caps, static fn($c) => mp_not_linux_terminal_capability($c) && !in_array($c, $drop, true)));
    return (string)json_encode($caps, JSON_UNESCAPED_SLASHES);
}

/** PURE: did the agent report that it could not lock its data folder? Only the fixed token counts. */
function mp_heartbeat_data_acl_failed($reported): bool
{
    return $reported === 'failed';
}

/**
 * PURE: the heartbeat's marker step. An agent's own claim of the marker is dropped; a marker the
 * portal stored (set by enroll.php) is kept only while it still holds ($rotated, above).
 */
function mp_heartbeat_keep_rotation(array $claimed, bool $rotated): array
{
    $caps = array_values(array_filter($claimed, static fn($c) => $c !== MP_TOKEN_ROTATED_MARKER));
    if ($rotated) $caps[] = MP_TOKEN_ROTATED_MARKER;
    return $caps;
}

/**
 * PURE: a stored capabilities_json with the rotation marker removed (canonical JSON list), for a
 * revocation write. A cell that is not a JSON list becomes '[]'.
 */
function mp_capabilities_without_rotation(?string $storedJson): string
{
    $caps = json_decode((string)$storedJson, true);
    if (!is_array($caps)) $caps = [];
    $caps = array_values(array_filter($caps, static fn($c) => is_string($c) && $c !== MP_TOKEN_ROTATED_MARKER));
    return (string)json_encode($caps, JSON_UNESCAPED_SLASHES);
}

/**
 * PURE: should the heartbeat tell the agent to rotate its token (re-enroll once)? Yes for a
 * hello-v2 version that does not carry the marker: it never rotated, or the marker was revoked.
 */
function mp_rotation_needed(string $agentVersion, bool $rotated, string $platform): bool
{
    return !$rotated && mp_version_sends_hello_v2($agentVersion, $platform);
}

/* ───────────────────────── A rotation the portal refused ─────────────────────────
 *
 * Some computers cannot rotate: the enrollment key they were installed with is a one-time
 * customer-portal key, has expired, was turned off, or the computer was moved to another
 * customer. Their re-enrollment is refused every time. Two things follow from that:
 *
 *   1. The refusal must not count toward enroll.php's per-address failure limit, or ten such
 *      computers behind one address would block every new enrollment from that site.
 *   2. The computer page says so, with the reason.
 *
 * The heartbeat keeps asking such a computer to rotate; the agent paces its own attempts. A refusal
 * on record never silences the request (see heartbeat.php).
 *
 * A re-enrollment counts as a rotation only when it proves it comes from the computer itself:
 * it presents the bearer token the portal currently holds for that agent_uid. The record lives in
 * the activity trail (action MP_ROTATION_REFUSED_ACTION, detail "reason=<code>"); no new table.
 */
const MP_ROTATION_REFUSED_ACTION     = 'token_rotation_refused';
const MP_ROTATION_REFUSED_SHOW_SECS  = 172800;   // the computer page shows a refusal this recent
const MP_ROTATION_REFUSED_BURST_SECS = 600;      // past this many REFUSALS in this window ...
const MP_ROTATION_REFUSED_BURST_MAX  = 6;        // ... a further refusal is answered 429 and not recorded

/** The refusal reasons the portal records. Anything else is stored as 'not_accepted'. */
function mp_rotation_refusal_reasons(): array
{
    return ['bad_key', 'expired_key', 'customer_enrollment_authority', 'customer_mismatch', 'tenant_mismatch',
        'tenant_not_active', 'tenant_unresolved', 'key_without_client', 'reserved_client', 'state_changed', 'not_rotation', 'not_accepted'];
}

/** PURE: a refusal code from enroll.php as one of the known reasons. */
function mp_rotation_refusal_reason(string $code): string
{
    $code = strtolower(trim($code));
    return in_array($code, mp_rotation_refusal_reasons(), true) ? $code : 'not_accepted';
}

/** PURE: the reason out of a stored detail ("reason=<code>"), or 'not_accepted'. */
function mp_rotation_refusal_reason_from_detail(?string $detail): string
{
    return preg_match('/^reason=([a-z_]{1,40})$/D', (string)$detail, $m) === 1 ? mp_rotation_refusal_reason($m[1]) : 'not_accepted';
}

/** PURE: why, in plain words, for the computer page. */
function mp_rotation_refusal_text(string $reason): string
{
    switch (mp_rotation_refusal_reason($reason)) {
        case 'customer_enrollment_authority':
            return 'It was installed with a one-time key from the client portal, and that key cannot be used a second time.';
        case 'expired_key':
            return 'The enrollment key it was installed with has expired.';
        case 'bad_key':
            return 'The enrollment key it was installed with has been turned off or no longer exists.';
        case 'customer_mismatch':
            return 'It was moved to a different client after it was installed, so its original enrollment key no longer matches.';
        default:
            return 'The portal did not accept the enrollment key it was installed with.';
    }
}

/**
 * Is this re-enrollment a rotation by the computer itself? Returns the agent's id and tenant when
 * the presented bearer token is the one the portal holds for that agent_uid, else null.
 * Rotation-only requests must prove ownership in the enrollment key's tenant.
 */
function mp_enroll_rotation_agent(PDO $pdo, string $agentUid, ?string $bearer, ?int $tenantId = null): ?array
{
    if (!is_string($bearer) || $bearer === '' || strlen($bearer) > 512
        || preg_match('/^[0-9a-fA-F-]{36}$/D', $agentUid) !== 1) return null;
    if ($tenantId === null) {
        $st = $pdo->prepare('SELECT id, tenant_id, auth_token_hash FROM agents WHERE agent_uid = ? AND is_archived = 0');
        $st->execute([$agentUid]);
    } else {
        $st = $pdo->prepare('SELECT id, tenant_id, auth_token_hash FROM agents WHERE agent_uid = ? AND is_archived = 0 AND tenant_id = ?');
        $st->execute([$agentUid, $tenantId]);
    }
    $rows = $st->fetchAll(PDO::FETCH_ASSOC);
    if (count($rows) !== 1) return null;
    $stored = (string)($rows[0]['auth_token_hash'] ?? '');
    if ($stored === '' || !hash_equals($stored, hash('sha256', $bearer))) return null;
    $id = (int)$rows[0]['id'];
    $tenant = (int)($rows[0]['tenant_id'] ?? 0);
    return $id > 0 && $tenant > 0 ? ['id' => $id, 'tenant_id' => $tenant] : null;
}

/** How many refused rotations this computer has on record since $sinceUnix. */
function mp_rotation_refusals_since(PDO $pdo, int $tenantId, int $agentId, int $sinceUnix): int
{
    $st = $pdo->prepare('SELECT COUNT(*) FROM audit_log WHERE tenant_id = ? AND agent_id = ? AND action = ? AND created_at >= ?');
    $st->execute([$tenantId, $agentId, MP_ROTATION_REFUSED_ACTION, gmdate('Y-m-d H:i:s', $sinceUnix)]);
    return (int)$st->fetchColumn();
}

/** The newest refused rotation for this computer since $sinceUnix: ['reason' => code, 'at' => 'Y-m-d H:i:s' UTC], or null. */
function mp_rotation_last_refusal(PDO $pdo, int $tenantId, int $agentId, int $sinceUnix): ?array
{
    $st = $pdo->prepare('SELECT detail, created_at FROM audit_log WHERE tenant_id = ? AND agent_id = ? AND action = ?
        AND created_at >= ? ORDER BY created_at DESC, id DESC LIMIT 1');
    $st->execute([$tenantId, $agentId, MP_ROTATION_REFUSED_ACTION, gmdate('Y-m-d H:i:s', $sinceUnix)]);
    $row = $st->fetch(PDO::FETCH_ASSOC);
    if (!is_array($row)) return null;
    return ['reason' => mp_rotation_refusal_reason_from_detail($row['detail'] ?? null), 'at' => (string)($row['created_at'] ?? '')];
}

/**
 * The notice for the computer page: null, or ['reason' => code, 'text' => plain words, 'at' => time].
 * Shown only for a computer that still owes a rotation and was refused one recently.
 */
function mp_rotation_refusal_notice(PDO $pdo, array $agent, int $now): ?array
{
    require_once __DIR__ . '/capabilities.php';
    $version = (string)($agent['agent_version'] ?? '');
    $platform = mp_agent_platform($agent);
    if (!mp_rotation_needed($version, mp_heartbeat_rotated($agent['capabilities_json'] ?? null, $version, $platform), $platform)) return null;
    try {
        $last = mp_rotation_last_refusal($pdo, (int)($agent['tenant_id'] ?? 0), (int)($agent['id'] ?? 0), $now - MP_ROTATION_REFUSED_SHOW_SECS);
    } catch (Throwable $e) {
        return null;
    }
    return $last === null ? null : ['reason' => $last['reason'], 'text' => mp_rotation_refusal_text($last['reason']), 'at' => $last['at']];
}
