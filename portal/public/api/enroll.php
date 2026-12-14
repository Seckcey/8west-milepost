<?php
/**
 * POST /api/enroll.php
 * Agent presents a pre-shared enrollment key and its self-generated GUID.
 * We create (or re-attach) the agent row and issue a unique bearer token.
 *
 * Body: { "enrollment_key": "...", "agent_uid": "GUID", "hostname": "...",
 *         "os_name": "...", "os_version": "...", "agent_version": "..." }
 * Returns: { ok, token, heartbeat_secs, rustdesk: { relay_host, relay_key } }
 * Optional Linux field: rotation_token_sha256 (64 lowercase hex), with the current bearer.
 * Rotation only: { ok, token: "", agent_id, rotation: "applied" | "already", heartbeat_secs: 60 }
 * A failed rotation after key validation returns 403 with error "not_rotation", subject to throttling.
 */
declare(strict_types=1);
require_once __DIR__ . '/../../lib/auth.php';
require_once __DIR__ . '/../../lib/realtime.php';
require_once __DIR__ . '/../../lib/update.php';
require_once __DIR__ . '/../../lib/enrollment_evidence.php';
require_once __DIR__ . '/../../lib/enroll_refusals.php';
require_once __DIR__ . '/../../lib/customer_portal.php';
require_once __DIR__ . '/../../lib/rt_hello.php';   // the token-rotation marker (hello v2)
require_once __DIR__ . '/../../lib/capabilities.php';
enforce_https();

// Brute-force backstop: enrollment keys are 256-bit (unguessable), but failure floods still
// cost DB work and log noise. Count rejected attempts per source IP only after refusing an
// enrollment. An accepted key must work even from an address with a full refusal window.
const ENROLL_FAIL_WINDOW_SECS = MP_ENROLL_BURST_SECS;
const ENROLL_FAIL_MAX = 10;

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') json_err('POST required', 405);

function mp_enroll_preflight(array $in): ?string
{
    $proposal = null;
    if (array_key_exists('rotation_token_sha256', $in)) {
        $proposal = $in['rotation_token_sha256'];
        $os = $in['os_name'] ?? null;
        if (!is_string($proposal) || preg_match('/^[0-9a-f]{64}$/D', $proposal) !== 1
            || !is_string($os) || mb_strlen($os) > 128 || mp_platform_from_os_name($os) !== 'linux') {
            json_err('Invalid rotation request', 400);
        }
        foreach (['enrollment_key', 'agent_uid', 'agent_version'] as $field) {
            if (!is_string($in[$field] ?? null)) json_err('Invalid rotation request', 400);
        }
        if (mb_strlen($in['agent_version']) > 32) json_err('Invalid rotation request', 400);
    }
    return $proposal;
}

$in = defined('MP_ENROLL_EXCHANGE_INPUT') ? MP_ENROLL_EXCHANGE_INPUT : read_json_body();
$proposedHash = mp_enroll_preflight($in);
// Check the registry before any credential, throttle or audit lookup.
try {
    tenant_mode();
} catch (TenantModeInvalid $e) {
    json_err('Enrollment unavailable', 503);
}
$key      = trim((string)($in['enrollment_key'] ?? ''));
$uid      = trim((string)($in['agent_uid'] ?? ''));
$hostname = $proposedHash === null ? mb_substr(trim((string)($in['hostname'] ?? '')), 0, 128) : '';
$osName   = mb_substr(trim((string)($in['os_name'] ?? '')), 0, 128);
$osVer    = $proposedHash === null ? mb_substr(trim((string)($in['os_version'] ?? '')), 0, 64) : '';
$ver      = mb_substr(trim((string)($in['agent_version'] ?? '')), 0, 32);

if ($key === '' || !preg_match('/^[a-f0-9]{64}$/i', $key)) json_err('Invalid enrollment key');
if (!preg_match('/^[0-9a-fA-F-]{36}$/', $uid)) json_err('Invalid agent_uid');

// Is this a computer rotating its own token? It is when it presents the bearer token the portal
// holds for this agent_uid (lib/rt_hello.php). Such a request is answered like any other, but a
// refusal is recorded against that computer instead of as a failed enrollment from this address.
$rotation = null;
try {
    $rotation = mp_enroll_rotation_agent(db(), $uid, bearer_token());
} catch (Throwable $e) { $rotation = null; }
if (defined('MP_ENROLL_EXCHANGE_INPUT')) mp_if_exchange_rotation($rotation !== null);

/**
 * Refuse this enrollment. A refused ROTATION is recorded on the computer (its page then shows why)
 * and does not count toward the per-address limit below, so computers that can never rotate cannot
 * block new enrollments from their site. This is also the pre-migration fallback for an ordinary refusal.
 *
 * A computer whose rotation keeps being refused is slowed down here, and only here: past
 * MP_ROTATION_REFUSED_BURST_MAX refusals in the window the answer is 429 and no further row is
 * written. Only refusals reach this check, so a full window cannot block a valid rotation.
 */
$refuse = static function (string $reason, string $enrollDetail, string $message) use ($rotation): void {
    if ($rotation !== null) {
        try {
            if (mp_rotation_refusals_since(db(), (int)$rotation['tenant_id'], (int)$rotation['id'],
                    time() - MP_ROTATION_REFUSED_BURST_SECS) >= MP_ROTATION_REFUSED_BURST_MAX) {
                json_err('Too many attempts', 429);
            }
            mp_audit_write(db(), (int)$rotation['tenant_id'], null, (int)$rotation['id'], 'token_rotation_refused',
                'reason=' . mp_rotation_refusal_reason($reason), client_ip(), false);
        } catch (Throwable $e) { /* the answer below is the same either way */ }
    } else {
        audit(null, null, 'enroll', $enrollDetail);
    }
    json_err($message, 403);
};

if ($rotation === null) {
    // Check the address limit only on refusal, after evaluating the key.
    $legacyRefuse = $refuse;
    $refuse = static function (string $reason, string $enrollDetail, string $message) use ($legacyRefuse, $uid, $key, $in, $proposedHash): void {
        $bearer = bearer_token();
        $hostname = $proposedHash === null ? mp_enroll_refusal_field((string)($in['hostname'] ?? ''), 128, $key, $bearer) : '';
        $detail = strstr($enrollDetail, ' host=', true) . ' host=' . $hostname;
        $ip = client_ip();
        $now = time();
        $countAudited = static function () use ($ip): int {
            $f = db()->prepare("SELECT COUNT(*) FROM audit_log
                WHERE action = 'enroll' AND detail LIKE 'rejected%' AND ip = ?
                  AND created_at > (NOW() - INTERVAL " . ENROLL_FAIL_WINDOW_SECS . " SECOND)");
            $f->execute([$ip]);
            return (int)$f->fetchColumn();
        };
        try {
            mp_enroll_lock_refusal_address(db(), $ip);
            if ($proposedHash !== null) {
                // Share the address window, but never park or save request fields for a bind.
                $count = $countAudited();
                try { $count += mp_enroll_address_burst_count(db(), $ip, $now); }
                catch (PDOException $e) { if ($e->getCode() !== '42S02') throw $e; }
                $status = $count >= ENROLL_FAIL_MAX ? 429 : 403;
                $code = $status === 429 ? 'throttled' : mp_rotation_refusal_reason($reason);
                mp_audit_write(db(), null, null, null, 'enroll', 'rejected ' . $code, $ip);
            } else {
                $status = mp_enroll_record_refusal(db(), $now, [
                    'agent_uid' => $uid, 'reason' => $reason, 'hostname' => $hostname, 'last_ip' => $ip,
                    'os_name' => mp_enroll_refusal_field((string)($in['os_name'] ?? ''), 128, $key, $bearer),
                    'agent_version' => mp_enroll_refusal_field((string)($in['agent_version'] ?? ''), 32, $key, $bearer),
                    'public_key_refusal' => in_array($message, ['Enrollment key not recognized', 'Enrollment key has expired'], true),
                    'enroll_stop' => $in['enroll_stop'] ?? null,
                ], $detail, (cfg('enroll_refusals', [])['park_old_agents'] ?? true) === true, ENROLL_FAIL_MAX, $countAudited);
            }
        } catch (Throwable $e) {
            if ($proposedHash !== null) json_err('Enrollment unavailable', 503);
            // A missing table, failed write or failed prune leaves the old audit-only limit in force.
            try { $limited = $countAudited() >= ENROLL_FAIL_MAX; } catch (Throwable) { $limited = false; }
            if (!$limited) $legacyRefuse($reason, $detail, $message);
            $status = 429;
        }
        if ($status === 429) {
            try {
                if ($proposedHash === null) audit(null, null, 'enroll', 'rejected throttled host=' . $hostname);
                json_err('Too many attempts', 429);
            } catch (Throwable) { $legacyRefuse($reason, $detail, $message); }
        }
        if ($status === 200) json_out(['ok' => true, 'token' => '', 'heartbeat_secs' => MP_ENROLL_WAIT_SECS]);
        if ($status === 410) header('Retry-After: ' . MP_ENROLL_WAIT_SECS);
        json_err($message, $status);
    };
}

if ($proposedHash !== null) {
    $recordRefusal = $refuse;
    $refuse = static function (string $reason, string $detail, string $message) use ($rotation, $recordRefusal): void {
        if ($rotation !== null) {
            // Serialize the count and audit for concurrent refusals on this computer.
            try {
                $lock = db()->prepare("SELECT GET_LOCK(SHA2(CONCAT(DATABASE(), '/rotation-refusals/', ?, '/', ?), 256), 3)");
                $lock->execute([$rotation['tenant_id'], $rotation['id']]);
                if ((int)$lock->fetchColumn() !== 1) json_err('Enrollment unavailable', 503);
            } catch (Throwable) { json_err('Enrollment unavailable', 503); }
        }
        // Only the computer's audit trail distinguishes the reasons for a failed bind.
        if (in_array($reason, ['not_rotation', 'customer_mismatch', 'tenant_mismatch', 'state_changed'], true)) {
            $message = 'not_rotation';
        }
        $recordRefusal($reason, $detail, $message);
    };
}

// Validate the enrollment key through the registered T-4 resolver: ONE pinned statement that
// resolves key -> client -> tenant, so the device's tenant derives from the key's customer and
// never from anything the request asserts.
$ek = tenant_resolve_by('enrollment_key', strtolower($key));
if (!$ek) {
    $refuse('bad_key', 'rejected bad key host=' . $hostname, 'Enrollment key not recognized');
}
if (!empty($ek['expires_at']) && strtotime($ek['expires_at'] . ' UTC') < time()) {
    $refuse('expired_key', 'rejected expired key host=' . $hostname, 'Enrollment key has expired');
}

// T-4 tenant gate (founder ruling 2026-08-09): a key with no customer, an unresolvable tenant, or
// a non-active tenant refuses — a device is never tenant-less, and a suspended MSP does not grow
// its fleet. The audit row names the real reason; the installer is told only "not accepted".
$gate = mp_enroll_tenant_gate($ek);
if (!$gate['ok']) {
    $refuse((string)$gate['reason'], 'rejected ' . $gate['reason'] . ' key#' . (int)$ek['id'] . ' host=' . $hostname,
        'Enrollment key not accepted');
}
$tenantId = (int)$gate['tenant_id'];

// Only ordinary enrollment issues a bearer.
if ($proposedHash === null) {
    $token = bin2hex(random_bytes(32));
    $tokenHash = hash('sha256', $token);
}
$pdo = db();
$agentId = 0;
$transactionRefusal = 'state_changed';
try {
    if ($proposedHash !== null) {
        // The refusal handler keeps the original proof, even when the key belongs elsewhere.
        $proof = $rotation;
        $bearer = bearer_token();
        $rotation = mp_enroll_rotation_agent($pdo, $uid, $bearer, $tenantId);
        if ($rotation !== $proof) $rotation = null;
        if ($rotation !== null) {
            // Serialize identical proposals before the transaction snapshot. Disconnect releases the lock.
            $claim = $pdo->prepare("SELECT GET_LOCK(SHA2(CONCAT(DATABASE(), '/enroll-rotation/', ?), 256), 3)");
            $claim->execute([hash('sha256', $proposedHash)]);
            if ((int)$claim->fetchColumn() !== 1) throw new RuntimeException('Rotation lock unavailable');
        }
    }
    if ($pdo->inTransaction() || !$pdo->beginTransaction() || !$pdo->inTransaction()) {
        throw new RuntimeException('enrollment transaction unavailable');
    }

    // Same first lock as suspend/close. Once held, lifecycle cannot pass this enrollment; if it
    // won first, the status check below sees non-active and no credential or agent row is changed.
    $tenantLock = $pdo->prepare('SELECT status FROM tenants WHERE id = ? FOR UPDATE');
    $tenantLock->execute([$tenantId]);
    if ($tenantLock->fetchColumn() !== 'active') {
        $transactionRefusal = 'tenant_not_active';
        throw new TenantLifecycleInvalid('enrollment tenant is not active');
    }

    // Re-read every authoritative key/client fact under the tenant lock. The earlier resolver is
    // only a cheap candidate discovery and never authorizes the writes below.
    $keyLock = tenant_prepare(
        $pdo,
        'SELECT k.*, c.name AS client_name, c.tenant_id AS client_tenant_id,
                c.notes AS client_notes, t.status AS tenant_status
           FROM enrollment_keys k
           LEFT JOIN clients c ON c.id = k.client_id
           LEFT JOIN tenants t ON t.id = c.tenant_id
          WHERE k.key_value = ? AND c.tenant_id = ? FOR UPDATE',
        $tenantId
    );
    $keyLock->execute([strtolower($key), $tenantId]);
    $lockedRows = $keyLock->fetchAll();
    if (count($lockedRows) !== 1 || (int)($lockedRows[0]['is_active'] ?? 0) !== 1) {
        $transactionRefusal = 'bad_key';
        throw new TenantLifecycleInvalid('enrollment key is no longer active');
    }
    $ek = $lockedRows[0];
    $lockedGate = mp_enroll_tenant_gate($ek);
    if (!$lockedGate['ok'] || (int)$lockedGate['tenant_id'] !== $tenantId) {
        $transactionRefusal = (string)($lockedGate['reason'] ?? 'tenant_unresolved');
        throw new TenantLifecycleInvalid('enrollment key ownership changed');
    }
    if (mp_house_reclaim_client_row_reserved([
        'tenant_id' => (int)$ek['client_tenant_id'],
        'name' => (string)$ek['client_name'],
        'notes' => (string)($ek['client_notes'] ?? ''),
    ])) {
        $transactionRefusal = 'reserved_client';
        throw new TenantLifecycleInvalid('reserved client cannot enroll');
    }
    if (!empty($ek['expires_at']) && strtotime($ek['expires_at'] . ' UTC') < time()) {
        $transactionRefusal = 'expired_key';
        throw new TenantLifecycleInvalid('enrollment key expired');
    }

    if (!mp_cp_enrollment_guard($pdo, $ek, time(), null, stripos($osName, 'windows') !== false ? 'windows' : 'unsupported')) {
        $transactionRefusal = 'customer_enrollment_authority';
        throw new TenantLifecycleInvalid('customer enrollment authority unavailable');
    }

    $kSite   = (string)($ek['site'] ?? '');
    $kTags   = (string)($ek['tags'] ?? '');
    $kPrefix = (string)($ek['name_prefix'] ?? '');
    $displayName = ($kPrefix !== '' ? $kPrefix : '') . $hostname;

    if ($proposedHash === null) {
        $existing = mp_agent_uid_lock($pdo, $uid);
        if ($existing && (int)$existing['tenant_id'] !== $tenantId) {
            $transactionRefusal = 'tenant_mismatch';
            throw new TenantLifecycleInvalid('agent belongs to another tenant');
        }
    } else {
        // A restricted key must get the same refusal with or without proof.
        if ($proof === null) $transactionRefusal = 'not_rotation';
        elseif ($proof['tenant_id'] !== $tenantId) $transactionRefusal = 'tenant_mismatch';
        if ($rotation === null) throw new TenantLifecycleInvalid('Rotation proof required');
        $agentId = $rotation['id'];
        $clientId = (int)$ek['client_id'];
        $locked = $pdo->prepare('SELECT os_name, auth_token_hash FROM agents
            WHERE agent_uid=? AND id=? AND tenant_id=? AND client_id=? AND is_archived=0 FOR UPDATE');
        $locked->execute([$uid, $agentId, $tenantId, $clientId]);
        $row = $locked->fetch(PDO::FETCH_ASSOC);
        if (!$row) {
            // Distinguish a client mismatch from a row that disappeared or was archived.
            $owner = $pdo->prepare('SELECT client_id FROM agents WHERE id=? AND tenant_id=? AND agent_uid=? AND is_archived=0 FOR UPDATE');
            $owner->execute([$agentId, $tenantId, $uid]);
            $client = $owner->fetch(PDO::FETCH_ASSOC);
            if ($client && (int)$client['client_id'] !== $clientId) $transactionRefusal = 'customer_mismatch';
            throw new TenantLifecycleInvalid('Rotation ownership changed');
        }
        $stored = (string)$row['auth_token_hash'];
        if (mp_agent_platform($row) !== 'linux' || !hash_equals($stored, hash('sha256', $bearer))
            || mp_agent_token_hash_in_use($pdo, $proposedHash, $agentId)) {
            if (hash_equals($stored, hash('sha256', $bearer))) $transactionRefusal = 'not_rotation';
            throw new TenantLifecycleInvalid('Rotation refused');
        }
        $result = 'already';
        if (!hash_equals($stored, $proposedHash)) {
            $caps = mp_enroll_capabilities_json($ver, 'linux');
            if ($caps === null) {
                $transactionRefusal = 'not_rotation';
                throw new TenantLifecycleInvalid('Unsupported rotation version');
            }
            $swap = $pdo->prepare('UPDATE agents SET auth_token_hash=?, agent_version=?, capabilities_json=?
                WHERE id=? AND tenant_id=? AND is_archived=0 AND auth_token_hash=?');
            $swap->execute([$proposedHash, $ver, mp_key_changed_add($caps), $agentId, $tenantId, $stored]);
            if ($swap->rowCount() !== 1) throw new TenantLifecycleInvalid('Rotation lost');
            $used = tenant_prepare($pdo, 'UPDATE enrollment_keys SET use_count = use_count + 1
                WHERE id=? AND client_id=? AND is_active=1 AND EXISTS (SELECT 1 FROM clients WHERE id=? AND tenant_id=?)', $tenantId);
            $used->execute([$ek['id'], $clientId, $clientId, $tenantId]);
            if ($used->rowCount() !== 1) throw new TenantLifecycleInvalid('Enrollment key changed');
            mp_audit_write($pdo, $tenantId, null, $agentId, 'enroll_reattach', 'version=' . $ver . ' rotated=yes', null, true);
            mp_audit_write($pdo, $tenantId, null, $agentId, 'enrollment_receipt',
                mp_enrollment_receipt_detail((int)$ek['id'], $clientId), null, true);
            $result = 'applied';
        }
        if (!$pdo->commit()) throw new RuntimeException('Rotation commit failed');
        json_out(['ok' => true, 'token' => '', 'agent_id' => $agentId, 'rotation' => $result, 'heartbeat_secs' => 60]);
    }
    if ($existing) {
        // The shared UID lock returns only identity and tenant, not customer ownership.
        $customerLock = $pdo->prepare('SELECT client_id FROM agents WHERE id=? AND tenant_id=? FOR UPDATE');
        $customerLock->execute([$existing['id'], $tenantId]);
        $customerRow = $customerLock->fetch(PDO::FETCH_ASSOC);
        if (!$customerRow) throw new TenantLifecycleInvalid('existing computer ownership unavailable');
        $existing['client_id'] = $customerRow['client_id'];
    }
    if (!mp_enrollment_customer_matches($existing ?: null, (int)$ek['client_id'])) {
        $transactionRefusal = 'customer_mismatch';
        throw new TenantLifecycleInvalid('existing computer must be moved explicitly before enrollment');
    }

    // Every mutation and its audit row commit together under the key-derived tenant scope.
    // A hello-v2 agent's fresh token never reaches the RT backend: record that (server-side only)
    // so it, and only it, can later be handed the terminal key. Only reattachments add a job hold.
    $enrollCaps = mp_enroll_capabilities_json($ver, mp_platform_from_os_name($osName));
    $agentId = tenant_scope($tenantId, function () use ($pdo, $existing, $tenantId, $tokenHash, $hostname, $osName, $osVer, $ver, $ek, $kSite, $kTags, $displayName, $uid, $enrollCaps) {
        if ($existing) {
            $stmt = $pdo->prepare(
                'UPDATE agents SET auth_token_hash=?, hostname=?, os_name=?, os_version=?,
                    agent_version=?, capabilities_json=?, rustdesk_status_json=NULL,
                    client_id=COALESCE(client_id, ?),
                    site = CASE WHEN site = \'\' THEN ? ELSE site END,
                    tags = CASE WHEN tags = \'\' THEN ? ELSE tags END,
                    is_archived=0
                 WHERE id=? AND tenant_id=?'
            );
            // Re-attachment can replace the installed binary. Clear the previous build's claimed
            // execution surface and remote generation until this installation sends fresh facts.
            $stmt->execute([$tokenHash, $hostname, $osName, $osVer, $ver, mp_key_changed_add($enrollCaps), $ek['client_id'],
                            $kSite, $kTags, $existing['id'], $tenantId]);
            $agentId = (int)$existing['id'];
        } else {
            $stmt = $pdo->prepare(
                'INSERT INTO agents (tenant_id, client_id, site, tags, agent_uid, auth_token_hash, hostname, display_name,
                    os_name, os_version, agent_version, capabilities_json, last_seen_at)
                 VALUES (?,?,?,?,?,?,?,?,?,?,?,?,NOW())'
            );
            $stmt->execute([$tenantId, $ek['client_id'], $kSite, $kTags, $uid, $tokenHash, $hostname, $displayName,
                            $osName, $osVer, $ver, $enrollCaps]);
            $agentId = (int)$pdo->lastInsertId();
        }
        if ($agentId <= 0) throw new RuntimeException('enrollment agent mutation failed');
        $used = $pdo->prepare('UPDATE enrollment_keys SET use_count = use_count + 1 WHERE id = ? AND is_active = 1');
        $used->execute([$ek['id']]);
        if ($used->rowCount() !== 1) throw new TenantLifecycleInvalid('enrollment key changed during use');
        // An existing agent_uid re-enrolling replaces its token. The row says which version asked and
        // whether the token-rotation marker was recorded (the version is the agent's own claim).
        audit(null, $agentId, $existing ? 'enroll_reattach' : 'enroll', 'host=' . $hostname
            . ($existing ? ' version=' . (preg_match('/^[0-9]+\.[0-9]+\.[0-9]+$/D', $ver) === 1 ? $ver : 'unknown')
                . ' rotated=' . ($enrollCaps !== null ? 'yes' : 'no') : ''));
        mp_audit_write($pdo, $tenantId, null, $agentId, 'enrollment_receipt',
            mp_enrollment_receipt_detail((int)$ek['id'], (int)$ek['client_id']), null, true);
        mp_cp_enrollment_consume($pdo, $tenantId, (int)$ek['id'], time());
        return $agentId;
    });

    if (!$pdo->commit()) throw new RuntimeException('enrollment commit failed');
} catch (TenantLifecycleInvalid $e) {
    if ($pdo->inTransaction()) $pdo->rollBack();
    $refuse($transactionRefusal, 'rejected ' . $transactionRefusal . ' host=' . $hostname, 'Enrollment key not accepted');
} catch (Throwable $e) {
    if ($pdo->inTransaction()) $pdo->rollBack();
    json_err('Enrollment unavailable', 503);
}

if ($rotation === null) {
    // Only a committed enrollment clears the history. Optional storage cannot roll credentials back.
    try { mp_enroll_clear_refusal($pdo, $uid); } catch (Throwable) { }
}
try {
    require_once __DIR__ . '/../../lib/enroll_credential.php';
    $kind = defined('MP_ENROLL_EXCHANGE_INPUT') ? 'token' : 'key';
    $keyId = (int)$ek['id'];
    $credential = $kind === 'token' ? mp_et_make(cfg('app_secret', ''), $keyId) : strtolower($key);
    if ($credential !== null) mp_ec_record($pdo, $tenantId, $agentId, $tokenHash, $keyId, $kind, mp_ec_fingerprint($credential));
} catch (Throwable) { /* Optional storage follows the committed enrollment. */ }

$rd = cfg('rustdesk', []);
$resp = [
    'ok' => true,
    'token' => $token,
    'heartbeat_secs' => 60,
    'rustdesk' => [
        'relay_host' => $rd['relay_host'] ?? '',
        'relay_key'  => $rd['relay_key'] ?? '',
    ],
];
if (mp_platform_from_os_name($osName) === 'linux') $resp['agent_id'] = $agentId;
// Advertise the real-time WS endpoint so agents learn it without an MSI change, but only to an
// agent that treats a realtime frame as a wake-up (1.27.0+). An older agent would run whatever
// a frame carried, so it is not told about the endpoint and stays on polling.
$ws = rt_agent_ws_url();
if ($ws !== '' && rt_version_takes_wakeups($osName, $ver)) $resp['realtime_url'] = $ws;

// Newly enrolled Windows devices follow the published policy. Reattachment preserves durable
// holds and one-release selections. Resolve the current token/owner under lock; old clients ignore it.
require_once __DIR__ . '/../../lib/update_policy.php';
$upd = agent_update_resolve_current($pdo, ['id' => $agentId, 'tenant_id' => $tenantId, 'auth_token_hash' => $tokenHash]);
if ($upd !== null) $resp['update'] = $upd;

json_out($resp);
