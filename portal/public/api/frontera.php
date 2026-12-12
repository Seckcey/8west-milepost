<?php
declare(strict_types=1);

require_once __DIR__ . '/../../lib/render.php';
require_once __DIR__ . '/../../lib/frontera_access.php';
require_once __DIR__ . '/../../lib/frontera_bridge.php';

function mp_frontera_agent_reply(array $reply, int $status = 200): never
{
    http_response_code($status);
    echo json_encode($reply);
    exit;
}

security_headers();
header('Cache-Control: no-store, private, max-age=0');
header('Referrer-Policy: no-referrer');
header('Content-Type: application/json; charset=utf-8');
$unavailable = ['state' => 'unavailable'];

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    header('Allow: POST');
    mp_frontera_agent_reply($unavailable, 405);
}
if (!mp_frontera_is_https()) {
    mp_frontera_agent_reply($unavailable, 400);
}
enforce_https();
$agent = require_agent();
if (strtolower(trim(explode(';', $_SERVER['CONTENT_TYPE'] ?? '', 2)[0])) !== 'application/json') {
    mp_frontera_agent_reply($unavailable, 415);
}
$body = file_get_contents('php://input', false, null, 0, 2049);
if (!is_string($body) || strlen($body) > 2048) {
    mp_frontera_agent_reply($unavailable, 413);
}
$input = json_decode($body, true, 8);
$op = is_array($input) ? ($input['op'] ?? null) : null;
$key = is_array($input) ? ($input['public_key'] ?? null) : null;
$wfh = in_array($op, ['wfh_poll', 'wfh_prove_media', 'wfh_challenge_media', 'wfh_renew_media'], true);
$isRenewal = in_array($op, ['challenge_media', 'renew_media', 'wfh_challenge_media', 'wfh_renew_media'], true);
$requiresSignature = in_array($op, ['prove', 'prove_media', 'renew_media', 'wfh_prove_media', 'wfh_renew_media'], true);
$fieldCount = match ($op) {
    'poll', 'wfh_poll' => 2,
    'prove', 'prove_media', 'challenge_media', 'wfh_prove_media', 'wfh_challenge_media' => 4,
    'renew_media', 'wfh_renew_media' => 5,
    default => 0,
};
if ($fieldCount === 0 || count($input) !== $fieldCount || !mp_frontera_hex($key, 130) || !str_starts_with($key, '04')
    || (!$wfh && $op !== 'poll' && (!is_int($input['user_id'] ?? null) || $input['user_id'] < 1))
    || ($wfh && (!mp_frontera_wfh_unique_members($body, $input)
        || ($op !== 'wfh_poll' && !mp_frontera_wfh_authority($input['authority'] ?? null))))
    || ($isRenewal && !mp_frontera_media_value($input['session'] ?? null, 16))
    || ($requiresSignature && !mp_frontera_hex($input['signature'] ?? null, 128))) {
    mp_frontera_agent_reply($unavailable, 400);
}

$settings = $wfh ? null : cfg('frontera', []);
$nomination = mp_frontera_staff_nomination($settings);
$revision = mp_frontera_wfh_config_revision();
$config = $wfh ? mp_frontera_wfh_bridge_config() : mp_frontera_bridge_config();
if ($config === null || $revision === null) {
    mp_frontera_agent_reply($unavailable, $wfh ? 200 : 503);
}
if (($op === 'prove_media' || $isRenewal) && !$config['managed_preview']) {
    mp_frontera_agent_reply($unavailable);
}
try {
    $tenantId = tenant_of_agent($agent);
    tenant_bind($tenantId);
    $pdo = db();
    $current = mp_frontera_device_enrollment($pdo, $tenantId, $agent);
    $device = $current === null ? null : mp_frontera_device_identity($current);
    if ($device === null || !mp_frontera_agent_online($current)) {
        mp_frontera_agent_reply($unavailable, 403);
    }

    $fields = $device + ['public_key' => $key];
    if ($wfh) {
        if ($op !== 'wfh_poll') {
            $fields['authority'] = $input['authority'];
        }
    } else {
        $staffRole = null;
        $readStaffRole = static function (int $uid) use ($pdo, $tenantId, $device): ?string {
            $staff = mp_frontera_staff_enrollment($pdo, $uid, $tenantId, $device['agent_id'], $device['client_id'], liveFields: true);
            return $staff !== null && mp_frontera_device_identity($staff) === $device && mp_frontera_agent_online($staff)
                ? $staff['staff_role'] : null;
        };
        // A poll has no caller-supplied staff ID. An explicit nomination supplies the only eligible actor.
        $staffId = $op === 'poll' ? ($nomination['staff_user_id'] ?? null) : $input['user_id'];
        if (!mp_frontera_staff_nomination_matches($nomination, $device + ['user_id' => $staffId])) {
            mp_frontera_agent_reply($unavailable);
        }
        if ($staffId !== null) {
            $staffRole = $readStaffRole($staffId);
            if ($staffRole === null) {
                mp_frontera_agent_reply($unavailable);
            }
        }
        if ($op !== 'poll') {
            $fields += ['user_id' => $staffId, 'role' => $staffRole];
        }
    }
    if ($isRenewal) {
        $fields['session'] = $input['session'];
    }
    if ($requiresSignature) {
        $fields['signature'] = $input['signature'];
    }

    if ($wfh ? mp_frontera_wfh_config_revision() !== $revision : !mp_frontera_staff_config_current($settings, $revision)) {
        mp_frontera_agent_reply($unavailable);
    }
    $reply = mp_frontera_bridge_call($config, $op, $fields);
    if ($wfh && $reply['state'] !== 'unavailable') {
        // A replaced bearer, reassigned device, isolation or stale heartbeat can invalidate an in-flight response.
        $fresh = mp_frontera_device_enrollment($pdo, $tenantId, $agent);
        if ($fresh === null || mp_frontera_device_identity($fresh) !== $device || !mp_frontera_agent_online($fresh)
            || mp_frontera_wfh_bridge_config() !== $config || mp_frontera_wfh_config_revision() !== $revision) {
            mp_frontera_agent_reply($unavailable);
        }
    }
    if (!$wfh && $reply['state'] !== 'unavailable') {
        $fresh = mp_frontera_device_enrollment($pdo, $tenantId, $agent);
        if ($fresh === null || mp_frontera_device_identity($fresh) !== $device || !mp_frontera_agent_online($fresh)) {
            mp_frontera_agent_reply($unavailable);
        }
        if ($op === 'poll' && $reply['state'] === 'challenge'
            && ($staffId !== null ? $reply['user_id'] !== $staffId : $readStaffRole($reply['user_id']) === null)) {
            mp_frontera_agent_reply($unavailable);
        }
        if (($staffId !== null && $readStaffRole($staffId) !== $staffRole)
            || !mp_frontera_staff_config_current($settings, $revision)) {
            mp_frontera_agent_reply($unavailable);
        }
    }
    if ($reply['state'] === 'authorized') {
        mp_frontera_audit_outcome($pdo, $tenantId, null, $device['agent_id'],
            $wfh ? 'frontera_wfh_device_verified' : 'frontera_device_verified');
    }
    mp_frontera_agent_reply($reply);
} catch (RuntimeException) {
    mp_frontera_agent_reply($unavailable, 503);
}
