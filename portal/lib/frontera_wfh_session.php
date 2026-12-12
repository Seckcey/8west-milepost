<?php
declare(strict_types=1);

require_once __DIR__ . '/frontera_wfh.php';
require_once __DIR__ . '/frontera_bridge.php';

/** The broker and device receive an opaque authority, never the signed caller or device reference. */
function mp_frontera_wfh_session_binding(PDO $pdo, array $config, array $scope, string $reference, array $bridge): array
{
    $current = mp_frontera_wfh_recheck($pdo, $config, $scope, $reference);
    $device = [
        'tenant_id' => $current['tenant_id'], 'client_id' => $current['client_id'],
        'agent_id' => $current['agent_id'], 'generation' => $current['generation'],
    ];
    $context = [
        $current['reference'], $current['actor'], $scope['session_version'],
        $scope['access']['identity_role'] ?? $scope['role'], $device, $current['expires_at'],
    ];
    $authority = hash_hmac('sha256', "frontera-wfh-session-v1\n" . json_encode($context, JSON_THROW_ON_ERROR), $bridge['secret']);
    if (!mp_frontera_wfh_authority($authority)) {
        throw new CustomerPortalRefused('device_unavailable', 404);
    }
    return $device + ['authority' => $authority, 'expires_at' => $current['expires_at']];
}

function mp_frontera_wfh_session_audit(PDO $pdo, array $device, string $subject, string $action): void
{
    if (!suite_revocation_subject_valid($subject)) return;
    try {
        mp_audit_write($pdo, $device['tenant_id'], null, $device['agent_id'], $action,
            'subject=' . $subject . ' client=' . $device['client_id'], null, true);
    } catch (RuntimeException) {
        error_log('[milepost] Frontera WFH audit unavailable for ' . $action);
    }
}

function mp_frontera_wfh_session_stop_audit(PDO $pdo, array $device, string $subject, string $state): void
{
    mp_frontera_wfh_session_audit($pdo, $device, $subject, match ($state) {
        'stopped' => 'frontera_wfh_request_cancelled',
        'stop_confirmed' => 'frontera_wfh_stop_confirmed',
        default => 'frontera_wfh_stop_unconfirmed',
    });
}

/** Run the exact signed action outside transactions, and recheck before releasing the result. */
function mp_frontera_wfh_session(PDO $pdo, array $config, array $scope, string $action, array $input): array
{
    $revision = mp_frontera_wfh_config_revision();
    $bridge = mp_frontera_wfh_bridge_config();
    if ($bridge === null || $revision === null || !in_array($action, MP_CP_WFH_SESSION_ACTIONS, true)) {
        throw new CustomerPortalRefused('device_unavailable', 404);
    }

    $reference = $input['reference'];
    $subject = $scope['subject'];
    try {
        $binding = mp_frontera_wfh_session_binding($pdo, $config, $scope, $reference, $bridge);
    } catch (RuntimeException) {
        throw new CustomerPortalRefused('device_unavailable', 404);
    }

    if (mp_frontera_wfh_config_revision() !== $revision) {
        throw new CustomerPortalRefused('device_unavailable', 404);
    }
    $attempt = $input['attempt'] ?? null;
    $fields = $attempt === null ? $binding : $binding + ['attempt' => $attempt];
    if ($action === 'wfh_connect') {
        mp_frontera_wfh_session_audit($pdo, $binding, $subject, 'frontera_wfh_connect_requested');
    } elseif ($action === 'wfh_stop') {
        mp_frontera_wfh_session_audit($pdo, $binding, $subject, 'frontera_wfh_stop_requested');
    }

    try {
        $reply = mp_frontera_bridge_call($bridge, $action, $fields);
    } catch (RuntimeException) {
        $reply = ['state' => 'unavailable'];
    }
    if ($action === 'wfh_stop') {
        mp_frontera_wfh_session_stop_audit($pdo, $binding, $subject, $reply['state']);
    }

    try {
        $fresh = mp_frontera_wfh_bridge_config() === $bridge
            && mp_frontera_wfh_session_binding($pdo, $config, $scope, $reference, $bridge) === $binding
            && mp_frontera_wfh_config_revision() === $revision;
    } catch (RuntimeException) {
        $fresh = false;
    }
    if (!$fresh) {
        $attempt ??= $reply['attempt'] ?? null;
        // The prior binding can only retire that exact attempt. Do not expose its result to the caller.
        if ($attempt !== null && ($action !== 'wfh_stop' || $reply['state'] === 'unavailable')) {
            mp_frontera_wfh_session_audit($pdo, $binding, $subject, 'frontera_wfh_scope_lost');
            try {
                $stopped = mp_frontera_bridge_call($bridge, 'wfh_stop', $binding + ['attempt' => $attempt]);
            } catch (RuntimeException) {
                $stopped = ['state' => 'unavailable'];
            }
            mp_frontera_wfh_session_stop_audit($pdo, $binding, $subject, $stopped['state']);
        }
        throw new CustomerPortalRefused('device_unavailable', 404);
    }
    if ($reply['state'] === 'unavailable') {
        throw new CustomerPortalRefused('device_unavailable', 404);
    }
    if ($action === 'wfh_viewer') {
        mp_frontera_wfh_session_audit($pdo, $binding, $subject, 'frontera_wfh_viewer_issued');
    }
    return $reply;
}
