<?php
declare(strict_types=1);

require_once __DIR__ . '/customer_portal.php';
require_once __DIR__ . '/frontera_access.php';
require_once __DIR__ . '/render.php';

const MP_FRONTERA_WFH_ROLES = ['client_owner', 'client_admin', 'client_staff'];

/** The customer scope was decoded by mp_cp_request after service authentication. */
function mp_frontera_wfh_actor(PDO $pdo, array $config, array $scope): array
{
    $access = array_key_exists('access', $scope) ? mp_ca_access($scope['access']) : null;
    if (!in_array($scope['role'], MP_FRONTERA_WFH_ROLES, true)
        || ($access !== null && !in_array($access['identity_role'], MP_FRONTERA_WFH_ROLES, true))) {
        throw new CustomerPortalRefused('customer_unavailable');
    }

    $binding = mp_cp_binding($pdo, $config, $scope, auditUse: false, allowAutomaticAccess: false);
    return [
        'provider_slug' => $binding['provider_slug'],
        'tenant_id' => $binding['tenant_id'],
        'client_id' => $binding['client_id'],
        'suite_customer_id' => $binding['customer_id'],
        'subject' => $binding['subject'],
        'actor_identity_tenant_slug' => $access['identity_tenant_slug'] ?? $binding['identity_tenant_slug'],
        'customer_identity_tenant_slug' => $binding['identity_tenant_slug'],
        'customer_role' => $binding['role'],
        'membership' => $access === null ? null : ['reference' => $access['reference'], 'generation' => $access['generation']],
    ];
}

/** Assignment IDs are unique across the entire private configuration. */
function mp_frontera_wfh_assignments(mixed $raw, array $actor, int $now): array
{
    if (!is_array($raw) || !array_is_list($raw)) {
        return [];
    }

    $byId = [];
    foreach ($raw as $assignment) {
        $id = is_array($assignment) ? ($assignment['assignment_id'] ?? null) : null;
        if (!is_string($id) || preg_match('/\A[0-9a-f]{32}\z/i', $id) !== 1 || $id === str_repeat('0', 32)) {
            continue;
        }
        // Even an invalid alias or revoked row makes the identifier ambiguous.
        $id = strtolower($id);
        $byId[$id] = array_key_exists($id, $byId) ? null : $assignment;
    }

    $keys = [...array_keys($actor), 'assignment_id', 'agent_id', 'generation', 'expires_at', 'revoked'];
    $current = [];
    foreach ($byId as $id => $assignment) {
        if ($assignment === null || $assignment['assignment_id'] !== $id || !suite_revocation_exact_keys($assignment, $keys)
            || !is_int($assignment['agent_id']) || $assignment['agent_id'] < 1
            || !is_int($assignment['generation']) || $assignment['generation'] < 1 || $assignment['generation'] > 1152921504606846976
            || !is_int($assignment['expires_at']) || $assignment['expires_at'] <= $now || $assignment['revoked'] !== false) {
            continue;
        }
        $membership = $assignment['membership'];
        if (is_array($membership) && suite_revocation_exact_keys($membership, ['reference', 'generation'])) {
            $assignment['membership'] = ['reference' => $membership['reference'], 'generation' => $membership['generation']];
        }
        foreach ($actor as $key => $value) {
            if ($assignment[$key] !== $value) {
                continue 2;
            }
        }
        $current[] = $assignment;
    }
    return $current;
}

function mp_frontera_wfh_label(array $row): string
{
    foreach ([$row['display_name'], $row['hostname']] as $label) {
        if (is_string($label) && trim($label) !== '' && preg_match('/[\p{C}\p{Zl}\p{Zp}]/u', $label) === 0) {
            return mb_substr(trim($label), 0, 128, 'UTF-8');
        }
    }
    return 'Computer';
}

/** Read the primary under a fresh customer binding and discard results if that binding changes. */
function mp_frontera_wfh_current(PDO $pdo, array $config, array $scope, ?string $reference = null): array
{
    if ($pdo->inTransaction()) {
        throw new CustomerPortalRefused('customer_unavailable');
    }
    mp_cp_authorized($scope);
    $actor = mp_frontera_wfh_actor($pdo, $config, $scope);
    $wfh = cfg('frontera_wfh', []);
    $assignments = is_array($wfh) && suite_revocation_exact_keys($wfh, ['assignments'])
        ? mp_frontera_wfh_assignments($wfh['assignments'], $actor, time())
        : [];
    $results = [];
    if ($assignments !== []) {
        $results = tenant_scope($actor['tenant_id'], static function () use ($pdo, $actor, $scope, $assignments, $reference, $config): array {
            $q = tenant_prepare($pdo,
                'SELECT a.id, a.tenant_id, a.client_id, a.os_name, a.agent_uid, a.auth_token_hash, a.enrolled_at,
                        a.last_seen_at, a.heartbeat_secs, a.display_name, a.hostname
                   FROM agents a
                   JOIN clients c ON c.id=a.client_id AND c.tenant_id=a.tenant_id
                  WHERE a.tenant_id=? AND a.client_id=? AND c.suite_customer_id=? AND a.id=?
                    AND a.is_archived=0 AND a.isolated=0',
                $actor['tenant_id']
            );
            $current = [];
            foreach ($assignments as $assignment) {
                $context = [
                    $actor, $scope['session_version'], $scope['access']['identity_role'] ?? $scope['role'],
                    $assignment['assignment_id'], $assignment['agent_id'], $assignment['generation'], $assignment['expires_at'],
                ];
                $ref = hash_hmac('sha256', "frontera-wfh-device-v1\n" . json_encode($context, JSON_THROW_ON_ERROR), $config['secret']);
                if ($reference !== null && !hash_equals($ref, $reference)) {
                    continue;
                }
                $q->execute([$actor['tenant_id'], $actor['client_id'], $actor['suite_customer_id'], $assignment['agent_id']]);
                $row = $q->fetch(PDO::FETCH_ASSOC);
                if (!$row || !mp_frontera_enrolled_windows($row) || !mp_frontera_agent_online($row)) {
                    continue;
                }
                $device = mp_frontera_device_identity($row);
                if ($device === null || $device['generation'] !== $assignment['generation']) {
                    continue;
                }
                $current[] = $device + [
                    'actor' => $actor,
                    'assignment_id' => $assignment['assignment_id'],
                    'expires_at' => $assignment['expires_at'],
                    'reference' => $ref,
                    'label' => mp_frontera_wfh_label($row),
                ];
            }
            return $current;
        });
    }

    if (mp_frontera_wfh_actor($pdo, $config, $scope) !== $actor) {
        throw new CustomerPortalRefused('customer_unavailable');
    }
    mp_cp_authorized($scope);
    $now = time();
    return array_values(array_filter($results, static fn(array $result): bool => $result['expires_at'] > $now));
}

function mp_frontera_wfh_devices(PDO $pdo, array $config, array $scope): array
{
    return ['items' => array_map(static fn(array $item): array => ['reference' => $item['reference'], 'label' => $item['label']],
        mp_frontera_wfh_current($pdo, $config, $scope))];
}

/** Resolve an opaque reference for a freshly authenticated customer scope on the primary. */
function mp_frontera_wfh_recheck(PDO $pdo, array $config, array $scope, string $reference): array
{
    $current = mp_frontera_wfh_current($pdo, $config, $scope, $reference);
    if (count($current) !== 1) {
        throw new CustomerPortalRefused('device_unavailable', 404);
    }
    return $current[0];
}

/** Project the fresh eligibility decision onto the signed customer portal contract. */
function mp_frontera_wfh_check(PDO $pdo, array $config, array $scope, string $reference): array
{
    try {
        $current = mp_frontera_wfh_recheck($pdo, $config, $scope, $reference);
    } catch (CustomerPortalRefused) {
        throw new CustomerPortalRefused('device_unavailable', 404);
    }
    if (preg_match('/[a-f0-9]{64}/i', $current['label']) === 1) {
        throw new CustomerPortalRefused('device_unavailable', 404);
    }
    return ['state' => 'eligible', 'label' => $current['label']];
}
