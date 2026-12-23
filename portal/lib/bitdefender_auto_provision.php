<?php
declare(strict_types=1);
require_once __DIR__ . '/bitdefender_provisioning.php';
require_once __DIR__ . '/bitdefender_edr_choice.php';

// These markers identify the current fallback receipt. An explicit ordinary retry retains "fallback_used".
const MP_BD_AUTO_FALLBACK_RECEIPT = ['fallback', 'fallback_unconfirmed', 'fallback_created'];
const MP_BD_AUTO_FALLBACK_ACCESS_ERRORS = ['unauthorized', 'forbidden', 'not_found'];

function mp_bd_auto_config(array $raw): ?array
{
    if (($raw['customer_auto_provision_enabled'] ?? false) !== true) return null;
    $model = array_key_exists('customer_auto_provision_protection_model', $raw)
        ? $raw['customer_auto_provision_protection_model'] : 'mspSecurePlus';
    if (!in_array($model, ['mspSecureEssentials','mspSecure','mspSecurePlus','mspSecureExtra'], true)) return null;
    $config = mp_bd_provision_config($raw);
    return $config === null ? null : $config + ['protection_model' => $model];
}

function mp_bd_auto_company_payload(array $client, array $admin, string $model): ?array
{
    if (!mp_bd_customer_uuid_valid($client['suite_customer_id'] ?? null)) return null;
    return mp_bd_provision_payload(['kind' => 'company', 'name' => $client['name'] ?? null,
        'protection_model' => $model, 'confirmation' => 'CREATE BITDEFENDER CLIENT'], $admin);
}

function mp_bd_auto_package_name(string $clientName, int $generation = 0, ?bool $edr = null): string
{
    $name = trim($clientName . ' - Windows');
    return $generation === 0 ? $name : $name . ' - EDR ' . ($edr === false ? 'off' : 'on') . ' (' . ($generation + 1) . ')';
}

function mp_bd_auto_row_package_name(array $row): string
{
    return mp_bd_auto_package_name($row['name'], (int)($row['package_generation'] ?? 0), mp_bd_edr_effective($row));
}

function mp_bd_auto_package_satisfied(array $packages, array $row): bool
{
    return (int)($row['package_generation'] ?? 0) === 0 ? $packages !== []
        : in_array(mp_bd_auto_row_package_name($row), array_column($packages, 'name'), true);
}

function mp_bd_auto_available_result(array $packages, array $row): array
{
    $wanted = mp_bd_auto_row_package_name($row);
    $owned = (int)($row['package_generation'] ?? 0) > 0 || (int)($row['attempts'] ?? 0) > 0 || isset($row['operation_ref']);
    return ['state' => 'done', 'reason_code' => 'package_available', 'next_attempt_at' => null,
        'current_package_name' => $owned && in_array($wanted, array_column($packages, 'name'), true) ? $wanted : null];
}

function mp_bd_auto_package_payload(array $client, array $admin, ?string $model = null, ?string $edrMode = null): ?array
{
    if (!mp_bd_customer_uuid_valid($client['suite_customer_id'] ?? null) || !is_string($client['name'] ?? null)) return null;
    $edrMode ??= $client['edr_mode'] ?? null;
    $modules = ['antimalware','advancedThreatControl','advancedAntiExploit','networkAttackDefense'];
    if ($edrMode === 'on' || ($edrMode === null && $model !== 'mspSecureEssentials')) $modules[] = 'edrSensor';
    return mp_bd_provision_payload(['kind' => 'package', 'name' => mp_bd_auto_row_package_name(['edr_mode' => $edrMode] + $client),
        'confirmation' => 'CREATE BITDEFENDER PACKAGE', 'description' => '',
        'modules' => $modules], $admin);
}

function mp_bd_auto_reason_text(string $code): string
{
    return match ($code) {
        'admin_required' => 'An active administrator on your team must take over this request.',
        'missing_customer_id' => 'Finish suite onboarding to establish this client’s identity.',
        'company_name_too_long' => 'Choose a GravityZone company name of 64 characters or fewer.',
        'name_invalid' => 'Review the client name before continuing setup.',
        'client_changed' => 'The client details changed during setup. Review the client before retrying.',
        'company_name_exists' => 'A GravityZone company with this name exists. Connect it in Protection.',
        'package_name_exists' => 'A package with this name exists. Review the packages for this client.',
        'outcome_unknown' => 'Bitdefender could not confirm the result. Review the existing company or package.',
        'checking_receipt' => 'Checking the existing creation request.',
        'provider_rejected' => 'Bitdefender rejected creation. Another attempt is scheduled.',
        'attempts_exhausted' => 'Bitdefender rejected three attempts. Review the connection and product before retrying.',
        'edr_fallback_rejected' => 'Bitdefender reported another package rejection. Review the connection and product before retrying.',
        'edr_not_licensed' => "Bitdefender rejected the package with EDR on. The client's plan may not include EDR. Change the plan, or turn EDR off.",
        'edr_needs_plan' => 'This client is on Secure Essentials, which has no EDR. Change the plan, or turn EDR off.',
        'fallback_access_refused' => 'The gateway refused three fallback requests. An administrator should check provisioning access for this client.',
        'gateway_unavailable' => 'The gateway is unavailable. Milepost will check again.',
        'catalogue_unavailable' => 'The client catalogue could not be verified.',
        'not_bound' => 'Connect this client to its GravityZone company in Protection.',
        'gateway_refused' => 'The gateway refused the request. Review your team’s provisioning access.',
        'receipt_unavailable' => 'The creation receipt could not be verified. Check Creation results in Protection.',
        'package_available' => 'This client already has an installation package.',
        'verified' => 'Bitdefender confirmed setup.',
        '' => 'Waiting for the next provisioning check.',
        default => 'An administrator should review this request in Protection.',
    };
}

/** The reason column also holds the in-flight reservation time or the number of refused reservations. */
function mp_bd_auto_unpack_request(array $row): array
{
    $row['stored_reason_code'] = $row['reason_code'];
    [$row['reason_code'], $row['edr_attempt']] = array_pad(explode('|', $row['reason_code'], 2), 2, '');
    if (preg_match('/^fallback@([0-9]{1,17})$/D', $row['edr_attempt'], $match)) {
        $row['edr_attempt'] = 'fallback_intent';
        $row['fallback_intent_at'] = (int)$match[1];
    } elseif (preg_match('/^fallback_retry@([1-3])$/D', $row['edr_attempt'], $match)) {
        $row['edr_attempt'] = 'fallback_retry';
        $row['fallback_refusals'] = (int)$match[1];
    }
    return $row;
}

function mp_bd_auto_stored_reason(string $reason, string $edrAttempt, ?int $intentAt = null, int $refusals = 0): string
{
    if ($edrAttempt === 'fallback_intent' && $intentAt !== null) $edrAttempt = 'fallback@' . $intentAt;
    if ($edrAttempt === 'fallback_retry' && $refusals > 0) $edrAttempt .= '@' . $refusals;
    return $edrAttempt === '' ? $reason : $reason . '|' . $edrAttempt;
}

/** Epoch microseconds of the reservation. Legacy rows only establish the second of their last update. */
function mp_bd_auto_fallback_intent_at(array $row): ?int
{
    if (($row['edr_attempt'] ?? '') !== 'fallback_intent') return null;
    if (isset($row['fallback_intent_at'])) return $row['fallback_intent_at'];
    $lastUpdate = empty($row['updated_at']) ? false : strtotime($row['updated_at'] . ' UTC');
    return $lastUpdate === false ? null : ($lastUpdate + 1) * 1_000_000;
}

function mp_bd_auto_receipt_since_intent(array $operation, ?int $intentAt): bool
{
    return $intentAt !== null && (int)(new DateTimeImmutable($operation['created_at']))->format('Uu') >= $intentAt - 5_000_000;
}

/** An EDR-on marker belongs only to the validated receipt returned by our own package POST. */
function mp_bd_auto_can_fallback(array $row, ?array $op): bool
{
    return $row['kind'] === 'package' && ($row['edr_mode'] ?? null) === null && in_array($row['edr_attempt'] ?? '', ['edr_on', 'fallback_retry'], true)
        && $op !== null && $op['state'] === 'failed' && ($op['rejection_code'] ?? null) === 'provider_rejected_parameters'
        && $row['operation_ref'] === $op['operation_ref'] && $op['name'] === mp_bd_auto_row_package_name($row);
}

function mp_bd_auto_package_name_exists(array $packages, array $row): bool
{
    $wanted = mb_convert_case(mp_bd_auto_row_package_name($row), MB_CASE_LOWER_SIMPLE, 'UTF-8');
    foreach ($packages as $package) {
        if (is_string($package['name'] ?? null)
            && mb_convert_case(trim($package['name']), MB_CASE_LOWER_SIMPLE, 'UTF-8') === $wanted) {
            return true;
        }
    }
    return false;
}

/** Interpret only validated, customer-owned receipts. Store a UTC due time independently of the creation-attempt count. */
function mp_bd_auto_next(array $row, array $gatewayResult, ?array $catalogue, int $now): array
{
    $decision = static fn(string $state, string $reason, ?int $delay = null): array => [
        'state' => $state, 'reason_code' => $reason,
        'next_attempt_at' => $delay === null ? null : gmdate('Y-m-d H:i:s', $now + $delay),
    ];
    $backoff = static function (string $state, string $reason) use ($row, $now, $decision): array {
        $delay = 300;
        if (($row['reason_code'] ?? '') === $reason && !empty($row['next_attempt_at']) && !empty($row['updated_at'])) {
            $previous = strtotime($row['next_attempt_at'] . ' UTC') - strtotime($row['updated_at'] . ' UTC');
            $delay = min(3600, max(300, 2 * $previous));
        }
        return $decision($state, $reason, $delay);
    };
    if (($gatewayResult['ok'] ?? false) !== true) {
        $error = $gatewayResult['error'] ?? '';
        if (($row['edr_attempt'] ?? '') === 'fallback_retry' && in_array($error, MP_BD_AUTO_FALLBACK_ACCESS_ERRORS, true)) {
            if (($row['fallback_refusals'] ?? 0) >= 3) return $decision('needs_admin', 'fallback_access_refused');
            $error = 'gateway_unavailable';
        }
        if ($error === 'conflict') {
            if ($row['kind'] === 'package') {
                if ($catalogue !== null) {
                    $packages = isset($catalogue['packages']) && is_array($catalogue['packages'])
                        ? $catalogue['packages']
                        : (array_is_list($catalogue) ? $catalogue : []);
                    return $decision('needs_admin', mp_bd_auto_package_name_exists($packages, $row)
                        ? 'package_name_exists' : 'gateway_refused');
                }
                $error = 'catalogue_unavailable';
            } elseif ($catalogue !== null) {
                if (isset($catalogue['bindings'][$row['suite_customer_id']])) return $decision('done', 'verified');
                return $decision('needs_admin', mp_bd_auto_name_exists($catalogue, (string)($row['name'] ?? ''))
                    ? 'company_name_exists' : 'gateway_refused');
            } else {
                $error = 'catalogue_unavailable';
            }
        }
        if (in_array($error, ['transport_error','transport_unavailable','gateway_unavailable','rate_limited','catalogue_unavailable'], true)) {
            $reason = $error === 'catalogue_unavailable' ? $error : 'gateway_unavailable';
            if ($row['state'] === 'queued' && ($row['reason_code'] ?? '') === 'checking_receipt' && ($row['operation_ref'] ?? null) === null) {
                $reason = 'checking_receipt';
            }
            return $backoff($row['state'] === 'submitted' ? 'submitted' : 'queued', $reason);
        }
        $reason = match ($error) {
            'admin_required', 'missing_customer_id', 'company_name_too_long', 'name_invalid', 'client_changed',
            'outcome_unknown', 'receipt_unavailable', 'not_bound', 'edr_needs_plan' => $error,
            'invalid_response', 'response_too_large' => 'receipt_unavailable',
            default => 'gateway_refused',
        };
        return $decision('needs_admin', $reason);
    }
    $operation = mp_bd_provision_operation($gatewayResult['data']['operation'] ?? null, (string)$row['suite_customer_id']);
    if ($operation === null || $operation['kind'] !== $row['kind']
        || ($row['kind'] === 'package' && (int)($row['package_generation'] ?? 0) > 0 && $operation['name'] !== mp_bd_auto_row_package_name($row))
        || ($row['operation_ref'] !== null && $operation['operation_ref'] !== $row['operation_ref'])) {
        return $decision('needs_admin', 'receipt_unavailable');
    }
    $fallback = in_array($row['edr_attempt'] ?? '', MP_BD_AUTO_FALLBACK_RECEIPT, true);
    $createdAt = strtotime($operation['created_at']);
    $stuckPending = $createdAt !== false && ($now - $createdAt) >= 86400;
    $next = match ($operation['state']) {
        'succeeded' => $row['kind'] === 'company'
            ? ($catalogue === null
                ? $backoff('submitted', 'catalogue_unavailable')
                : (isset($catalogue['bindings'][$row['suite_customer_id']])
                    ? $decision('done', 'verified')
                    : $decision('needs_admin', 'not_bound')))
            : $decision('done', 'verified'),
        'created', 'creating' => $row['kind'] === 'company' && $catalogue !== null && isset($catalogue['bindings'][$row['suite_customer_id']])
            ? $decision('done', 'verified')
            : ($stuckPending
                ? $decision('needs_admin', 'receipt_unavailable')
                : $decision('submitted', 'checking_receipt', 300)),
        'failed' => match (true) {
            $row['kind'] === 'package' && ($row['edr_mode'] ?? null) === 'on'
                && ($operation['rejection_code'] ?? '') === 'provider_rejected_parameters' => $decision('needs_admin', 'edr_not_licensed'),
            $fallback => $decision('needs_admin', 'edr_fallback_rejected'),
            mp_bd_auto_can_fallback($row, $operation) => $decision('queued', 'provider_rejected', 0),
            (int)$row['attempts'] >= 3 => $decision('needs_admin', 'attempts_exhausted'),
            default => $decision('queued', 'provider_rejected', 300),
        },
        'unknown' => $decision('needs_admin', 'outcome_unknown'),
    };
    if ($fallback) {
        $next['edr_attempt'] = $row['edr_attempt'];
        if ($row['edr_attempt'] !== 'fallback_unconfirmed') {
            $created = in_array($operation['state'], ['created', 'succeeded'], true)
                && ($operation['error_code'] ?? '') !== 'package_verification_pending';
            $next['edr_attempt'] = $created ? 'fallback_created' : 'fallback';
        }
    } elseif (($row['edr_attempt'] ?? '') === 'edr_on' && in_array($operation['state'], ['succeeded', 'unknown'], true)) {
        $next['edr_attempt'] = '';
    }
    if ($row['kind'] === 'package' && $next['state'] === 'done' && ($row['edr_mode'] ?? null) !== null) {
        $next['current_package_name'] = $operation['name'] === mp_bd_auto_row_package_name($row) ? $operation['name'] : null;
    }
    return $next + ['operation_ref' => $operation['operation_ref']];
}

/** All callers run inside a web or CLI tenant scope. Cross-check its active registry slug against the writer allowlist. */
function mp_bd_auto_scope(PDO $pdo, ?array $config, ?string $slug = null): bool
{
    if ($config === null || ($slug !== null && !mp_security_gateway_tenant_allowed($slug, $config))) return false;
    require_once __DIR__ . '/managed_customer.php';
    $active = mp_managed_customer_active_tenant_slug($pdo, tenant_require());
    return ($slug === null || $active === $slug) && mp_security_gateway_tenant_allowed($active, $config);
}

function mp_bd_auto_admin(PDO $pdo, ?int $id, bool $lock = false): ?array
{
    if ($id === null || $id <= 0) return null;
    $user = tenant_query($pdo, "SELECT u.id, u.role FROM users u JOIN tenants t ON t.id = u.tenant_id
        WHERE u.tenant_id = ? AND u.id = ? AND u.is_active = 1 AND u.role = 'admin' AND t.status = 'active'" . ($lock ? ' FOR SHARE' : ''),
        [tenant_require(), $id])->fetch(PDO::FETCH_ASSOC);
    return $user ?: null;
}

/** Use the owned client on every queue read/write. */
function mp_bd_auto_insert(PDO $pdo, int $clientId, string $kind, ?int $adminId, string $state, string $reason, ?string $operationRef = null): bool
{
    $q = tenant_query($pdo, "INSERT IGNORE INTO bitdefender_provision_requests
        (tenant_id, client_id, kind, state, reason_code, operation_ref, requested_by, next_attempt_at)
        SELECT c.tenant_id, c.id, ?, ?, ?, ?, ?, ? FROM clients c WHERE c.tenant_id = ? AND c.id = ?",
        [$kind, $state, $reason, $operationRef, $adminId, $state === 'queued' ? gmdate('Y-m-d H:i:s') : null,
         tenant_require(), $clientId]);
    return $q->rowCount() === 1;
}

/** Best effort after the client transaction commits. A duplicate, disabled switch or unavailable queue leaves the add intact. */
function mp_bd_auto_enqueue(PDO $pdo, int $tenantId, int $clientId, string $kind, ?int $adminUserId): bool
{
    try {
        $raw = cfg('security_gateway', []);
        if (!is_array($raw) || $tenantId !== tenant_require() || !in_array($kind, ['company', 'package'], true)
            || !mp_bd_auto_scope($pdo, mp_bd_auto_config($raw))) return false;
        if ($adminUserId !== null && mp_bd_auto_admin($pdo, $adminUserId) === null) return false;
        return mp_bd_auto_insert($pdo, $clientId, $kind, $adminUserId,
            $adminUserId === null ? 'needs_admin' : 'queued', $adminUserId === null ? 'admin_required' : '');
    } catch (Throwable) {
        return false;
    }
}

/** Only closed queue labels and the last package template's fixed EDR reason go to Protection. */
function mp_bd_auto_client_requests(PDO $pdo, int $clientId): array
{
    $submit = 'client=' . $clientId . ' kind=package state=submitted';
    // Show the last submitted template independently of receipt checks, outages and admin holds.
    // A subsequent submission without an EDR reason also supersedes any earlier notice.
    $requests = tenant_query($pdo, "SELECT r.kind, r.state, r.reason_code,
        (SELECT CASE BINARY a.detail WHEN ? THEN 'edr_off_essentials' WHEN ? THEN 'edr_off_admin' END
           FROM audit_log a WHERE a.tenant_id = r.tenant_id AND r.kind = 'package' AND r.attempts > 0
             AND a.action = 'bitdefender_auto_submit' AND a.detail LIKE ?
             AND a.created_at BETWEEN r.created_at AND IF(r.state = 'submitted', UTC_TIMESTAMP(), r.updated_at)
           ORDER BY a.id DESC LIMIT 1) AS template_reason
        FROM bitdefender_provision_requests r
        JOIN clients c ON c.id = r.client_id AND c.tenant_id = r.tenant_id
        WHERE r.tenant_id = ? AND c.id = ? ORDER BY r.kind",
        [$submit . ' reason=edr_off_essentials', $submit . ' reason=edr_off_admin', $submit . '%', tenant_require(), $clientId])->fetchAll(PDO::FETCH_ASSOC);
    return array_map(static function (array $request): array {
        $request = mp_bd_auto_unpack_request($request);
        if ($request['kind'] === 'package' && $request['edr_attempt'] === 'fallback_created') $request['template_reason'] = 'edr_off_license';
        unset($request['stored_reason_code'], $request['edr_attempt'], $request['fallback_intent_at'], $request['fallback_refusals']);
        return $request;
    }, $requests);
}

function mp_bd_auto_retry_form_valid(array $post, array $session): bool
{
    return mp_security_gateway_keys_exact($post, ['action', 'csrf', 'kind'])
        && (($post['action'] === 'retry_provision' && in_array($post['kind'], ['company', 'package'], true))
            || ($post['action'] === 'setup_provision' && $post['kind'] === 'company'))
        && is_string($post['csrf']) && is_string($session['csrf'] ?? null)
        && preg_match('/^[a-f0-9]{64}$/D', $session['csrf']) === 1 && hash_equals($session['csrf'], $post['csrf']);
}

function mp_bd_auto_retry(PDO $pdo, string $slug, array $raw, int $clientId, string $kind, int $adminId,
    bool $recordAudit = true, ?callable $transport = null, ?string &$outcome = null): bool
{
    $outcome = null;
    $config = mp_bd_auto_config($raw);
    if (!in_array($kind, ['company','package'], true) || !mp_bd_auto_scope($pdo, $config, $slug)
        || mp_bd_auto_admin($pdo, $adminId) === null) return false;
    $row = tenant_query($pdo, "SELECT r.*, c.name, c.suite_customer_id, s.edr_mode, s.package_generation, s.retired_package_names FROM bitdefender_provision_requests r
        JOIN clients c ON c.id = r.client_id AND c.tenant_id = r.tenant_id
        LEFT JOIN bitdefender_client_protection s ON s.client_id = c.id AND s.tenant_id = c.tenant_id
        WHERE r.tenant_id = ? AND r.client_id = ? AND r.kind = ? AND r.state = 'needs_admin'",
        [tenant_require(), $clientId, $kind])->fetch(PDO::FETCH_ASSOC);
    if (!$row) return false;
    $row = mp_bd_auto_unpack_request($row);
    if ($kind === 'package' && $row['reason_code'] === 'outcome_unknown') {
        $outcome = mp_bd_auto_check_held_package($pdo, $slug, $raw, $config, $row, $adminId, $transport);
        if ($outcome !== 'checking_receipt') return $outcome === 'package_available';
    }
    // Keep the old ref until the worker verifies a definitive rejection and persists the new create intent.
    $exhausted = in_array($row['reason_code'], ['attempts_exhausted', 'edr_fallback_rejected', 'edr_not_licensed'], true);
    $attempts = $exhausted ? 0 : (int)$row['attempts'];
    $reason = in_array($row['reason_code'], ['outcome_unknown','receipt_unavailable'], true) ? 'checking_receipt' : '';
    // A new admin retry starts the access-refusal count at zero. A fallback with a provider rejection stays used.
    $edrAttempt = $row['reason_code'] === 'edr_fallback_rejected' ? 'fallback_used' : $row['edr_attempt'];
    $updated = tenant_query($pdo, "UPDATE bitdefender_provision_requests r
        JOIN clients c ON c.id = r.client_id AND c.tenant_id = r.tenant_id
        LEFT JOIN bitdefender_client_protection s ON s.client_id = c.id AND s.tenant_id = c.tenant_id
        JOIN users u ON u.tenant_id = c.tenant_id AND u.id = ? AND u.role = 'admin' AND u.is_active = 1
        SET r.requested_by = u.id, r.attempts = ?, r.reason_code = ?,
            r.state = 'queued', r.next_attempt_at = UTC_TIMESTAMP(), r.updated_at = UTC_TIMESTAMP()
        WHERE r.tenant_id = ? AND r.id = ? AND r.state = 'needs_admin' AND r.reason_code = ?
          AND r.operation_ref <=> ? AND r.attempts = ? AND c.suite_customer_id <=> ? AND BINARY c.name = ?
          AND (r.kind = 'company' OR (s.package_generation <=> ? AND s.edr_mode <=> ?))",
        [$adminId, $attempts, mp_bd_auto_stored_reason($reason, $edrAttempt, mp_bd_auto_fallback_intent_at($row), 0),
         tenant_require(), $row['id'], $row['stored_reason_code'], $row['operation_ref'],
         $row['attempts'], $row['suite_customer_id'], $row['name'], $row['package_generation'], $row['edr_mode']])->rowCount() === 1;
    $outcome = $updated ? 'queued' : null;
    if ($updated && $recordAudit && function_exists('mp_audit_write')) {
        mp_audit_write($pdo, tenant_require(), $adminId, null, 'bitdefender_auto_retry',
            'client=' . $clientId . ' kind=' . $kind . ' state=queued');
    }
    return $updated;
}

/** Insert a queued setup request for an active admin, or take over an existing needs_admin hold. */
function mp_bd_auto_setup(PDO $pdo, string $slug, array $raw, int $clientId, string $kind, int $adminId): bool
{
    if (!in_array($kind, ['company','package'], true) || !mp_bd_auto_scope($pdo, mp_bd_auto_config($raw), $slug)
        || mp_bd_auto_admin($pdo, $adminId) === null) return false;
    if (mp_bd_auto_insert($pdo, $clientId, $kind, $adminId, 'queued', '')) {
        if (function_exists('mp_audit_write')) {
            mp_audit_write($pdo, tenant_require(), $adminId, null, 'bitdefender_auto_setup',
                'client=' . $clientId . ' kind=' . $kind . ' state=queued');
        }
        return true;
    }
    return mp_bd_auto_retry($pdo, $slug, $raw, $clientId, $kind, $adminId, true);
}

/** Close a no-op company hold once the client's GravityZone binding is verified, and queue its package follow-up. */
function mp_bd_auto_close_bound_company(PDO $pdo, int $clientId, int $adminId, bool $recordAudit = true, bool $queuePackage = true): bool
{
    $ownTx = !$pdo->inTransaction();
    if ($ownTx) $pdo->beginTransaction();
    try {
        $updated = tenant_query($pdo, "UPDATE bitdefender_provision_requests r
            JOIN clients c ON c.id = r.client_id AND c.tenant_id = r.tenant_id
            JOIN users u ON u.tenant_id = c.tenant_id AND u.id = ? AND u.role = 'admin' AND u.is_active = 1
            SET r.state = 'done', r.reason_code = 'verified', r.requested_by = u.id,
                r.next_attempt_at = NULL, r.updated_at = UTC_TIMESTAMP()
            WHERE r.tenant_id = ? AND r.client_id = ? AND r.kind = 'company'
              AND r.state = 'needs_admin' AND r.operation_ref IS NULL
              AND r.reason_code IN ('admin_required','missing_customer_id','name_invalid','company_name_too_long',
                  'company_name_exists','not_bound','receipt_unavailable','attempts_exhausted','gateway_refused','client_changed')",
            [$adminId, tenant_require(), $clientId])->rowCount() === 1;
        if ($updated) {
            if ($recordAudit && function_exists('mp_audit_write')) {
                mp_audit_write($pdo, tenant_require(), $adminId, null, 'bitdefender_auto_result',
                    'client=' . $clientId . ' kind=company state=done reason=verified');
            }
            if ($queuePackage) {
                $admin = mp_bd_auto_admin($pdo, $adminId);
                mp_bd_auto_insert($pdo, $clientId, 'package', $admin === null ? null : (int)$admin['id'],
                    $admin === null ? 'needs_admin' : 'queued', $admin === null ? 'admin_required' : '');
            }
        }
        if ($ownTx) $pdo->commit();
        return $updated;
    } catch (Throwable $e) {
        if ($ownTx && $pdo->inTransaction()) $pdo->rollBack();
        throw $e;
    }
}

/** The signed Gateway client calls this immediately before each network request, including each follow-up GET. */
function mp_bd_auto_admin_transport(PDO $pdo, int $id, ?callable $transport, ?float $deadline = null, ?array $row = null, ?callable $clock = null): Closure
{
    $send = $transport ?? 'mp_security_gateway_transport';
    $now = $clock ?? static fn(): float => microtime(true);
    return static function ($url, $headers, $timeout, $maxBytes, $method, $body) use ($pdo, $id, $send, $deadline, $row, $now): array {
        if (mp_bd_auto_admin($pdo, $id) === null) return ['status' => 0, 'body' => '', 'error' => 'admin_required'];
        if ($row !== null) {
            $held = $row['state'] === 'needs_admin';
            $claim = $held
                ? "r.state = 'needs_admin' AND r.kind = 'package' AND r.reason_code = ? AND r.operation_ref <=> ?"
                : "r.state IN ('queued','submitted') AND r.requested_by = ?";
            $claimArgs = $held ? [$row['stored_reason_code'], $row['operation_ref']] : [$id];
            $owned = tenant_query($pdo, "SELECT 1 FROM bitdefender_provision_requests r
                JOIN clients c ON c.id = r.client_id AND c.tenant_id = r.tenant_id
                WHERE r.tenant_id = ? AND r.id = ? AND $claim AND c.suite_customer_id = ? AND BINARY c.name = ?",
                [tenant_require(), $row['id'], ...$claimArgs, $row['suite_customer_id'], $row['name']]);
            if (!$owned->fetchColumn()) return ['status' => 0, 'body' => '', 'error' => 'client_changed'];
        }
        if ($deadline !== null && $method === 'GET' && $now() >= $deadline) {
            return ['status' => 0, 'body' => '', 'error' => 'budget_exceeded'];
        }
        // Never clamp the configured Gateway timeout to the tenant loop budget: disconnecting cancels the provider call.
        return $send($url, $headers, $timeout, $maxBytes, $method, $body);
    };
}

/** Read the Gateway's durable subject before any submission, including recovery after a lost HTTP response. */
function mp_bd_auto_receipt(string $slug, array $row, array $config, ?callable $transport): array
{
    $customer = $row['suite_customer_id'];
    $result = mp_bd_provision_operations($slug, $customer, ['timeout_seconds' => 15] + $config, $transport);
    if (!$result['ok']) return $result;
    $operations = $result['data']['operations'];
    $wanted = mp_bd_auto_row_package_name($row);
    $name = mb_convert_case($wanted, MB_CASE_LOWER_SIMPLE, 'UTF-8');
    $retired = mp_bd_edr_retired_names($row);
    $fallbackIntent = ($row['edr_attempt'] ?? '') === 'fallback_intent';
    $intentAt = mp_bd_auto_fallback_intent_at($row);
    $found = null;
    $otherPackage = false;
    foreach ($operations as $op) {
        if ($op['kind'] !== $row['kind']) continue;
        $sameSubject = $op['kind'] === 'company' || mb_convert_case($op['name'], MB_CASE_LOWER_SIMPLE, 'UTF-8') === $name;
        if ($fallbackIntent) {
            // The stored ref is the EDR-on rejection. Only a new receipt can describe the fallback.
            if (!mp_bd_auto_receipt_since_intent($op, $intentAt) || $op['operation_ref'] === $row['operation_ref']
                || $op['name'] !== $wanted) continue;
        } elseif ($row['operation_ref'] !== null) {
            if ($op['operation_ref'] !== $row['operation_ref']) continue;
        } elseif (!$sameSubject) {
            if (!in_array($op['name'], $retired, true)) $otherPackage = true;
            continue;
        }
        if ($op['kind'] === 'package' && (int)($row['package_generation'] ?? 0) > 0 && $op['name'] !== $wanted) {
            return ['ok' => false, 'error' => 'receipt_unavailable'];
        }
        // A rejection for a former package name cannot authorize a different subject.
        if (!$sameSubject && $op['state'] === 'failed') return ['ok' => false, 'error' => 'receipt_unavailable'];
        if ($found !== null) return ['ok' => false, 'error' => 'receipt_unavailable'];
        $found = $op;
    }
    if ($found === null && ($fallbackIntent || $row['operation_ref'] !== null || count($operations) === 100
        || in_array($row['reason_code'] ?? '', ['outcome_unknown', 'receipt_unavailable', 'checking_receipt'], true)
        || ($otherPackage && (int)($row['attempts'] ?? 0) > 0))) return ['ok' => false, 'error' => 'receipt_unavailable'];
    return ['ok' => true, 'data' => ['operation' => $found]];
}

/** A live catalogue can establish package availability even when the fallback receipt is missing. */
function mp_bd_auto_check_held_package(PDO $pdo, string $slug, array $raw, array $config, array $row, int $adminId,
    ?callable $transport, ?float $deadline = null, ?callable $clock = null): string
{
    $reason = $row['reason_code'];
    $missingFallback = $reason === 'receipt_unavailable' && $row['edr_attempt'] === 'fallback_intent';
    if ((!$missingFallback && $reason !== 'outcome_unknown') || mp_bd_auto_client_issue($row, 'package') !== null) return $reason;
    $read = mp_bd_auto_admin_transport($pdo, $adminId, $transport, $deadline, $row, $clock);
    $wanted = mp_bd_auto_row_package_name($row);
    $operationRef = $row['operation_ref'];
    if (!$missingFallback) {
        $history = mp_bd_auto_receipt($slug, $row, $config, $read);
        $op = $history['data']['operation'] ?? null;
        if (($op['name'] ?? null) !== $wanted) return $reason;
        // Manual recovery may already have linked the receipt. Retry may resume its normal verification.
        if (in_array($op['state'], ['created','succeeded'], true)) return 'checking_receipt';
        if ($op['state'] !== 'unknown') return $reason;
        $operationRef = $op['operation_ref'];
    }

    $customer = $row['suite_customer_id'];
    $packages = bd_customer_read($slug, $customer, 'packages', $raw, $read);
    if (!$packages['ok']) return $reason;
    $matches = array_filter($packages['data'], static fn(array $package): bool => $package['name'] === $wanted);
    if (count($matches) !== 1) return $reason;
    $companies = mp_bd_customer_read($slug, $raw, $read);
    $binding = $companies['data']['bindings'][$customer] ?? null;
    if (!$companies['ok'] || $binding === null || $binding['company_ref'] !== $packages['binding']['company_ref']
        || $binding['mapping_revision'] !== $packages['binding']['mapping_revision']) return $reason;

    $ownTx = !$pdo->inTransaction();
    if ($ownTx) $pdo->beginTransaction();
    try {
        $closed = tenant_query($pdo, "UPDATE bitdefender_provision_requests r
            JOIN clients c ON c.id = r.client_id AND c.tenant_id = r.tenant_id
            LEFT JOIN bitdefender_client_protection s ON s.client_id = c.id AND s.tenant_id = c.tenant_id
            JOIN users u ON u.tenant_id = c.tenant_id AND u.id = ? AND u.role = 'admin' AND u.is_active = 1
            SET r.state = 'done', r.reason_code = ?, r.next_attempt_at = NULL,
                r.requested_by = u.id, r.operation_ref = ?, r.updated_at = UTC_TIMESTAMP()
            WHERE r.tenant_id = ? AND r.id = ? AND c.suite_customer_id = ? AND BINARY c.name = ?
              AND r.kind = 'package' AND r.state = 'needs_admin' AND r.reason_code = ?
              AND r.operation_ref <=> ? AND r.requested_by <=> ? AND s.package_generation <=> ? AND s.edr_mode <=> ?",
            [$adminId, mp_bd_auto_stored_reason('package_available', $missingFallback ? '' : $row['edr_attempt']), $operationRef,
             tenant_require(), $row['id'], $customer, $row['name'],
             $row['stored_reason_code'], $row['operation_ref'], $row['requested_by'], $row['package_generation'], $row['edr_mode']])->rowCount() === 1;
        if ($closed) mp_bd_edr_confirm_package($pdo, $row, $wanted);
        if ($closed && function_exists('mp_audit_write')) {
            mp_audit_write($pdo, tenant_require(), $adminId, null, 'bitdefender_auto_result',
                'client=' . (int)$row['client_id'] . ' kind=package state=done reason=package_available');
        }
        if ($ownTx) $pdo->commit();
        return $closed ? 'package_available' : $reason;
    } catch (Throwable $e) {
        if ($ownTx && $pdo->inTransaction()) $pdo->rollBack();
        throw $e;
    }
}

function mp_bd_auto_client_issue(array $client, string $kind): ?string
{
    if (!mp_bd_customer_uuid_valid($client['suite_customer_id'] ?? null)) return 'missing_customer_id';
    $name = trim($client['name']);
    if ($kind === 'company' && mb_strlen($name, 'UTF-8') > 64) return 'company_name_too_long';
    $payloadName = $kind === 'package' ? mp_bd_auto_row_package_name($client) : $name;
    if ($name === '' || preg_match('/\p{Cc}/u', $payloadName) !== 0 || strlen($payloadName) > 255) return 'name_invalid';
    return null;
}

function mp_bd_auto_name_exists(array $catalogue, string $name): bool
{
    $wanted = mb_convert_case(trim($name), MB_CASE_FOLD_SIMPLE, 'UTF-8');
    $companies = $catalogue['companies'] ?? [];
    if (!is_array($companies)) return false;
    foreach ($companies as $company) {
        if (is_string($company['display_name'] ?? null)
            && mb_convert_case(trim($company['display_name']), MB_CASE_FOLD_SIMPLE, 'UTF-8') === $wanted) return true;
    }
    return false;
}

/** A refused package read holds setup only on proof that the client has no company. Anything else is checked again. */
function mp_bd_auto_package_read_error(string $slug, array $row, array $read, array $raw, callable $transport): string
{
    if (!isset($read['reason']) && !in_array($read['error'] ?? '', ['not_found', 'conflict'], true)) return $read['error'];
    $bound = null;
    if (!isset($read['reason'])) {
        $companies = mp_bd_customer_read($slug, $raw, $transport);
        if (!$companies['ok'] && $companies['error'] === 'budget_exceeded') return 'budget_exceeded';
        $bound = $companies['ok'] ? mp_bd_customer_bound_from($companies['data'], $row['suite_customer_id']) : null;
    }
    return mp_bd_customer_failure($read, $bound) === 'not_mapped' ? 'not_bound' : 'catalogue_unavailable';
}

/** After a refused create, retry the catalogue read itself until there is evidence for this client. */
function mp_bd_auto_conflict(string $slug, array $row, array $raw, callable $transport): array
{
    $read = $row['kind'] === 'company' ? mp_bd_customer_read($slug, $raw, $transport)
        : bd_customer_read($slug, $row['suite_customer_id'], 'packages', $raw, $transport);
    if (!$read['ok']) {
        if (($read['error'] ?? '') === 'budget_exceeded') return ['budget_exceeded' => true];
        if (in_array($read['error'], ['transport_error','transport_unavailable','gateway_unavailable','rate_limited'], true)) {
            $read['error'] = 'catalogue_unavailable';
        } elseif ($row['kind'] === 'package') {
            $read['error'] = mp_bd_auto_package_read_error($slug, $row, $read, $raw, $transport);
            if ($read['error'] === 'budget_exceeded') return ['budget_exceeded' => true];
        }
        return mp_bd_auto_next($row, $read, null, time());
    }
    return mp_bd_auto_next($row, ['ok' => false, 'error' => 'conflict'], $read['data'], time());
}

/** Check the company binding or recovered package settings when the receipt alone cannot establish them. */
function mp_bd_auto_finish_receipt(string $slug, array $row, array $result, array $raw, callable $transport,
    ?array $companyPost = null): array
{
    $catalogue = null;
    if ($row['kind'] === 'company' && ($result['ok'] ?? false) === true) {
        $op = mp_bd_provision_operation($result['data']['operation'] ?? null, (string)$row['suite_customer_id']);
        if ($op !== null && $op['kind'] === 'company' && $op['state'] === 'succeeded'
            && ($row['operation_ref'] === null || $op['operation_ref'] === $row['operation_ref'])) {
            $read = mp_bd_customer_read($slug, $raw, $transport);
            if ($read['ok']) {
                $catalogue = $read['data'];
            } elseif (($read['error'] ?? '') === 'budget_exceeded') {
                return ['budget_exceeded' => true];
            } elseif (!in_array($read['error'] ?? '', ['transport_error','transport_unavailable','gateway_unavailable','rate_limited'], true)) {
                return mp_bd_auto_next($row, $read, null, time()) + ['operation_ref' => $op['operation_ref']];
            }
        }
    }
    $decision = mp_bd_auto_next($row, $result, $catalogue, time());
    if (($decision['edr_attempt'] ?? '') === 'fallback_unconfirmed') {
        // A replacement ref after a lost POST can belong to another writer. Only attribute the EDR
        // setting when the customer catalogue confirms it on the object named by the validated receipt.
        $op = $result['data']['operation'];
        if (isset($op['object_ref']) && in_array($op['state'], ['created', 'succeeded'], true)
            && ($op['error_code'] ?? '') !== 'package_verification_pending') {
            $packages = bd_customer_read($slug, $row['suite_customer_id'], 'packages', $raw, $transport);
            if (!$packages['ok']) return $decision;
            foreach ($packages['data'] as $package) {
                if ($package['package_ref'] === $op['object_ref'] && $package['name'] === $op['name']
                    && $package['modules']['edr_sensor'] === 'disabled') {
                    $decision['edr_attempt'] = 'fallback_created';
                    break;
                }
            }
        }
    }
    if ($companyPost !== null && $decision['state'] === 'done' && isset($op['object_ref'])
        && $op['operation_ref'] !== $companyPost['previous_ref'] && strtotime($op['created_at']) >= $companyPost['sent_at']
        && $op['object_ref'] === ($catalogue['bindings'][$row['suite_customer_id']]['company_ref'] ?? null)) {
        $decision['created_company'] = ['company_ref' => $op['object_ref'], 'protection_model' => $companyPost['protection_model']];
    }
    return $decision;
}

/** One due subject, with the tenant lock held. Persist intent before sending so a crash resumes from the Gateway ledger. */
function mp_bd_auto_process(
    PDO $pdo,
    string $slug,
    array $row,
    array $raw,
    array $config,
    callable $transport,
    ?float $deadline = null,
    ?callable $clock = null,
    ?callable $postTransport = null,
    ?array $createdCompany = null
): array {
    $now = $clock ?? static fn(): float => microtime(true);
    $outOfBudget = static fn(): bool => $deadline !== null && $now() >= $deadline;
    $afterWrite = $postTransport ?? $transport;
    $next = static fn(array $result): array => mp_bd_auto_next($row, $result, null, time());
    $admin = mp_bd_auto_admin($pdo, (int)$row['requested_by']);
    if ($admin === null) return $next(['ok' => false, 'error' => 'admin_required']);
    $issue = mp_bd_auto_client_issue($row, $row['kind']);
    if ($issue !== null) return $next(['ok' => false, 'error' => $issue]);
    if ($outOfBudget()) return ['budget_exceeded' => true];
    if ($row['state'] === 'submitted' && $row['reason_code'] === 'catalogue_unavailable' && $row['operation_ref'] === null) {
        return mp_bd_auto_conflict($slug, $row, $raw, $transport);
    }

    $history = mp_bd_auto_receipt($slug, $row, $config, $transport);
    if (!$history['ok']) {
        if (($history['error'] ?? '') === 'budget_exceeded') return ['budget_exceeded' => true];
        if (($history['error'] ?? '') === 'receipt_unavailable' && $row['operation_ref'] === null && $row['edr_attempt'] !== 'fallback_intent') {
            if ($outOfBudget()) return ['budget_exceeded' => true];
            if ($row['kind'] === 'company') {
                $catalogue = mp_bd_customer_read($slug, $raw, $transport);
                if (($catalogue['error'] ?? '') === 'budget_exceeded') return ['budget_exceeded' => true];
                if (in_array($catalogue['error'] ?? '', ['admin_required', 'client_changed'], true)) return $next($catalogue);
                if ($catalogue['ok'] && isset($catalogue['data']['bindings'][$row['suite_customer_id']])) {
                    return ['state' => 'done', 'reason_code' => 'verified', 'next_attempt_at' => null];
                }
            } elseif ($row['kind'] === 'package') {
                $packages = bd_customer_read($slug, $row['suite_customer_id'], 'packages', $raw, $transport);
                if (($packages['error'] ?? '') === 'budget_exceeded') return ['budget_exceeded' => true];
                if (in_array($packages['error'] ?? '', ['admin_required', 'client_changed'], true)) return $next($packages);
                if ($packages['ok'] && mp_bd_auto_package_satisfied($packages['data'], $row)) {
                    return mp_bd_auto_available_result($packages['data'], $row);
                }
            }
        }
        return $next($history);
    }
    $op = $history['data']['operation'];
    $customer = $row['suite_customer_id'];
    $useFallback = mp_bd_auto_can_fallback($row, $op);
    if ($op !== null) {
        if ($row['edr_attempt'] === 'fallback_intent') {
            // A lost fallback reply is recovered from its replacement receipt, never by sending again.
            $recovered = ['edr_attempt' => 'fallback_unconfirmed', 'operation_ref' => $op['operation_ref']] + $row;
            return mp_bd_auto_finish_receipt($slug, $recovered, $history, $raw, $transport);
        }
        if (in_array($op['state'], ['creating','created'], true)) {
            if ($row['kind'] === 'company') {
                if ($outOfBudget()) return ['budget_exceeded' => true];
                $catalogue = mp_bd_customer_read($slug, $raw, $transport);
                if (!$catalogue['ok']) {
                    if (($catalogue['error'] ?? '') === 'budget_exceeded') return ['budget_exceeded' => true];
                    if (in_array($catalogue['error'] ?? '', ['admin_required', 'client_changed'], true)) return $next($catalogue);
                    if (in_array($catalogue['error'] ?? '', ['transport_error','transport_unavailable','gateway_unavailable','rate_limited'], true)) {
                        return mp_bd_auto_next(['state' => 'submitted'] + $row, ['ok' => false, 'error' => 'catalogue_unavailable'], null, time()) + ['operation_ref' => $op['operation_ref']];
                    }
                } elseif (isset($catalogue['data']['bindings'][$customer])) {
                    return ['state' => 'done', 'reason_code' => 'verified', 'next_attempt_at' => null, 'operation_ref' => $op['operation_ref']];
                }
            }
            if ($outOfBudget()) return ['budget_exceeded' => true];
            $row['operation_ref'] = $op['operation_ref'];
            $result = mp_security_gateway_request($slug, 'customer_provision_reconcile', $config, $afterWrite, null, null,
                $customer . '/' . $op['operation_ref'], ['actor' => ['type' => 'milepost_user', 'id' => (string)$admin['id'], 'role' => 'admin'],
                    'correlation_id' => 'mp-provision-' . bin2hex(random_bytes(12))]);
            // A conflict during read-back is not a creation-name conflict.
            if (($result['error'] ?? '') === 'conflict') $result = ['ok' => false, 'error' => 'receipt_unavailable'];
            return mp_bd_auto_finish_receipt($slug, ['state' => 'submitted'] + $row, $result, $raw, $afterWrite) + ['operation_ref' => $op['operation_ref']];
        }
        if ($op['state'] === 'succeeded') {
            if ($outOfBudget()) return ['budget_exceeded' => true];
            return mp_bd_auto_finish_receipt($slug, $row, $history, $raw, $transport);
        }
        // A recovered explicit-on rejection has the same terminal result as a directly returned receipt.
        // A deliberate admin retry is queued with that exact rejected ref and may submit the on template again.
        if ($op['state'] === 'failed' && ($row['edr_mode'] ?? null) === 'on' && ($op['rejection_code'] ?? '') === 'provider_rejected_parameters'
            && !($row['state'] === 'queued' && $row['operation_ref'] === $op['operation_ref'])) return $next($history);
        if ($op['state'] !== 'failed' || (!$useFallback && ((int)$row['attempts'] >= 3
            || in_array($row['edr_attempt'], MP_BD_AUTO_FALLBACK_RECEIPT, true)))) return $next($history);
    }

    if ($outOfBudget()) return ['budget_exceeded' => true];
    $templateReason = null;
    if ($row['kind'] === 'package') {
        $packages = bd_customer_read($slug, $customer, 'packages', $raw, $transport);
        if (!$packages['ok']) {
            if (($packages['error'] ?? '') === 'budget_exceeded') return ['budget_exceeded' => true];
            $error = mp_bd_auto_package_read_error($slug, $row, $packages, $raw, $transport);
            return $error === 'budget_exceeded' ? ['budget_exceeded' => true] : $next(['ok' => false, 'error' => $error]);
        }
        if (mp_bd_auto_package_satisfied($packages['data'], $row)) return mp_bd_auto_available_result($packages['data'], $row);
        $model = ($createdCompany['company_ref'] ?? null) === $packages['binding']['company_ref']
            ? $createdCompany['protection_model'] : null;
        $edrMode = $row['edr_mode'] ?? null;
        if (!$useFallback && $edrMode !== 'off') {
            $plan = mp_bd_edr_bound_subscription($packages['binding'], $config, $transport);
            if (($plan['error'] ?? '') === 'budget_exceeded') return ['budget_exceeded' => true];
            if (in_array($plan['error'] ?? '', ['admin_required', 'client_changed'], true)) return $next($plan);
            $model = $plan['subscription']['protection_model'] ?? $model;
            if ($model === 'mspSecureEssentials' && $edrMode === 'on') return $next(['ok' => false, 'error' => 'edr_needs_plan']);
        }
        $payload = mp_bd_auto_package_payload($row, $admin, $model, $edrMode);
        if ($useFallback && $payload !== null) {
            $payload['modules']['edrSensor'] = false;
            $templateReason = 'edr_off_license';
        } elseif ($edrMode === 'off') {
            $templateReason = 'edr_off_admin';
        } elseif ($model === 'mspSecureEssentials') {
            $templateReason = 'edr_off_essentials';
        }
    } else {
        $catalogue = mp_bd_customer_read($slug, $raw, $transport);
        if (!$catalogue['ok']) {
            if (($catalogue['error'] ?? '') === 'budget_exceeded') return ['budget_exceeded' => true];
            return $next($catalogue);
        }
        $data = $catalogue['data'];
        if (isset($data['bindings'][$customer]) || mp_bd_auto_name_exists($data, $row['name'])) {
            return mp_bd_auto_next($row, ['ok' => false, 'error' => 'conflict'], $data, time());
        }
        $payload = mp_bd_auto_company_payload($row, $admin, $config['protection_model']);
    }
    if ($payload === null) return $next(['ok' => false, 'error' => 'name_invalid']);
    if ($outOfBudget()) return ['budget_exceeded' => true];
    // An interrupted send with no Gateway receipt retries the same subject and attempt.
    $sameAttempt = $op === null && $row['state'] === 'submitted' && $row['operation_ref'] === null;
    $attempts = (int)$row['attempts'] + ($sameAttempt ? 0 : 1);
    // Reserve the fallback and retain its rejected EDR-on ref before sending.
    $intentMode = $useFallback ? 'fallback_intent' : ($row['edr_attempt'] === 'fallback_used' ? 'fallback_used' : '');
    $previousRef = $op['operation_ref'] ?? null;
    $intentReason = $useFallback ? $row['reason_code'] . '|fallback@' : mp_bd_auto_stored_reason($row['reason_code'], $intentMode);
    $intent = tenant_query($pdo, "UPDATE bitdefender_provision_requests r
        JOIN clients c ON c.id = r.client_id AND c.tenant_id = r.tenant_id
        SET r.state = 'submitted', r.attempts = ?, r.operation_ref = ?,
            r.reason_code = CONCAT(?, IF(?, CAST(UNIX_TIMESTAMP(CURRENT_TIMESTAMP(6)) * 1000000 AS UNSIGNED), '')),
            r.next_attempt_at = UTC_TIMESTAMP() + INTERVAL 5 MINUTE, r.updated_at = UTC_TIMESTAMP()
        WHERE r.tenant_id = ? AND r.id = ? AND r.requested_by = ? AND c.suite_customer_id = ? AND BINARY c.name = ?
          AND r.state = ? AND r.operation_ref <=> ? AND r.reason_code = ? AND r.attempts = ?",
        [$attempts, $useFallback ? $previousRef : null, $intentReason, (int)$useFallback,
         tenant_require(), $row['id'], $admin['id'], $customer, $row['name'], $row['state'], $row['operation_ref'],
         $row['stored_reason_code'], $row['attempts']]);
    if ($intent->rowCount() !== 1) {
        return $useFallback ? ['claim_lost' => true] : $next(['ok' => false, 'error' => 'client_changed']);
    }
    $fallbackIntentAt = null;
    if ($useFallback) {
        $reservation = tenant_query($pdo, "SELECT r.reason_code FROM bitdefender_provision_requests r
            JOIN clients c ON c.id = r.client_id AND c.tenant_id = r.tenant_id
            WHERE r.tenant_id = ? AND r.id = ? AND c.suite_customer_id = ? AND BINARY c.name = ?
              AND r.state = 'submitted' AND r.operation_ref = ?",
            [tenant_require(), $row['id'], $customer, $row['name'], $previousRef])->fetch(PDO::FETCH_ASSOC);
        $fallbackIntentAt = $reservation ? (mp_bd_auto_unpack_request($reservation)['fallback_intent_at'] ?? null) : null;
        if ($fallbackIntentAt === null) return ['claim_lost' => true];
    }
    $row['attempts'] = $attempts;
    $row['state'] = 'submitted';
    $row['operation_ref'] = null;
    $row['edr_attempt'] = $intentMode;
    if (function_exists('mp_audit_write')) {
        mp_audit_write($pdo, tenant_require(), (int)$admin['id'], null, 'bitdefender_auto_submit',
            'client=' . (int)$row['client_id'] . ' kind=' . $row['kind'] . ' state=submitted'
                . ($templateReason === null ? '' : ' reason=' . $templateReason));
    }
    // Replaying a persisted intent can return a receipt for a different configured product.
    $companyPost = $row['kind'] === 'company' && !$sameAttempt
        ? ['protection_model' => $payload['protection_model'], 'sent_at' => time(), 'previous_ref' => $previousRef]
        : null;
    $result = mp_bd_provision_create($slug, $customer, $row['kind'], $config, $payload, $afterWrite);
    $error = $result['error'] ?? '';
    if ($error === 'conflict') {
        if ($useFallback) {
            // A 409 can follow the provider create. Check receipts against this reservation on the next pass.
            return ['state' => 'submitted', 'reason_code' => 'checking_receipt', 'next_attempt_at' => gmdate('Y-m-d H:i:s', time() + 300),
                'edr_attempt' => 'fallback_intent', 'fallback_intent_at' => $fallbackIntentAt, 'operation_ref' => $previousRef];
        }
        return mp_bd_auto_conflict($slug, $row, $raw, $afterWrite) + ['edr_attempt' => $intentMode, 'operation_ref' => null];
    }
    $accessRefused = in_array($error, MP_BD_AUTO_FALLBACK_ACCESS_ERRORS, true);
    if ($useFallback && ($accessRefused || in_array($error, ['rate_limited', 'admin_required', 'client_changed', 'invalid_request'], true))) {
        // A confirmed refusal before the provider call releases only this reservation. Recheck the original receipt on retry.
        $retry = ['edr_attempt' => 'fallback_retry', 'operation_ref' => $previousRef, 'attempts' => $attempts - 1,
            'fallback_refusals' => ($row['fallback_refusals'] ?? 0) + (int)$accessRefused];
        return mp_bd_auto_next(['state' => 'queued'] + $retry + $row, $result, null, time()) + $retry;
    }
    if (($result['ok'] ?? false) && ($result['data']['operation']['name'] ?? null) !== $payload['name']) {
        $result = ['ok' => false, 'error' => 'receipt_unavailable'];
    }
    if ($row['kind'] === 'package' && $result['ok']) {
        $posted = $result['data']['operation'];
        if ($posted['operation_ref'] !== $previousRef
            && (!$useFallback || mp_bd_auto_receipt_since_intent($posted, $fallbackIntentAt))) {
            $row['operation_ref'] = $posted['operation_ref'];
            if ($useFallback) $row['edr_attempt'] = 'fallback';
            elseif ($intentMode === '' && ($row['edr_mode'] ?? null) === null && $payload['modules']['edrSensor'] === true) {
                $row['edr_attempt'] = 'edr_on';
            }
        } elseif ($useFallback) {
            $result = ['ok' => false, 'error' => 'receipt_unavailable'];
        }
    }
    return mp_bd_auto_finish_receipt($slug, $row, $result, $raw, $afterWrite, $companyPost)
        + ['edr_attempt' => $row['edr_attempt'], 'fallback_intent_at' => $fallbackIntentAt];
}

function mp_bd_auto_run_tenant(PDO $pdo, string $slug, array $raw, int $budgetSeconds = 40, ?callable $transport = null, ?callable $clock = null): array
{
    $counts = ['processed' => 0, 'done' => 0, 'needs_admin' => 0, 'submitted' => 0, 'queued' => 0];
    $config = mp_bd_auto_config($raw);
    if ($budgetSeconds <= 0 || !mp_bd_auto_scope($pdo, $config, $slug)) return $counts;
    if ($pdo->inTransaction()) throw new LogicException('The provisioning worker requires a separate committed queue.');
    $now = $clock ?? static fn(): float => microtime(true);
    $tenantId = tenant_require();
    $name = 'milepost:bd-provision:' . $tenantId;
    $lock = $pdo->prepare('SELECT GET_LOCK(?, 0)');
    $lock->execute([$name]);
    if ((int)$lock->fetchColumn() !== 1) return $counts;
    try {
        $deadline = $now() + $budgetSeconds;
        $createdCompanies = [];
        while ($now() < $deadline) {
            $row = tenant_query($pdo, "SELECT r.*, c.name, c.suite_customer_id, s.edr_mode, s.package_generation, s.retired_package_names FROM bitdefender_provision_requests r
                JOIN clients c ON c.id = r.client_id AND c.tenant_id = r.tenant_id
                LEFT JOIN bitdefender_client_protection s ON s.client_id = c.id AND s.tenant_id = c.tenant_id
                WHERE r.tenant_id = ? AND r.state IN ('queued','submitted') AND r.next_attempt_at <= UTC_TIMESTAMP()
                ORDER BY r.next_attempt_at, r.id LIMIT 1", [$tenantId])->fetch(PDO::FETCH_ASSOC);
            if (!$row) break;
            $row = mp_bd_auto_unpack_request($row);
            $checked = mp_bd_auto_admin_transport($pdo, (int)$row['requested_by'], $transport, $deadline, $row, $now);
            $postChecked = mp_bd_auto_admin_transport($pdo, (int)$row['requested_by'], $transport, null, $row, $now);
            $decision = mp_bd_auto_process($pdo, $slug, $row, $raw, $config, $checked, $deadline, $now, $postChecked,
                $createdCompanies[$row['suite_customer_id']] ?? null);
            if (!empty($decision['budget_exceeded']) || !empty($decision['claim_lost'])) break;
            // Commit the company result, terminal audit and package enqueue together. A stopped worker cannot lose the second step.
            $pdo->beginTransaction();
            try {
                // The tenant before the client, like every installation path.
                $pdo->prepare('SELECT id FROM tenants WHERE id = ? FOR SHARE')->execute([$tenantId]);
                $current = tenant_query($pdo, 'SELECT c.suite_customer_id FROM clients c WHERE c.tenant_id = ? AND c.id = ? FOR UPDATE',
                    [$tenantId, $row['client_id']])->fetch(PDO::FETCH_ASSOC);
                if (!$current) {
                    $pdo->commit();
                    continue;
                }
                $mode = $decision['edr_attempt'] ?? $row['edr_attempt'];
                if ($current['suite_customer_id'] !== $row['suite_customer_id']) {
                    $mode = match ($mode) {
                        'fallback_intent', 'fallback_used' => $mode,
                        'fallback', 'fallback_created', 'fallback_unconfirmed' => 'fallback_unconfirmed',
                        default => '',
                    };
                    $decision = ['state' => 'needs_admin', 'reason_code' => 'client_changed', 'next_attempt_at' => null] + $decision;
                }
                $intentAt = $decision['fallback_intent_at'] ?? mp_bd_auto_fallback_intent_at($row);
                $refusals = $decision['fallback_refusals'] ?? $row['fallback_refusals'] ?? 0;
                $saved = tenant_query($pdo, 'UPDATE bitdefender_provision_requests r
                    JOIN clients c ON c.id = r.client_id AND c.tenant_id = r.tenant_id
                    SET r.state = ?, r.reason_code = ?, r.next_attempt_at = ?,
                        r.operation_ref = IF(?, ?, r.operation_ref), r.attempts = COALESCE(?, r.attempts),
                        r.updated_at = UTC_TIMESTAMP()
                    WHERE r.tenant_id = ? AND r.id = ?',
                    [$decision['state'], mp_bd_auto_stored_reason($decision['reason_code'], $mode, $intentAt, $refusals),
                     $decision['next_attempt_at'], (int)array_key_exists('operation_ref', $decision), $decision['operation_ref'] ?? null,
                     $decision['attempts'] ?? null, $tenantId, $row['id']]);
                if ($saved->rowCount() === 1) {
                    if ($row['kind'] === 'package' && $decision['state'] === 'done') {
                        mp_bd_edr_confirm_package($pdo, $row, $decision['current_package_name'] ?? null);
                    }
                    if (in_array($decision['state'], ['done', 'needs_admin'], true) && function_exists('mp_audit_write')) {
                        $actorId = (int)$row['requested_by'] > 0 ? (int)$row['requested_by'] : null;
                        $detail = 'client=' . (int)$row['client_id'] . ' kind=' . $row['kind'] . ' state=' . $decision['state']
                            . ($decision['reason_code'] !== '' ? ' reason=' . $decision['reason_code'] : '');
                        mp_audit_write($pdo, $tenantId, $actorId, null, 'bitdefender_auto_result', $detail);
                    }
                    if ($decision['state'] === 'done' && $row['kind'] === 'company') {
                        if (isset($decision['created_company'])) $createdCompanies[$row['suite_customer_id']] = $decision['created_company'];
                        $admin = mp_bd_auto_admin($pdo, (int)$row['requested_by']);
                        mp_bd_auto_insert($pdo, (int)$row['client_id'], 'package', $admin === null ? null : (int)$admin['id'],
                            $admin === null ? 'needs_admin' : 'queued', $admin === null ? 'admin_required' : '');
                    }
                }
                $pdo->commit();
            } catch (Throwable $e) {
                if ($pdo->inTransaction()) $pdo->rollBack();
                throw $e;
            }
            ++$counts['processed'];
            ++$counts[$decision['state']];
        }
        if ($now() < $deadline) {
            $held = tenant_query($pdo, "SELECT r.*, c.name, c.suite_customer_id, s.edr_mode, s.package_generation, s.retired_package_names FROM bitdefender_provision_requests r
                JOIN clients c ON c.id = r.client_id AND c.tenant_id = r.tenant_id
                LEFT JOIN bitdefender_client_protection s ON s.client_id = c.id AND s.tenant_id = c.tenant_id
                JOIN users u ON u.tenant_id = r.tenant_id AND u.id = r.requested_by AND u.role = 'admin' AND u.is_active = 1
                WHERE r.tenant_id = ? AND r.kind = 'package' AND r.state = 'needs_admin'
                  AND (SUBSTRING_INDEX(r.reason_code, '|', 1) = 'outcome_unknown' OR r.reason_code = 'receipt_unavailable|fallback_intent'
                       OR LOCATE('receipt_unavailable|fallback@', r.reason_code) = 1)",
                [$tenantId])->fetchAll(PDO::FETCH_ASSOC);
            // Check each hold at most once per pass. Slow unresolved reads should not always go first.
            shuffle($held);
            foreach ($held as $row) {
                if ($now() >= $deadline) break;
                if (mp_bd_auto_check_held_package($pdo, $slug, $raw, $config, mp_bd_auto_unpack_request($row), (int)$row['requested_by'],
                    $transport, $deadline, $now) === 'package_available') {
                    ++$counts['processed'];
                    ++$counts['done'];
                }
            }
        }
    } finally {
        $release = $pdo->prepare('SELECT RELEASE_LOCK(?)');
        $release->execute([$name]);
    }
    return $counts;
}

/** The CLI needs the local display name only. Legacy names can contain control characters, URLs or pasted credentials. */
function mp_bd_auto_output_name(string $name, array $raw): string
{
    if (preg_match('~\p{C}|[a-z][a-z0-9+.-]*://|\b(?:www\.|mailto:|data:)|\b(?:op|cmp|pkg|ep|act|sync)_[a-f0-9]{32}\b'
        . '|\b[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\b~iu', $name) !== 0) return '[name withheld]';
    foreach ($raw as $key => $value) {
        if (is_string($key) && (str_ends_with($key, 'key_id') || str_ends_with($key, 'hmac_secret'))
            && is_string($value) && $value !== '' && str_contains($name, $value)) return '[name withheld]';
    }
    return $name;
}

/** Return the desired per-client action. Catalogue failure is never evidence for creating a package. */
function mp_bd_auto_plan_client(string $slug, array $client, array $companies, array $raw, array $config, ?callable $transport): array
{
    $customer = $client['suite_customer_id'];
    if (!mp_bd_customer_uuid_valid($customer)) return ['company', 'blocked:missing_customer_id', null];
    if (!$companies['ok']) return ['company', 'blocked:catalogue_unavailable', null];
    $binding = $companies['data']['bindings'][$customer] ?? null;
    $kind = $binding === null ? 'company' : 'package';
    $issue = mp_bd_auto_client_issue($client, $kind);
    if ($issue !== null) return [$kind, 'blocked:' . $issue, null];
    if ($binding !== null) {
        $packages = bd_customer_read($slug, $customer, 'packages', $raw, $transport);
        if (!$packages['ok'] || $packages['binding']['company_ref'] !== $binding['company_ref']) return [$kind, 'blocked:catalogue_unavailable', null];
        if (mp_bd_auto_package_satisfied($packages['data'], $client)) {
            return [$kind, 'none', null, mp_bd_auto_available_result($packages['data'], $client)['current_package_name']];
        }
    }
    $history = mp_bd_auto_receipt($slug, $client + ['kind' => $kind, 'state' => 'queued', 'operation_ref' => null], $config, $transport);
    if (!$history['ok']) return [$kind, 'blocked:receipt_unavailable', null];
    $op = $history['data']['operation'];
    $state = $op['state'] ?? null;
    if ($state === 'unknown') return [$kind, 'blocked:outcome_unknown', $op['operation_ref']];
    if ($state === 'succeeded') return [$kind, 'blocked:receipt_unavailable', null]; // Verified earlier, absent in today's catalogue.
    if ($kind === 'company' && !in_array($state, ['creating','created'], true)
        && mp_bd_auto_name_exists($companies['data'], $client['name'])) return [$kind, 'blocked:company_name_exists', null];
    return [$kind, 'create_' . $kind, null];
}

function mp_bd_auto_plan_internal(PDO $pdo, string $slug, array $raw, ?callable $transport = null): array
{
    $config = mp_bd_provision_config($raw); // Planning uses existing identities even when automatic writes are switched off.
    if (!mp_bd_auto_scope($pdo, $config, $slug)) return [];
    $clients = tenant_query($pdo, 'SELECT c.id, c.name, c.suite_customer_id, s.edr_mode, s.package_generation, s.retired_package_names FROM clients c
        LEFT JOIN bitdefender_client_protection s ON s.client_id = c.id AND s.tenant_id = c.tenant_id WHERE c.tenant_id = ? ORDER BY c.id',
        [tenant_require()])->fetchAll(PDO::FETCH_ASSOC);
    if (!$clients) return [];
    $companies = mp_bd_customer_read($slug, $raw, $transport);
    $rows = [];
    foreach ($clients as $client) {
        $decision = mp_bd_auto_plan_client($slug, $client, $companies, $raw, $config, $transport);
        [$kind, $action, $opRef] = $decision;
        $rows[] = ['id' => (int)$client['id'], 'name' => mp_bd_auto_output_name($client['name'], $raw),
            'kind' => $kind, 'action' => $action, 'operation_ref' => $opRef, 'current_package_name' => $decision[3] ?? null,
            'package_generation' => $client['package_generation'], 'edr_mode' => $client['edr_mode'],
            'client_name' => $client['name'], 'suite_customer_id' => $client['suite_customer_id']];
    }
    return $rows;
}

function mp_bd_auto_plan(PDO $pdo, string $slug, array $raw, ?callable $transport = null): array
{
    return array_map(static fn(array $row): array => [
        'id' => $row['id'], 'name' => $row['name'], 'kind' => $row['kind'], 'action' => $row['action'],
    ], mp_bd_auto_plan_internal($pdo, $slug, $raw, $transport));
}

/** Bring a local, unsubmitted hold up to date with the catalogue already read by this apply. Keep all gateway receipts. */
function mp_bd_auto_refresh_hold(PDO $pdo, array $item, int $adminId, string $state, string $reason, ?string $operationRef = null): bool
{
    return tenant_query($pdo, "UPDATE bitdefender_provision_requests r
        JOIN clients c ON c.id = r.client_id AND c.tenant_id = r.tenant_id
        LEFT JOIN bitdefender_client_protection s ON s.client_id = c.id AND s.tenant_id = c.tenant_id
        JOIN users u ON u.tenant_id = c.tenant_id AND u.id = ? AND u.role = 'admin' AND u.is_active = 1
        SET r.state = ?, r.reason_code = ?, r.operation_ref = COALESCE(?, r.operation_ref),
            r.requested_by = u.id, r.next_attempt_at = NULL, r.updated_at = UTC_TIMESTAMP(),
            s.current_package_name = IF(r.kind = 'package' AND ? = 'done', ?, s.current_package_name)
        WHERE r.tenant_id = ? AND r.client_id = ? AND r.kind = ? AND r.state = 'needs_admin'
          AND r.operation_ref IS NULL AND r.attempts = 0
          AND BINARY c.name = ? AND c.suite_customer_id <=> ?
          AND (r.kind = 'company' OR (s.package_generation <=> ? AND s.edr_mode <=> ?))
          AND r.reason_code IN ('admin_required','missing_customer_id','name_invalid','company_name_too_long','company_name_exists','not_bound')",
        [$adminId, $state, $reason, $operationRef, $state, $item['current_package_name'], tenant_require(), $item['id'],
         $item['kind'], $item['client_name'], $item['suite_customer_id'], $item['package_generation'], $item['edr_mode']])->rowCount() > 0;
}

function mp_bd_auto_apply(PDO $pdo, string $slug, array $raw, int $adminId, ?callable $transport = null): array
{
    if (!mp_bd_auto_scope($pdo, mp_bd_auto_config($raw), $slug) || mp_bd_auto_admin($pdo, $adminId) === null) {
        throw new RuntimeException('Automatic provisioning requires enabled settings and an active administrator on this team.');
    }
    $planned = mp_bd_auto_plan_internal($pdo, $slug, $raw, mp_bd_auto_admin_transport($pdo, $adminId, $transport));
    $plan = [];
    foreach ($planned as $item) {
        $plan[] = ['id' => $item['id'], 'name' => $item['name'], 'kind' => $item['kind'], 'action' => $item['action']];
        if (mp_bd_auto_admin($pdo, $adminId) === null) throw new RuntimeException('The administrator is no longer active on this team.');
        $action = $item['action'];
        if ($item['kind'] === 'package') {
            $queueFollowUp = !in_array($action, ['none', 'create_package', 'blocked:missing_customer_id',
                'blocked:company_name_too_long', 'blocked:name_invalid', 'blocked:company_name_exists',
                'blocked:outcome_unknown'], true);
            if (mp_bd_auto_close_bound_company($pdo, $item['id'], $adminId, false, $queueFollowUp) && function_exists('mp_audit_write')) {
                mp_audit_write($pdo, tenant_require(), $adminId, null, 'bitdefender_auto_backfill',
                    'client=' . $item['id'] . ' kind=company state=done reason=verified');
            }
        }
        if (str_starts_with($action, 'create_')) {
            $retryOutcome = null;
            $queued = mp_bd_auto_insert($pdo, $item['id'], $item['kind'], $adminId, 'queued', '')
                || mp_bd_auto_retry($pdo, $slug, $raw, $item['id'], $item['kind'], $adminId, false, $transport, $retryOutcome);
            if ($queued && ($retryOutcome ?? 'queued') === 'queued' && function_exists('mp_audit_write')) {
                mp_audit_write($pdo, tenant_require(), $adminId, null, 'bitdefender_auto_backfill',
                    'client=' . $item['id'] . ' kind=' . $item['kind'] . ' state=queued');
            }
        } elseif ($action === 'none') {
            if (mp_bd_auto_refresh_hold($pdo, $item, $adminId, 'done', 'package_available') && function_exists('mp_audit_write')) {
                mp_audit_write($pdo, tenant_require(), $adminId, null, 'bitdefender_auto_backfill',
                    'client=' . $item['id'] . ' kind=package state=done reason=package_available');
            }
        } elseif (in_array($action, ['blocked:missing_customer_id','blocked:company_name_too_long','blocked:name_invalid',
            'blocked:company_name_exists','blocked:outcome_unknown'], true)) {
            $reason = substr($action, 8);
            $opRef = $reason === 'outcome_unknown' ? ($item['operation_ref'] ?? null) : null;
            $recorded = mp_bd_auto_insert($pdo, $item['id'], $item['kind'], $adminId, 'needs_admin', $reason, $opRef)
                || mp_bd_auto_refresh_hold($pdo, $item, $adminId, 'needs_admin', $reason, $opRef);
            if ($recorded && function_exists('mp_audit_write')) {
                mp_audit_write($pdo, tenant_require(), $adminId, null, 'bitdefender_auto_backfill',
                    'client=' . $item['id'] . ' kind=' . $item['kind'] . ' state=needs_admin reason=' . $reason);
            }
        }
    }
    return ['plan' => $plan, 'counts' => mp_bd_auto_run_tenant($pdo, $slug, $raw, 40, $transport)];
}

function mp_bd_auto_backfill_options(array $args): ?array
{
    $slug = null; $mode = null; $admin = null;
    foreach ($args as $arg) {
        if ($mode === null && in_array($arg, ['--plan','--apply'], true)) {
            $mode = $arg;
        } elseif ($slug === null && str_starts_with($arg, '--tenant=') && mp_security_gateway_tenant_valid(substr($arg, 9))) {
            $slug = substr($arg, 9);
        } elseif ($admin === null && preg_match('/^--admin-user-id=([1-9][0-9]{0,9})$/D', $arg, $m) === 1
            && (int)$m[1] <= 4294967295) {
            $admin = (int)$m[1];
        } else {
            return null;
        }
    }
    if ($slug === null || (($mode === '--apply') !== ($admin !== null))) return null;
    return ['slug' => $slug, 'apply' => $mode === '--apply', 'admin' => $admin];
}
