<?php
declare(strict_types=1);
require_once __DIR__ . '/bitdefender_customer_deployment.php';
require_once __DIR__ . '/customer_benefit_protection.php';

function bd_customer_storage_ready(PDO $pdo): bool
{
    try {
        $st = tenant_prepare($pdo, 'SELECT deployment_id FROM bitdefender_customer_deployments WHERE tenant_id = :tenant LIMIT 0');
        $st->execute(['tenant' => tenant_require()]); return true;
    } catch (TenantScopeMissing|TenantNotScoped $e) { throw $e; }
    catch (PDOException $e) { return false; }
}

/** Fresh owned client identity. Optional lock is taken only inside the tenant/agent transaction. */
function bd_customer_agent_owner(PDO $pdo, int $agentId, bool $lock = false): ?array
{
    $st = tenant_prepare($pdo, 'SELECT a.id, a.tenant_id, a.client_id, a.is_archived, c.suite_customer_id
        FROM agents a JOIN clients c ON c.id = a.client_id AND c.tenant_id = :client_tenant
        WHERE a.id = :agent AND a.tenant_id = :tenant AND a.is_archived = 0' . ($lock ? ' FOR UPDATE' : ''));
    $st->execute(['agent' => $agentId, 'tenant' => tenant_require(), 'client_tenant' => tenant_require()]);
    $row = $st->fetch(); return is_array($row) && mp_bd_customer_uuid_valid($row['suite_customer_id']) ? $row : null;
}

/** The approval recorded with an installation is missing or does not fit it. Nothing may start or be verified with it. */
final class BdReceiptDamaged extends RuntimeException {}

/** Was this installation approved for one client, with a receipt? Older ones went into the account's own company. */
function bd_customer_deployment(array $deployment): bool
{
    return str_starts_with((string)($deployment['idempotency_key'] ?? ''), 'bdc-');
}

/** The same receipt, or null when it is damaged. */
function bd_customer_sound_receipt(PDO $pdo, array $deployment): ?array
{
    try { return bd_customer_receipt($pdo, $deployment); }
    catch (BdReceiptDamaged) { return null; }
}

function bd_customer_receipt(PDO $pdo, array $deployment): ?array
{
    if (!bd_customer_deployment($deployment)) return null;
    $st = tenant_prepare($pdo, 'SELECT client_id, job_id, tenant_slug, customer_id, company_ref, mapping_revision, package_facts
        FROM bitdefender_customer_deployments WHERE tenant_id = :tenant AND deployment_id = :deployment');
    $st->execute(['tenant' => tenant_require(), 'deployment' => (int)$deployment['id']]);
    $row = $st->fetch();
    if (!is_array($row) || (int)$row['job_id'] !== (int)$deployment['job_id']) throw new BdReceiptDamaged('Customer deployment receipt missing');
    $binding = ['tenant' => $row['tenant_slug'], 'customer_id' => $row['customer_id'], 'company_ref' => $row['company_ref'], 'mapping_revision' => (int)$row['mapping_revision']];
    $package = json_decode((string)$row['package_facts'], true);
    // Historical package observation timestamps are intentionally retained, not made current.
    if (!bd_customer_binding_valid($binding) || !is_array($package)
        || ($package = bd_customer_package($package, strtotime((string)($package['observed_at'] ?? '')) ?: 0)) === null
        || $package['package_ref'] !== $deployment['package_ref'] || $package['name'] !== $deployment['package_name']
        || $package['removes_competitors'] !== $deployment['removes_competitors']) throw new BdReceiptDamaged('Customer deployment receipt invalid');
    return ['binding' => $binding, 'package' => $package, 'client_id' => (int)$row['client_id']];
}

function bd_customer_owner_matches(array $owner, array $receipt, string $slug): bool
{
    return (int)($owner['tenant_id'] ?? 0) === tenant_require() && (int)($owner['is_archived'] ?? 1) === 0
        && (int)($owner['client_id'] ?? 0) === $receipt['client_id']
        && ($owner['suite_customer_id'] ?? '') === $receipt['binding']['customer_id'] && $slug === $receipt['binding']['tenant'];
}

/** Current protection is a new provider observation; a successful old receipt is never health. */
function bd_customer_current_endpoint(PDO $pdo, array $deployment, array $receipt, string $slug, array $raw, ?callable $read = null): array
{
    $owner = bd_customer_agent_owner($pdo, (int)$deployment['agent_id']);
    if ($owner === null || !bd_customer_owner_matches($owner, $receipt, $slug)) return ['ok' => false];
    $result = $read === null ? bd_customer_read($slug, $receipt['binding']['customer_id'], 'endpoints', $raw) : $read($slug, $receipt['binding']['customer_id']);
    if (($result['ok'] ?? false) !== true || !bd_customer_binding_same($receipt['binding'], $result['binding'] ?? [])) return ['ok' => false];
    foreach ($result['data'] as $detail) if ($detail['endpoint_ref'] === ($deployment['endpoint_ref'] ?? null)) return ['ok' => true, 'data' => $detail];
    return ['ok' => false];
}

/** An admin or tech may resolve only a freshly offered match in this receipt's company. */
function bd_customer_confirm_match(PDO $pdo, array $agent, array $deployment, array $user, mixed $ref, string $slug, array $raw, ?callable $read = null): array
{
    $receipt = bd_customer_sound_receipt($pdo, $deployment);
    if ($receipt === null || !in_array($user['role'] ?? '', ['admin', 'tech'], true)) return ['err', 'Admin or technician confirmation required.'];
    $listing = $read === null ? bd_customer_read($slug, $receipt['binding']['customer_id'], 'endpoints', $raw) : $read($slug, $receipt['binding']['customer_id']);
    if (($listing['ok'] ?? false) !== true || !bd_customer_binding_same($receipt['binding'], $listing['binding'] ?? [])) return ['err', 'Current client evidence is unavailable. Refresh and review the connection.'];
    if (!bd_request_still_allowed($pdo, $user)) return ['err', bd_deploy_reason_text('customer_authorization_changed')];
    $pdo->beginTransaction();
    try {
        $tenant = $pdo->prepare('SELECT status FROM tenants WHERE id = ? FOR UPDATE'); $tenant->execute([tenant_require()]);
        $owner = bd_customer_agent_owner($pdo, (int)$agent['id'], true);
        $actor = bd_deploy_current_actor($pdo, (int)$user['id'], true);
        $current = bd_deploy_lock($pdo, (int)$deployment['id']);
        $computer = bd_deploy_locked_computer($pdo, (int)$agent['id']);
        if ($tenant->fetchColumn() !== 'active' || $computer === null || $owner === null || !bd_customer_owner_matches($owner, $receipt, $slug)
            || $actor === null || $current === null || (int)$current['agent_id'] !== (int)$agent['id']
            || !in_array($current['state'], bd_deploy_reconcile_states(), true) || !empty($current['endpoint_ref'])) throw new MpBitdefenderDeployRefused('Match changed');
        $company = $receipt['binding']['company_ref'];
        if (!bd_deploy_match_confirmable($computer, bd_match_items($pdo, (int)$agent['id'], $listing['data'], $company), $ref, bd_customer_must_ask($pdo, $current, $computer, $listing['data']))
            || !bd_deploy_record_match($pdo, (int)$current['id'], ['confidence' => 'confirmed', 'endpoint_ref' => $ref], true)) throw new MpBitdefenderDeployRefused('Match changed');
        bd_deploy_record_event($pdo, (int)$current['id'], $current['state'], $current['state'], 'match_confirmed', (int)$user['id'], 'portal');
        // It says the same as the answer "It is this computer", so it can be taken back the same way.
        if (bd_recovery_storage_ready($pdo)) bd_match_save_answer($pdo, $owner, $company, $ref, 'same_computer', $actor['id']);
        $pdo->commit();
    } catch (MpBitdefenderDeployRefused|BdMatchAnswersUnavailable $e) { if ($pdo->inTransaction()) $pdo->rollBack(); return ['err', 'That match is no longer offered. Refresh and review this computer.']; }
    catch (Throwable $e) { if ($pdo->inTransaction()) $pdo->rollBack(); throw $e; }
    return ['ok', 'Linked. Milepost will check enrollment, policy and selected modules during reconciliation.'];
}

/**
 * Everything Milepost itself knows about one job: requester, client, computer, exact payload and
 * benefit. No Gateway call, so it can run under locks at the claim and around the link delivery.
 */
function bd_customer_validate_binding(PDO $pdo, array $deployment, bool $lock = false): array
{
    try { $receipt = bd_customer_receipt($pdo, $deployment); }
    catch (BdReceiptDamaged) { return ['ok' => false, 'error' => 'customer_request_changed']; }
    // The caller holds the job lock. A locking read sees the payload as it is now, never an older snapshot.
    $job = $pdo->prepare('SELECT j.payload FROM jobs j JOIN agents a ON a.id = j.agent_id WHERE j.id = :job AND j.agent_id = :agent
        AND a.tenant_id = :tenant AND j.job_type = \'bitdefender_install\'' . ($lock ? ' FOR UPDATE' : ''));
    $job->execute(['tenant' => tenant_require(), 'job' => (int)$deployment['job_id'], 'agent' => (int)$deployment['agent_id']]);
    $payload = $job->fetchColumn();
    $actor = bd_deploy_current_actor($pdo, (int)$deployment['requested_by'], $lock);
    if ($actor === null) return ['ok' => false, 'error' => 'customer_authorization_changed'];
    if ($receipt === null) {
        return bd_deploy_payload_valid($pdo, $deployment, $payload, $lock) ? ['ok' => true, 'receipt' => null, 'actor' => $actor]
            : ['ok' => false, 'error' => 'customer_request_changed'];
    }
    if (!in_array($deployment['state'], ['authorized', 'link_acquired'], true)) return ['ok' => false, 'error' => 'customer_request_changed'];
    $owner = bd_customer_agent_owner($pdo, (int)$deployment['agent_id'], $lock);
    $slug = bd_deploy_tenant_slug($pdo, tenant_require());
    if ($owner === null || $slug === null || !bd_customer_owner_matches($owner, $receipt, $slug)) return ['ok' => false, 'error' => 'customer_ownership_changed'];
    // A benefit-backed job also keeps its original intent and current physical alias. The agent
    // payload stays exactly three keys; nothing new reaches the agent.
    $benefit = mp_cbp_job_binding($pdo, $deployment, $lock);
    if ($benefit === false || !bd_deploy_payload_valid($pdo, $deployment, $payload, $lock)) return ['ok' => false, 'error' => 'customer_request_changed'];
    return ['ok' => true, 'receipt' => $receipt, 'actor' => $actor, 'benefit' => $benefit];
}

/**
 * The agent accepts exactly these three keys. Bind that unchanged wire contract to the server's
 * record, including the secret ticket digest, before claim or delivery. Every installation, with or
 * without a client receipt.
 */
function bd_deploy_payload_valid(PDO $pdo, array $deployment, mixed $wire, bool $lock): bool
{
    $st = tenant_prepare($pdo, 'SELECT ticket_hash FROM bitdefender_deployments
        WHERE tenant_id = :tenant AND id = :id AND agent_id = :agent AND job_id = :job' . ($lock ? ' FOR UPDATE' : ''));
    $st->execute(['tenant' => tenant_require(), 'id' => (int)$deployment['id'], 'agent' => (int)$deployment['agent_id'], 'job' => (int)$deployment['job_id']]);
    $hash = $st->fetchColumn();
    $payload = is_string($wire) ? json_decode($wire, true) : null;
    return is_string($hash) && is_array($payload) && mp_security_gateway_keys_exact($payload, ['deployment_id', 'package_ref', 'ticket'])
        && $payload['deployment_id'] === (int)$deployment['id'] && $payload['package_ref'] === $deployment['package_ref']
        && is_string($payload['ticket']) && hash_equals($hash, bd_deploy_ticket_hash($payload['ticket']));
}

/** The binding plus the client's current package, read again from the Gateway or passed in by the caller. */
function bd_customer_validate_job(PDO $pdo, array $deployment, array $raw, bool $lock = false, ?callable $read = null): array
{
    $bound = bd_customer_validate_binding($pdo, $deployment, $lock);
    if (!$bound['ok'] || $bound['receipt'] === null) return $bound;
    $receipt = $bound['receipt'];
    $slug = $receipt['binding']['tenant'];
    $response = $read === null ? bd_customer_read($slug, $receipt['binding']['customer_id'], 'packages', $raw)
        : $read($slug, $receipt['binding']['customer_id']);
    if (($response['ok'] ?? false) !== true) return ['ok' => false, 'error' => 'customer_evidence_unavailable', 'retryable' => true];
    if (!bd_customer_binding_same($receipt['binding'], $response['binding'] ?? [])) return ['ok' => false, 'error' => 'customer_mapping_changed'];
    foreach ($response['data'] as $package) {
        if ($package['package_ref'] === $deployment['package_ref'] && $package['facts_hash'] === $receipt['package']['facts_hash']
            && $package['modules'] === $receipt['package']['modules'] && $package['removes_competitors'] === $deployment['removes_competitors']) {
            // The answer may have waited for locks since it was read.
            return bd_customer_fresh($package['observed_at'] ?? null) ? $bound : ['ok' => false, 'error' => 'customer_evidence_unavailable', 'retryable' => true];
        }
    }
    return ['ok' => false, 'error' => 'customer_package_changed'];
}

/** Server-side review snapshot binds the confirmation to what the operator saw, the computer's name and possible records included. */
function bd_customer_review(array &$session, array $owner, array $binding, array $packages, ?int $now = null, string $basis = 'ordinary', ?array $evidence = null): string
{
    return bd_customer_keep_review($session, ['owner' => $owner, 'binding' => $binding, 'packages' => $packages, 'basis' => $basis, 'evidence' => $evidence]
        + bd_customer_review_keys(), $now);
}

/**
 * One review of several computers of one client. Each keeps its own approval: what it rests on, and keys of its own.
 *
 * @param array<int,array{owner:array,basis:string,evidence:array}> $computers by agent id, from bd_group_review_context()
 */
function bd_customer_group_review(array &$session, array $binding, array $packages, array $computers, ?int $now = null): string
{
    return bd_customer_keep_review($session, ['binding' => $binding, 'packages' => $packages, 'computers' => array_map(static fn(array $computer): array =>
        ['owner' => $computer['owner'], 'basis' => $computer['basis'], 'evidence' => $computer['evidence']] + bd_customer_review_keys(), $computers)], $now);
}

function bd_customer_review_keys(): array
{
    return ['idempotency_key' => 'bdc-' . bin2hex(random_bytes(16)), 'correlation_id' => mp_security_gateway_intent_id('corr')];
}

function bd_customer_keep_review(array &$session, array $review, ?int $now): string
{
    $now ??= time();
    $bucket = is_array($session['bd_customer_reviews'] ?? null) ? $session['bd_customer_reviews'] : [];
    foreach ($bucket as $key => $value) if (!is_array($value) || ($value['expires'] ?? 0) < $now) unset($bucket[$key]);
    while (count($bucket) >= 8) array_shift($bucket);
    $token = bin2hex(random_bytes(24));
    $bucket[$token] = $review + ['expires' => $now + 900];
    $session['bd_customer_reviews'] = $bucket; return $token;
}

function bd_customer_live_review(array $session, mixed $token, ?int $now): ?array
{
    if (!is_string($token) || preg_match('/^[a-f0-9]{48}$/D', $token) !== 1) return null;
    $review = $session['bd_customer_reviews'][$token] ?? null;
    return is_array($review) && ($review['expires'] ?? 0) >= ($now ?? time()) ? $review + ['basis' => 'ordinary'] : null;
}

function bd_customer_review_refusal(array $session, mixed $token, ?int $now = null): string
{
    return bd_customer_live_review($session, $token, $now) === null ? 'review_expired' : 'review_changed';
}

function bd_customer_review_selection(array $session, mixed $token, array $owner, array $binding, array $package, ?int $now = null, ?array $evidence = null): ?array
{
    $review = bd_customer_live_review($session, $token, $now);
    if (isset($review['computers'])) {
        $entry = $review['computers'][(int)$owner['id']] ?? null;
        $review = $entry === null ? null : $entry + $review;
    }
    if ($review === null || ($review['evidence'] ?? null) !== $evidence || !bd_customer_binding_same($binding, $review['binding'] ?? [])
        || (int)$owner['id'] !== (int)$review['owner']['id'] || (int)$owner['client_id'] !== (int)$review['owner']['client_id']
        || (int)$owner['tenant_id'] !== (int)$review['owner']['tenant_id'] || $owner['suite_customer_id'] !== $review['owner']['suite_customer_id']) return null;
    foreach ($review['packages'] as $seen) {
        if ($seen['package_ref'] === $package['package_ref'] && $seen['facts_hash'] === $package['facts_hash']) return $review;
    }
    return null;
}

/** Does this record show the approved package at work on the computer, seen after the approval? */
function bd_customer_record_proves(array $record, array $receipt, array $deployment): bool
{
    return bd_customer_evidence_ready($record, $receipt['package']) && bd_deploy_record_seen_since($record, (string)$deployment['created_at']);
}

/**
 * The parts that are on in the approved package, but off or not reported on the computer. For showing only:
 * bd_customer_evidence_ready() alone says when an installation is finished. Only a complete report that was current
 * when it was read, from after the approval, may name a part.
 *
 * @param ?int $readAt when a saved report was read
 * @return array{off:list<string>,unreported:list<string>} module keys
 */
function bd_customer_missing_parts(array $record, array $receipt, array $deployment, ?int $readAt = null): array
{
    $parts = ['off' => [], 'unreported' => []];
    if (($record['detail_state'] ?? '') !== 'complete' || !bd_customer_fresh($record['observed_at'] ?? null, $readAt)
        || !in_array($record['protection_state'] ?? '', ['agent_current', 'attention_required'], true)
        || ($record['security_agent']['product_version'] ?? '') === ''
        || !bd_deploy_record_seen_since($record, (string)$deployment['created_at'])) return $parts;
    foreach (array_keys(mp_bd_workspace_module_labels()) as $key) {
        $state = $record['modules'][$key] ?? 'unknown';
        if (($receipt['package']['modules'][$key] ?? '') !== 'enabled' || $state === 'enabled') continue;
        $parts[$state === 'disabled' ? 'off' : 'unreported'][] = $key;
    }
    return $parts;
}

/** The first record known to be this computer that proves its installation. Staff can say that of more than one record. */
function bd_customer_owned_proof(array $agent, array $records, array $receipt, array $deployment): ?array
{
    foreach ($records as $record) {
        if (bd_deploy_match_candidates($agent, [$record])['owned'] !== null && bd_customer_record_proves($record, $receipt, $deployment)) return $record;
    }
    return null;
}

/** A shared name is a question, and so is a name this computer got after its approval: another computer may have had it until then. */
function bd_customer_must_ask(PDO $pdo, array $deployment, array $computer, array $records): bool
{
    return bd_customer_renamed(bd_match_saved_review($pdo, (string)$deployment['idempotency_key']), $computer) || bd_deploy_must_ask($pdo, $computer, $records);
}

/** Has this computer another name now than when it was approved? $review is what was kept then. */
function bd_customer_renamed(?array $review, array $computer): bool
{
    return strcasecmp(trim((string)($review['hostname'] ?? $computer['hostname'])), trim((string)$computer['hostname'])) !== 0;
}

/** Move a locked installation whose record proves it to its verified end. Returns the steps it made. */
function bd_customer_record_verified(PDO $pdo, array $deployment): array
{
    $made = [];
    $ladder = bd_deploy_provider_ladder((string)$deployment['state'], 'modules_active');
    $start = array_search($deployment['state'], $ladder, true);
    if ($start !== false) foreach (array_slice($ladder, $start + 1) as $to) {
        if (!bd_deploy_transition($pdo, (int)$deployment['id'], $to, $to === 'succeeded' ? 'provider_confirmed' : 'provider_modules_confirmed', null, 'reconcile')) break;
        $made[] = $to;
    }
    return $made;
}

/**
 * Background and page reconciliation use precisely the receipt's customer, never account caches.
 *
 * After a move, or when the client was connected to another company, the approved company's records say
 * nothing about this computer any more. An installation that needs a check is then settled from the list of
 * the client the computer has now, and only by a record that is known to be this computer.
 */
function bd_customer_reconcile(PDO $pdo, array $agent, array $deployment, string $slug, ?callable $read = null, ?array $raw = null): array
{
    // provider_available: null when there is nobody to ask, false when Bitdefender was asked and gave no usable answer.
    $out = ['deployment' => $deployment, 'endpoint' => null, 'choices' => [], 'advanced' => [], 'provider_available' => null];
    if (!bd_customer_deployment($deployment)) return $out;
    $lost = bd_deploy_approval_lost($pdo, $deployment);
    if ($lost !== null) $out['deployment'] = $deployment = bd_deploy_investigate($pdo, $deployment);
    $receipt = bd_customer_sound_receipt($pdo, $deployment);
    if ($receipt === null || !in_array($deployment['state'], bd_deploy_reconcile_states(), true)) return $out;
    $customerId = $lost === null ? $receipt['binding']['customer_id']
        : bd_customer_agent_owner($pdo, (int)$deployment['agent_id'])['suite_customer_id'] ?? null;
    if ($customerId === null) return $out;
    $raw ??= cfg('security_gateway', []);
    $response = $read === null ? bd_customer_read($slug, $customerId, 'endpoints', $raw) : $read($slug, $customerId);
    $mapped = bd_customer_binding_same($receipt['binding'], $response['binding'] ?? []);
    $pending = $deployment['state'] === 'pending_verification';
    if (($response['ok'] ?? false) !== true) {
        // A client without a Bitdefender company cannot be asked either. A person settles what already needs a check.
        $out['provider_available'] = $pending && mp_bd_customer_failure($response) === 'not_mapped' ? null : false;
        return $out;
    }
    $out['provider_available'] = $mapped || $pending;
    $ownTransaction = !$pdo->inTransaction();
    if ($ownTransaction) $pdo->beginTransaction();
    try {
        $active = bd_deploy_lock_scope($pdo, (int)$deployment['agent_id']);
        // The computer may have been renamed during the read. Only its name now can match anything.
        $agent = bd_deploy_locked_computer($pdo, (int)$deployment['agent_id']);
        $lost = !$active || $agent === null ? 'customer_ownership_changed' : bd_deploy_approval_lost($pdo, $deployment, true);
        // Does this list belong to the client the computer has now?
        $present = $active && $agent !== null
            && (bd_customer_agent_owner($pdo, (int)$agent['id'], true)['suite_customer_id'] ?? null) === ($response['binding']['customer_id'] ?? '');
        // Bitdefender took its time to answer: a person or the computer may have settled this record since.
        $current = bd_deploy_lock($pdo, (int)$deployment['id']);
        $waiting = $current !== null && in_array($current['state'], bd_deploy_reconcile_states(), true);
        if ($waiting && ($lost !== null || !$mapped)) {
            $reason = $lost ?? ($present ? 'customer_mapping_changed' : null);
            $found = $reason === null ? null : bd_deploy_scope_lost($current, $reason);
            if ($found !== null) bd_deploy_apply($pdo, (int)$current['id'], $found, 'reconcile');
            elseif ($present && $current['state'] === 'pending_verification') {
                // A name settles nothing here: only a record staff called this computer, or one that was proven before.
                $proof = bd_customer_owned_proof($agent, bd_match_items($pdo, (int)$agent['id'], $response['data'], $response['binding']['company_ref']), $receipt, $current);
                if ($proof !== null) {
                    bd_deploy_clear_unverified_match($pdo, (int)$current['id']);
                    if (bd_deploy_record_match($pdo, (int)$current['id'], ['confidence' => 'high', 'endpoint_ref' => $proof['endpoint_ref']], true)) {
                        $out['endpoint'] = $proof;
                        $out['advanced'] = bd_customer_record_verified($pdo, $current);
                    }
                }
            }
        } elseif ($waiting) {
            $deployment = $current;
            // An answered old record is gone here, so it can never verify this installation.
            $items = bd_match_items($pdo, (int)$agent['id'], $response['data'], $receipt['binding']['company_ref']);
            $ref = $deployment['endpoint_ref'] ?? null;
            if ($ref !== null && in_array($deployment['state'], ['pending_verification', 'reboot_required', 'awaiting_enrollment'], true)
                && ($deployment['match_confidence'] !== 'confirmed' || !in_array($ref, array_column($response['data'], 'endpoint_ref'), true))) {
                // Earlier versions kept a shared name as the link, and a record a person chose can disappear from Bitdefender.
                // Neither can prove anything, so look again.
                bd_deploy_clear_unverified_match($pdo, (int)$deployment['id']);
                $ref = null;
            }
            $match = null;
            if (!mp_security_gateway_reference_valid($ref, 'endpoint')) {
                $mustAsk = bd_customer_must_ask($pdo, $deployment, $agent, $response['data']);
                $proof = bd_customer_owned_proof($agent, $items, $receipt, $deployment);
                $match = $proof === null ? bd_deploy_match_confidence($agent, $items, $mustAsk) : ['confidence' => 'high', 'endpoint_ref' => $proof['endpoint_ref']];
                if (bd_deploy_match_autolink($match)) {
                    $ref = $match['endpoint_ref'];
                } else {
                    $out['choices'] = bd_deploy_match_choices($agent, $items, $mustAsk);
                }
            }
            foreach ($items as $detail) {
                if ($detail['endpoint_ref'] !== $ref) continue;
                $out['endpoint'] = $detail;
                // A name alone is not kept: only a record that proves this installation becomes its link.
                if (bd_customer_record_proves($detail, $receipt, $deployment)
                    && ($match === null || bd_deploy_record_match($pdo, (int)$deployment['id'], $match, true))) {
                    $out['advanced'] = bd_customer_record_verified($pdo, $deployment);
                }
                break;
            }
        }
        if ($ownTransaction) $pdo->commit();
    } catch (BdMatchAnswersUnavailable) {
        // Without the staff answers no record may prove anything. The next check tries again.
        if ($ownTransaction && $pdo->inTransaction()) $pdo->rollBack();
        $out['provider_available'] = false;
    } catch (Throwable $e) { if ($ownTransaction && $pdo->inTransaction()) $pdo->rollBack(); throw $e; }
    $out['deployment'] = bd_deploy_by_id($pdo, (int)$deployment['id']) ?? $deployment;
    return $out;
}
