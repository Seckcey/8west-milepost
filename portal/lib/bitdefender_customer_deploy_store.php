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

function bd_customer_receipt(PDO $pdo, array $deployment): ?array
{
    if (!str_starts_with((string)($deployment['idempotency_key'] ?? ''), 'bdc-')) return null;
    $st = tenant_prepare($pdo, 'SELECT client_id, job_id, tenant_slug, customer_id, company_ref, mapping_revision, package_facts
        FROM bitdefender_customer_deployments WHERE tenant_id = :tenant AND deployment_id = :deployment');
    $st->execute(['tenant' => tenant_require(), 'deployment' => (int)$deployment['id']]);
    $row = $st->fetch();
    if (!is_array($row) || (int)$row['job_id'] !== (int)$deployment['job_id']) throw new RuntimeException('Customer deployment receipt missing');
    $binding = ['tenant' => $row['tenant_slug'], 'customer_id' => $row['customer_id'], 'company_ref' => $row['company_ref'], 'mapping_revision' => (int)$row['mapping_revision']];
    $package = json_decode((string)$row['package_facts'], true);
    // Historical package observation timestamps are intentionally retained, not made current.
    if (!bd_customer_binding_valid($binding) || !is_array($package)
        || ($package = bd_customer_package($package, strtotime((string)($package['observed_at'] ?? '')) ?: 0)) === null
        || $package['package_ref'] !== $deployment['package_ref'] || $package['name'] !== $deployment['package_name']
        || $package['removes_competitors'] !== $deployment['removes_competitors']) throw new RuntimeException('Customer deployment receipt invalid');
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
    $receipt = bd_customer_receipt($pdo, $deployment);
    if ($receipt === null || !in_array($user['role'] ?? '', ['admin', 'tech'], true)) return ['err', 'Admin or technician confirmation required.'];
    $listing = $read === null ? bd_customer_read($slug, $receipt['binding']['customer_id'], 'endpoints', $raw) : $read($slug, $receipt['binding']['customer_id']);
    if (($listing['ok'] ?? false) !== true || !bd_customer_binding_same($receipt['binding'], $listing['binding'] ?? [])) return ['err', 'Current client evidence is unavailable. Refresh and review the connection.'];
    $pdo->beginTransaction();
    try {
        $tenant = $pdo->prepare('SELECT status FROM tenants WHERE id = ? FOR UPDATE'); $tenant->execute([tenant_require()]);
        $owner = bd_customer_agent_owner($pdo, (int)$agent['id'], true);
        $current = bd_deploy_by_id($pdo, (int)$deployment['id']);
        $actor = bd_deploy_current_actor($pdo, (int)$user['id'], true);
        if ($tenant->fetchColumn() !== 'active' || $owner === null || !bd_customer_owner_matches($owner, $receipt, $slug)
            || $actor === null || $current === null || (int)$current['agent_id'] !== (int)$agent['id']
            || !in_array($current['state'], bd_deploy_reconcile_states(), true) || !empty($current['endpoint_ref'])) throw new MpBitdefenderDeployRefused('Match changed');
        $items = bd_match_items($pdo, (int)$agent['id'], $listing['data'], $receipt['binding']['company_ref']);
        if (!bd_deploy_match_confirmable($agent, $items, $ref, bd_deploy_must_ask($pdo, $agent, $items))
            || !bd_deploy_record_match($pdo, (int)$current['id'], ['confidence' => 'confirmed', 'endpoint_ref' => $ref], true)) throw new MpBitdefenderDeployRefused('Match changed');
        bd_deploy_record_event($pdo, (int)$current['id'], $current['state'], $current['state'], 'match_confirmed', (int)$user['id'], 'portal');
        $pdo->commit();
    } catch (MpBitdefenderDeployRefused $e) { if ($pdo->inTransaction()) $pdo->rollBack(); return ['err', 'That match is no longer offered. Refresh and review this computer.']; }
    catch (Throwable $e) { if ($pdo->inTransaction()) $pdo->rollBack(); throw $e; }
    return ['ok', 'Linked. Milepost will check enrollment, policy and selected modules during reconciliation.'];
}

/**
 * Everything Milepost itself knows about one job: requester, client, computer, exact payload and
 * benefit. No Gateway call, so it can run under locks at the claim and around the link delivery.
 */
function bd_customer_validate_binding(PDO $pdo, array $deployment, bool $lock = false): array
{
    $receipt = bd_customer_receipt($pdo, $deployment);
    $actor = bd_deploy_current_actor($pdo, (int)$deployment['requested_by'], $lock);
    if ($actor === null) return ['ok' => false, 'error' => 'customer_authorization_changed'];
    if ($receipt === null) return ['ok' => true, 'receipt' => null, 'actor' => $actor];
    if (!in_array($deployment['state'], ['authorized', 'link_acquired'], true)) return ['ok' => false, 'error' => 'customer_request_changed'];
    $owner = bd_customer_agent_owner($pdo, (int)$deployment['agent_id'], $lock);
    $slug = bd_deploy_tenant_slug($pdo, tenant_require());
    if ($owner === null || $slug === null || !bd_customer_owner_matches($owner, $receipt, $slug)) return ['ok' => false, 'error' => 'customer_ownership_changed'];
    // The agent accepts exactly these three keys. Bind that unchanged wire contract to the
    // immutable server receipt, including the secret ticket digest, before claim or delivery.
    $job = tenant_prepare($pdo, 'SELECT j.payload, d.ticket_hash FROM jobs j JOIN bitdefender_deployments d
        ON d.job_id = j.id AND d.agent_id = j.agent_id AND d.tenant_id = :tenant
        WHERE j.id = :job AND j.agent_id = :agent AND j.job_type = \'bitdefender_install\' AND d.id = :deployment');
    $job->execute(['tenant' => tenant_require(), 'job' => (int)$deployment['job_id'], 'agent' => (int)$deployment['agent_id'], 'deployment' => (int)$deployment['id']]);
    $wire = $job->fetch(); $payload = is_array($wire) ? json_decode((string)$wire['payload'], true) : null;
    if (!is_array($payload) || !mp_security_gateway_keys_exact($payload, ['deployment_id', 'package_ref', 'ticket'])
        || $payload['deployment_id'] !== (int)$deployment['id'] || $payload['package_ref'] !== $deployment['package_ref']
        || !is_string($payload['ticket']) || !hash_equals((string)$wire['ticket_hash'], bd_deploy_ticket_hash($payload['ticket']))) return ['ok' => false, 'error' => 'customer_request_changed'];
    // A benefit-backed job also keeps its original intent and current physical alias. The agent
    // payload above stays exactly three keys; nothing new reaches the agent.
    $benefit = mp_cbp_job_binding($pdo, $deployment, $lock);
    if ($benefit === false) return ['ok' => false, 'error' => 'customer_request_changed'];
    return ['ok' => true, 'receipt' => $receipt, 'actor' => $actor, 'benefit' => $benefit];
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
            && $package['modules'] === $receipt['package']['modules'] && $package['removes_competitors'] === $deployment['removes_competitors']) return $bound;
    }
    return ['ok' => false, 'error' => 'customer_package_changed'];
}

/** Server-side review snapshot binds the confirmation to what the operator saw. */
function bd_customer_review(array &$session, array $owner, array $binding, array $packages, ?int $now = null, string $basis = 'ordinary'): string
{
    $now ??= time();
    $bucket = is_array($session['bd_customer_reviews'] ?? null) ? $session['bd_customer_reviews'] : [];
    foreach ($bucket as $key => $value) if (!is_array($value) || ($value['expires'] ?? 0) < $now) unset($bucket[$key]);
    while (count($bucket) >= 8) array_shift($bucket);
    $token = bin2hex(random_bytes(24));
    $bucket[$token] = ['owner' => $owner, 'binding' => $binding, 'packages' => $packages, 'basis' => $basis, 'expires' => $now + 900,
        'idempotency_key' => 'bdc-' . bin2hex(random_bytes(16)), 'correlation_id' => mp_security_gateway_intent_id('corr')];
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

function bd_customer_review_selection(array $session, mixed $token, array $owner, array $binding, array $package, ?int $now = null): ?array
{
    $review = bd_customer_live_review($session, $token, $now);
    if ($review === null || !bd_customer_binding_same($binding, $review['binding'] ?? [])
        || (int)$owner['id'] !== (int)$review['owner']['id'] || (int)$owner['client_id'] !== (int)$review['owner']['client_id']
        || (int)$owner['tenant_id'] !== (int)$review['owner']['tenant_id'] || $owner['suite_customer_id'] !== $review['owner']['suite_customer_id']) return null;
    foreach ($review['packages'] as $seen) {
        if ($seen['package_ref'] === $package['package_ref'] && $seen['facts_hash'] === $package['facts_hash']) return $review;
    }
    return null;
}

/** Background and page reconciliation use precisely the receipt's customer, never account caches. */
function bd_customer_reconcile(PDO $pdo, array $agent, array $deployment, string $slug, ?callable $read = null, ?array $raw = null): array
{
    $out = ['deployment' => $deployment, 'endpoint' => null, 'choices' => [], 'advanced' => [], 'provider_available' => false];
    $receipt = bd_customer_receipt($pdo, $deployment);
    if ($receipt === null) return $out;
    $owner = bd_customer_agent_owner($pdo, (int)$deployment['agent_id']);
    if ($owner === null || !bd_customer_owner_matches($owner, $receipt, $slug)) {
        bd_deploy_transition($pdo, (int)$deployment['id'], 'failed', 'customer_ownership_changed', null, 'reconcile');
        $out['deployment'] = bd_deploy_by_id($pdo, (int)$deployment['id']) ?? $deployment; return $out;
    }
    if (!in_array($deployment['state'], bd_deploy_reconcile_states(), true)) return $out;
    $raw ??= cfg('security_gateway', []);
    $response = $read === null ? bd_customer_read($slug, $receipt['binding']['customer_id'], 'endpoints', $raw)
        : $read($slug, $receipt['binding']['customer_id']);
    if (($response['ok'] ?? false) !== true) return $out;
    if (!bd_customer_binding_same($receipt['binding'], $response['binding'] ?? [])) {
        bd_deploy_transition($pdo, (int)$deployment['id'], 'failed', 'customer_mapping_changed', null, 'reconcile');
        $out['deployment'] = bd_deploy_by_id($pdo, (int)$deployment['id']) ?? $deployment; return $out;
    }
    $out['provider_available'] = true;
    $ownTransaction = !$pdo->inTransaction();
    if ($ownTransaction) $pdo->beginTransaction();
    try {
        $tenant = $pdo->prepare('SELECT status FROM tenants WHERE id = ? FOR UPDATE'); $tenant->execute([tenant_require()]);
        $owner = bd_customer_agent_owner($pdo, (int)$deployment['agent_id'], true);
        if ($tenant->fetchColumn() !== 'active' || $owner === null || !bd_customer_owner_matches($owner, $receipt, $slug)) {
            bd_deploy_transition($pdo, (int)$deployment['id'], 'failed', 'customer_ownership_changed', null, 'reconcile');
        } else {
            $deployment = bd_deploy_by_id($pdo, (int)$deployment['id']) ?? $deployment;
            // An answered old record is gone here, so it can never verify this installation.
            $items = bd_match_items($pdo, (int)$agent['id'], $response['data'], $receipt['binding']['company_ref']);
            $ref = $deployment['endpoint_ref'] ?? null;
            if (!mp_security_gateway_reference_valid($ref, 'endpoint')) {
                $mustAsk = bd_deploy_hostname_shared($pdo, $agent);
                $match = bd_deploy_match_confidence($agent, $items, $mustAsk);
                if (bd_deploy_match_autolink($match)) {
                    bd_deploy_record_match($pdo, (int)$deployment['id'], $match, true); $ref = $match['endpoint_ref'];
                } else {
                    $out['choices'] = bd_deploy_match_choices($agent, $items, $mustAsk);
                }
            }
            foreach ($items as $detail) {
                if ($detail['endpoint_ref'] !== $ref) continue;
                $out['endpoint'] = $detail;
                if (!bd_customer_evidence_ready($detail, $receipt['package'])
                    || strtotime($detail['observed_at']) < strtotime((string)$deployment['created_at'] . ' UTC')) break;
                $ladder = bd_deploy_provider_ladder((string)$deployment['state'], 'modules_active');
                $start = array_search($deployment['state'], $ladder, true);
                if ($start !== false) foreach (array_slice($ladder, $start + 1) as $to) {
                    if (!bd_deploy_transition($pdo, (int)$deployment['id'], $to, $to === 'succeeded' ? 'provider_confirmed' : 'provider_modules_confirmed', null, 'reconcile')) break;
                    $out['advanced'][] = $to;
                }
                break;
            }
        }
        if ($ownTransaction) $pdo->commit();
    } catch (Throwable $e) { if ($ownTransaction && $pdo->inTransaction()) $pdo->rollBack(); throw $e; }
    $out['deployment'] = bd_deploy_by_id($pdo, (int)$deployment['id']) ?? $deployment;
    return $out;
}
