<?php
declare(strict_types=1);
require_once __DIR__ . '/bitdefender_workspace_store.php';

const BD_WORKER_LIMIT = 200;
const BD_WORKER_CONFIRMS = 5;             // included protection asked about in one run
const BD_WORKER_ASK_SECONDS = 20;         // for one of these questions, so a slow client leaves time for the next
const BD_WORKER_CONFIRM_AGAIN = 3600;     // seconds until one that could not be confirmed has its turn again

/**
 * Every unfinished installation, and every one an earlier version closed without proof, the one nobody has
 * looked at longest first, so a long list never starves its end. An archived computer that already needs a
 * check has nobody to ask, so it is left alone. No new jobs.
 */
function bd_worker_candidates(PDO $pdo): array
{
    $ready = bd_recovery_storage_ready($pdo);
    $st = tenant_prepare($pdo, 'SELECT d.id, d.agent_id FROM bitdefender_deployments d
        LEFT JOIN agents a ON a.id = d.agent_id AND a.tenant_id = :agent_tenant'
        . ($ready ? ' LEFT JOIN bitdefender_install_exchanges x ON x.deployment_id = d.id AND x.tenant_id = :exchange_tenant' : '') . '
        WHERE d.tenant_id = :tenant AND ((d.state NOT IN (\'succeeded\',\'failed\',\'canceled\',\'unknown\')
          AND (a.is_archived = 0 OR (d.idempotency_key LIKE \'bdc-%\' AND d.state <> \'pending_verification\')))
          OR (a.is_archived = 0 AND ' . bd_deploy_unproven_ending_sql($pdo) . '))
        ORDER BY ' . ($ready ? 'x.checked_at IS NOT NULL, x.checked_at, ' : '') . 'd.id LIMIT ' . (BD_WORKER_LIMIT + 1));
    $st->execute(['tenant' => tenant_require(), 'agent_tenant' => tenant_require()] + ($ready ? ['exchange_tenant' => tenant_require()] : []));
    return $st->fetchAll() ?: [];
}

/** Move one installation to the back of the line, whatever its check found. */
function bd_worker_checked(PDO $pdo, int $deploymentId): void
{
    if (!bd_recovery_storage_ready($pdo)) return;
    bd_exchange_lock($pdo, $deploymentId, false);
    tenant_prepare($pdo, 'UPDATE bitdefender_install_exchanges SET checked_at = :now WHERE tenant_id = :tenant AND deployment_id = :deployment')
        ->execute(['now' => bd_utc(), 'tenant' => tenant_require(), 'deployment' => $deploymentId]);
}

/** Bounded pass with injectable provider reads; all writes use the existing state machine. */
function bd_worker_run_tenant(PDO $pdo, string $slug, callable $readEndpoint, int $budgetSeconds = 40, ?callable $readCustomer = null): array
{
    // A record someone else holds is left for the next pass instead of using up this one.
    return bd_with_lock_wait($pdo, static fn(): array => bd_worker_pass($pdo, $slug, $readEndpoint, $budgetSeconds, $readCustomer));
}

function bd_worker_pass(PDO $pdo, string $slug, callable $readEndpoint, int $budgetSeconds, ?callable $readCustomer): array
{
    $result = ['checked' => 0, 'advanced' => 0, 'unavailable' => 0, 'backlog' => false];
    $deadline = microtime(true) + max(1, min(45, $budgetSeconds));
    // One read per client for the whole pass, failed ones included, however many of its computers are waiting.
    $reads = [];
    $customer = static function (string $scope, string $customerId) use ($readCustomer, &$reads): array {
        try {
            return $reads[$customerId] ??= $readCustomer !== null ? $readCustomer($scope, $customerId)
                : bd_customer_read_explained($scope, $customerId, 'endpoints', is_array($raw = cfg('security_gateway', [])) ? $raw : []);
        } catch (TenantScopeMissing|TenantNotScoped $e) { throw $e; }
        catch (Throwable) { return $reads[$customerId] = ['ok' => false, 'error' => 'transport_error']; }
    };
    $candidates = bd_worker_candidates($pdo);
    $result['backlog'] = count($candidates) > BD_WORKER_LIMIT;
    foreach (array_slice($candidates, 0, BD_WORKER_LIMIT) as $candidate) {
        if (microtime(true) >= $deadline) {
            $result['backlog'] = true;
            return $result;
        }
        try {
            bd_worker_checked($pdo, (int)$candidate['id']);
            bd_worker_check($pdo, $slug, $candidate, $readEndpoint, $customer, $result);
        } catch (TenantScopeMissing|TenantNotScoped $e) { throw $e; }
        catch (Throwable) {
            // One damaged or contended record must not keep the others from being checked.
            if ($pdo->inTransaction()) $pdo->rollBack();
            $result['unavailable']++;
        }
    }
    return $result;
}

/**
 * Ask the Security Gateway about included protection that is not settled:
 *  - an installation that succeeded. The Gateway can confirm it only while Bitdefender is on the computer, and a later replacement
 *    needs that. Without a link of its own (Bitdefender was there already) it never can, so that one is left out;
 *  - a request without an installation whose outcome stayed open. The Gateway ties every later request of that computer to it and
 *    settles it only when the same request is repeated. Its review is over, so mp_cbp_start_guard refuses any start.
 * Every client has one turn before any client has a second, and the one waiting longest comes first. Before it is asked about, it
 * goes to the back of the line, so one without an answer never keeps another client waiting. No installation is started, repeated
 * or changed. A computer that takes over another one's protection has no request of its own at the Gateway; its finished move
 * confirms it.
 * @return array{asked:int,confirmed:int}
 */
function bd_worker_confirm_included(PDO $pdo, ?callable $transport = null, int $budgetSeconds = 40): array
{
    $result = ['asked' => 0, 'confirmed' => 0];
    $tenant = tenant_require();
    try {
        $config = mp_cbp_config();
    } catch (MpCbpRefused) {
        return $result;
    }
    if (!$config['admission'] || bd_deploy_tenant_slug($pdo, $tenant) !== '8west' || !mp_cbp_storage_ready($pdo)) return $result;
    $deadline = mp_security_gateway_deadline($budgetSeconds);
    $waiting = tenant_query($pdo, "SELECT i.* FROM customer_benefit_protection_intents i
        JOIN agents a ON a.id = i.agent_id AND a.tenant_id = i.tenant_id
        LEFT JOIN bitdefender_deployments d ON d.id = i.deployment_id AND d.tenant_id = i.tenant_id
        WHERE i.tenant_id = ? AND ((i.deployment_id IS NULL AND i.gateway_outcome IN ('pending','unknown') AND i.review_expires_at <= ?)
          OR (i.gateway_outcome <> 'active' AND d.state = 'succeeded' AND d.link_delivered_at IS NOT NULL AND a.is_archived = 0
            AND (i.updated_at < d.updated_at OR i.updated_at <= ?)))"
        . (mp_cprp_storage_ready($pdo) ? ' AND NOT EXISTS (SELECT 1 FROM customer_protection_replacement_steps s
            WHERE s.tenant_id = i.tenant_id AND s.new_intent_id = i.intent_id)' : '') . '
        ORDER BY ROW_NUMBER() OVER (PARTITION BY i.customer_id ORDER BY i.updated_at, i.intent_id), i.updated_at, i.intent_id
        LIMIT ' . BD_WORKER_CONFIRMS, [$tenant, bd_utc(), bd_utc(-BD_WORKER_CONFIRM_AGAIN)])->fetchAll(PDO::FETCH_ASSOC);
    $update = static fn(array $intent, array $change): array => bd_with_lock_wait($pdo, static fn(): array => mp_active_tenant_write($pdo, $tenant,
        static fn(): array => mp_cbp_intent_update($pdo, $intent, $change, time())));
    foreach ($waiting as $intent) {
        if (hrtime(true) >= $deadline) break;
        $within = mp_security_gateway_within(min($deadline, mp_security_gateway_deadline(BD_WORKER_ASK_SECONDS)), $transport);
        try {
            $intent = $update($intent, []);   // refused when anything changed it since it was read
            $result['asked']++;
            if ($intent['deployment_id'] === null) {
                $answer = mp_cbp_gateway_allocate($config, $intent, $within);
                bd_with_lock_wait($pdo, static fn(): bool => mp_cbp_record_outcome($pdo, $intent, $answer, time()));
                continue;
            }
            mp_cprp_reconcile($config, $intent, (string)$intent['allocation_id'], $within, true);
            $update($intent, ['gateway_outcome' => 'active']);
            $result['confirmed']++;
        } catch (TenantScopeMissing|TenantNotScoped $e) { throw $e; }
        catch (Throwable) {
            // Not proved yet, or no answer. It has its turn again later.
        }
    }
    return $result;
}

/** Check one installation and add what happened to the pass totals. */
function bd_worker_check(PDO $pdo, string $slug, array $candidate, callable $readEndpoint, callable $customer, array &$result): void
{
    $id = (int)$candidate['id'];
    // Re-read ownership immediately before reconciliation; an archived/moved device
    // or a receipt that changed state after candidate selection is not eligible.
    $st = $pdo->prepare('SELECT id, tenant_id, client_id, hostname, os_name, is_archived
        FROM agents WHERE id = :agent AND tenant_id = :tenant AND is_archived = 0');
    $st->execute(['agent' => (int)$candidate['agent_id'], 'tenant' => tenant_require()]);
    $agent = $st->fetch();
    bd_deploy_reopen_unproven($pdo, (int)$candidate['agent_id']);
    $deployment = bd_deploy_by_id($pdo, $id);
    if ($deployment !== null) $deployment = bd_deploy_recover_from_job($pdo, $deployment);
    if ($deployment !== null && bd_customer_deployment($deployment)) {
        $waiting = in_array($deployment['state'], bd_deploy_reconcile_states(), true);
        $reconciled = bd_customer_reconcile($pdo, is_array($agent) ? $agent : [], $deployment, $slug, $customer);
        $result['checked']++; $result['advanced'] += count($reconciled['advanced']);
        // Only an installation that waits for Bitdefender's evidence can miss it, and only when Bitdefender was asked.
        if ($waiting && $reconciled['provider_available'] === false) $result['unavailable']++;
        return;
    }
    if (!is_array($agent) || !is_array($deployment)
        || (int)$deployment['agent_id'] !== (int)$agent['id']
        || !in_array($deployment['state'], bd_deploy_reconcile_states(), true)
        || !mp_security_gateway_reference_valid((string)($deployment['endpoint_ref'] ?? ''), 'endpoint')) return;
    $providerAvailable = false;
    $read = static function (string $scope, string $ref) use ($readEndpoint, &$providerAvailable): array {
        $response = $readEndpoint($scope, $ref);
        if (($response['ok'] ?? false) === true
            && ($response['data']['endpoint_ref'] ?? '') !== $ref) return ['ok' => false];
        $providerAvailable = ($response['ok'] ?? false) === true
            && ($response['data']['detail_state'] ?? '') === 'complete';
        return $response;
    };
    // No inventory discovery: unresolved links remain an explicit operator action.
    $reconciled = bd_deploy_reconcile($pdo, $agent, $deployment, $slug,
        static fn(string $scope): array => ['ok' => false], $read);
    $result['checked']++;
    $result['advanced'] += count($reconciled['advanced']);
    if (!$providerAvailable) $result['unavailable']++;
}
