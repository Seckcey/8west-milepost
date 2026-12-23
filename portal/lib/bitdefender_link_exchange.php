<?php
declare(strict_types=1);
/**
 * One approved installation, one private installer link, at most once.
 *
 *   1. reserve  Under locks, check everything and save one random owner for the request.
 *   2. contact  Outside every lock, mark the request as asked and ask the Gateway once.
 *   3. deliver  Under the same locks, check everything again, that this request still owns the
 *               exchange, and only then record the delivery and answer.
 *
 * A request that died before the Gateway was asked is taken over at once. One that died after it was
 * asked can be taken over after BD_LINK_STALE_SECONDS with the same request body, once it is certain
 * that no link was delivered. A delivered or settled exchange never answers again.
 *
 * A refusal ends the installation only while the refused request holds the ticket and the exchange and
 * no link was delivered. One that was overtaken, or whose computer was enrolled again, changes nothing.
 *
 * The link is returned to the caller and nowhere else. It is never stored, logged or audited.
 */
require_once __DIR__ . '/bitdefender_install_recovery.php';
require_once __DIR__ . '/capabilities.php';

const BD_LINK_STALE_SECONDS = 120;
const BD_LINK_ASK_SECONDS = 10; // of the agent's wait, kept for Bitdefender when the database is busy first
const BD_LINK_REPLACEMENT_EXTRA_SECONDS = 5; // a replacement asks twice, so it may use almost all of the agent's 30 seconds
const BD_LINK_STAFF_WORKFLOW = 'staff_install';

/** A refused link request. $reason ends the installation as failed; null leaves the record as it is. */
final class BdLinkRefused extends RuntimeException
{
    public function __construct(public readonly int $status, public readonly ?string $reason = null)
    {
        parent::__construct('Installer link refused');
    }
}

/**
 * Lock the tenant and the computer, and prove that the key this request came with is still the
 * computer's key. After a new enrollment the earlier request may neither get a link nor end anything.
 *
 * @return bool whether the tenant is active and the computer is not archived
 */
function bd_link_lock_agent(PDO $pdo, array $agent): bool
{
    $tenant = $pdo->prepare('SELECT status FROM tenants WHERE id = ? FOR UPDATE');
    $tenant->execute([tenant_require()]);
    $active = $tenant->fetchColumn() === 'active';
    $st = $pdo->prepare('SELECT is_archived, auth_token_hash, capabilities_json FROM agents WHERE id = :agent AND tenant_id = :tenant FOR UPDATE');
    $st->execute(['agent' => (int)$agent['id'], 'tenant' => tenant_require()]);
    $row = $st->fetch(PDO::FETCH_ASSOC);
    if (!is_array($row) || !hash_equals((string)$row['auth_token_hash'], (string)$agent['auth_token_hash'])
        || mp_key_changed_has($row['capabilities_json'])) throw new BdLinkRefused(401);
    return $active && (int)$row['is_archived'] === 0;
}

/** May this request go on: as the owner it became, or as a new one while nobody else owns the exchange. */
function bd_link_exchange_open(?array $row, ?string $owner): void
{
    $phase = $row['phase'] ?? 'idle';
    if ($owner !== null) {
        if ($phase !== 'contacted' || !hash_equals((string)$row['exchange_owner'], $owner)) throw new BdLinkRefused(409);
        return;
    }
    if (in_array($phase, ['delivered', 'settled'], true)) throw new BdLinkRefused(404);
    if ($phase === 'contacted' && (string)$row['contacted_at'] > bd_utc(-BD_LINK_STALE_SECONDS)) throw new BdLinkRefused(409);
}

/**
 * The checks of step 1 (without an owner) and step 3 (with one), under tenant, computer, job,
 * requester, benefit, deployment and exchange locks, in that order. Everything that proves the request
 * itself comes first, so only a request that could have received the link can end the installation.
 *
 * @return array{deployment:array,receipt:?array,actor:array,benefit:?array,exchange:array}
 */
function bd_link_check(PDO $pdo, array $agent, int $jobId, int $deploymentId, string $ticket, ?string $owner = null): array
{
    $agentId = (int)$agent['id'];
    $active = bd_link_lock_agent($pdo, $agent);
    $known = bd_deploy_by_id($pdo, $deploymentId);
    if ($known === null || (int)$known['agent_id'] !== $agentId || (int)$known['job_id'] !== $jobId) throw new BdLinkRefused(404);
    $job = $pdo->prepare("SELECT j.status FROM jobs j JOIN agents a ON a.id = j.agent_id
        WHERE j.id = :job AND j.agent_id = :agent AND a.tenant_id = :tenant AND j.job_type = 'bitdefender_install' FOR UPDATE");
    $job->execute(['job' => $jobId, 'agent' => $agentId, 'tenant' => tenant_require()]);
    if ($job->fetchColumn() !== 'running') throw new BdLinkRefused(404);
    // The ticket authenticates the request, so nothing a wrong ticket sends can change the record.
    $valid = tenant_prepare($pdo, 'SELECT id FROM bitdefender_deployments WHERE tenant_id = :tenant AND id = :id
        AND agent_id = :agent AND ticket_hash = :ticket AND link_delivered_at IS NULL AND state IN (\'authorized\',\'link_acquired\')');
    $valid->execute(['tenant' => tenant_require(), 'id' => $deploymentId, 'agent' => $agentId, 'ticket' => bd_deploy_ticket_hash($ticket)]);
    if ($valid->fetchColumn() === false) throw new BdLinkRefused(404);
    bd_link_exchange_open(bd_exchange_row($pdo, $deploymentId), $owner);
    if (!$active) throw new BdLinkRefused(409, 'customer_ownership_changed');
    $bound = bd_customer_validate_binding($pdo, $known, true);
    if (!$bound['ok']) throw new BdLinkRefused(409, $bound['error']);
    // Never a second installer next to one that an earlier version stopped waiting for.
    if (bd_deploy_other_may_run($pdo, $known)) throw new BdLinkRefused(409, 'link_unavailable');
    $deployment = bd_deploy_lock($pdo, $deploymentId);
    if ($deployment === null || $deployment['link_delivered_at'] !== null
        || !in_array($deployment['state'], ['authorized', 'link_acquired'], true)) throw new BdLinkRefused(404);
    $exchange = bd_exchange_lock($pdo, $deploymentId);
    bd_link_exchange_open($exchange, $owner);
    return ['deployment' => $deployment, 'receipt' => $bound['receipt'], 'actor' => $bound['actor'],
        'benefit' => $bound['benefit'] ?? null, 'exchange' => $exchange];
}

/**
 * Run one locked step. The agent asks only once, so a busy database may take $until its wait is nearly over.
 * A refusal with a reason ends the installation in the same transaction.
 */
function bd_link_transaction(PDO $pdo, int $deploymentId, callable $step, ?int $until = null): mixed
{
    return bd_with_lock_wait($pdo, static fn(): mixed => bd_link_locked($pdo, $deploymentId, $step), $until);
}

function bd_link_locked(PDO $pdo, int $deploymentId, callable $step): mixed
{
    $pdo->beginTransaction();
    try {
        try {
            $result = $step();
        } catch (BdLinkRefused $refused) {
            // Under the same locks: no link was delivered, so failed is certain, not a guess.
            $current = $refused->reason === null ? null : bd_deploy_lock($pdo, $deploymentId);
            if ($current !== null && $current['link_delivered_at'] === null) bd_deploy_apply($pdo, $deploymentId, ['failed', $refused->reason], 'agent');
            $pdo->commit();
            throw $refused;
        }
        if (!$pdo->commit()) throw new RuntimeException('Installation exchange commit failed');
        return $result;
    } catch (Throwable $e) {
        if ($pdo->inTransaction()) $pdo->rollBack();
        throw $e;
    }
}

/** Step 1: become the only owner, or refuse. The workflow and the requester's role never change after the first request. */
function bd_link_reserve(PDO $pdo, array $agent, int $jobId, int $deploymentId, string $ticket, bool $staffWorkflow, ?int $until = null): array
{
    return bd_link_transaction($pdo, $deploymentId, static function () use ($pdo, $agent, $jobId, $deploymentId, $ticket, $staffWorkflow): array {
        $checked = bd_link_check($pdo, $agent, $jobId, $deploymentId, $ticket);
        $row = $checked['exchange'];
        if ($row['phase'] === 'idle') {
            $row['actor_role'] = $checked['actor']['role'];
            // Included and replacement installations have their own proof and never carry the staff workflow. Neither does a
            // job an earlier version picked up: that version may have asked already, and every request must be the same.
            $row['workflow'] = $staffWorkflow && $row['claimed_at'] !== null && $checked['receipt'] !== null && $checked['benefit'] === null
                && mp_cprp_link_step($pdo, $checked['deployment']) === null ? BD_LINK_STAFF_WORKFLOW : '';
        } elseif ($row['actor_role'] !== $checked['actor']['role']) {
            throw new BdLinkRefused(409, 'customer_authorization_changed');
        }
        $checked['owner'] = bin2hex(random_bytes(16));
        $checked['workflow'] = $row['workflow'];
        tenant_prepare($pdo, 'UPDATE bitdefender_install_exchanges SET phase = \'reserved\', exchange_owner = :owner, workflow = :workflow,
                actor_role = :role, reserved_at = :now, contacted_at = NULL
              WHERE tenant_id = :tenant AND deployment_id = :deployment')
            ->execute(['owner' => $checked['owner'], 'workflow' => $row['workflow'], 'role' => $row['actor_role'], 'now' => bd_utc(),
                'tenant' => tenant_require(), 'deployment' => $deploymentId]);
        return $checked;
    }, $until);
}

/** Step 2, first half: only the current owner of a reserved exchange may ask the Gateway, and only once. */
function bd_link_contact(PDO $pdo, int $deploymentId, string $owner, int $until): void
{
    $st = tenant_prepare($pdo, 'UPDATE bitdefender_install_exchanges SET phase = \'contacted\', contacted_at = :now
        WHERE tenant_id = :tenant AND deployment_id = :deployment AND exchange_owner = :owner AND phase = \'reserved\'');
    bd_with_lock_wait($pdo, static fn() => $st->execute(['now' => bd_utc(), 'tenant' => tenant_require(), 'deployment' => $deploymentId, 'owner' => $owner]), $until);
    if ($st->rowCount() !== 1) throw new BdLinkRefused(409);
}

/** Step 2, second half. A Gateway that is busy with this client is asked once more, inside the same time limit. */
function bd_link_ask(array $reserved, string $slug, array $raw, int $deadline, ?callable $transport): array
{
    $deployment = $reserved['deployment'];
    $within = mp_security_gateway_within($deadline, $transport);
    $ask = static fn(): array => $reserved['receipt'] !== null
        ? bd_customer_installation_link($deployment, $reserved['receipt'], $raw, $reserved['actor'], $within, $reserved['workflow'])
        : mp_security_gateway_installation_link($slug, (string)$deployment['package_ref'], $reserved['actor'],
            bd_deploy_gateway_idempotency((int)$deployment['id']), (string)$deployment['correlation_id'], bd_deploy_confirmation(), $raw, $within);
    $answer = $ask();
    if (!$answer['ok'] && ($answer['reason'] ?? null) === 'busy' && $deadline - hrtime(true) > 4_000_000_000) {
        sleep(2);
        $answer = $ask();
    }
    return $answer;
}

/** Why no link came. None was delivered, so the installation ends as failed with this reason. */
function bd_link_failure_reason(array $answer): string
{
    $code = bd_customer_read_failure_code($answer);
    return $code === 'customer_gateway_unavailable' ? 'link_unavailable' : $code;
}

/**
 * The whole exchange for one authenticated agent request.
 *
 * @param array $agent the computer as its key was accepted: id and auth_token_hash
 * @return string the private installer link, for the response body only
 * @throws BdLinkRefused
 */
function bd_link_exchange(PDO $pdo, array $agent, int $jobId, array $deployment, string $ticket, array $raw, ?callable $transport = null): string
{
    // Waiting for the database counts too, and the agent's own wait started when its request came in.
    $answerBy = bd_agent_deadline();
    $id = (int)$deployment['id'];
    // An operator who switches installation off stops queued work too. Nothing was delivered.
    $config = mp_security_gateway_deploy_config($raw);
    $slug = bd_deploy_tenant_slug($pdo, tenant_require());
    if (!bd_recovery_storage_ready($pdo)) throw new BdLinkRefused(503);
    if ($config === null || $slug === null || !mp_security_gateway_tenant_allowed($slug, $config)) {
        bd_link_transaction($pdo, $id, static function () use ($pdo, $agent, $jobId, $id, $ticket): never {
            bd_link_check($pdo, $agent, $jobId, $id, $ticket);
            throw new BdLinkRefused(503, 'link_unavailable');
        }, $answerBy);
    }
    $reserved = bd_link_reserve($pdo, $agent, $jobId, $id, $ticket, ($raw['staff_install_workflow'] ?? false) === true,
        $answerBy - BD_LINK_ASK_SECONDS * 1_000_000_000);
    $owner = $reserved['owner'];
    $deadline = min($answerBy, mp_security_gateway_deadline(BD_DEPLOY_LINK_SECONDS));

    // A replacement job's first link needs a fresh Gateway grant for the same step, read after the
    // agent's wait and outside every lock: the old computer must still show no installed or licensed
    // protection. A refusal or unknown outcome delivers nothing. The link then gets its own full time.
    $replacement = null;
    try {
        $step = mp_cprp_link_step($pdo, $reserved['deployment']);
        if ($step !== null) $replacement = mp_cprp_link_prepare($pdo, $step, $transport);
    } catch (Throwable) { throw new BdLinkRefused(409); }
    if ($replacement !== null) {
        $deadline = mp_security_gateway_deadline(BD_DEPLOY_LINK_SECONDS);
        $answerBy += BD_LINK_REPLACEMENT_EXTRA_SECONDS * 1_000_000_000;
    }

    bd_link_contact($pdo, $id, $owner, $answerBy);
    $answer = bd_link_ask($reserved, $slug, $raw, $deadline, $transport);

    // Step 3. A late answer after a takeover or a recovery finds another owner and stops here.
    bd_link_transaction($pdo, $id, static function () use ($pdo, $agent, $jobId, $id, $ticket, $owner, $reserved, $replacement, $answer, $answerBy): void {
        $checked = bd_link_check($pdo, $agent, $jobId, $id, $ticket, $owner);
        if (!$answer['ok']) throw new BdLinkRefused(502, bd_link_failure_reason($answer));
        if ($checked['actor'] !== $reserved['actor']) throw new BdLinkRefused(409, 'customer_authorization_changed');
        if ($checked['benefit'] !== $reserved['benefit'] || $checked['receipt'] !== $reserved['receipt']) throw new BdLinkRefused(409, 'customer_request_changed');
        // The agent has stopped waiting, so this link would reach nobody.
        if (hrtime(true) > $answerBy) throw new BdLinkRefused(503, 'link_unavailable');
        // The same step, its same job and an unexpired grant, rechecked under these locks.
        if ($replacement !== null) mp_cprp_link_recheck($pdo, $replacement);
        bd_deploy_mark_link_issued($pdo, $id);
        if (!bd_deploy_consume_ticket($pdo, $id, (int)$agent['id'], $ticket)) throw new RuntimeException('Ticket unavailable');
        bd_exchange_settle($pdo, $id, 'delivered');
        // The last moment to take it all back: nothing is recorded as delivered to an agent that is gone.
        if (hrtime(true) > $answerBy) throw new RuntimeException('Installer link too late');
    }, $answerBy);
    return $answer['data']['installation_link'];
}
