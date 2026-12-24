<?php
declare(strict_types=1);
/**
 * Recovery of interrupted Bitdefender installations: the wait between claim attempts, what an
 * unfinished installation really did, and the staff answer that settles one. Nothing here can
 * create a job, ask for an installer link or start an installation.
 */
require_once __DIR__ . '/bitdefender_deploy_store.php';

/** Agent time for one installation: 30 s for the link, 10 min to download, 30 min to install, plus margin. */
const BD_INSTALL_RUNNING_MINUTES = 60;
const BD_ENROLLMENT_OVERDUE_HOURS = 24;
const BD_CLAIM_MAX_WAIT_MINUTES = 15;
const BD_AGENT_WAIT_SECONDS = 24; // the agent gives up after 30, so nothing may be handed out later than this
const BD_LOCK_WAIT_SECONDS = 4;
const BD_NOT_INSTALLED_CONFIRMATION = 'NOT INSTALLED';
const BD_NOT_INSTALLED_UNCHECKED = 'I CHECKED THE COMPUTER'; // when Milepost can never ask Bitdefender about it again
const BD_OUTCOMES_WITHOUT_LINK = [null, 'link_unavailable', 'already_installed', 'unknown_error']; // a run without the link can end with these

/** Without all three tables no Bitdefender job is claimed and no installer link is asked for. */
function bd_recovery_storage_ready(PDO $pdo): bool
{
    try {
        tenant_prepare($pdo, 'SELECT deployment_id FROM bitdefender_install_exchanges WHERE tenant_id = :tenant LIMIT 0')
            ->execute(['tenant' => tenant_require()]);
        tenant_prepare($pdo, 'SELECT id FROM bitdefender_match_decisions WHERE tenant_id = :tenant LIMIT 0')
            ->execute(['tenant' => tenant_require()]);
        tenant_prepare($pdo, 'SELECT review_key FROM bitdefender_match_reviews WHERE tenant_id = :tenant LIMIT 0')
            ->execute(['tenant' => tenant_require()]);
        return true;
    } catch (TenantScopeMissing|TenantNotScoped $e) { throw $e; }
    catch (PDOException) { return false; }
}

function bd_exchange_row(PDO $pdo, int $deploymentId, bool $lock = false): ?array
{
    $st = tenant_prepare($pdo, 'SELECT claim_failures, claim_retry_at, claim_reason, claimed_at, phase, workflow, actor_role, exchange_owner,
            contacted_at, checked_at FROM bitdefender_install_exchanges WHERE tenant_id = :tenant AND deployment_id = :deployment' . ($lock ? ' FOR UPDATE' : ''));
    $st->execute(['tenant' => tenant_require(), 'deployment' => $deploymentId]);
    $row = $st->fetch(PDO::FETCH_ASSOC);
    return is_array($row) ? $row : null;
}

/** The exchange row, created on first use. Locked for a caller that holds the tenant lock. */
function bd_exchange_lock(PDO $pdo, int $deploymentId, bool $lock = true): array
{
    // Look without a lock first: a locking read of a missing row would block other tenants' first rows.
    if (bd_exchange_row($pdo, $deploymentId) === null) {
        try {
            tenant_prepare($pdo, 'INSERT INTO bitdefender_install_exchanges (tenant_id, deployment_id) VALUES (:tenant, :deployment)')
                ->execute(['tenant' => tenant_require(), 'deployment' => $deploymentId]);
        } catch (PDOException $e) {
            if ((string)$e->getCode() !== '23000') throw $e;
        }
    }
    return bd_exchange_row($pdo, $deploymentId, $lock) ?? throw new RuntimeException('Installation exchange unavailable');
}

/** Run one step with a limit on every wait for a database lock: a few seconds, or the time left $until a deadline. */
function bd_with_lock_wait(PDO $pdo, callable $step, ?int $until = null): mixed
{
    if ($pdo->getAttribute(PDO::ATTR_DRIVER_NAME) !== 'mysql') return $step();
    $before = (int)$pdo->query('SELECT @@SESSION.innodb_lock_wait_timeout')->fetchColumn();
    $limit = $until === null ? BD_LOCK_WAIT_SECONDS : max(1, intdiv($until - hrtime(true), 1_000_000_000));
    $pdo->exec('SET SESSION innodb_lock_wait_timeout = ' . min($before, $limit));
    try { return $step(); }
    finally { $pdo->exec('SET SESSION innodb_lock_wait_timeout = ' . $before); }
}

/** When the agent stops waiting for this answer. Its clock started when the request came in, not when this code runs. */
function bd_agent_deadline(): int
{
    $spent = PHP_SAPI === 'cli' ? 0.0 : max(0.0, microtime(true) - (float)($_SERVER['REQUEST_TIME_FLOAT'] ?? microtime(true)));
    return hrtime(true) + (int)((BD_AGENT_WAIT_SECONDS - $spent) * 1_000_000_000);
}

function bd_utc(int $offsetSeconds = 0): string
{
    return gmdate('Y-m-d H:i:s', time() + $offsetSeconds);
}

/** End the link request for good. A Gateway answer that arrives later finds no owner and delivers nothing. */
function bd_exchange_settle(PDO $pdo, int $deploymentId, string $phase = 'settled'): void
{
    tenant_prepare($pdo, 'UPDATE bitdefender_install_exchanges SET phase = :phase, exchange_owner = NULL, settled_at = :now
        WHERE tenant_id = :tenant AND deployment_id = :deployment AND phase <> \'delivered\'')
        ->execute(['phase' => $phase, 'now' => bd_utc(), 'tenant' => tenant_require(), 'deployment' => $deploymentId]);
}

/* ── Claim: the Gateway read happens before the claim transaction, never under its locks ───── */

/**
 * Read the client's packages for the installation job this poll may claim, before any lock.
 * One read per poll at most, and none while an older job of another kind goes first. A failed read is
 * recorded here, so a poll that ends up sending an older job does not repeat the wait every time.
 *
 * @return array{ready:bool,job:?int,read:?array,until:int,recorded:bool} read is null for a job without a client
 *         receipt. until is when the agent stops waiting for this poll, whatever it carries.
 */
function bd_claim_evidence(PDO $pdo, int $agentId, array $raw, ?callable $transport = null): array
{
    $none = ['ready' => false, 'job' => null, 'read' => null, 'until' => bd_agent_deadline(), 'recorded' => false];
    $queued = $pdo->prepare(script_runs_legacy_sql($pdo, "SELECT j.id FROM jobs j JOIN agents a ON a.id = j.agent_id
        WHERE j.agent_id = ? AND a.tenant_id = ? AND j.status = 'queued' AND j.job_type = 'bitdefender_install'/*script_run_legacy*/
        ORDER BY j.id", 'j'));
    $queued->execute([$agentId, tenant_require()]);
    $jobs = array_map('intval', $queued->fetchAll(PDO::FETCH_COLUMN));
    if ($jobs === [] || !bd_recovery_storage_ready($pdo)) return $none;
    $none['ready'] = true;
    foreach ($jobs as $jobId) {
        $deployment = bd_deploy_for_job($pdo, $agentId, $jobId);
        if ($deployment === null || (bd_exchange_row($pdo, (int)$deployment['id'])['claim_retry_at'] ?? '') > bd_utc()) continue;
        // These kinds may be held back, so an older one does not have to go first.
        $older = $pdo->prepare(script_runs_legacy_sql($pdo, "SELECT 1 FROM jobs j JOIN agents a ON a.id = j.agent_id
            WHERE j.agent_id = ? AND a.tenant_id = ? AND j.status = 'queued' AND j.id < ?
              AND j.job_type NOT IN ('bitdefender_install','patch_install','winget_install','restart','powershell','cmd')
            /*script_run_legacy*/ LIMIT 1", 'j'));
        $older->execute([$agentId, tenant_require(), $jobId]);
        if ($older->fetchColumn() !== false) return $none;
        // Nothing to ask for a job without a client receipt, or with a damaged one, which bd_claim_check refuses.
        // Too late to ask: the next poll does, and nothing failed.
        $receipt = bd_customer_sound_receipt($pdo, $deployment);
        if ($receipt === null || hrtime(true) > $none['until']) return ['job' => $jobId] + $none;
        try {
            $read = bd_customer_read($receipt['binding']['tenant'], $receipt['binding']['customer_id'], 'packages', $raw,
                mp_security_gateway_within(min($none['until'], mp_security_gateway_deadline(BD_DEPLOY_CLAIM_SECONDS)), $transport));
        } catch (TenantScopeMissing|TenantNotScoped $e) { throw $e; }
        catch (Throwable) { $read = ['ok' => false, 'error' => 'transport_error']; }
        $recorded = false;
        if (($read['ok'] ?? false) !== true) {
            try {
                bd_with_lock_wait($pdo, static fn() => bd_claim_backoff($pdo, (int)$deployment['id'], bd_customer_read_failure_code($read), false));
                $recorded = true;
            } catch (TenantScopeMissing|TenantNotScoped $e) { throw $e; }
            catch (PDOException) { /* bd_claim_check records it if this job is reached */ }
        }
        return ['job' => $jobId, 'read' => $read, 'recorded' => $recorded] + $none;
    }
    return $none;
}

/** A failed read sets the next attempt 1, 2, 4 … 15 minutes out, unless another poll picked the job up in the meantime. */
function bd_claim_backoff(PDO $pdo, int $deploymentId, string $reason, bool $lock): void
{
    $failures = min(20, (int)bd_exchange_lock($pdo, $deploymentId, $lock)['claim_failures'] + 1);
    tenant_prepare($pdo, 'UPDATE bitdefender_install_exchanges SET claim_failures = :failures, claim_reason = :reason, claim_retry_at = :retry
          WHERE tenant_id = :tenant AND deployment_id = :deployment AND claimed_at IS NULL')
        ->execute(['failures' => $failures, 'reason' => $reason, 'retry' => bd_utc(60 * min(BD_CLAIM_MAX_WAIT_MINUTES, 2 ** ($failures - 1))),
            'tenant' => tenant_require(), 'deployment' => $deploymentId]);
}

/**
 * Inside the claim transaction, with the job locked: the whole check of one queued installation. The
 * same read counts once every lock is held, unless it waited too long. Nothing here is a claim yet.
 *
 * @return array{claim:bool,deployment:?int,refuse:?string} claim: this job may be picked up now. refuse: why it never
 *         may. Neither: it stays queued. The poll goes on to later jobs unless this one is claimed.
 */
function bd_claim_check(PDO $pdo, int $agentId, int $jobId, array $evidence): array
{
    require_once __DIR__ . '/customer_security_installations.php';
    $wait = ['claim' => false, 'deployment' => null, 'refuse' => null];
    // A paid order has its own check at the claim.
    if (mp_csi_for_job($pdo, $agentId, $jobId) !== null) return ['claim' => true] + $wait;
    // An answer the agent no longer waits for sends nothing and is not a failed check.
    if (!$evidence['ready'] || $evidence['job'] !== $jobId || hrtime(true) > $evidence['until']) return $wait;
    $deployment = bd_deploy_for_job($pdo, $agentId, $jobId);
    if ($deployment === null) return $wait;
    $id = (int)$deployment['id'];
    $decision = bd_customer_validate_job($pdo, $deployment, [], true, static fn(): array => $evidence['read'] ?? ['ok' => false]);
    if (hrtime(true) > $evidence['until']) return $wait;
    if ($decision['ok']) return ['claim' => true, 'deployment' => $id] + $wait;
    if (($decision['retryable'] ?? false) !== true) return ['deployment' => $id, 'refuse' => $decision['error']] + $wait;
    // Bitdefender's answer was missing, or it got too old while this poll waited for a lock.
    if (!$evidence['recorded']) {
        bd_claim_backoff($pdo, $id, ($evidence['read']['ok'] ?? false) === true ? 'customer_gateway_slow'
            : bd_customer_read_failure_code($evidence['read'] ?? []), true);
    }
    return $wait;
}

/** The job is running now. claimed_at shows that this version picked it up, so no earlier version can have asked for its link. */
function bd_claim_done(PDO $pdo, int $deploymentId): void
{
    bd_exchange_lock($pdo, $deploymentId);
    tenant_prepare($pdo, 'UPDATE bitdefender_install_exchanges SET claim_failures = 0, claim_reason = \'\', claim_retry_at = NULL, claimed_at = :now
          WHERE tenant_id = :tenant AND deployment_id = :deployment')
        ->execute(['now' => bd_utc(), 'tenant' => tenant_require(), 'deployment' => $deploymentId]);
}

/** Why a queued installation has not been sent yet, or an empty string. */
function bd_claim_wait_reason(PDO $pdo, array $deployment): string
{
    if ($deployment['state'] !== 'authorized') return '';
    try {
        return (string)(bd_exchange_row($pdo, (int)$deployment['id'])['claim_reason'] ?? '');
    } catch (PDOException) { return ''; }
}

/* ── Investigation: what an unfinished installation really did ───────────────────────────────── */

/**
 * The deployment's job with whether it is over. A deleted job is over too.
 *
 * A computer may run one job twice. The run without the link ends the job while the other one installs,
 * so after a delivery only an outcome that needs the link proves the end before the running limit.
 */
function bd_deploy_job_state(PDO $pdo, array $deployment, bool $lock = false): array
{
    $st = $pdo->prepare('SELECT j.status, j.exit_code, j.output, j.picked_at FROM jobs j JOIN agents a ON a.id = j.agent_id
         WHERE j.id = :job AND j.agent_id = :agent AND a.tenant_id = :tenant' . ($lock ? ' FOR UPDATE' : ''));
    $st->execute(['job' => (int)($deployment['job_id'] ?? 0), 'agent' => (int)$deployment['agent_id'], 'tenant' => tenant_require()]);
    $job = $st->fetch(PDO::FETCH_ASSOC);
    $limit = bd_utc(-60 * BD_INSTALL_RUNNING_MINUTES);
    $code = is_array($job) ? bd_deploy_outcome_from_job($job) : null;
    $over = !is_array($job) || in_array($job['status'], ['done', 'error', 'expired'], true)
        || ($job['status'] === 'running' && (string)$job['picked_at'] < $limit);
    if (in_array($code, BD_OUTCOMES_WITHOUT_LINK, true) && (string)($deployment['link_delivered_at'] ?? '') > $limit) $over = false;
    return ['over' => $over, 'code' => $code, 'exit_code' => ($job['exit_code'] ?? null) === null ? null : (int)$job['exit_code']];
}

/**
 * Why the approval of this installation no longer holds, or null while it does: the computer, its client or the
 * tenant is not what it was given for, or what was recorded with it is damaged.
 */
function bd_deploy_approval_lost(PDO $pdo, array $deployment, bool $lock = false): ?string
{
    try { $receipt = bd_customer_receipt($pdo, $deployment); }
    catch (BdReceiptDamaged) { return 'customer_request_changed'; }
    if ($receipt === null) return null;
    $owner = bd_customer_agent_owner($pdo, (int)$deployment['agent_id'], $lock);
    return $owner !== null && bd_customer_owner_matches($owner, $receipt, bd_deploy_tenant_slug($pdo, tenant_require()) ?? '')
        ? null : 'customer_ownership_changed';
}

/**
 * The approval no longer holds. Without a delivered link nothing can run, so the installation failed.
 * After it, an installer may be running: the computer stays reserved until its job or a person settles it.
 * A computer that said Bitdefender is already on it stays in question too, link or no link.
 */
function bd_deploy_scope_lost(array $deployment, string $reason): ?array
{
    if (!bd_deploy_state_in_flight((string)$deployment['state'])) return null;
    if ($deployment['state'] === 'pending_verification') return null;
    if ($deployment['link_delivered_at'] === null) return ['failed', $reason];
    return in_array($deployment['state'], bd_deploy_reconcile_states(), true) ? ['pending_verification', $reason] : null;
}

/** What the ledger says about one installation, plus an outcome stored with its job that never reached the ledger. */
function bd_deploy_recorded(PDO $pdo, int $deploymentId, ?string $stored = null): array
{
    $st = tenant_prepare($pdo, 'SELECT to_state, reason_code FROM bitdefender_deployment_events WHERE tenant_id = :tenant AND deployment_id = :id');
    $st->execute(['tenant' => tenant_require(), 'id' => $deploymentId]);
    $events = $st->fetchAll(PDO::FETCH_ASSOC);
    if ($stored !== null) $events[] = ['to_state' => bd_deploy_state_for_outcome($stored), 'reason_code' => $stored];
    return bd_deploy_history_facts($events);
}

/**
 * The computer may run one job twice, and the run without the link can finish first. Its answer must not
 * keep the real installer's result out: true when the stored one says nothing about an installer, the link
 * was delivered, and this outcome can only come from the run that had it. The caller holds the job lock.
 */
function bd_deploy_result_supersedes(PDO $pdo, int $agentId, int $jobId, string $output): bool
{
    $code = bd_deploy_outcome_from_job(['status' => 'done', 'output' => $output]);
    if ($code === null || !bd_deploy_outcome_needs_link($code)) return false;
    $deployment = bd_deploy_for_job($pdo, $agentId, $jobId);
    if ($deployment === null || $deployment['link_delivered_at'] === null) return false;
    $st = $pdo->prepare('SELECT j.status, j.output FROM jobs j JOIN agents a ON a.id = j.agent_id
         WHERE j.id = :job AND j.agent_id = :agent AND a.tenant_id = :tenant FOR UPDATE');
    $st->execute(['job' => $jobId, 'agent' => $agentId, 'tenant' => tenant_require()]);
    $job = $st->fetch(PDO::FETCH_ASSOC);
    if (!is_array($job) || !in_array($job['status'], ['done', 'error'], true)
        || !in_array(bd_deploy_outcome_from_job($job), BD_OUTCOMES_WITHOUT_LINK, true)) return false;
    // The earlier answer goes into the ledger before the job forgets it.
    bd_deploy_investigate_locked($pdo, $deployment);
    return true;
}

/**
 * @param ?string $lost why the approval no longer holds (bd_deploy_approval_lost), or null
 * @return ?array{0:string,1:string} the state and reason this record should move to, or null
 */
function bd_deploy_investigation(PDO $pdo, array $deployment, array $job, ?string $lost): ?array
{
    $state = (string)$deployment['state'];
    if (!bd_deploy_state_in_flight($state)) return null;
    $stored = $job['code'] === null ? null : bd_deploy_report_decision($deployment, $job['code'], bd_deploy_recorded($pdo, (int)$deployment['id']));
    if ($stored !== null && bd_deploy_agent_steps($state, $stored[0]) === []) $stored = null;
    // Nothing can run without a link, so this installation is over. What the computer found on itself still counts.
    if ($lost !== null && $deployment['link_delivered_at'] === null && $job['code'] !== 'already_installed') {
        return bd_deploy_scope_lost($deployment, $lost);
    }
    // After a move the earlier client can prove nothing any more, so a waiting computer never goes back to waiting for it.
    if ($stored !== null && !($lost !== null && $state === 'pending_verification'
        && $stored[0] !== $state && bd_deploy_state_in_flight($stored[0]))) return $stored;
    if (in_array($state, ['requested', 'authorized', 'link_acquired', ...bd_deploy_agent_ladder()], true) && $job['over']) {
        // link_delivered_at is written before the link leaves Milepost, so an empty one is proof. A job's own status is not.
        return $deployment['link_delivered_at'] === null ? ['failed', 'not_started'] : ['pending_verification', 'result_missing'];
    }
    if ($lost !== null) return bd_deploy_scope_lost($deployment, $lost);
    if (in_array($state, ['reboot_required', 'awaiting_enrollment'], true)
        && strtotime((string)$deployment['updated_at'] . ' UTC') < time() - BD_ENROLLMENT_OVERDUE_HOURS * 3600) {
        return ['pending_verification', 'enrollment_overdue'];
    }
    return null;
}

/** Write one decision about a locked record. Once it is settled or in question, no late Gateway answer may deliver a link. */
function bd_deploy_apply(PDO $pdo, int $deploymentId, array $found, string $source): bool
{
    [$state, $reason] = $found;
    if (!bd_deploy_walk($pdo, $deploymentId, $state, $reason, $source)
        && !bd_deploy_transition($pdo, $deploymentId, $state, $reason, null, $source)) return false;
    if (!in_array($state, bd_deploy_agent_ladder(), true) && bd_recovery_storage_ready($pdo)) bd_exchange_settle($pdo, $deploymentId);
    return true;
}

/**
 * Settle what Milepost can prove about one unfinished installation. The background check and the
 * computer page both use it. It starts nothing and never asks for a link.
 */
function bd_deploy_investigate(PDO $pdo, array $deployment): array
{
    $id = (int)$deployment['id'];
    if (bd_deploy_investigation($pdo, $deployment, bd_deploy_job_state($pdo, $deployment), bd_deploy_approval_lost($pdo, $deployment)) === null) return $deployment;
    $own = !$pdo->inTransaction();
    if ($own) $pdo->beginTransaction();
    try {
        bd_deploy_investigate_locked($pdo, $deployment);
        if ($own) $pdo->commit();
    } catch (Throwable $e) { if ($own && $pdo->inTransaction()) $pdo->rollBack(); throw $e; }
    return bd_deploy_by_id($pdo, $id) ?? $deployment;
}

/** The same question again under the tenant, computer, job and deployment locks. Returns whether the record moved. */
function bd_deploy_investigate_locked(PDO $pdo, array $deployment): bool
{
    $id = (int)$deployment['id'];
    bd_deploy_lock_scope($pdo, (int)$deployment['agent_id']);
    $deployment = bd_deploy_by_id($pdo, $id) ?? $deployment;
    $job = bd_deploy_job_state($pdo, $deployment, true);
    $lost = bd_deploy_approval_lost($pdo, $deployment, true);
    $current = bd_deploy_lock($pdo, $id);
    $found = $current === null ? null : bd_deploy_investigation($pdo, $current, $job, $lost);
    if ($found === null || !bd_deploy_apply($pdo, $id, $found, 'reconcile')) return false;
    if ($current['installer_exit_code'] === null && $job['code'] !== null && $found[1] === ($job['code'] === 'ok' ? '' : $job['code'])) {
        bd_deploy_record_exit_code($pdo, $id, $job['exit_code']);
    }
    return true;
}

/**
 * Earlier releases also closed installations whose link was delivered while nothing proves that they ended.
 *
 * @return string a condition on bitdefender_deployments d
 */
function bd_deploy_unproven_sql(): string
{
    $before = '\'' . implode('\',\'', BD_FAILED_BEFORE_START) . '\'';
    $after = '\'' . implode('\',\'', BD_FAILED_AFTER_START) . '\'';
    return "d.state IN ('failed','unknown','canceled') AND d.link_delivered_at IS NOT NULL
        AND NOT (d.state = 'failed' AND (d.state_reason = 'staff_not_installed' OR (d.state_reason IN ($before,$after)
            AND NOT EXISTS (SELECT 1 FROM bitdefender_deployment_events e WHERE e.tenant_id = d.tenant_id AND e.deployment_id = d.id
                AND (e.to_state IN ('reboot_required','awaiting_enrollment') OR e.reason_code IN ('already_installed','report_conflict')
                    OR (d.state_reason IN ($before) AND (e.to_state IN ('verified','installing') OR e.reason_code = 'installer_timeout')))))))";
}

/**
 * Such a one still holds the computer: nothing else may start on it. Not while another installation is on its
 * way, because that one holds the computer already. And not once a later one answered the question: Bitdefender
 * settled it, a paid order included, or a person did or its link left when the earlier installer had to be over.
 * The computer looks for Bitdefender before it asks for a link, so the earlier installer had left nothing by then.
 *
 * @return string a condition on bitdefender_deployments d
 */
function bd_deploy_unproven_ending_sql(PDO $pdo): string
{
    $over = '\'' . implode('\',\'', bd_deploy_terminal_states()) . '\'';
    $ended = 'ADDTIME(d.link_delivered_at, \'' . gmdate('H:i:s', 60 * BD_INSTALL_RUNNING_MINUTES) . '\')';
    return bd_deploy_unproven_sql() . "
        AND NOT EXISTS (SELECT 1 FROM bitdefender_deployments o WHERE o.tenant_id = d.tenant_id AND o.agent_id = d.agent_id
            AND (o.state NOT IN ($over) OR (o.id > d.id AND (o.state = 'succeeded' OR o.link_delivered_at >= $ended
                OR (o.state_reason = 'staff_not_installed' AND o.updated_at >= $ended)))))" . (bd_paid_installations_known($pdo) ? "
        AND NOT EXISTS (SELECT 1 FROM customer_security_installations p WHERE p.tenant_id = d.tenant_id AND p.agent_id = d.agent_id
            AND p.state = 'installed' AND p.link_delivered_at >= d.link_delivered_at)" : '');
}

/**
 * It failed or was canceled for certain: nothing of it can still be running, and its computer may get another installation.
 *
 * @return string a condition on bitdefender_deployments d
 */
function bd_deploy_failed_sql(PDO $pdo): string
{
    return "d.state IN ('failed','canceled') AND NOT (" . bd_deploy_unproven_ending_sql($pdo) . ')';
}

/** Paid orders keep their installations in a table of their own, which a portal without them does not have. */
function bd_paid_installations_known(PDO $pdo): bool
{
    try {
        tenant_prepare($pdo, 'SELECT id FROM customer_security_installations WHERE tenant_id = :tenant LIMIT 0')->execute(['tenant' => tenant_require()]);
        return true;
    } catch (TenantScopeMissing|TenantNotScoped $e) { throw $e; }
    catch (PDOException) { return false; }
}

/** Does a paid order hold this computer? The database refuses any other installation until its own is settled. */
function bd_paid_installation_open(PDO $pdo, int $agentId): bool
{
    return bd_paid_installations_known($pdo) && tenant_query($pdo, "SELECT 1 FROM customer_security_installations
        WHERE tenant_id = ? AND agent_id = ? AND state NOT IN ('installed','refused') LIMIT 1", [tenant_require(), $agentId])->fetchColumn() !== false;
}

/** Could the installer of another installation still be running? Earlier releases let a new one start right after such an end. */
function bd_deploy_other_may_run(PDO $pdo, array $deployment): bool
{
    $st = tenant_prepare($pdo, 'SELECT COUNT(*) FROM bitdefender_deployments d WHERE d.tenant_id = :tenant AND d.agent_id = :agent
        AND d.id <> :id AND d.link_delivered_at > :since AND ' . bd_deploy_unproven_sql());
    $st->execute(['tenant' => tenant_require(), 'agent' => (int)$deployment['agent_id'], 'id' => (int)$deployment['id'],
        'since' => bd_utc(-60 * BD_INSTALL_RUNNING_MINUTES)]);
    return (int)$st->fetchColumn() > 0;
}

function bd_deploy_unproven_ending(PDO $pdo, int $agentId): ?array
{
    $st = tenant_prepare($pdo, 'SELECT d.id, d.state, d.state_reason FROM bitdefender_deployments d
        WHERE d.tenant_id = :tenant AND d.agent_id = :agent AND ' . bd_deploy_unproven_ending_sql($pdo) . ' ORDER BY d.id DESC LIMIT 1');
    $st->execute(['tenant' => tenant_require(), 'agent' => $agentId]);
    $row = $st->fetch(PDO::FETCH_ASSOC);
    return is_array($row) ? $row : null;
}

/** Put an ended installation back in question. It holds its computer again and starts nothing. The caller holds the tenant lock. */
function bd_deploy_put_back(PDO $pdo, array $ended, string $reason, ?int $userId, string $source): void
{
    $id = (int)$ended['id'];
    $st = tenant_prepare($pdo, 'UPDATE bitdefender_deployments SET state = \'pending_verification\', state_reason = :reason, updated_at = NOW()
        WHERE tenant_id = :tenant AND id = :id AND state = :from');
    $st->execute(['reason' => $reason, 'tenant' => tenant_require(), 'id' => $id, 'from' => $ended['state']]);
    if ($st->rowCount() !== 1) throw new RuntimeException('Installation changed');
    bd_deploy_record_event($pdo, $id, (string)$ended['state'], 'pending_verification', $reason, $userId, $source);
    if (bd_recovery_storage_ready($pdo)) bd_exchange_settle($pdo, $id);
}

/**
 * Put such a record back in question, so the computer page, the background check and a person can settle it.
 * It starts nothing. The database refuses it while a paid order for the same computer is open: that order
 * holds the computer itself, so the record waits until it is settled.
 */
function bd_deploy_reopen_unproven(PDO $pdo, int $agentId): bool
{
    if (bd_deploy_unproven_ending($pdo, $agentId) === null) return false;
    $own = !$pdo->inTransaction();
    if ($own) $pdo->beginTransaction();
    try {
        $ending = bd_deploy_lock_scope($pdo, $agentId) ? bd_deploy_unproven_ending($pdo, $agentId) : null;
        if ($ending !== null) bd_deploy_put_back($pdo, $ending, bd_deploy_unproven_reason((string)$ending['state_reason']), null, 'reconcile');
        if ($own) $pdo->commit();
        return $ending !== null;
    } catch (Throwable $e) {
        if ($own && $pdo->inTransaction()) $pdo->rollBack();
        if ($own && $e instanceof PDOException && (int)($e->errorInfo[1] ?? 0) === 1644) return false;
        throw $e;
    }
}

/** Tenant first, then the computer: the lock order of every installation path. */
function bd_deploy_lock_scope(PDO $pdo, int $agentId): bool
{
    $tenant = $pdo->prepare('SELECT status FROM tenants WHERE id = ? FOR UPDATE');
    $tenant->execute([tenant_require()]);
    $active = $tenant->fetchColumn() === 'active';
    $agent = $pdo->prepare('SELECT id FROM agents WHERE id = :agent AND tenant_id = :tenant AND is_archived = 0 FOR UPDATE');
    $agent->execute(['agent' => $agentId, 'tenant' => tenant_require()]);
    return $agent->fetchColumn() !== false && $active;
}

/** The deployment row under its own lock. */
function bd_deploy_lock(PDO $pdo, int $deploymentId): ?array
{
    $st = tenant_prepare($pdo, 'SELECT ' . MP_BD_DEPLOY_COLUMNS . ' FROM bitdefender_deployments
        WHERE tenant_id = :tenant AND id = :id FOR UPDATE');
    $st->execute(['tenant' => tenant_require(), 'id' => $deploymentId]);
    $row = $st->fetch(PDO::FETCH_ASSOC);
    return is_array($row) ? $row : null;
}

/** The computer as it is now, for a caller that already locked it. */
function bd_deploy_locked_computer(PDO $pdo, int $agentId): ?array
{
    $st = $pdo->prepare('SELECT * FROM agents WHERE id = :agent AND tenant_id = :tenant AND is_archived = 0 FOR UPDATE');
    $st->execute(['agent' => $agentId, 'tenant' => tenant_require()]);
    $row = $st->fetch(PDO::FETCH_ASSOC);
    return is_array($row) ? $row : null;
}

/** Remove a link Bitdefender's evidence never confirmed, so it can neither verify nor block anything. */
function bd_deploy_clear_unverified_match(PDO $pdo, int $deploymentId): void
{
    tenant_prepare($pdo, 'UPDATE bitdefender_deployments SET endpoint_ref = NULL, match_confidence = \'none\', updated_at = updated_at
          WHERE tenant_id = :tenant AND id = :id
            AND state IN (\'pending_verification\',\'reboot_required\',\'awaiting_enrollment\',\'policy_applied\',\'edr_active\',\'modules_active\')')
        ->execute(['tenant' => tenant_require(), 'id' => $deploymentId]);
}

/** Run one step with the tenant, computer and record locked, while the record still waits for Bitdefender's evidence. */
function bd_deploy_with_evidence_locks(PDO $pdo, array $deployment, callable $step): void
{
    $own = !$pdo->inTransaction();
    if ($own) $pdo->beginTransaction();
    try {
        $active = bd_deploy_lock_scope($pdo, (int)$deployment['agent_id']);
        $computer = bd_deploy_locked_computer($pdo, (int)$deployment['agent_id']);
        $current = bd_deploy_lock($pdo, (int)$deployment['id']);
        if ($active && $computer !== null && $current !== null && in_array($current['state'], bd_deploy_reconcile_states(), true)) $step($computer, $current);
        if ($own) $pdo->commit();
    } catch (Throwable $e) { if ($own && $pdo->inTransaction()) $pdo->rollBack(); throw $e; }
}

/* ── Staff answer: "Bitdefender is not installed on this computer" ───────────────────────────── */

/**
 * The computers in the Bitdefender company of the Gateway's own account. An installation without a client
 * connection goes there. A client's computers are never in it, so it says nothing about them. The Gateway keeps
 * a computer in this list after Bitdefender lost it: only the ones its latest report saw count.
 *
 * @return array{ok:bool,data?:list<array>,complete?:bool,sync?:bool} complete: from a live, recent and complete report of a
 *         connection that still works, with as many computers as that report counts. Anything less proves nothing.
 *         sync: the next one can still complete it. None comes when syncing is switched off, and none helps a full list.
 */
function bd_deploy_account_list(string $slug, array $raw, ?callable $transport = null): array
{
    require_once __DIR__ . '/bitdefender_workspace.php';
    $summary = mp_security_gateway_read_summary($slug, $raw, $transport)['data'] ?? null;
    $read = mp_security_gateway_read_endpoints($slug, $raw, $transport);
    if (($read['ok'] ?? false) !== true || !is_array($read['data'] ?? null)) return ['ok' => false];
    $reported = strtotime((string)($summary['last_sync_at'] ?? ''));
    $usable = $summary !== null && $summary['configured'] === true && $summary['enabled'] === true && count($read['data']) < MP_SECURITY_GATEWAY_MAX_ENDPOINTS;
    $complete = $usable && $reported !== false && mp_bd_workspace_report_fresh($summary)
        && $summary['endpoint_status']['state'] === 'complete' && count($read['data']) === $summary['endpoint_count'];
    $sync = $usable && ($summary['sync_health']['scheduler_enabled'] || $summary['sync_health']['in_progress']);
    return ['ok' => true, 'complete' => $complete, 'sync' => $sync, 'data' => !$complete ? $read['data']
        : array_values(array_filter($read['data'], static fn(array $item): bool => strtotime($item['observed_at']) >= $reported))];
}

/**
 * The lists that could show this computer: the company its installation belongs to, and the one its client is
 * connected to now. Null means one of them could not be read right now, so nobody knows.
 *
 * asked: the installation's own company is among them. Milepost can never read that one again after its client
 * was connected to another company or to none, or when the approval is damaged. No other list stands in for it.
 *
 * @return ?array{asked:bool,lists:list<array{company:?string,customer:?string,items:array}>}
 */
function bd_deploy_settlement_lists(PDO $pdo, array $deployment, ?array $owner, string $slug, array $raw, callable $transport): ?array
{
    $receipt = bd_customer_sound_receipt($pdo, $deployment);
    $lists = [];
    // An installation without a client connection does not need one that is switched off.
    $customers = !bd_customer_deployment($deployment) && !mp_bd_customer_deployment_pending($raw, $slug) ? []
        : array_unique(array_filter([$receipt['binding']['customer_id'] ?? null, $owner['suite_customer_id'] ?? null]));
    foreach ($customers as $customer) {
        $read = bd_customer_read_explained($slug, $customer, 'endpoints', $raw, $transport);
        if (($read['ok'] ?? false) === true) $lists[] = ['company' => $read['binding']['company_ref'], 'customer' => $customer, 'items' => $read['data']];
        elseif (mp_bd_customer_failure($read) !== 'not_mapped') return null;
    }
    if (bd_customer_deployment($deployment)) {
        return ['asked' => $receipt !== null && in_array($receipt['binding']['company_ref'], array_column($lists, 'company'), true), 'lists' => $lists];
    }
    $account = bd_deploy_account_list($slug, $raw, $transport);
    return ($account['complete'] ?? false) === true
        ? ['asked' => true, 'lists' => [...$lists, ['company' => null, 'customer' => null, 'items' => $account['data']]]] : null;
}

/**
 * Why the record of this computer's last installation still blocks a new one, or null. The Gateway keeps every record of
 * the account's own company for good, and a computer can move to another client. So an old record counts only while a
 * list it was found in shows it, or another one that may be this computer. Without that list nobody knows.
 *
 * $present is the computer's client now. The caller has read that client's list itself.
 */
function bd_deploy_old_record_reason(PDO $pdo, array $computer, array $deployment, ?string $present, string $slug, array $raw, ?callable $transport): ?string
{
    $lists = [];
    if (bd_customer_deployment($deployment)) {
        foreach (array_diff(bd_match_record_customers($pdo, (int)$computer['id'], $deployment['endpoint_ref']), [$present]) as $customer) {
            $read = bd_customer_read_explained($slug, $customer, 'endpoints', $raw, $transport);
            if (($read['ok'] ?? false) === true) $lists[] = [$read['data'], $read['binding']['company_ref']];
            // Without a client that has that company, its list can never be read again.
            elseif (mp_bd_customer_failure($read) !== 'not_mapped') return 'record_unread';
        }
    } else {
        $account = bd_deploy_account_list($slug, $raw, $transport);
        if (($account['complete'] ?? false) !== true) return ($account['sync'] ?? false) ? 'provider_evidence_stale' : 'record_unread';
        $lists[] = [$account['data'], null];
    }
    try {
        foreach ($lists as [$items, $company]) {
            if (in_array(bd_match_result($pdo, $computer, $items, $company)['result'], ['installed', 'possible'], true)) return 'record_elsewhere';
        }
    } catch (BdMatchAnswersUnavailable) { return 'customer_evidence_unavailable'; }
    return null;
}

/**
 * An admin or technician checked the computer itself. Accepted only for a computer waiting to be checked,
 * with its job over and fresh lists without a possible match. When Milepost can never ask the installation's
 * own company again, the person has to say in other words that nothing but their own look counts: a computer
 * must not stay reserved for ever, and it looks for Bitdefender itself before any new installer runs.
 * It starts nothing.
 *
 * @return array{0:string,1:string} [flash level, message]
 */
function bd_deploy_handle_not_installed(PDO $pdo, array $agentRow, array $user, array $post, ?array $raw = null, ?callable $transport = null): array
{
    $raw ??= is_array($configured = cfg('security_gateway', [])) ? $configured : [];
    $slug = bd_deploy_allowed_tenant_slug($pdo, $raw);
    if ($slug === null || !bd_deploy_role_allowed($user, $raw)) return ['err', 'Only an admin or technician can confirm this.'];
    $answer = is_string($post['confirm'] ?? null) ? trim($post['confirm']) : '';
    if (!in_array($answer, [BD_NOT_INSTALLED_CONFIRMATION, BD_NOT_INSTALLED_UNCHECKED], true)) {
        return ['err', 'Type ' . BD_NOT_INSTALLED_CONFIRMATION . ' exactly to confirm that Bitdefender is not on this computer.'];
    }
    $changed = ['err', 'This installation changed. Refresh the page and look again.'];
    $agentId = (int)$agentRow['id'];
    $deployment = bd_deploy_latest_for_agent($pdo, $agentId);
    if ($deployment === null || $deployment['state'] !== 'pending_verification' || (string)$deployment['id'] !== ($post['deployment_id'] ?? null)) return $changed;
    $within = mp_security_gateway_within(mp_security_gateway_deadline(BD_DEPLOY_CLAIM_SECONDS), $transport);
    $unread = ['err', 'Milepost could not check Bitdefender right now, so nothing was changed. Try again shortly.'];
    $owner = bd_customer_agent_owner($pdo, $agentId);
    $settlement = bd_deploy_settlement_lists($pdo, $deployment, $owner, $slug, $raw, $within);
    if ($settlement === null) return $unread;
    $lists = $settlement['lists'];
    if (!bd_request_still_allowed($pdo, $user)) return ['err', bd_deploy_reason_text('customer_authorization_changed')];
    $pdo->beginTransaction();
    try {
        $active = bd_deploy_lock_scope($pdo, $agentId);
        $computer = bd_deploy_locked_computer($pdo, $agentId);
        $same = bd_customer_agent_owner($pdo, $agentId, true);
        // A result that arrived in the meantime counts more than anyone's answer.
        $late = bd_deploy_investigate_locked($pdo, $deployment);
        $actor = bd_deploy_current_actor($pdo, (int)$user['id'], true);
        $job = bd_deploy_job_state($pdo, $deployment, true);
        $current = bd_deploy_lock($pdo, (int)$deployment['id']);
        if ($late || !$active || $computer === null || $actor === null || $current === null || $current['state'] !== 'pending_verification'
            || ($same['client_id'] ?? null) !== ($owner['client_id'] ?? null) || ($same['suite_customer_id'] ?? null) !== ($owner['suite_customer_id'] ?? null)) {
            $pdo->commit();
            return $changed;
        }
        if (!$job['over']) {
            $pdo->commit();
            return ['err', 'The installer may still be running on this computer, so nothing was changed. Answer again when an hour has passed since the installation started.'];
        }
        $results = array_map(static fn(array $list): string =>
            bd_match_result($pdo, $computer, $list['items'], $list['company'], $current['endpoint_ref'])['result'], $lists);
        // Whose lists still hold a record that may be this computer. Only the present client's records can be answered on the page.
        $open = array_map(static fn(int $i): ?string => $lists[$i]['customer'], array_keys($results, 'possible', true));
        $result = match (true) {
            in_array('installed', $results, true) => ['err', 'Bitdefender lists this computer, so it cannot be recorded as not installed.'],
            $open === [] && ($settlement['asked'] || $answer === BD_NOT_INSTALLED_UNCHECKED) => null,
            $open === [] => ['err', 'Milepost can no longer read the Bitdefender company this installation belongs to, so it cannot check your answer. If you looked at the computer itself and Bitdefender is not on it, type '
                . BD_NOT_INSTALLED_UNCHECKED . ' instead.'],
            in_array($owner['suite_customer_id'] ?? '', $open, true) => ['err', 'Bitdefender lists a computer that may be this one. Answer whether it is first.'],
            in_array(null, $open, true) => ['err', 'Bitdefender still lists a computer that may be this one, so nothing was changed. Check that record in Bitdefender first.'],
            default => ['err', 'For the client this computer belonged to before, Bitdefender still lists a computer that may be this one, so nothing was changed. Check that record in Bitdefender first.'],
        };
        if ($result === null) {
            bd_deploy_clear_unverified_match($pdo, (int)$current['id']);
            if (!bd_deploy_transition($pdo, (int)$current['id'], 'failed', 'staff_not_installed', $actor['id'], 'portal')) throw new RuntimeException('Installation changed');
            if (bd_recovery_storage_ready($pdo)) bd_exchange_settle($pdo, (int)$current['id']);
            mp_audit_write($pdo, tenant_require(), $actor['id'], $agentId, 'bitdefender_not_installed',
                'deployment=' . (int)$current['id'] . ($settlement['asked'] ? '' : ' company=unreadable'), client_ip(), true);
            $result = ['ok', 'Recorded. Nothing was started. You can now review a new installation for this computer.'];
        }
        $pdo->commit();
        return $result;
    } catch (BdMatchAnswersUnavailable) { $pdo->rollBack(); return $unread; }
    catch (Throwable $e) { if ($pdo->inTransaction()) $pdo->rollBack(); throw $e; }
}
