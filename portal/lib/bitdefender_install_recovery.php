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

/** Without both tables no Bitdefender job is claimed and no installer link is asked for. */
function bd_recovery_storage_ready(PDO $pdo): bool
{
    try {
        tenant_prepare($pdo, 'SELECT deployment_id FROM bitdefender_install_exchanges WHERE tenant_id = :tenant LIMIT 0')
            ->execute(['tenant' => tenant_require()]);
        tenant_prepare($pdo, 'SELECT id FROM bitdefender_match_decisions WHERE tenant_id = :tenant LIMIT 0')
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

/** Run one step with a short limit on every wait for a database lock. */
function bd_with_lock_wait(PDO $pdo, callable $step): mixed
{
    if ($pdo->getAttribute(PDO::ATTR_DRIVER_NAME) !== 'mysql') return $step();
    $before = (int)$pdo->query('SELECT @@SESSION.innodb_lock_wait_timeout')->fetchColumn();
    $pdo->exec('SET SESSION innodb_lock_wait_timeout = ' . min($before, BD_LOCK_WAIT_SECONDS));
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

/** The refusal code for a customer read that failed. */
function bd_customer_read_failure_code(array $read): string
{
    return match (mp_bd_customer_failure($read)) {
        'not_mapped' => 'customer_company_not_linked',
        'changed' => ($read['reason'] ?? '') === 'package_changed' ? 'customer_package_changed' : 'customer_mapping_changed',
        'busy' => 'customer_gateway_busy',
        'slow' => 'customer_gateway_slow',
        default => 'customer_gateway_unavailable',
    };
}

/**
 * Read the client's packages for the installation job this poll may claim, before any lock.
 * One read per poll at most, and none while an older job of another kind goes first. A failed read is
 * recorded here, so a poll that ends up sending an older job does not repeat the wait every time.
 *
 * @return array{ready:bool,job:?int,read:?array,until:int,recorded:bool} read is null for a job without a client receipt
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
        // A damaged local record is not Bitdefender's failure. It stays reserved for a person and holds back nothing else.
        try { $receipt = bd_customer_receipt($pdo, $deployment); } catch (BdReceiptDamaged) { continue; }
        // Too late to ask: the next poll does, and nothing failed.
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
            catch (PDOException) { /* bd_claim_ready records it if this job is reached */ }
        }
        return ['job' => $jobId, 'read' => $read, 'recorded' => $recorded] + $none;
    }
    return $none;
}

/** A failed read sets the next attempt 1, 2, 4 … 15 minutes out. */
function bd_claim_backoff(PDO $pdo, int $deploymentId, string $reason, bool $lock): void
{
    $failures = min(20, (int)bd_exchange_lock($pdo, $deploymentId, $lock)['claim_failures'] + 1);
    tenant_prepare($pdo, 'UPDATE bitdefender_install_exchanges SET claim_failures = :failures, claim_reason = :reason, claim_retry_at = :retry
          WHERE tenant_id = :tenant AND deployment_id = :deployment')
        ->execute(['failures' => $failures, 'reason' => $reason, 'retry' => bd_utc(60 * min(BD_CLAIM_MAX_WAIT_MINUTES, 2 ** ($failures - 1))),
            'tenant' => tenant_require(), 'deployment' => $deploymentId]);
}

/** The same read once every lock is held. One that waited too long counts as no answer. */
function bd_claim_read(array $evidence): array
{
    return hrtime(true) <= $evidence['until'] ? $evidence['read'] ?? ['ok' => false] : ['ok' => false];
}

/**
 * Inside the claim transaction: may this queued installation be the candidate? If not, the poll goes
 * on to later jobs and this one stays queued.
 */
function bd_claim_ready(PDO $pdo, int $agentId, int $jobId, array $evidence): bool
{
    require_once __DIR__ . '/customer_security_installations.php';
    if (mp_csi_for_job($pdo, $agentId, $jobId) !== null) return true;
    // An answer the agent no longer waits for sends nothing and is not a failed check.
    if (!$evidence['ready'] || $evidence['job'] !== $jobId || hrtime(true) > $evidence['until']) return false;
    if ($evidence['read'] === null) return true;
    $deployment = bd_deploy_for_job($pdo, $agentId, $jobId);
    if ($deployment === null) return true;
    $ok = ($evidence['read']['ok'] ?? false) === true;
    // What Milepost itself knows can refuse the job without Bitdefender's answer.
    if (!$ok && !bd_customer_validate_binding($pdo, $deployment, true)['ok']) return true;
    if (!$ok) {
        if (!$evidence['recorded']) bd_claim_backoff($pdo, (int)$deployment['id'], bd_customer_read_failure_code($evidence['read']), true);
        return false;
    }
    bd_exchange_lock($pdo, (int)$deployment['id']);
    // claimed_at shows that this version picks the job up, so no earlier version can have asked for its link.
    tenant_prepare($pdo, 'UPDATE bitdefender_install_exchanges SET claim_failures = 0, claim_reason = \'\', claim_retry_at = NULL, claimed_at = :now
          WHERE tenant_id = :tenant AND deployment_id = :deployment')
        ->execute(['now' => bd_utc(), 'tenant' => tenant_require(), 'deployment' => (int)$deployment['id']]);
    return true;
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
    if (in_array($code, [null, 'link_unavailable', 'already_installed', 'unknown_error'], true)
        && (string)($deployment['link_delivered_at'] ?? '') > $limit) $over = false;
    return ['over' => $over, 'code' => $code, 'exit_code' => ($job['exit_code'] ?? null) === null ? null : (int)$job['exit_code']];
}

/** True once the computer, its client or the tenant is no longer what this installation was approved for. */
function bd_deploy_owner_lost(PDO $pdo, array $deployment, bool $lock = false): bool
{
    $receipt = bd_customer_receipt($pdo, $deployment);
    if ($receipt === null) return false;
    $owner = bd_customer_agent_owner($pdo, (int)$deployment['agent_id'], $lock);
    return $owner === null || !bd_customer_owner_matches($owner, $receipt, bd_deploy_tenant_slug($pdo, tenant_require()) ?? '');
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

/** The ledger shows that this installer passed its signature check or was started. */
function bd_deploy_installer_checked(PDO $pdo, int $deploymentId): bool
{
    $st = tenant_prepare($pdo, 'SELECT 1 FROM bitdefender_deployment_events WHERE tenant_id = :tenant AND deployment_id = :id
        AND to_state IN (\'verified\',\'installing\') LIMIT 1');
    $st->execute(['tenant' => tenant_require(), 'id' => $deploymentId]);
    return $st->fetchColumn() !== false;
}

/** @return ?array{0:string,1:string} the state and reason this record should move to, or null */
function bd_deploy_investigation(PDO $pdo, array $deployment, array $job, bool $ownerLost): ?array
{
    $state = (string)$deployment['state'];
    if (!bd_deploy_state_in_flight($state)) return null;
    if ($ownerLost && $deployment['link_delivered_at'] === null) return bd_deploy_scope_lost($deployment, 'customer_ownership_changed');
    // Only a missing result can still arrive. Every other open question needs Bitdefender or a person.
    if ($state === 'pending_verification' && !in_array($deployment['state_reason'], ['result_missing', 'delivery_unconfirmed'], true)) return null;
    if ($job['code'] !== null) {
        $found = bd_deploy_report_decision($deployment, $job['code'], bd_deploy_installer_checked($pdo, (int)$deployment['id']));
        if ($found !== null && bd_deploy_agent_steps($state, $found[0]) !== []) return $found;
    }
    if (in_array($state, ['requested', 'authorized', 'link_acquired', ...bd_deploy_agent_ladder()], true) && $job['over']) {
        // link_delivered_at is written before the link leaves Milepost, so an empty one is proof. A job's own status is not.
        return $deployment['link_delivered_at'] === null ? ['failed', 'not_started'] : ['pending_verification', 'result_missing'];
    }
    if ($ownerLost) return bd_deploy_scope_lost($deployment, 'customer_ownership_changed');
    if ($state === 'awaiting_enrollment' && strtotime((string)$deployment['updated_at'] . ' UTC') < time() - BD_ENROLLMENT_OVERDUE_HOURS * 3600) {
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
    if (bd_deploy_investigation($pdo, $deployment, bd_deploy_job_state($pdo, $deployment), bd_deploy_owner_lost($pdo, $deployment)) === null) return $deployment;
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
    $lost = bd_deploy_owner_lost($pdo, $deployment, true);
    $current = bd_deploy_lock($pdo, $id);
    $found = $current === null ? null : bd_deploy_investigation($pdo, $current, $job, $lost);
    if ($found === null || !bd_deploy_apply($pdo, $id, $found, 'reconcile')) return false;
    if ($current['installer_exit_code'] === null && $job['code'] !== null && $found[1] === ($job['code'] === 'ok' ? '' : $job['code'])) {
        bd_deploy_record_exit_code($pdo, $id, $job['exit_code']);
    }
    return true;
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

/** The whole Bitdefender account, only from a live and recent report. An empty test or old list proves nothing. */
function bd_deploy_account_list(string $slug, array $raw, callable $transport): ?array
{
    require_once __DIR__ . '/bitdefender_workspace.php';
    if (!mp_bd_workspace_report_fresh(mp_security_gateway_read_summary($slug, $raw, $transport)['data'] ?? null)) return null;
    $read = mp_security_gateway_read_endpoints($slug, $raw, $transport);
    return ($read['ok'] ?? false) === true && is_array($read['data'] ?? null) && count($read['data']) < MP_SECURITY_GATEWAY_MAX_ENDPOINTS
        ? ['company' => null, 'items' => $read['data']] : null;
}

/**
 * The complete lists that could show this computer: the company the installation was approved for and,
 * after a move, the client it belongs to now. When that company can no longer be read, because its client
 * was connected to another one or to none, only the whole account can stand in for it. Null means a list
 * could not be read, so nobody knows.
 *
 * @return ?list<array{company:?string,items:array}>
 */
function bd_deploy_settlement_lists(PDO $pdo, ?array $receipt, ?array $owner, string $slug, array $raw, callable $transport): ?array
{
    $lists = [];
    if ($receipt !== null) {
        foreach (array_unique([$receipt['binding']['customer_id'], $owner['suite_customer_id'] ?? $receipt['binding']['customer_id']]) as $customer) {
            $read = bd_customer_read($slug, $customer, 'endpoints', $raw, $transport);
            if (($read['ok'] ?? false) === true) $lists[] = ['company' => $read['binding']['company_ref'], 'items' => $read['data']];
            elseif (mp_bd_customer_failure($read) !== 'not_mapped') return null;
        }
        if (in_array($receipt['binding']['company_ref'], array_column($lists, 'company'), true)) return $lists;
    }
    $account = bd_deploy_account_list($slug, $raw, $transport);
    return $account === null ? null : [...$lists, $account];
}

/**
 * An admin or technician checked the computer itself. Accepted only for a computer waiting to be
 * checked, with its job over and a fresh client read that lists no possible match. It starts nothing.
 *
 * @return array{0:string,1:string} [flash level, message]
 */
function bd_deploy_handle_not_installed(PDO $pdo, array $agentRow, array $user, array $post, ?array $raw = null, ?callable $transport = null): array
{
    $raw ??= is_array($configured = cfg('security_gateway', [])) ? $configured : [];
    $slug = bd_deploy_allowed_tenant_slug($pdo, $raw);
    if ($slug === null || !bd_deploy_role_allowed($user, $raw)) return ['err', 'Only an admin or technician can confirm this.'];
    if (!is_string($post['confirm'] ?? null) || !hash_equals(BD_NOT_INSTALLED_CONFIRMATION, trim($post['confirm']))) {
        return ['err', 'Type ' . BD_NOT_INSTALLED_CONFIRMATION . ' exactly to confirm that Bitdefender is not on this computer.'];
    }
    $changed = ['err', 'This installation changed. Refresh the page and look again.'];
    $agentId = (int)$agentRow['id'];
    $deployment = bd_deploy_latest_for_agent($pdo, $agentId);
    if ($deployment === null || $deployment['state'] !== 'pending_verification' || (string)$deployment['id'] !== ($post['deployment_id'] ?? null)) return $changed;
    $within = mp_security_gateway_within(mp_security_gateway_deadline(BD_DEPLOY_CLAIM_SECONDS), $transport);
    $unread = ['err', 'Milepost could not check Bitdefender right now, so nothing was changed. Try again shortly.'];
    $owner = bd_customer_agent_owner($pdo, $agentId);
    $lists = bd_deploy_settlement_lists($pdo, bd_customer_receipt($pdo, $deployment), $owner, $slug, $raw, $within);
    if ($lists === null) return $unread;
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
        $result = match (true) {
            in_array('installed', $results, true) => ['err', 'Bitdefender lists this computer, so it cannot be recorded as not installed.'],
            in_array('possible', $results, true) => ['err', $lists[array_search('possible', $results, true)]['company'] === null
                ? 'The Bitdefender account still lists a computer with this name, so nothing was changed. Check that record in Bitdefender first.'
                : 'Bitdefender lists a computer with this name. Answer whether it is this computer first.'],
            default => null,
        };
        if ($result === null) {
            bd_deploy_clear_unverified_match($pdo, (int)$current['id']);
            if (!bd_deploy_transition($pdo, (int)$current['id'], 'failed', 'staff_not_installed', $actor['id'], 'portal')) throw new RuntimeException('Installation changed');
            if (bd_recovery_storage_ready($pdo)) bd_exchange_settle($pdo, (int)$current['id']);
            mp_audit_write($pdo, tenant_require(), $actor['id'], $agentId, 'bitdefender_not_installed', 'deployment=' . (int)$current['id'], client_ip(), true);
            $result = ['ok', 'Recorded. Nothing was started. You can now review a new installation for this computer.'];
        }
        $pdo->commit();
        return $result;
    } catch (BdMatchAnswersUnavailable) { $pdo->rollBack(); return $unread; }
    catch (Throwable $e) { if ($pdo->inTransaction()) $pdo->rollBack(); throw $e; }
}
