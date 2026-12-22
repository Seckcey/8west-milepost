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
    $st = tenant_prepare($pdo, 'SELECT claim_failures, claim_retry_at, claim_reason, phase, workflow, actor_role, exchange_owner,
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
 * One read per poll at most, and none while an older job of another kind goes first.
 *
 * @return array{ready:bool,job:?int,read:?array} read is null for a job without a client receipt
 */
function bd_claim_evidence(PDO $pdo, int $agentId, array $raw, ?callable $transport = null): array
{
    $none = ['ready' => false, 'job' => null, 'read' => null];
    $queued = $pdo->prepare(script_runs_legacy_sql($pdo, "SELECT j.id FROM jobs j JOIN agents a ON a.id = j.agent_id
        WHERE j.agent_id = ? AND a.tenant_id = ? AND j.status = 'queued' AND j.job_type = 'bitdefender_install'/*script_run_legacy*/
        ORDER BY j.id LIMIT 5", 'j'));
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
        try {
            $receipt = bd_customer_receipt($pdo, $deployment);
            $read = $receipt === null ? null : bd_customer_read($receipt['binding']['tenant'], $receipt['binding']['customer_id'], 'packages', $raw,
                mp_security_gateway_within(mp_security_gateway_deadline(BD_DEPLOY_CLAIM_SECONDS), $transport));
        } catch (TenantScopeMissing|TenantNotScoped $e) { throw $e; }
        catch (Throwable) { $read = ['ok' => false, 'error' => 'transport_error']; }
        return ['ready' => true, 'job' => $jobId, 'read' => $read];
    }
    return $none;
}

/**
 * Inside the claim transaction: may this queued installation be the candidate? If not, the poll goes
 * on to later jobs and this one stays queued. A failed read sets the next attempt 1, 2, 4 … 15 minutes out.
 */
function bd_claim_ready(PDO $pdo, int $agentId, int $jobId, array $evidence): bool
{
    require_once __DIR__ . '/customer_security_installations.php';
    if (mp_csi_for_job($pdo, $agentId, $jobId) !== null) return true;
    if (!$evidence['ready'] || $evidence['job'] !== $jobId) return false;
    if ($evidence['read'] === null) return true;
    $deployment = bd_deploy_for_job($pdo, $agentId, $jobId);
    if ($deployment === null) return true;
    $row = bd_exchange_lock($pdo, (int)$deployment['id']);
    $ok = ($evidence['read']['ok'] ?? false) === true;
    $failures = $ok ? 0 : min(20, (int)$row['claim_failures'] + 1);
    tenant_prepare($pdo, 'UPDATE bitdefender_install_exchanges SET claim_failures = :failures, claim_reason = :reason, claim_retry_at = :retry
          WHERE tenant_id = :tenant AND deployment_id = :deployment')
        ->execute(['failures' => $failures, 'reason' => $ok ? '' : bd_customer_read_failure_code($evidence['read']),
            'retry' => $ok ? null : bd_utc(60 * min(BD_CLAIM_MAX_WAIT_MINUTES, 2 ** ($failures - 1))),
            'tenant' => tenant_require(), 'deployment' => (int)$deployment['id']]);
    return $ok;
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

/** The deployment's job with whether it is over. A deleted job is over too. */
function bd_deploy_job_state(PDO $pdo, array $deployment, bool $lock = false): array
{
    $st = $pdo->prepare('SELECT j.status, j.exit_code, j.output, j.picked_at FROM jobs j JOIN agents a ON a.id = j.agent_id
         WHERE j.id = :job AND j.agent_id = :agent AND a.tenant_id = :tenant' . ($lock ? ' FOR UPDATE' : ''));
    $st->execute(['job' => (int)($deployment['job_id'] ?? 0), 'agent' => (int)$deployment['agent_id'], 'tenant' => tenant_require()]);
    $job = $st->fetch(PDO::FETCH_ASSOC);
    if (!is_array($job)) return ['over' => true, 'code' => null, 'exit_code' => null];
    return ['over' => in_array($job['status'], ['done', 'error', 'expired'], true)
            || ($job['status'] === 'running' && (string)$job['picked_at'] < bd_utc(-60 * BD_INSTALL_RUNNING_MINUTES)),
        'code' => bd_deploy_outcome_from_job($job), 'exit_code' => $job['exit_code'] === null ? null : (int)$job['exit_code']];
}

/** @return ?array{0:string,1:string} the state and reason this record should move to, or null */
function bd_deploy_investigation(PDO $pdo, array $deployment, array $job): ?array
{
    $state = (string)$deployment['state'];
    // Only a missing result can still arrive. Every other open question needs Bitdefender or a person.
    if ($state === 'pending_verification' && $deployment['state_reason'] !== 'result_missing') return null;
    if ($job['code'] !== null) {
        $target = bd_deploy_state_for_report($deployment, $job['code']);
        if (bd_deploy_agent_steps($state, $target) !== []) return [$target, $job['code'] === 'ok' ? '' : $job['code']];
    }
    if (in_array($state, ['requested', 'authorized', 'link_acquired', ...bd_deploy_agent_ladder()], true) && $job['over']) {
        // link_delivered_at is written before the link leaves Milepost, so an empty one is proof. A job's own status is not.
        return $deployment['link_delivered_at'] === null ? ['failed', 'not_started'] : ['pending_verification', 'result_missing'];
    }
    if ($state === 'awaiting_enrollment' && ($deployment['endpoint_ref'] ?? null) === null
        && strtotime((string)$deployment['updated_at'] . ' UTC') < time() - BD_ENROLLMENT_OVERDUE_HOURS * 3600) {
        return ['pending_verification', 'enrollment_overdue'];
    }
    return null;
}

/**
 * Settle what Milepost can prove about one unfinished installation. The background check and the
 * computer page both use it. It starts nothing and never asks for a link.
 */
function bd_deploy_investigate(PDO $pdo, array $deployment): array
{
    $id = (int)$deployment['id'];
    if (!in_array($deployment['state'], ['requested', 'authorized', 'link_acquired', ...bd_deploy_agent_ladder(),
        'pending_verification', 'awaiting_enrollment'], true)
        || bd_deploy_investigation($pdo, $deployment, bd_deploy_job_state($pdo, $deployment)) === null) return $deployment;
    $own = !$pdo->inTransaction();
    if ($own) $pdo->beginTransaction();
    try {
        bd_deploy_lock_scope($pdo, (int)$deployment['agent_id']);
        $job = bd_deploy_job_state($pdo, $deployment, true);
        $current = bd_deploy_lock($pdo, $id);
        $found = $current === null ? null : bd_deploy_investigation($pdo, $current, $job);
        if ($found !== null) {
            if ($current['installer_exit_code'] === null && $job['code'] !== null) bd_deploy_record_exit_code($pdo, $id, $job['exit_code']);
            // An overdue enrollment is Milepost's own finding, not an agent report to walk.
            $moved = $current['state'] === 'awaiting_enrollment' ? bd_deploy_transition($pdo, $id, $found[0], $found[1], null, 'reconcile')
                : bd_deploy_walk($pdo, $id, $found[0], $found[1], 'reconcile');
            if ($moved && bd_recovery_storage_ready($pdo)) bd_exchange_settle($pdo, $id);
        }
        if ($own) $pdo->commit();
    } catch (Throwable $e) { if ($own && $pdo->inTransaction()) $pdo->rollBack(); throw $e; }
    return bd_deploy_by_id($pdo, $id) ?? $deployment;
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

/* ── Staff answer: "Bitdefender is not installed on this computer" ───────────────────────────── */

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
    $receipt = bd_customer_receipt($pdo, $deployment);
    $read = $receipt === null ? mp_security_gateway_read_endpoints($slug, $raw, $within)
        : bd_customer_read($slug, $receipt['binding']['customer_id'], 'endpoints', $raw, $within);
    if (($read['ok'] ?? false) !== true || !is_array($read['data'] ?? null)
        || ($receipt !== null && !bd_customer_binding_same($receipt['binding'], $read['binding'] ?? []))
        || ($receipt === null && count($read['data']) >= MP_SECURITY_GATEWAY_MAX_ENDPOINTS)) {
        return ['err', 'Milepost could not check Bitdefender right now, so nothing was changed. Try again shortly.'];
    }
    $pdo->beginTransaction();
    try {
        $active = bd_deploy_lock_scope($pdo, $agentId);
        $actor = bd_deploy_current_actor($pdo, (int)$user['id'], true);
        $job = bd_deploy_job_state($pdo, $deployment, true);
        $current = bd_deploy_lock($pdo, (int)$deployment['id']);
        $match = bd_match_result($pdo, $agentRow, $read['data'], $receipt['binding']['company_ref'] ?? null);
        $result = match (true) {
            !$active || $actor === null || $current === null || $current['state'] !== 'pending_verification' || !$job['over'] => $changed,
            $match['result'] === 'installed' || $current['endpoint_ref'] !== null => ['err', 'Bitdefender lists this computer, so it cannot be recorded as not installed.'],
            $match['result'] === 'possible' => ['err', 'Bitdefender lists a computer with this name. Answer whether it is this computer first.'],
            default => null,
        };
        if ($result === null) {
            if (!bd_deploy_transition($pdo, (int)$current['id'], 'failed', 'staff_not_installed', $actor['id'], 'portal')) throw new RuntimeException('Installation changed');
            if (bd_recovery_storage_ready($pdo)) bd_exchange_settle($pdo, (int)$current['id']);
            mp_audit_write($pdo, tenant_require(), $actor['id'], $agentId, 'bitdefender_not_installed', 'deployment=' . (int)$current['id'], client_ip(), true);
            $result = ['ok', 'Recorded. Nothing was started. You can now review a new installation for this computer.'];
        }
        $pdo->commit();
        return $result;
    } catch (Throwable $e) { if ($pdo->inTransaction()) $pdo->rollBack(); throw $e; }
}
