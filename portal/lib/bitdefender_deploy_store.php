<?php
declare(strict_types=1);
/**
 * Milepost — Phase 2D deployment ledger persistence.
 *
 * PDO-injected plumbing over the pure contract in bitdefender_deploy.php, in the mp_job_insert
 * style: no cfg(), no session, no provider call. Authorization, CSRF, confirmation and the
 * kill switches are enforced at the call sites; current user authority is rechecked here.
 * This file guarantees the row shape, tenant boundary and transitions.
 *
 * Two invariants live here rather than in a caller, because a caller can forget:
 *  - Every statement carries an explicit tenant predicate, so tenant_prepare() cannot refuse it
 *    and a missing scope can never widen a read.
 *  - The one-shot link exchange is an atomic UPDATE guarded on link_delivered_at IS NULL. A
 *    replayed ticket updates zero rows and gets nothing. There is no read-then-write window.
 */
require_once __DIR__ . '/tenancy.php';
require_once __DIR__ . '/jobs.php';
require_once __DIR__ . '/bitdefender_deploy.php';
require_once __DIR__ . '/bitdefender_progress.php';
require_once __DIR__ . '/bitdefender_customer_deploy_store.php';
require_once __DIR__ . '/bitdefender_edr_choice.php';
require_once __DIR__ . '/bitdefender_install_recovery.php';
require_once __DIR__ . '/bitdefender_match_store.php';

/** Typed refusal when a deployment cannot be created for this endpoint right now. */
final class MpBitdefenderDeployRefused extends RuntimeException {}

/** Current tenant-owned human authority, never a role supplied by the browser or agent. */
function bd_deploy_current_actor(PDO $pdo, int $userId, bool $lock = false): ?array
{
    $st = tenant_prepare($pdo, 'SELECT id, role FROM users WHERE tenant_id = :tenant AND id = :user
        AND is_active = 1' . ($lock ? ' FOR UPDATE' : ''));
    $st->execute(['tenant' => tenant_require(), 'user' => $userId]);
    $actor = $st->fetch();
    return is_array($actor) && in_array($actor['role'], ['admin', 'tech'], true)
        ? ['id' => (int)$actor['id'], 'role' => $actor['role']] : null;
}

/**
 * After a wait for Bitdefender with the session closed: is this still the same signed-in person, with a
 * role that may do this? It also reads the session again, so a used or removed review counts as gone.
 */
function bd_request_still_allowed(PDO $pdo, array $user, array $roles = ['admin', 'tech']): bool
{
    if (session_id() === '') return true; // no web session: the caller vouches for the user
    $open = session_status() === PHP_SESSION_ACTIVE;
    $now = current_user();
    if (!$open && session_status() === PHP_SESSION_ACTIVE) session_write_close();
    // current_user() keeps the row it read first, so the reopened session's own user counts too.
    if ($now === null || (int)$now['id'] !== (int)$user['id'] || (int)($_SESSION['uid'] ?? 0) !== (int)$user['id']) return false;
    $actor = bd_deploy_current_actor($pdo, (int)$user['id']);
    return $actor !== null && in_array($actor['role'], $roles, true);
}

/**
 * The session again, once Bitdefender has answered. What is kept in it is for the person who asked. When it is
 * nobody's or someone else's by now, the request ends here and nothing is kept.
 */
function bd_session_reopen(PDO $pdo, array $user, array $roles = ['admin', 'tech']): void
{
    session_start_secure();
    header('Cache-Control: no-store, private');
    if (bd_request_still_allowed($pdo, $user, $roles)) return;
    http_response_code(403);
    exit('Unavailable');
}

/** The answer to a confirmation that already has its installation. */
const BD_DEPLOY_ALREADY_RECORDED = 'This installation was already started. Nothing was started twice.';

/** The columns a caller may read. No ticket, no link, ever. */
const MP_BD_DEPLOY_COLUMNS =
    'id, tenant_id, agent_id, idempotency_key, package_ref, package_name, removes_competitors, state, state_reason,
     job_id, correlation_id, requested_by, link_issued_at, link_delivered_at, installer_exit_code,
     endpoint_ref, match_confidence, created_at, updated_at';

/** SHA-256 of the one-shot ticket. The raw value lives only in the job payload. */
function bd_deploy_ticket_hash(string $ticket): string
{
    return hash('sha256', $ticket);
}

/** Mint a fresh one-shot ticket. 32 bytes of entropy, URL-safe, matching the agent's parser. */
function bd_deploy_new_ticket(): string
{
    return rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
}

/** The deployment that holds this computer now, or its most recent one, or null. Tenant-bound. */
function bd_deploy_latest_for_agent(PDO $pdo, int $agentId): ?array
{
    if ($agentId <= 0) return null;
    $st = tenant_prepare($pdo, 'SELECT ' . MP_BD_DEPLOY_COLUMNS . '
          FROM bitdefender_deployments
         WHERE tenant_id = :tenant AND agent_id = :agent
         ORDER BY state IN (\'succeeded\',\'failed\',\'canceled\',\'unknown\'), id DESC LIMIT 1');
    $st->execute(['tenant' => tenant_require(), 'agent' => $agentId]);
    $row = $st->fetch();
    return is_array($row) ? $row : null;
}

/** One deployment by id, tenant-bound. */
function bd_deploy_by_id(PDO $pdo, int $deploymentId): ?array
{
    if ($deploymentId <= 0) return null;
    $st = tenant_prepare($pdo, 'SELECT ' . MP_BD_DEPLOY_COLUMNS . '
          FROM bitdefender_deployments
         WHERE tenant_id = :tenant AND id = :id');
    $st->execute(['tenant' => tenant_require(), 'id' => $deploymentId]);
    $row = $st->fetch();
    return is_array($row) ? $row : null;
}

/** Bounded transition history for the technician's audit view. */
function bd_deploy_history(PDO $pdo, int $deploymentId, int $limit = 50): array
{
    if ($deploymentId <= 0) return [];
    $limit = max(1, min(200, $limit));
    $st = tenant_prepare($pdo, 'SELECT from_state, to_state, reason_code, actor_user_id, source, occurred_at
          FROM bitdefender_deployment_events
         WHERE tenant_id = :tenant AND deployment_id = :deployment
         ORDER BY id DESC LIMIT ' . $limit);
    $st->execute(['tenant' => tenant_require(), 'deployment' => $deploymentId]);
    $rows = $st->fetchAll();
    return is_array($rows) ? $rows : [];
}

/**
 * Create one deployment and its job, atomically.
 *
 * Order matters: the deployment row is inserted first so the job payload can name it, then
 * mp_job_insert mints the job under the tenant and agent row locks (re-proving platform,
 * capability and version at that instant), then the job id is written back. One transaction, so
 * a failure anywhere leaves neither a job without a ledger row nor a ledger row without a job.
 *
 * The unique key on the generated active_agent_id column is what actually prevents a second
 * overlapping deployment: two concurrent requests cannot both win, whatever the application
 * checked a moment earlier.
 *
 * @param array{package_ref:string,name:string,removes_competitors:string} $package
 * @param ?array $customer the approved client, with 'group' => true when several computers are installed at once
 * @param ?array{intent_id:string,intent_revision:string,allocation_id:string,protection_resource_id:string,lease_expires_at:int} $benefit
 *        The Gateway's typed bridge start for one recorded benefit intent (customer receipt path only).
 * @return array{deployment_id:int,job_id:int,ticket:string,duplicate?:bool,staff_role?:string,basis?:?string}
 */
function bd_deploy_create(
    PDO $pdo,
    int $agentId,
    array $package,
    int $userId,
    string $idempotencyKey,
    string $correlationId,
    ?array $customer = null,
    ?array $benefit = null
): array {
    $packageRef = (string)($package['package_ref'] ?? '');
    $packageName = (string)($package['name'] ?? '');
    $removes = (string)($package['removes_competitors'] ?? 'unknown');
    if ($agentId <= 0 || $userId <= 0
        || !mp_security_gateway_reference_valid($packageRef, 'package')
        || $packageName === '' || mb_strlen($packageName) > 255
        || !in_array($removes, ['yes', 'no', 'unknown'], true)
        || !mp_security_gateway_intent_id_valid($idempotencyKey, 16)
        || !mp_security_gateway_intent_id_valid($correlationId, 8)) {
        throw new InvalidArgumentException('bd_deploy_create: invalid deployment request');
    }
    if ($benefit !== null && $customer === null) {
        throw new InvalidArgumentException('bd_deploy_create: a benefit start needs the customer receipt');
    }

    $ticket = bd_deploy_new_ticket();
    $tenantId = tenant_require();
    $ownTransaction = !$pdo->inTransaction();
    if ($ownTransaction && (!$pdo->beginTransaction() || !$pdo->inTransaction())) {
        throw new RuntimeException('bd_deploy_create: could not start transaction');
    }
    try {
        // The tenant comes before the person here too, or two installations could wait for each other.
        $activeTenant = $pdo->prepare('SELECT status FROM tenants WHERE id = ? FOR UPDATE');
        $activeTenant->execute([$tenantId]);
        if ($activeTenant->fetchColumn() !== 'active') throw new MpBitdefenderDeployRefused('customer_ownership_changed');
        if ($customer !== null) {
            $owner = bd_customer_agent_owner($pdo, $agentId, true);
            if ($owner === null || !bd_customer_owner_matches($owner, $customer, bd_deploy_tenant_slug($pdo, $tenantId) ?? '')) throw new MpBitdefenderDeployRefused('customer_ownership_changed');
            $duplicate = tenant_prepare($pdo, 'SELECT ' . MP_BD_DEPLOY_COLUMNS . ' FROM bitdefender_deployments WHERE tenant_id = :tenant AND idempotency_key = :intent');
            $duplicate->execute(['tenant' => $tenantId, 'intent' => $idempotencyKey]);
            $previous = $duplicate->fetch();
            if (is_array($previous)) {
                $prior = bd_customer_sound_receipt($pdo, $previous);
                if ((int)$previous['agent_id'] !== $agentId || (int)$previous['requested_by'] !== $userId
                    || $previous['package_ref'] !== $packageRef || $prior === null
                    || !bd_customer_binding_same($prior['binding'], $customer['binding'])
                    || $prior['package']['facts_hash'] !== $package['facts_hash']) throw new MpBitdefenderDeployRefused('customer_request_changed');
                if (bd_deploy_current_actor($pdo, $userId, true) === null) throw new MpBitdefenderDeployRefused('customer_authorization_changed');
                if ($benefit !== null) mp_cbp_duplicate_guard($pdo, $benefit, (int)$previous['id']);
                if ($ownTransaction) $pdo->commit();
                return ['deployment_id' => (int)$previous['id'], 'job_id' => (int)$previous['job_id'], 'ticket' => '', 'duplicate' => true];
            }
        }
        $actor = bd_deploy_current_actor($pdo, $userId, true);
        if ($actor === null) throw new MpBitdefenderDeployRefused('customer_authorization_changed');
        // Someone may have asked for included protection since the group was checked.
        if (($customer['group'] ?? false) === true && mp_cbp_computer_included($pdo, $agentId)) throw new MpBitdefenderDeployRefused('group_included');
        // bd_customer_agent_owner locked the same agent as mp_co_agent in both customer request paths.
        // Recheck before writing anything, without calling the member feed or the allocation service.
        $basis = null;
        if ($customer !== null && $benefit === null) {
            try {
                $basis = mp_cbp_install_basis($pdo, $owner, $customer);
            } catch (MpCbpRefused $e) {
                throw new MpBitdefenderDeployRefused('customer_request_changed');
            }
            if ($basis === 'included' || (isset($customer['basis']) && $basis !== $customer['basis'])) {
                throw new MpBitdefenderDeployRefused('customer_request_changed');
            }
        }
        // An earlier link may still have an installer running. That record is back in question before anything new starts.
        if (bd_deploy_unproven_ending($pdo, $agentId) !== null) throw new MpBitdefenderDeployRefused('deployment_in_flight');
        // Someone may have answered "is this the same computer", for this computer or another one, or renamed it since the review.
        if ($customer !== null && !bd_match_review_holds($pdo, $agentId, $customer, $idempotencyKey)) throw new MpBitdefenderDeployRefused('review_changed');
        // Last check before the deployment and job: intent, physical alias, review window and the Gateway's committing lease.
        if ($benefit !== null) mp_cbp_start_guard($pdo, $benefit, $agentId, $userId, $idempotencyKey, time());
        $insert = tenant_prepare($pdo, 'INSERT INTO bitdefender_deployments
            (tenant_id, agent_id, package_ref, package_name, removes_competitors, state, state_reason,
             correlation_id, idempotency_key, requested_by, ticket_hash, created_at, updated_at)
            VALUES (:tenant, :agent, :package_ref, :package_name, :removes, \'requested\', \'\',
                    :correlation, :idempotency, :user, :ticket_hash, NOW(), NOW())');
        $insert->execute([
            'tenant' => $tenantId,
            'agent' => $agentId,
            'package_ref' => $packageRef,
            'package_name' => $packageName,
            'removes' => $removes,
            'correlation' => $correlationId,
            'idempotency' => $idempotencyKey,
            'user' => $userId,
            'ticket_hash' => bd_deploy_ticket_hash($ticket),
        ]);
        $deploymentId = (int)$pdo->lastInsertId();
        if ($deploymentId <= 0) throw new RuntimeException('bd_deploy_create: no deployment id');

        // The payload carries no URL and no command — only what the agent needs to ask for one.
        $payload = json_encode([
            'deployment_id' => $deploymentId,
            'package_ref' => $packageRef,
            'ticket' => $ticket,
        ], JSON_UNESCAPED_SLASHES);
        if (!is_string($payload)) throw new RuntimeException('bd_deploy_create: payload encode failed');

        $jobId = mp_job_insert($pdo, $agentId, $userId, bd_deploy_job_type(), $payload);

        if ($customer !== null) {
            $owner = bd_customer_agent_owner($pdo, $agentId, true);
            $slug = bd_deploy_tenant_slug($pdo, $tenantId);
            if (!str_starts_with($idempotencyKey, 'bdc-') || $owner === null || $slug === null
                || !bd_customer_binding_valid($customer['binding'] ?? null)
                || !bd_customer_owner_matches($owner, $customer, $slug)
                || bd_customer_package($package) === null) throw new MpBitdefenderDeployRefused('customer_ownership_changed');
            $bound = tenant_prepare($pdo, 'INSERT INTO bitdefender_customer_deployments
                (tenant_id, deployment_id, client_id, job_id, tenant_slug, customer_id, company_ref, mapping_revision, package_facts)
                VALUES (:tenant, :deployment, :client, :job, :slug, :customer, :company, :revision, :facts)');
            $bound->execute(['tenant' => $tenantId, 'deployment' => $deploymentId, 'client' => $owner['client_id'], 'job' => $jobId,
                'slug' => $slug, 'customer' => $customer['binding']['customer_id'], 'company' => $customer['binding']['company_ref'],
                'revision' => $customer['binding']['mapping_revision'], 'facts' => json_encode($package, JSON_THROW_ON_ERROR)]);
            if ($benefit !== null) mp_cbp_record_start($pdo, $benefit, $deploymentId, $jobId);
            // Kept to notice later that this computer got another name after its approval.
            elseif (isset($customer['evidence']) && bd_recovery_storage_ready($pdo) && bd_match_saved_review($pdo, $idempotencyKey) === null) {
                bd_match_save_review($pdo, $idempotencyKey, $customer['evidence']);
            }
        } elseif (str_starts_with($idempotencyKey, 'bdc-')) {
            throw new MpBitdefenderDeployRefused('customer_mapping_changed');
        }

        $link = tenant_prepare($pdo, 'UPDATE bitdefender_deployments
               SET job_id = :job, state = \'authorized\', updated_at = NOW()
             WHERE tenant_id = :tenant AND id = :id AND state = \'requested\'');
        $link->execute(['job' => $jobId, 'tenant' => $tenantId, 'id' => $deploymentId]);
        if ($link->rowCount() !== 1) {
            throw new RuntimeException('bd_deploy_create: deployment could not be authorized');
        }
        bd_deploy_record_event($pdo, $deploymentId, 'requested', 'authorized', '', $userId, 'portal');

        if ($ownTransaction && !$pdo->commit()) {
            throw new RuntimeException('bd_deploy_create: commit failed');
        }
        return ['deployment_id' => $deploymentId, 'job_id' => $jobId, 'ticket' => $ticket, 'staff_role' => $actor['role'], 'basis' => $basis];
    } catch (Throwable $e) {
        if ($ownTransaction && $pdo->inTransaction()) $pdo->rollBack();
        // A duplicate on the active-agent unique key is the containment rule firing, not a bug.
        if ($e instanceof PDOException && (string)$e->getCode() === '23000') {
            throw new MpBitdefenderDeployRefused('deployment_in_flight');
        }
        throw $e;
    }
}

/** Append one transition to the history. Reason codes only; never agent or provider text. */
function bd_deploy_record_event(
    PDO $pdo,
    int $deploymentId,
    string $from,
    string $to,
    string $reason,
    ?int $userId,
    string $source
): void {
    $st = tenant_prepare($pdo, 'INSERT INTO bitdefender_deployment_events
        (tenant_id, deployment_id, from_state, to_state, reason_code, actor_user_id, source, occurred_at)
        VALUES (:tenant, :deployment, :from_state, :to_state, :reason, :user, :source, NOW())');
    $st->execute([
        'tenant' => tenant_require(),
        'deployment' => $deploymentId,
        'from_state' => $from,
        'to_state' => $to,
        'reason' => bd_deploy_event_reason($reason),
        'user' => $userId,
        'source' => in_array($source, ['portal', 'agent', 'reconcile'], true) ? $source : 'portal',
    ]);
}

/**
 * Move one deployment to a new state, refusing any transition the pure contract forbids.
 *
 * The `state = :from` guard is load-bearing: it makes the transition a compare-and-swap, so two
 * concurrent reporters cannot both apply a move from the same starting state.
 */
function bd_deploy_transition(
    PDO $pdo,
    int $deploymentId,
    string $to,
    string $reason = '',
    ?int $userId = null,
    string $source = 'portal'
): bool {
    $row = bd_deploy_by_id($pdo, $deploymentId);
    if ($row === null) return false;
    $from = (string)$row['state'];
    if (!bd_deploy_transition_allowed($from, $to)) return false;

    $st = tenant_prepare($pdo, 'UPDATE bitdefender_deployments
           SET state = :to, state_reason = :reason, updated_at = NOW()
         WHERE tenant_id = :tenant AND id = :id AND state = :from');
    $st->execute([
        'to' => $to,
        'reason' => mb_substr($reason, 0, 80),
        'tenant' => tenant_require(),
        'id' => $deploymentId,
        'from' => $from,
    ]);
    if ($st->rowCount() !== 1) return false;
    bd_deploy_record_event($pdo, $deploymentId, $from, $to, $reason, $userId, $source);
    return true;
}

/**
 * Atomically consume the one-shot ticket for one deployment on behalf of one authenticated agent.
 *
 * Everything that makes this safe is in the WHERE clause. The ticket must hash to the stored
 * value, the deployment must belong to this tenant AND this agent, it must still be in the state
 * that expects a link, and link_delivered_at must still be NULL. A replay updates zero rows.
 *
 * The comparison is done in SQL against a hash rather than by reading the stored hash into PHP
 * and comparing there, so there is no window between the check and the consumption.
 */
function bd_deploy_consume_ticket(PDO $pdo, int $deploymentId, int $agentId, string $ticket): bool
{
    if ($deploymentId <= 0 || $agentId <= 0 || $ticket === '') return false;
    $st = tenant_prepare($pdo, 'UPDATE bitdefender_deployments
           SET link_delivered_at = NOW(), state = \'delivered\', updated_at = NOW()
         WHERE tenant_id = :tenant AND id = :id AND agent_id = :agent
           AND ticket_hash = :ticket_hash
           AND link_delivered_at IS NULL
           AND state IN (\'authorized\', \'link_acquired\')');
    $st->execute([
        'tenant' => tenant_require(),
        'id' => $deploymentId,
        'agent' => $agentId,
        'ticket_hash' => bd_deploy_ticket_hash($ticket),
    ]);
    return $st->rowCount() === 1;
}

/** Mark that the gateway issued a link, without storing it. */
function bd_deploy_mark_link_issued(PDO $pdo, int $deploymentId): void
{
    $st = tenant_prepare($pdo, 'UPDATE bitdefender_deployments
           SET link_issued_at = NOW(), state = \'link_acquired\', updated_at = NOW()
         WHERE tenant_id = :tenant AND id = :id AND state = \'authorized\'');
    $st->execute(['tenant' => tenant_require(), 'id' => $deploymentId]);
}

/** Record the installer's exit code alongside a terminal or waiting state. */
function bd_deploy_record_exit_code(PDO $pdo, int $deploymentId, ?int $exitCode): void
{
    if ($exitCode !== null && ($exitCode < -2147483648 || $exitCode > 2147483647)) return;
    $st = tenant_prepare($pdo, 'UPDATE bitdefender_deployments
           SET installer_exit_code = :code, updated_at = NOW()
         WHERE tenant_id = :tenant AND id = :id');
    $st->execute(['code' => $exitCode, 'tenant' => tenant_require(), 'id' => $deploymentId]);
}

/** Attach the reconciled provider endpoint and how confident the match was. */
function bd_deploy_record_match(PDO $pdo, int $deploymentId, array $match, bool $onlyIfUnlinked = false): bool
{
    $confidence = (string)($match['confidence'] ?? 'none');
    $endpointRef = $match['endpoint_ref'] ?? null;
    if (!in_array($confidence, bd_deploy_match_confidences(), true)) return false;
    if ($endpointRef !== null && !mp_security_gateway_reference_valid($endpointRef, 'endpoint')) return false;
    // The unlinked-only form is what page-load reconciliation and a person's confirmation use:
    // whichever writer lands second finds the row already linked and changes nothing.
    $st = tenant_prepare($pdo, 'UPDATE bitdefender_deployments
           SET endpoint_ref = :ref, match_confidence = :confidence, updated_at = NOW()
         WHERE tenant_id = :tenant AND id = :id' . ($onlyIfUnlinked ? ' AND endpoint_ref IS NULL
           AND state IN (\'pending_verification\',\'reboot_required\',\'awaiting_enrollment\',\'policy_applied\',\'edr_active\',\'modules_active\')' : ''));
    $st->execute([
        'ref' => $endpointRef,
        'confidence' => $confidence,
        'tenant' => tenant_require(),
        'id' => $deploymentId,
    ]);
    return $st->rowCount() === 1;
}

/**
 * Walk an agent-reported target through every step it implies (bd_deploy_agent_steps), one
 * compare-and-swap transition per step, the reason on the last. True when the row reached it.
 */
function bd_deploy_walk(PDO $pdo, int $deploymentId, string $target, string $reason, string $source): bool
{
    $row = bd_deploy_by_id($pdo, $deploymentId);
    if ($row === null) return false;
    $steps = bd_deploy_agent_steps((string)$row['state'], $target);
    if ($steps === []) return false;
    $last = count($steps) - 1;
    foreach ($steps as $index => $to) {
        if (!bd_deploy_transition($pdo, $deploymentId, $to, $index === $last ? $reason : '', null, $source)) return false;
    }
    return true;
}

/**
 * Recover a deployment the agent's own reports never settled, from its job (bd_deploy_investigate).
 * The job result is the agent's final report (it writes "outcome=<code>" there so the portal can
 * reconcile); the exit code is copied if the live report never recorded it. This can reach nothing
 * beyond reboot_required / awaiting_enrollment / pending_verification: provider evidence alone moves
 * a deployment from there, and nothing here can reach succeeded.
 */
function bd_deploy_recover_from_job(PDO $pdo, array $deployment): array
{
    return bd_deploy_state_in_flight((string)$deployment['state']) ? bd_deploy_investigate($pdo, $deployment) : $deployment;
}

/**
 * Every (agent_id, endpoint_ref) this tenant's ledger holds — what the provider's mapping flag cannot
 * tell us — plus every record a person said is that same computer, in one company or in all of them.
 * proven: a person confirmed the link or Bitdefender's evidence did, so it is more than a shared name, and a
 * later rename or a second computer with this name does not undo it. Only this computer's answer "old record" does.
 * An archived computer owns nothing: a computer that enrolled again has a new row here, and its record with
 * Bitdefender must be a question for that row, not the property of the old one.
 *
 * @return list<array{agent_id:int,endpoint_ref:string,proven:bool}>
 */
function bd_deploy_ledger_links(PDO $pdo, ?string $companyRef = null): array
{
    return bd_deploy_links_from(bd_deploy_linked_installations($pdo), bd_match_decision_rows($pdo), $companyRef);
}

/** Every installation here that has a record, except on archived computers. */
function bd_deploy_linked_installations(PDO $pdo): array
{
    $st = tenant_prepare($pdo, 'SELECT d.agent_id, d.endpoint_ref, d.state, d.match_confidence FROM bitdefender_deployments d
         JOIN agents a ON a.id = d.agent_id AND a.tenant_id = :agent_tenant
         WHERE d.tenant_id = :tenant AND d.endpoint_ref IS NOT NULL AND a.is_archived = 0');
    $st->execute(['tenant' => tenant_require(), 'agent_tenant' => tenant_require()]);
    return $st->fetchAll(PDO::FETCH_ASSOC);
}

/** bd_deploy_ledger_links() from those installations and the staff answers, for a caller that has read both. */
function bd_deploy_links_from(array $installations, array $answers, ?string $companyRef): array
{
    $links = $old = [];
    foreach ($answers as $row) {
        if ($row['decision'] === 'old_record') $old[$row['agent_id']][$row['endpoint_ref']] = true;
        elseif ($companyRef === null || $row['company_ref'] === $companyRef) $links[] = ['agent_id' => $row['agent_id'], 'endpoint_ref' => $row['endpoint_ref'], 'proven' => true];
    }
    foreach ($installations as $row) {
        if (isset($old[(int)$row['agent_id']][$row['endpoint_ref']])) continue;
        $links[] = ['agent_id' => (int)$row['agent_id'], 'endpoint_ref' => (string)$row['endpoint_ref'],
            'proven' => $row['match_confidence'] === 'confirmed' || in_array($row['state'], ['policy_applied', 'edr_active', 'modules_active', 'succeeded'], true)];
    }
    return $links;
}

/**
 * True when another Milepost agent in this tenant carries the same hostname. Two agents answering
 * to one name means a provider endpoint of that name could be either of them, so the rule asks.
 * Archived agents count: their endpoint may still be in the provider's list.
 */
function bd_deploy_hostname_shared(PDO $pdo, array $agentRow): bool
{
    $hostname = trim((string)($agentRow['hostname'] ?? ''));
    if ($hostname === '') return false;
    // `agents` is not a seam-registered table (tenant_prepare refuses a statement that touches
    // none), so this is the tree's agents-only read pattern: a direct prepare that still carries
    // the explicit tenant predicate. portal/tests/bitdefender_deploy_store_seam_test.php holds
    // every statement in this file to that rule.
    $st = $pdo->prepare('SELECT COUNT(*) FROM agents
         WHERE tenant_id = :tenant AND id <> :id AND LOWER(hostname) = LOWER(:hostname)');
    $st->execute(['tenant' => tenant_require(), 'id' => (int)($agentRow['id'] ?? 0), 'hostname' => $hostname]);
    return (int)$st->fetchColumn() > 0;
}

/**
 * Milepost itself cannot be sure when another agent shares the hostname or when the provider
 * listing hit its cap (a competitor may be missing from a truncated list). Either way the rule
 * must ask rather than guess.
 */
function bd_deploy_must_ask(PDO $pdo, array $agentRow, array $listing): bool
{
    return bd_deploy_hostname_shared($pdo, $agentRow) || count($listing) >= MP_SECURITY_GATEWAY_MAX_ENDPOINTS;
}

/** What the account's list says about this computer as it is now. Milepost's own ledger outranks the provider's mapping flag. */
function bd_deploy_account_match(PDO $pdo, array $computer, array $listing): array
{
    $unsure = bd_match_account_unsure($pdo, (int)$computer['id']);
    // After a rejection an earlier link decides nothing either. A person sees that record as a choice again.
    $endpoints = bd_match_items($pdo, (int)$computer['id'], $listing, null, !$unsure);
    $mustAsk = $unsure || bd_deploy_must_ask($pdo, $computer, $listing);
    return bd_deploy_match_confidence($computer, $endpoints, $mustAsk) + ['endpoints' => $endpoints, 'must_ask' => $mustAsk];
}

/** Is this record still the computer as it is now: proven earlier, mapped by Bitdefender, or the only one with its name? */
function bd_deploy_record_is_computer(PDO $pdo, array $computer, array $record): bool
{
    $seen = bd_deploy_match_candidates($computer, bd_match_items($pdo, (int)$computer['id'], [$record], null));
    return $seen['owned'] !== null || ($seen['name'] !== [] && !bd_deploy_hostname_shared($pdo, $computer));
}

/**
 * Advance one deployment from the provider's own evidence.
 *
 * Runs on page load, so it is built to be safe to repeat: the match record only ever fills an
 * empty link, and every state move is the compare-and-swap in bd_deploy_transition, so two
 * loads racing each other cannot double-apply a step. It only reads from the provider; it never
 * asks the provider to do anything. A name alone is never kept: a record becomes the link only
 * together with evidence from after this installation started, for the computer as it is then.
 *
 * The two readers are injected so the decision path is exercised without a gateway:
 *   $readEndpoints(string $slug): array              — bd_deploy_account_list shape
 *   $readEndpoint(string $slug, string $ref): array  — mp_security_gateway_read_endpoint shape
 *
 * @return array{deployment:array,endpoint:?array,choices:list<array>,advanced:list<string>}
 */
function bd_deploy_reconcile(
    PDO $pdo,
    array $agentRow,
    array $deployment,
    string $slug,
    callable $readEndpoints,
    callable $readEndpoint,
    ?callable $readCustomer = null
): array {
    $id = (int)$deployment['id'];
    $state = (string)$deployment['state'];
    $result = ['deployment' => $deployment, 'endpoint' => null, 'choices' => [], 'advanced' => []];
    if (!in_array($state, bd_deploy_reconcile_states(), true)) return $result;
    if (bd_customer_deployment($deployment)) return bd_customer_reconcile($pdo, $agentRow, $deployment, $slug, $readCustomer);

    $agentId = (int)$agentRow['id'];
    try {
        $ref = $deployment['endpoint_ref'] ?? null;
        if (is_string($ref) && bd_match_account_unsure($pdo, $agentId, $deployment)) {
            // Linked by name alone, or before staff rejected a record with this name. A person chooses again.
            bd_deploy_with_evidence_locks($pdo, $deployment, static function (array $computer, array $current) use ($pdo, $id, $agentId): void {
                if (bd_match_account_unsure($pdo, $agentId, $current)) bd_deploy_clear_unverified_match($pdo, $id);
            });
            $result['deployment'] = $deployment = bd_deploy_by_id($pdo, $id) ?? $deployment;
            $ref = $deployment['endpoint_ref'] ?? null;
        }
        $listing = [];
        if (!is_string($ref) || !mp_security_gateway_reference_valid($ref, 'endpoint')) {
            $read = $readEndpoints($slug);
            if (($read['ok'] ?? false) !== true || !is_array($read['data'] ?? null)) return $result;
            $listing = $read['data'];
            $ref = null;
            // Bitdefender took its time to answer, so the computer and the answers are read again under locks.
            bd_deploy_with_evidence_locks($pdo, $deployment, static function (array $computer, array $current) use ($pdo, $id, $listing, &$ref, &$result): void {
                // Someone else linked it meanwhile: the next check starts from that link.
                if ($current['endpoint_ref'] !== null) return;
                $match = bd_deploy_account_match($pdo, $computer, $listing);
                if (bd_deploy_match_autolink($match)) { $ref = (string)$match['endpoint_ref']; return; }
                // Unsure, or nothing yet. Record "low" once so the page can ask; never pick one.
                if ($match['confidence'] === 'low' && (string)$current['match_confidence'] !== 'low') bd_deploy_record_match($pdo, $id, $match, true);
                $result['choices'] = bd_deploy_match_choices($computer, $match['endpoints'], $match['must_ask']);
            });
            $result['deployment'] = bd_deploy_by_id($pdo, $id) ?? $deployment;
            if ($ref === null) return $result;
        }

        $detail = $readEndpoint($slug, $ref);
        // The Gateway still answers for a linked record that Bitdefender lost, with details that are not current.
        $read = ($deployment['endpoint_ref'] ?? null) === $ref && ($detail['data']['detail_state'] ?? null) !== 'complete'
            && (($detail['ok'] ?? false) === true || ($detail['error'] ?? null) === 'not_found') ? $readEndpoints($slug) : [];
        if (($read['complete'] ?? false) === true && !in_array($ref, array_column($read['data'], 'endpoint_ref'), true)) {
            // Gone from the latest complete list too, so it can prove nothing any more. The next check looks again.
            bd_deploy_with_evidence_locks($pdo, $deployment, static function (array $computer, array $current) use ($pdo, $id, $ref): void {
                if ($current['endpoint_ref'] !== $ref) return;
                bd_deploy_clear_unverified_match($pdo, $id);
                if (in_array($current['state'], ['policy_applied', 'edr_active', 'modules_active'], true)) bd_deploy_apply($pdo, $id, ['pending_verification', 'record_gone'], 'reconcile');
            });
        } elseif (($detail['ok'] ?? false) === true && is_array($detail['data'] ?? null)) {
            bd_deploy_with_evidence_locks($pdo, $deployment, static function (array $computer, array $current) use ($pdo, $id, $agentId, $listing, $ref, $detail, &$result): void {
                $linked = $current['endpoint_ref'];
                $record = $detail['data'];
                // No link outlives a later rejection, and a record found by its name must still be the only answer.
                if (($linked !== null && $linked !== $ref) || bd_match_account_unsure($pdo, $agentId, $current)
                    || ($linked === null && bd_deploy_account_match($pdo, $computer, $listing)['endpoint_ref'] !== $ref)) return;
                if ($current['match_confidence'] !== 'confirmed' && !bd_deploy_record_is_computer($pdo, $computer, $record)) {
                    // Earlier versions kept a name as the link. That name is not this computer's any more, so look again.
                    if ($linked !== null && in_array($current['state'], ['pending_verification', 'reboot_required', 'awaiting_enrollment'], true)) bd_deploy_clear_unverified_match($pdo, $id);
                    return;
                }
                $result['endpoint'] = $record;
                // What Bitdefender saw before this installation says nothing about it.
                if (!bd_deploy_record_seen_since($record, (string)$current['created_at'])) return;
                $steps = bd_deploy_reconcile_steps((string)$current['state'], bd_deploy_evidence_state($record));
                if ($linked === null && array_diff($steps, ['awaiting_enrollment']) !== []) {
                    if (!bd_deploy_record_match($pdo, $id, ['confidence' => 'high', 'endpoint_ref' => $ref], true)) return;
                    bd_deploy_record_event($pdo, $id, $current['state'], $current['state'], 'endpoint_matched', null, 'reconcile');
                }
                foreach ($steps as $to) {
                    if (!bd_deploy_transition($pdo, $id, $to, bd_deploy_reconcile_reason($to), null, 'reconcile')) break;
                    $result['advanced'][] = $to;
                }
            });
        }
    } catch (BdMatchAnswersUnavailable) { /* Without the staff answers no record may prove anything. */ }
    $result['deployment'] = bd_deploy_by_id($pdo, $id) ?? $deployment;
    return $result;
}

/**
 * The gateway tenant slug for one Milepost tenant id, or null.
 *
 * `tenants` is the registry OF tenants, not tenant-owned data, so it is deliberately outside
 * tenant_scoped_tables() and this read uses a plain prepare. The id is never taken from a
 * request: callers pass the id from a row they already resolved under the tenant boundary.
 */
function bd_deploy_tenant_slug(PDO $pdo, int $tenantId): ?string
{
    if ($tenantId <= 0) return null;
    $st = $pdo->prepare('SELECT slug FROM tenants WHERE id = ? AND status = ?');
    if (!$st instanceof PDOStatement || $st->execute([$tenantId, 'active']) !== true) return null;
    $slug = $st->fetchColumn();
    return is_string($slug) && mp_security_gateway_tenant_valid($slug) ? $slug : null;
}

/** The deployment attached to one job, for one authenticated agent. Tenant- and agent-bound. */
function bd_deploy_for_job(PDO $pdo, int $agentId, int $jobId): ?array
{
    if ($agentId <= 0 || $jobId <= 0) return null;
    $st = tenant_prepare($pdo, 'SELECT ' . MP_BD_DEPLOY_COLUMNS . '
          FROM bitdefender_deployments
         WHERE tenant_id = :tenant AND agent_id = :agent AND job_id = :job
         LIMIT 1');
    $st->execute(['tenant' => tenant_require(), 'agent' => $agentId, 'job' => $jobId]);
    $row = $st->fetch();
    return is_array($row) ? $row : null;
}

/** Local deployment gate shared by the computer page and its provider-backed panel. */
function bd_deploy_allowed_tenant_slug(PDO $pdo, ?array $rawConfig): ?string
{
    $config = mp_security_gateway_deploy_config($rawConfig);
    if ($config === null) return null;

    $slug = bd_deploy_tenant_slug($pdo, tenant_require());
    return $slug !== null && mp_security_gateway_tenant_allowed($slug, $config) ? $slug : null;
}

/**
 * Everything the endpoint page needs to render the Bitdefender section, in one read.
 *
 * Returns `null` when deployment controls are unavailable: the gate is off, the identity is
 * incomplete, or this tenant is not allowlisted. The page can still explain the next step.
 *
 * The package catalogue is fetched from the gateway on render. That is deliberate: a package the
 * technician can see is one the gateway will still resolve a moment later, and a stale browser
 * cannot offer one that has since been retired.
 *
 * A caller supplying $clientRead has already checked the companies list. In that case,
 * a null $clientBound means the caller could not tell whether the client is linked.
 *
 * $packagesRead comes with $clientRead: one read of both lists serves every computer of a group, and this
 * computer asks for neither again.
 *
 * @return array{
 *   packages:list<array<string,mixed>>, eligibility:array{ok:bool,reason:string},
 *   deployment:?array<string,mixed>, history:list<array<string,mixed>>,
 *   catalogue_error:?string, may_request:bool, is_admin:bool, may_review_client:bool, protection:array
 * }|null
 */
function bd_deploy_page_context(PDO $pdo, array $agentRow, array $user, ?array $rawConfig = null,
    ?callable $transport = null, ?array $clientRead = null, ?array $protection = null, ?bool $clientBound = null,
    ?array $packagesRead = null): ?array
{
    if ($rawConfig === null) {
        $configured = cfg('security_gateway', []);
        $rawConfig = is_array($configured) ? $configured : [];
    }
    $slug = bd_deploy_allowed_tenant_slug($pdo, $rawConfig);
    if ($slug === null) return null;

    // An installation an earlier version closed without proof still holds this computer, so it is open again first.
    bd_deploy_reopen_unproven($pdo, (int)$agentRow['id']);
    $deployment = bd_deploy_latest_for_agent($pdo, (int)$agentRow['id']);

    // A deployment past the install is reconciled first: the provider's evidence is what moves
    // it, and only that evidence can close it. The page shows what the ledger says afterwards.
    $providerEndpoint = null;
    $choices = [];
    $readCustomer = $packagesRead === null
        ? static fn(string $tenant, string $customerId): array => bd_customer_read($tenant, $customerId, 'endpoints', $rawConfig, $transport)
        : static fn(string $tenant, string $customerId): array => ($clientRead['binding']['customer_id'] ?? null) === $customerId ? $clientRead : ['ok' => false];
    // A deployment the agent's progress reports never settled is recovered from its job first, so
    // the provider reconcile below can pick it up in the same request.
    if ($deployment !== null && bd_deploy_state_in_flight((string)$deployment['state'])) {
        $deployment = bd_deploy_recover_from_job($pdo, $deployment);
    }
    if ($deployment !== null && in_array((string)$deployment['state'], bd_deploy_reconcile_states(), true)) {
        $reconciled = bd_deploy_reconcile(
            $pdo,
            $agentRow,
            $deployment,
            $slug,
            static fn(string $tenant): array => bd_deploy_account_list($tenant, $rawConfig, $transport),
            static fn(string $tenant, string $ref): array => mp_security_gateway_read_endpoint($tenant, $ref, $rawConfig, $transport),
            $readCustomer
        );
        $deployment = $reconciled['deployment'];
        $providerEndpoint = $reconciled['endpoint'];
        $choices = $reconciled['choices'];
    }
    $history = $deployment === null ? [] : bd_deploy_history($pdo, (int)$deployment['id'], 25);

    // Which part of the package keeps an installation open.
    $missingParts = null;
    if ($providerEndpoint !== null && in_array($deployment['state'], BD_MISSING_PARTS_STATES, true)) {
        $receipt = bd_customer_sound_receipt($pdo, $deployment);
        if ($receipt !== null) $missingParts = bd_customer_missing_parts($providerEndpoint, $receipt, $deployment);
    }

    // Provider evidence for THIS device, when the gateway already knows it. A device the provider
    // has never seen is eligible; one it reports on is never reinstalled over.
    $endpointRef = $deployment['endpoint_ref'] ?? null;
    $unsettled = false;
    if ($providerEndpoint === null && is_string($endpointRef) && mp_security_gateway_reference_valid($endpointRef, 'endpoint')) {
        $receipt = bd_customer_sound_receipt($pdo, $deployment);
        $detail = match (true) {
            !bd_customer_deployment($deployment) => mp_security_gateway_read_endpoint($slug, $endpointRef, $rawConfig, $transport),
            $receipt === null => ['ok' => false],
            default => bd_customer_current_endpoint($pdo, $deployment, $receipt, $slug, $rawConfig, $readCustomer),
        };
        if (($detail['ok'] ?? false) === true && is_array($detail['data'] ?? null)) {
            $providerEndpoint = $detail['data'];
        }
        // An old record, or one nobody could read, decides last: the list it belongs to may not show this computer any more.
        $unsettled = ($providerEndpoint['protection_state'] ?? 'stale') === 'stale';
    }

    $eligibility = bd_deploy_eligibility($agentRow, $unsettled ? null : $providerEndpoint, $deployment);
    $customer = null;
    $matchQuestion = [];
    require_once __DIR__ . '/bitdefender_customers.php';
    $packages = [];
    $catalogueError = null;
    if (mp_bd_customer_deployment_pending($rawConfig, $slug)) {
        $owner = bd_customer_storage_ready($pdo) ? bd_customer_agent_owner($pdo, (int)$agentRow['id']) : null;
        $catalogue = $owner === null ? ['ok' => false] : ($packagesRead
            ?? bd_customer_read($slug, $owner['suite_customer_id'], 'packages', $rawConfig, $transport));
        $inventory = $owner === null ? ['ok' => false] : ($clientRead
            ?? bd_customer_read($slug, $owner['suite_customer_id'], 'endpoints', $rawConfig, $transport));
        if (!empty($inventory['ok']) && ($inventory['binding']['customer_id'] ?? null) !== $owner['suite_customer_id']) {
            $inventory = ['ok' => false, 'error' => 'invalid_response'];
        }
        // The client page already checked the catalogue, even when it could not read it.
        if ($clientBound === null && $clientRead === null && $owner !== null
            && (mp_bd_customer_failure_ambiguous($catalogue) || mp_bd_customer_failure_ambiguous($inventory))) {
            $clientBound = mp_bd_customer_bound($slug, $owner['suite_customer_id'], $rawConfig, $transport);
        }
        $reason = bd_customer_evidence_reason($owner, $catalogue, $inventory, $clientBound);
        if ($reason !== null) {
            $eligibility = ['ok' => false, 'reason' => $reason];
        } else {
            $packages = $catalogue['data'];
            $company = $catalogue['binding']['company_ref'];
            try {
                $match = bd_match_result($pdo, $agentRow, $inventory['data'], $company,
                    ($deployment['state'] ?? '') === 'pending_verification' ? $deployment['endpoint_ref'] : null);
                $customer = ['binding' => $catalogue['binding'], 'client_id' => (int)$owner['client_id'], 'owner' => $owner,
                    // What this verdict was based on. The review keeps it, and the creation locks compare it again.
                    'evidence' => $match['evidence']];
                $eligibility = bd_deploy_catalogue_eligibility($eligibility, $packages, $match['candidates']);
                $matchQuestion = bd_match_question($match, $deployment);
            } catch (BdMatchAnswersUnavailable) {
                $eligibility = ['ok' => false, 'reason' => 'customer_evidence_unavailable'];
            }
        }
    } elseif ($eligibility['ok']) {
        $catalogue = mp_security_gateway_read_packages($slug, $rawConfig, $transport);
        if (($catalogue['ok'] ?? false) === true && is_array($catalogue['data'] ?? null)) {
            $packages = $catalogue['data'];
            $eligibility = bd_deploy_catalogue_eligibility($eligibility, $packages);
        } else {
            $catalogueError = mp_security_gateway_safe_code($catalogue['error'] ?? null) ?? 'unavailable';
        }
    }
    if ($unsettled && $eligibility['ok']) {
        $reason = bd_deploy_old_record_reason($pdo, $agentRow, $deployment, $customer['owner']['suite_customer_id'] ?? null, $slug, $rawConfig, $transport);
        if ($reason !== null) $eligibility = ['ok' => false, 'reason' => $reason];
        else $providerEndpoint = null;
    }

    if ($protection === null) {
        require_once __DIR__ . '/bitdefender_protection_store.php';
        $id = (int)$agentRow['id'];
        $clientId = (int)($agentRow['client_id'] ?? 0);
        $local = mp_bd_protection_local($pdo, $clientId, $id);
        $report = isset($owner, $inventory) ? mp_bd_protection_from_read($owner, $inventory, bound: $clientBound)
            : mp_bd_protection_from_read($clientId ? ['id' => $clientId] : null, []);
        [$report, $account] = $local['agents'] ? mp_bd_protection_sources($report, $slug, $rawConfig, $transport) : [$report, null];
        $protection = mp_bd_protection_client($local, $report, $account, tenant_require())['computers'][$id]
            ?? mp_bd_protection_status(['report' => ['state' => 'unavailable']]);
    }

    $roleAllowed = bd_deploy_role_allowed($user, $rawConfig);
    $customerConfig = mp_bd_customer_config($rawConfig);
    $settings = $automaticName = null;
    if ($customer !== null) {
        require_once __DIR__ . '/bitdefender_auto_provision.php';
        try {
            $settings = mp_bd_edr_settings($pdo, $customer['client_id']);
            $settings['package_state'] = tenant_query($pdo, "SELECT r.state FROM bitdefender_provision_requests r
                JOIN clients c ON c.id = r.client_id AND c.tenant_id = r.tenant_id
                WHERE r.tenant_id = ? AND r.client_id = ? AND r.kind = 'package'",
                [tenant_require(), $customer['client_id']])->fetchColumn();
            $clientName = tenant_query($pdo, 'SELECT name FROM clients WHERE tenant_id = ? AND id = ?', [tenant_require(), $customer['client_id']])->fetchColumn();
            if (is_string($clientName)) $automaticName = mp_bd_auto_row_package_name(['name' => $clientName] + $settings);
        } catch (PDOException) {
            // An unreadable choice leaves the full catalogue available. An unreadable queue only hides the progress notice.
            // Either way only a recorded package can be the standard one.
        }
    }
    $offers = mp_bd_edr_package_offers($packages, $settings, $automaticName);
    return $offers + [
        'protection' => $protection,
        'customer' => $customer,
        'eligibility' => $eligibility,
        'deployment' => $deployment,
        'history' => $history,
        'catalogue_error' => $catalogueError,
        'provider_endpoint' => $providerEndpoint,
        'missing_parts' => $missingParts,
        // Authorized admin or tech, gate on, eligible, with a currently offered package.
        'may_request' => $roleAllowed && $eligibility['ok'] && $offers['packages'] !== [],
        'is_admin' => ($user['role'] ?? '') === 'admin',
        'may_review_client' => $roleAllowed && $customerConfig !== null && mp_security_gateway_tenant_allowed($slug, $customerConfig),
        // Founder ruling: ask when unsure. Only an authorized admin or tech may choose.
        'match_choices' => $choices,
        'match_question' => $roleAllowed ? $matchQuestion : [],
        'may_settle' => $roleAllowed && ($deployment['state'] ?? '') === 'pending_verification',
        'may_confirm_match' => bd_deploy_role_allowed($user, $rawConfig) && $choices !== [],
    ];
}

/** Keep the operator's refusal even when the audit store is unavailable. */
function bd_deploy_refuse(array $user, array $agentRow, string $code, ?string $message = null, ?string $sub = null): array
{
    try {
        $detail = 'reason=' . bd_deploy_refusal_code($code);
        if ($code === 'benefit_refused' && $sub !== null && preg_match('/^[a-z][a-z0-9_]{0,63}$/D', $sub)) {
            $detail .= ' sub=' . $sub;
        }
        audit(isset($user['id']) ? (int)$user['id'] : null, isset($agentRow['id']) ? (int)$agentRow['id'] : null,
            'bitdefender_deploy_refused', $detail);
    } catch (Throwable) {
        // The request is still refused.
    }
    return ['err', $message ?? bd_deploy_reason_text($code)];
}

/**
 * Handle one submitted deployment request. Returns a [level, message] flash pair, and for an accepted installation
 * what became of it: 'started', 'recorded' (this review started it before) or 'not_needed' (nothing was started).
 *
 * The browser's package reference is never trusted. It must still be present in the catalogue the
 * gateway returns right now, and the name and competitor-removal fact that get recorded come from
 * THAT response rather than from the form. A stale or forged reference therefore cannot smuggle a
 * different package, and cannot record a reassuring warning for a package that does remove things.
 *
 * $clientReads are the lists a group read a moment ago for all its computers, instead of one live read each.
 *
 * @param ?array{packages:array,endpoints:array} $clientReads
 * @return array{0:string,1:string,2?:string}
 */
function bd_deploy_handle_request(
    PDO $pdo,
    array $agentRow,
    array $user,
    array $post,
    ?array $rawConfig = null,
    ?callable $transport = null,
    ?array $clientReads = null
): array {
    if ($rawConfig === null) {
        $configured = cfg('security_gateway', []);
        $rawConfig = is_array($configured) ? $configured : [];
    }
    if (!bd_deploy_role_allowed($user, $rawConfig)) {
        return bd_deploy_refuse($user, $agentRow, 'role_not_allowed', 'Only an admin or technician can install Bitdefender on a computer.');
    }
    if (!is_string($post['confirm'] ?? null) || !hash_equals(bd_deploy_confirmation(), trim($post['confirm']))) {
        return bd_deploy_refuse($user, $agentRow, 'confirmation_mismatch');
    }
    $packageRef = $post['package_ref'] ?? null;
    if (!mp_security_gateway_reference_valid($packageRef, 'package')) {
        return bd_deploy_refuse($user, $agentRow, 'package_ref_invalid', 'Choose an installation package.');
    }

    // The screens' protection verdict decides nothing here, so its reads are skipped.
    $context = $clientReads === null ? bd_deploy_page_context($pdo, $agentRow, $user, $rawConfig,
        mp_security_gateway_within(mp_security_gateway_deadline(BD_DEPLOY_SUBMIT_SECONDS), $transport), protection: [])
        : bd_deploy_page_context($pdo, $agentRow, $user, $rawConfig, $transport, $clientReads['endpoints'], protection: [], packagesRead: $clientReads['packages']);
    if ($context === null) {
        return bd_deploy_refuse($user, $agentRow, 'tenant_not_enabled');
    }
    if (!bd_request_still_allowed($pdo, $user)) return bd_deploy_refuse($user, $agentRow, 'customer_authorization_changed');
    if (!$context['eligibility']['ok'] && !($context['customer'] !== null && $context['eligibility']['reason'] === 'deployment_in_flight')) {
        return bd_deploy_refuse($user, $agentRow, $context['eligibility']['reason'], bd_deploy_reason_text($context['eligibility']['reason']));
    }
    $chosen = null;
    foreach ($context['packages'] as $package) {
        if (hash_equals((string)$package['package_ref'], $packageRef)) { $chosen = $package; break; }
    }
    if ($chosen === null) {
        return bd_deploy_refuse($user, $agentRow, 'package_not_offered', 'That installation package is no longer offered. Refresh the page and choose again.');
    }

    $review = null;
    if ($context['customer'] !== null) {
        $session = $_SESSION ?? [];
        $token = $post['review_token'] ?? null;
        $now = time();
        $review = bd_customer_review_selection($session, $token, $context['customer']['owner'], $context['customer']['binding'], $chosen, $now,
            $context['customer']['evidence']);
        if ($review === null) {
            return bd_deploy_refuse($user, $agentRow, bd_customer_review_refusal($session, $token, $now));
        }
        if ($context['eligibility']['reason'] === 'deployment_in_flight'
            && ($context['deployment']['idempotency_key'] ?? '') !== $review['idempotency_key']) {
            return bd_deploy_refuse($user, $agentRow, 'deployment_in_flight', bd_deploy_reason_text('deployment_in_flight'));
        }
        // Only a staff install without a request skips the existing benefit context check.
        // An included request must never fall through to an ordinary job if its member cannot be verified.
        try {
            $basis = mp_cbp_install_basis($pdo, $agentRow, $context['customer']);
            if ($basis !== $review['basis']) return bd_deploy_refuse($user, $agentRow, 'review_changed');
            $context['customer']['basis'] = $basis;
            if ($clientReads !== null) $context['customer']['group'] = true;
            $benefit = $basis === 'staff_direct' ? null : mp_cbp_context($pdo, $agentRow, $context['customer']);
        } catch (MpCbpRefused $e) {
            return bd_deploy_refuse($user, $agentRow, 'benefit_refused', mp_cbp_reason_text($e->reason), $e->reason);
        }
        if ($benefit !== null) {
            // The member check asked 8 West ID, which can take a while too.
            if (!bd_request_still_allowed($pdo, $user)) return bd_deploy_refuse($user, $agentRow, 'customer_authorization_changed');
            // A replacement is only ever the staff proposal of the replacement section: it names the
            // customer computer it replaces and records this computer's request and the step, with no
            // job. The job needs a fresh Gateway grant later (replacement_install); a direct request is refused.
            $replaces = $post['replaces_agent_id'] ?? null;
            if ($replaces !== null && ($post['action'] ?? null) !== 'replacement_propose') {
                return bd_deploy_refuse($user, $agentRow, 'replacement_requires_preparation', mp_cpr_reason_text('replacement_requires_preparation'));
            }
            $result = $replaces === null
                ? mp_cbp_handle_request($pdo, $benefit, $agentRow, $user, $context['customer'], $chosen, $review)
                : mp_cprp_handle_propose($pdo, $benefit, $agentRow, $user, $context['customer'], $chosen, $review, $replaces);
            [$level, $message, $intentId] = $result;
            if ($level === 'err' && $intentId === null) {
                return bd_deploy_refuse($user, $agentRow, 'benefit_refused', $message, $result[3] ?? null);
            }
            if ($intentId !== null) {
                audit((int)$user['id'], (int)$agentRow['id'], $replaces === null ? 'bitdefender_benefit_request' : 'bitdefender_benefit_replacement_proposal',
                    'intent=' . $intentId . ' package=' . $packageRef . ' removes_competitors=' . (string)$chosen['removes_competitors']);
            }
            return $level === 'ok' && isset($result[3]) ? [$level, $message, $result[3]] : [$level, $message];
        }
    }
    // Only included protection moves to a replacement computer: on any other install the request is refused, never ignored.
    if (($post['replaces_agent_id'] ?? null) !== null) {
        return bd_deploy_refuse($user, $agentRow, 'replacement_not_included', mp_cpr_reason_text('replacement_not_included'));
    }

    try {
        // The installation and its audit line are saved together or not at all.
        $pdo->beginTransaction();
        $created = bd_deploy_create(
            $pdo,
            (int)$agentRow['id'],
            $chosen,
            (int)$user['id'],
            // The generator accepts exactly two prefixes; the canary's first click (2026-09-13)
            // found this call asking for others and the whole request collapsing to "could not
            // be started". The guard now checks every call site against the generator's list.
            $review['idempotency_key'] ?? mp_security_gateway_intent_id('idem'),
            $review['correlation_id'] ?? mp_security_gateway_intent_id('corr'),
            $context['customer']
        );
        $duplicate = ($created['duplicate'] ?? false) === true;
        if (!$duplicate) {
            mp_audit_write($pdo, tenant_require(), (int)$user['id'], (int)$agentRow['id'], 'bitdefender_deploy_request',
                'deployment=' . $created['deployment_id'] . ' job=' . $created['job_id']
                    . ' package=' . $packageRef . ' removes_competitors=' . (string)$chosen['removes_competitors']
                    . ($created['basis'] === 'staff_direct' ? ' basis=staff_direct' : '') . ' role=' . $created['staff_role']);
        }
        $pdo->commit();
    } catch (MpBitdefenderDeployRefused $e) {
        $pdo->rollBack();
        return bd_deploy_refuse($user, $agentRow, $e->getMessage(), bd_deploy_reason_text($e->getMessage()));
    } catch (Throwable $e) {
        if ($pdo->inTransaction()) $pdo->rollBack();
        error_log($e::class);
        return bd_deploy_refuse($user, $agentRow, 'create_failed');
    }

    if ($duplicate) return ['ok', BD_DEPLOY_ALREADY_RECORDED, 'recorded'];
    return ['ok', 'Bitdefender deployment started. It runs on this computer at the next agent check-in.', 'started'];
}

/**
 * An admin or tech settles an ambiguous match.
 *
 * Only a reference the rule itself offers as a choice — re-read live, at the moment of
 * confirmation — is accepted. A stale form, a guessed reference, or a computer that stopped
 * being ambiguous since the page rendered is refused; the person refreshes and looks again.
 *
 * @return array{0:string,1:string} [flash level, message]
 */
function bd_deploy_handle_match_confirmation(
    PDO $pdo,
    array $agentRow,
    array $user,
    array $post,
    ?array $rawConfig = null
): array {
    if ($rawConfig === null) {
        $configured = cfg('security_gateway', []);
        $rawConfig = is_array($configured) ? $configured : [];
    }
    if (!bd_deploy_role_allowed($user, $rawConfig)) {
        return ['err', 'Only an admin or technician can link this computer to its Bitdefender record.'];
    }
    $config = mp_security_gateway_deploy_config($rawConfig);
    $slug = $config === null ? null : bd_deploy_tenant_slug($pdo, tenant_require());
    if ($config === null || $slug === null || !mp_security_gateway_tenant_allowed($slug, $config)) {
        return ['err', 'Bitdefender deployment is not available for this tenant.'];
    }
    $deployment = bd_deploy_latest_for_agent($pdo, (int)$agentRow['id']);
    if ($deployment === null || !in_array((string)$deployment['state'], bd_deploy_reconcile_states(), true)) {
        return ['err', 'There is no deployment waiting for a Bitdefender match on this computer.'];
    }
    $existing = $deployment['endpoint_ref'] ?? null;
    if (is_string($existing) && $existing !== '') {
        return ['err', 'This computer is already linked to its Bitdefender record.'];
    }
    if (bd_customer_deployment($deployment)) return bd_customer_confirm_match($pdo, $agentRow, $deployment, $user, $post['endpoint_ref'] ?? null, $slug, $rawConfig);
    $listing = bd_deploy_account_list($slug, $rawConfig);
    if (($listing['ok'] ?? false) !== true || !is_array($listing['data'] ?? null)) {
        return ['err', 'Milepost could not read Bitdefender right now. Try again shortly.'];
    }
    if (!bd_request_still_allowed($pdo, $user)) return ['err', bd_deploy_reason_text('customer_authorization_changed')];
    $endpointRef = $post['endpoint_ref'] ?? null;
    $id = (int)$deployment['id'];
    $refused = ['err', 'That choice is no longer offered. Refresh the page and choose again.'];
    try {
        bd_deploy_with_evidence_locks($pdo, $deployment, static function (array $computer, array $current) use ($pdo, $id, $user, $listing, $endpointRef, &$refused): void {
            $match = bd_deploy_account_match($pdo, $computer, $listing['data']);
            if (!bd_deploy_match_confirmable($computer, $match['endpoints'], $endpointRef, $match['must_ask'])) return;
            if (!bd_deploy_record_match($pdo, $id, ['confidence' => 'confirmed', 'endpoint_ref' => (string)$endpointRef], true)) {
                $refused = ['err', 'This computer was linked a moment ago by someone else. Refresh the page.'];
                return;
            }
            bd_deploy_record_event($pdo, $id, $current['state'], $current['state'], 'match_confirmed', (int)$user['id'], 'portal');
            $refused = null;
        });
    } catch (BdMatchAnswersUnavailable) { return ['err', 'Milepost could not read the earlier answers right now. Try again shortly.']; }
    if ($refused !== null) return $refused;
    audit(
        (int)$user['id'],
        (int)$agentRow['id'],
        'bitdefender_match_confirm',
        'deployment=' . $id . ' endpoint=' . (string)$endpointRef
    );
    return ['ok', 'Linked. Milepost confirms protection from Bitdefender on the next refresh of this page.'];
}

/** Plain-language text for a refusal reason. Never provider or agent text. */
function bd_deploy_reason_text(string $reason): string
{
    return bd_deploy_known_text($reason) ?? 'This computer cannot receive a Bitdefender deployment right now.';
}

/** Plain-language text for a deployment state. */
function bd_deploy_state_text(string $state): string
{
    return match ($state) {
        'requested', 'authorized' => 'Waiting for the computer to pick up the job',
        'link_acquired' => 'Preparing the download',
        'delivered' => 'The computer collected its download',
        'downloading' => 'Downloading the installer',
        'verified' => 'Installer checked and trusted',
        'installing' => 'Installing',
        'reboot_required' => 'Installed: this computer needs a restart to finish',
        'awaiting_enrollment' => 'Installed: waiting for Bitdefender to show this computer',
        'pending_verification' => 'Milepost needs to check this computer',
        'policy_applied' => 'Bitdefender shows this computer with its policy applied',
        'edr_active' => 'Protection modules and EDR are active',
        'modules_active' => 'Selected package modules confirmed by Bitdefender',
        'succeeded' => 'Done: confirmed by Bitdefender',
        'failed' => 'Failed',
        'canceled' => 'Canceled',
        default => 'Unknown: check Bitdefender before trying again',
    };
}

/** Plain-language text for a package warning code. */
function bd_deploy_warning_text(string $warning): string
{
    return match ($warning) {
        'removes_competing_software' => 'This package REMOVES other security software on the computer.',
        'competitor_removal_unknown' => 'Bitdefender did not say whether this package removes other security software. Treat it as if it might.',
        'edr_sensor_not_included' => 'This package does not include the EDR sensor.',
        'edr_sensor_unknown' => 'Bitdefender did not say whether this package includes the EDR sensor.',
        'scans_before_install' => 'This package scans the computer before installing, which takes longer.',
        default => 'This package has a setting Milepost does not recognize.',
    };
}
