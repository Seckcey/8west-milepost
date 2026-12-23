<?php
declare(strict_types=1);
/**
 * Bitdefender on up to ten computers of one client, from one review that a person confirms once.
 *
 * There is no group in the database. Every computer goes through bd_deploy_handle_request() and
 * bd_deploy_create() like a single one, with an approval, job, receipt, audit line and keys of its own. Only the
 * two reads of Bitdefender's lists are shared. Nothing here asks for an installer link.
 */
require_once __DIR__ . '/bitdefender_deploy_store.php';

const BD_GROUP_MAX_COMPUTERS = 10;

/** The chosen computers without repeats, or null when this is not a list of them. */
function bd_group_ids(mixed $posted): ?array
{
    if (!is_array($posted) || $posted === []) return null;
    $ids = [];
    foreach ($posted as $id) {
        if (!(is_int($id) || is_string($id)) || preg_match('/^[1-9][0-9]{0,9}$/D', (string)$id) !== 1) return null;
        $ids[(int)$id] = (int)$id;
    }
    return array_values($ids);
}

/** Why nothing at all can start, or null. No Gateway call. */
function bd_group_request_refusal(PDO $pdo, array $user, ?array $ids, array $raw): ?string
{
    if (!bd_deploy_role_allowed($user, $raw)) return 'role_not_allowed';
    if ($ids === null) return 'form_invalid';
    if (count($ids) > BD_GROUP_MAX_COMPUTERS) return 'group_too_many';
    $slug = bd_deploy_allowed_tenant_slug($pdo, $raw);
    if ($slug === null) return 'tenant_not_enabled';
    // Without the client connection an installation needs no review, so a group could not be held to one.
    return mp_bd_customer_deployment_pending($raw, $slug) ? null : 'customer_deployment_not_connected';
}

/** The chosen computers of this tenant by id, archived ones and those of other clients included. */
function bd_group_agents(PDO $pdo, array $ids): array
{
    $st = $pdo->prepare('SELECT id, tenant_id, client_id, hostname, display_name, os_name, agent_version, capabilities_json, last_seen_at, is_archived
        FROM agents WHERE tenant_id = ? AND id IN (' . implode(',', array_fill(0, count($ids), '?')) . ')');
    $st->execute([tenant_require(), ...$ids]);
    return array_column($st->fetchAll(PDO::FETCH_ASSOC), null, 'id');
}

/** One read of each of the client's two lists, for every computer of the group. */
function bd_group_reads(PDO $pdo, string $customerId, array $raw, ?callable $transport): array
{
    $slug = (string)bd_deploy_allowed_tenant_slug($pdo, $raw);
    $within = mp_security_gateway_within(mp_security_gateway_deadline(BD_DEPLOY_SUBMIT_SECONDS), $transport);
    return ['packages' => bd_customer_read_explained($slug, $customerId, 'packages', $raw, $within),
        'endpoints' => bd_customer_read_explained($slug, $customerId, 'endpoints', $raw, $within)];
}

/**
 * Why this computer is installed by itself or not at all, or null. Milepost's own records only. The usual checks
 * come after it. $ownKey is the key this review holds for the computer: its own installation is no obstacle.
 */
function bd_group_refusal(PDO $pdo, ?array $agent, int $clientId, string $customerId, ?string $ownKey = null): ?string
{
    if ($agent === null || (int)$agent['client_id'] !== $clientId) return 'group_other_client';
    if ((int)$agent['is_archived'] === 1) return 'endpoint_archived';
    if (mp_agent_platform($agent) === 'windows' && !mp_os_name_is_workstation((string)$agent['os_name'])) return 'group_server';
    $id = (int)$agent['id'];
    if (mp_cbp_storage_ready($pdo)) {
        // A member's request counts even while included protection is switched off.
        if (tenant_query($pdo, 'SELECT 1 FROM customer_benefit_owner_requests WHERE tenant_id = ? AND agent_id = ? AND superseded_at IS NULL LIMIT 1',
            [tenant_require(), $id])->fetchColumn() !== false) return 'group_included';
        $step = mp_cprp_storage_ready($pdo) ? tenant_query($pdo, 'SELECT step_id FROM customer_protection_replacement_steps
            WHERE tenant_id = ? AND (new_agent_id = ? OR from_agent_id = ?) ORDER BY id DESC LIMIT 1', [tenant_require(), $id, $id])->fetchColumn() : false;
        if ($step !== false && !in_array(mp_cprp_state(mp_cprp_events($pdo, (string)$step)), ['completed', 'withdrawn'], true)) return 'group_included';
    }
    if (bd_paid_installation_open($pdo, $id)) return 'deployment_in_flight';
    $deployment = bd_deploy_latest_for_agent($pdo, $id);
    if ($deployment === null) return null;
    if ($deployment['idempotency_key'] !== $ownKey
        && (bd_deploy_state_in_flight((string)$deployment['state']) || bd_deploy_unproven_ending($pdo, $id) !== null)) return 'deployment_in_flight';
    // The record of its last installation can be in a list this group did not read.
    if ($deployment['endpoint_ref'] !== null && (bd_customer_sound_receipt($pdo, $deployment) === null
        || array_diff(bd_match_record_customers($pdo, $id, $deployment['endpoint_ref']), [$customerId]) !== [])) return 'group_old_record';
    return null;
}

/**
 * What the review of several computers shows. It creates nothing. It waits for Bitdefender, so the page closes the
 * session first. Afterwards the page opens it, checks bd_request_still_allowed() and keeps the review with
 * bd_customer_group_review($_SESSION, $view['binding'], $view['packages'], $view['computers']).
 *
 * @return array{error:?string,binding:?array,packages:list<array>,current_package_name:?string,package_preparing:bool,
 *   computers:array<int,array{agent:array,owner:array,basis:string,evidence:array}>,
 *   refused:array<int,array{agent:?array,reason:string,message:string}>}
 *   error: one sentence when nothing can be reviewed. The other two are by agent id, in the order chosen.
 */
function bd_group_review_context(PDO $pdo, array $user, int $clientId, mixed $agentIds, ?array $rawConfig = null, ?callable $transport = null): array
{
    $raw = $rawConfig ?? (is_array($configured = cfg('security_gateway', [])) ? $configured : []);
    $view = ['error' => null, 'binding' => null, 'packages' => [], 'current_package_name' => null, 'package_preparing' => false,
        'computers' => [], 'refused' => []];
    $ids = bd_group_ids($agentIds);
    $reason = bd_group_request_refusal($pdo, $user, $ids, $raw);
    if ($reason !== null) return ['error' => bd_deploy_reason_text($reason)] + $view;
    $customerId = tenant_query($pdo, 'SELECT suite_customer_id FROM clients WHERE tenant_id = ? AND id = ?', [tenant_require(), $clientId])->fetchColumn();
    if (!mp_bd_customer_uuid_valid($customerId)) return ['error' => bd_deploy_reason_text('customer_evidence_unavailable')] + $view;
    $reads = bd_group_reads($pdo, $customerId, $raw, $transport);
    $reason = bd_customer_evidence_reason([], $reads['packages'], $reads['endpoints']);
    if ($reason !== null) return ['error' => bd_deploy_reason_text($reason)] + $view;
    $view['binding'] = $reads['packages']['binding'];
    $agents = bd_group_agents($pdo, $ids);
    foreach ($ids as $id) {
        $agent = $agents[$id] ?? null;
        $message = null;
        try {
            $reason = bd_group_refusal($pdo, $agent, $clientId, $customerId);
            $context = $reason === null ? bd_deploy_page_context($pdo, $agent, $user, $raw, $transport, $reads['endpoints'],
                protection: [], packagesRead: $reads['packages']) : null;
            if ($reason === null && empty($context['eligibility']['ok'])) $reason = $context['eligibility']['reason'] ?? 'tenant_not_enabled';
            if ($reason === null) {
                $customer = $context['customer'];
                $view['computers'][$id] = ['agent' => $agent, 'owner' => $customer['owner'],
                    'basis' => mp_cbp_install_basis($pdo, $agent, $customer), 'evidence' => $customer['evidence']];
                // The offers belong to the client, so they are the same for every computer.
                foreach (['packages', 'current_package_name', 'package_preparing'] as $key) $view[$key] = $context[$key];
            }
        } catch (MpCbpRefused $e) {
            [$reason, $message] = ['benefit_refused', mp_cbp_reason_text($e->reason)];
        } catch (Throwable $e) {
            // Its records could not be read. The next computer must not join a transaction this one left open.
            if ($pdo->inTransaction()) $pdo->rollBack();
            error_log($e::class);
            $reason = 'customer_evidence_unavailable';
        }
        if ($reason !== null) $view['refused'][$id] = ['agent' => $agent, 'reason' => $reason, 'message' => $message ?? bd_deploy_reason_text($reason)];
    }
    return $view;
}

/**
 * The confirmed review: start each chosen computer by itself. A refusal or failure of one changes nothing for the
 * others. Sent again, the same review finds what it created and adds only what is missing.
 *
 * The page checks the form token before and closes the session. $post needs review_token, package_ref and agent_ids, the
 * computers that are still ticked. The button is the confirmation.
 *
 * @return array{error:?string,computers:list<array{agent_id:int,name:?string,ok:bool,message:string}>}
 *   error: one sentence when the whole request is refused, and then no computers.
 */
function bd_group_handle_request(PDO $pdo, array $user, array $post, ?array $rawConfig = null, ?callable $transport = null): array
{
    $raw = $rawConfig ?? (is_array($configured = cfg('security_gateway', [])) ? $configured : []);
    $ids = bd_group_ids($post['agent_ids'] ?? null);
    $review = bd_customer_live_review($_SESSION ?? [], $post['review_token'] ?? null, null);
    $reason = bd_group_request_refusal($pdo, $user, $ids, $raw) ?? match (true) {
        !mp_security_gateway_reference_valid($post['package_ref'] ?? null, 'package') => 'package_ref_invalid',
        empty($review['computers']) => 'review_expired',
        default => null,
    };
    if ($reason !== null) return ['error' => bd_deploy_refuse($user, [], $reason)[1], 'computers' => []];
    $clientId = (int)reset($review['computers'])['owner']['client_id'];
    $customerId = $review['binding']['customer_id'];
    $reads = bd_group_reads($pdo, $customerId, $raw, $transport);
    $agents = bd_group_agents($pdo, $ids);
    $form = ['review_token' => $post['review_token'], 'package_ref' => $post['package_ref'], 'confirm' => bd_deploy_confirmation()];
    $lines = [];
    foreach ($ids as $id) {
        $agent = $agents[$id] ?? null;
        try {
            $reason = bd_group_refusal($pdo, $agent, $clientId, $customerId, $review['computers'][$id]['idempotency_key'] ?? null);
            [$level, $message] = $reason !== null ? bd_deploy_refuse($user, $agent ?? [], $reason)
                : bd_deploy_handle_request($pdo, $agent, $user, $form, $raw, $transport, $reads);
        } catch (Throwable $e) {
            // The next computer must not join a transaction this one left open.
            if ($pdo->inTransaction()) $pdo->rollBack();
            error_log($e::class);
            [$level, $message] = bd_deploy_refuse($user, $agent ?? [], 'create_failed');
        }
        $lines[] = ['agent_id' => $id, 'name' => $agent === null ? null : (string)($agent['display_name'] ?: $agent['hostname']),
            'ok' => $level === 'ok', 'message' => $message];
    }
    return ['error' => null, 'computers' => $lines];
}
