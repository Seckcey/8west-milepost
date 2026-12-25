<?php
declare(strict_types=1);
/**
 * Milepost — conserved-unit replacement preparation (T04 A127). Default off.
 *
 * One protection unit (a Gateway protection resource) keeps its immutable ROOT: the original intent,
 * its original allocation key and allocation. Its CURRENT leaf is the intent and Gateway allocation now
 * holding it. A reviewed staff member proposes moving the unit from that leaf to a selected NEW intent
 * of the same member on another computer: one immutable step, with at most one pending step per unit
 * (a pending step without a job, or whose installation failed for certain, is withdrawn by a newer proposal;
 * any other one with its job blocks it).
 *
 * Nothing moves on the proposal. Before the NEW computer's one canonical job is created (INSTALL), and
 * again before that job's first installation link is delivered, Milepost asks the Security Gateway for
 * a fresh prepare grant: the Gateway reads the CURRENT leaf's OLD computer and grants only when the
 * supplier currently shows it not installed and not licensed (at most 30 s old, never past the review
 * or the member's benefit lease). The grant is verified here by its MAC under the existing bridge key
 * and bound to the step before it is consumed. The job carries the CURRENT leaf's allocation and the
 * ROOT resource; no unit, allocation, license or purchase is created here. The unit moves only when the
 * Gateway finalizes the step from current supplier readback and returns its signed commit result; the
 * step and every head revision are retained, so A → B → C moves the same unit from its current leaf.
 *
 * Milepost never fabricates a grant, removal or completion, and every Gateway call is made outside
 * every lock, with its effects rechecked under the locks afterwards.
 */
require_once __DIR__ . '/customer_benefit_protection.php';

const MP_CPRP_PREPARE_CONTEXT = 'milepost-protection-replacement-prepare-v1';
const MP_CPRP_COMMIT_CONTEXT = 'milepost-protection-replacement-commit-v1';
const MP_CPRP_SCOPE_CONTEXT = 'milepost-protection-replacement-step-v1';
const MP_CPRP_GRANT_WINDOW = 30;     // seconds; equals Gateway CustomerReplacementGrantWindow
const MP_CPRP_GRANT_MAX = 4096;      // bytes; equals Gateway CustomerReplacementGrantMaxBody
const MP_CPRP_COMMIT_MAX = 16384;    // bytes
const MP_CPRP_ACTIONS = ['replacement_propose', 'replacement_install', 'replacement_finalize'];
const MP_CPRP_GRANT_KEYS = ['version', 'aud', 'purpose', 'tenant_key', 'customer_id', 'identity_tenant', 'member_subject',
    'root_allocation_id', 'root_intent_id', 'root_request_key', 'protection_resource_id', 'current_allocation_id',
    'current_allocation_revision', 'from_intent_id', 'old_device_identity_sha256', 'new_intent_id', 'new_device_identity_sha256',
    'relationship_ref', 'relationship_revision', 'scope_sha256', 'package_ref', 'package_facts_sha256', 'review_reference',
    'requested_by', 'requester_role', 'authority_basis', 'authority_reference', 'authority_revision', 'lease_expires_at',
    'old_evidence_revision', 'old_evidence_sha256', 'observed_at', 'expires_at'];
const MP_CPRP_ALLOCATION_KEYS = ['allocation_id', 'canonical_allocation_request_key', 'allocation_revision', 'state', 'allocation_unit',
    'offer_key', 'authority_basis', 'lease_expires_at', 'protection_resource_id'];

/** Absence keeps every existing path unchanged: no step can be proposed, prepared or read without the tables. */
function mp_cprp_storage_ready(PDO $pdo): bool
{
    static $ready = null;
    if ($ready !== null) return $ready;
    // Static metadata reads, inline so the tenancy guards can see them; no tenant data is touched.
    $found = (string)$pdo->getAttribute(PDO::ATTR_DRIVER_NAME) === 'sqlite'
        ? $pdo->query("SELECT 1 FROM sqlite_master WHERE type='table' AND name='customer_protection_replacement_step_events'")
        : $pdo->query("SELECT 1 FROM information_schema.tables WHERE table_schema=DATABASE() AND table_name='customer_protection_replacement_step_events'");
    return $ready = (bool)$found->fetchColumn();
}

/** Can Milepost uninstall Bitdefender from a computer whose included protection moves? Both switches, literally true. */
function mp_cprp_uninstalls_here(): bool
{
    $raw = (array)cfg('security_gateway', []);
    return ($raw['customer_uninstall_enabled'] ?? false) === true && ($raw['customer_uninstall_moves_enabled'] ?? false) === true;
}

/** NEW replacement preparation is admitted only with 'replacement_enabled' exactly true and benefit admission on. */
function mp_cprp_replacement_enabled(?array $raw = null): bool
{
    $raw ??= (array)cfg('customer_protection', []);
    if (($raw['replacement_enabled'] ?? false) !== true) return false;
    try {
        return mp_cbp_config($raw)['admission'];
    } catch (MpCbpRefused) {
        return false;
    }
}

/** HMAC-SHA256 under the decoded bridge key of the purpose context, one LF and the body's SHA-256 hex. */
function mp_cprp_mac(string $key, string $context, string $body): string
{
    return hash_hmac('sha256', $context . "\n" . hash('sha256', $body), $key);
}

function mp_cprp_hex(mixed $value, int $length): bool
{
    return is_string($value) && strlen($value) === $length && preg_match('/^[a-f0-9]+$/D', $value) === 1;
}

/** Canonical uint64 decimal text; $positive false also admits "0". */
function mp_cprp_uint64(mixed $value, bool $positive = true): bool
{
    return mp_cbp_uint64($value) || (!$positive && $value === '0');
}

function mp_cprp_epoch(mixed $value): bool
{
    return is_int($value) && $value > 0 && $value <= 999999999999;
}

/**
 * One exact prepare grant: authenticated first (the purpose MAC of the exact bytes), then closed: the
 * 33 keys in order, the canonical re-encoding, every value's shape and the 30 s window. Anything else
 * is a refusal and nothing is consumed.
 */
function mp_cprp_grant(string $body, mixed $signature, string $key, int $now): array
{
    $invalid = static fn(): MpCbpRefused => new MpCbpRefused('replacement_grant_invalid', 502);
    if ($body === '' || strlen($body) > MP_CPRP_GRANT_MAX || !is_string($signature) || preg_match('/^[a-f0-9]{64}$/D', $signature) !== 1
        || !hash_equals(mp_cprp_mac($key, MP_CPRP_PREPARE_CONTEXT, $body), $signature)) {
        throw $invalid();
    }
    try {
        $g = json_decode($body, true, 4, JSON_THROW_ON_ERROR);
    } catch (JsonException) {
        throw $invalid();
    }
    if (!is_array($g) || array_keys($g) !== MP_CPRP_GRANT_KEYS || json_encode($g, JSON_UNESCAPED_SLASHES) !== $body) throw $invalid();
    foreach (['root_allocation_id', 'root_intent_id', 'root_request_key', 'protection_resource_id', 'current_allocation_id',
        'from_intent_id', 'new_intent_id', 'relationship_ref'] as $k) {
        if (!mp_cprp_hex($g[$k], 32)) throw $invalid();
    }
    foreach (['old_device_identity_sha256', 'new_device_identity_sha256', 'scope_sha256', 'package_facts_sha256', 'old_evidence_sha256'] as $k) {
        if (!mp_cprp_hex($g[$k], 64)) throw $invalid();
    }
    $authority = match ($g['authority_basis']) {
        'trial' => mp_cprp_hex($g['authority_reference'], 32) && mp_cprp_uint64($g['authority_revision']),
        'paid' => mp_cprp_uint64($g['authority_reference']) && mp_cprp_uint64($g['authority_revision'], false),
        default => false,
    };
    if (!$authority || $g['version'] !== 1 || $g['aud'] !== 'milepost-replacement-start' || $g['purpose'] !== 'customer-protection-replacement-prepare'
        || $g['tenant_key'] !== '8west' || !is_string($g['customer_id'])
        || preg_match('/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/D', $g['customer_id']) !== 1
        || !is_string($g['identity_tenant']) || preg_match('/^[a-z0-9][a-z0-9-]{1,62}$/D', $g['identity_tenant']) !== 1
        || !is_string($g['member_subject']) || preg_match('/^t[1-9][0-9]{0,9}u[1-9][0-9]{0,9}$/D', $g['member_subject']) !== 1
        || !mp_cprp_uint64($g['current_allocation_revision']) || !mp_cprp_uint64($g['relationship_revision'])
        || !mp_security_gateway_reference_valid($g['package_ref'], 'package')
        || !is_string($g['review_reference']) || preg_match('/^bdc-[a-f0-9]{32}$/D', $g['review_reference']) !== 1
        || !is_int($g['requested_by']) || $g['requested_by'] < 1 || $g['requested_by'] > 4294967295
        || !in_array($g['requester_role'], ['admin', 'tech'], true) || !mp_cprp_uint64($g['old_evidence_revision'])
        || !mp_cprp_epoch($g['lease_expires_at']) || !mp_cprp_epoch($g['observed_at']) || !mp_cprp_epoch($g['expires_at'])
        || $g['old_device_identity_sha256'] === $g['new_device_identity_sha256'] || $g['from_intent_id'] === $g['new_intent_id']
        || $g['expires_at'] <= $g['observed_at'] || $g['expires_at'] - $g['observed_at'] > MP_CPRP_GRANT_WINDOW
        || $g['expires_at'] > $g['lease_expires_at']) {
        throw $invalid();
    }
    if ($now >= $g['expires_at']) throw new MpCbpRefused('replacement_grant_expired');
    return $g;
}

/** The grant names exactly this step, its current leaf at this revision and its reviewed facts. */
function mp_cprp_grant_binds(array $g, array $step, string $currentRevision): bool
{
    return $g['customer_id'] === $step['customer_id'] && $g['identity_tenant'] === $step['identity_tenant']
        && $g['member_subject'] === $step['member_subject'] && $g['root_allocation_id'] === $step['root_allocation_id']
        && $g['root_intent_id'] === $step['root_intent_id'] && $g['root_request_key'] === $step['root_request_key']
        && $g['protection_resource_id'] === $step['protection_resource_id'] && $g['current_allocation_id'] === $step['from_allocation_id']
        && $g['current_allocation_revision'] === $currentRevision && $g['from_intent_id'] === $step['from_intent_id']
        && $g['old_device_identity_sha256'] === $step['from_device_identity_sha256'] && $g['new_intent_id'] === $step['new_intent_id']
        && $g['new_device_identity_sha256'] === $step['new_device_identity_sha256'] && $g['relationship_ref'] === $step['step_id']
        && $g['relationship_revision'] === (string)$step['head_revision'] && $g['scope_sha256'] === $step['scope_sha256']
        && $g['package_ref'] === $step['package_ref'] && $g['package_facts_sha256'] === $step['package_facts_hash']
        && $g['review_reference'] === $step['review_reference'] && $g['requested_by'] === (int)$step['requested_by']
        && $g['requester_role'] === $step['requester_role'] && $g['expires_at'] <= (int)strtotime((string)$step['review_expires_at'] . ' UTC');
}

/** The exact 9-key allocation projection of the Gateway, or null. */
function mp_cprp_allocation(mixed $a): ?array
{
    if (!is_array($a) || array_keys($a) !== MP_CPRP_ALLOCATION_KEYS || !mp_cprp_hex($a['allocation_id'], 32)
        || !mp_cprp_hex($a['canonical_allocation_request_key'], 32) || !mp_cprp_hex($a['protection_resource_id'], 32)
        || !mp_cprp_uint64($a['allocation_revision']) || !is_int($a['lease_expires_at'])
        || !in_array($a['state'], ['reserved', 'committing', 'started', 'unknown', 'active', 'unresolved', 'rejected', 'released', 'replaced'], true)) {
        return null;
    }
    return $a;
}

/**
 * One exact signed commit result of the Gateway's finalization of this step: authenticated first, then
 * closed. The OLD leaf is replaced, the successor is active for the same unit, and the request key is
 * the step's own.
 * @return array{allocation_id:string,allocation_revision:string,commit_sha256:string}
 */
function mp_cprp_commit(string $body, mixed $signature, string $key, array $step): array
{
    $invalid = static fn(): MpCbpRefused => new MpCbpRefused('replacement_commit_invalid', 502);
    if ($body === '' || strlen($body) > MP_CPRP_COMMIT_MAX || !is_string($signature) || preg_match('/^[a-f0-9]{64}$/D', $signature) !== 1
        || !hash_equals(mp_cprp_mac($key, MP_CPRP_COMMIT_CONTEXT, $body), $signature)) {
        throw $invalid();
    }
    try {
        $r = json_decode($body, true, 4, JSON_THROW_ON_ERROR);
    } catch (JsonException) {
        throw $invalid();
    }
    if (!is_array($r) || array_keys($r) !== ['replacement_request_key', 'old_allocation', 'allocation']
        || json_encode($r, JSON_UNESCAPED_SLASHES) !== $body) {
        throw $invalid();
    }
    $old = mp_cprp_allocation($r['old_allocation']);
    $new = mp_cprp_allocation($r['allocation']);
    if ($old === null || $new === null || $r['replacement_request_key'] !== $step['step_request_key']
        || $old['allocation_id'] !== $step['from_allocation_id'] || $old['state'] !== 'replaced' || $new['state'] !== 'active'
        || $new['allocation_id'] === $old['allocation_id'] || $new['protection_resource_id'] !== $step['protection_resource_id']
        || $old['protection_resource_id'] !== $step['protection_resource_id'] || $new['canonical_allocation_request_key'] !== $step['step_request_key']) {
        throw $invalid();
    }
    return ['allocation_id' => $new['allocation_id'], 'allocation_revision' => $new['allocation_revision'], 'commit_sha256' => hash('sha256', $body)];
}

/**
 * One signed call of Milepost's own customer-allocations identity. Lost or unreadable outcomes are
 * status 0; nothing is retried here.
 * @return array{status:int,body:string,headers:array<string,string>}
 */
function mp_cprp_gateway(array $config, string $operation, string $customerId, string $reference, ?array $input, ?callable $transport): array
{
    $route = mp_security_gateway_protection_route($operation, $customerId, $reference);
    if ($route === null || $config['gateway'] === null) throw new MpCbpRefused('protection_unavailable', 503);
    $body = $input === null ? '' : json_encode($input, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
    $stamp = (string)time();
    $nonce = bin2hex(random_bytes(16));
    $headers = ['X-8West-Key-Id: ' . $config['gateway']['key_id'], 'X-8West-Timestamp: ' . $stamp, 'X-8West-Nonce: ' . $nonce,
        'X-8West-Signature: ' . mp_security_gateway_sign($config['gateway']['secret'], $route['method'], $route['path'], $stamp, $nonce, $body),
        'Accept: application/json'];
    if ($input !== null) $headers[] = 'Content-Type: application/json';
    try {
        $r = ($transport ?? 'mp_security_gateway_protection_transport')($config['gateway']['origin'] . $route['path'], $headers, 65, 32768,
            $route['method'], $body);
    } catch (Throwable) {
        return ['status' => 0, 'body' => '', 'headers' => []];
    }
    $ok = is_array($r) && ($r['error'] ?? null) === '' && is_int($r['status'] ?? null) && is_string($r['body'] ?? null);
    return ['status' => $ok ? $r['status'] : 0, 'body' => $ok ? $r['body'] : '',
        'headers' => $ok && is_array($r['headers'] ?? null) ? $r['headers'] : []];
}

/**
 * The CURRENT leaf's Gateway allocation, read back or confirmed by its original four facts. It never
 * reserves, starts or releases anything at the Gateway. $orReplaced also accepts one whose unit has moved on.
 */
function mp_cprp_reconcile(array $config, array $facts, string $allocationId, ?callable $transport, bool $orReplaced = false): array
{
    $r = mp_cprp_gateway($config, 'allocation_reconcile', $facts['customer_id'], $allocationId, ['identity_tenant' => $facts['identity_tenant'],
        'member_subject' => $facts['member_subject'], 'device_identity_sha256' => $facts['device_identity_sha256'],
        'allocation_request_key' => $facts['allocation_request_key']], $transport);
    $data = $r['body'] !== '' && strlen($r['body']) <= 32768 ? json_decode($r['body'], true, 8) : null;
    $allocation = is_array($data) && ($data['allocation_request_key'] ?? null) === $facts['allocation_request_key']
        ? mp_cprp_allocation($data['allocation'] ?? null) : null;
    if ($r['status'] !== 200 || $allocation === null || $allocation['allocation_id'] !== $allocationId) {
        throw new MpCbpRefused($r['status'] === 0 || $r['status'] >= 500 || $r['status'] === 202 ? 'replacement_outcome_unknown' : 'replacement_changed',
            $r['status'] === 0 || $r['status'] >= 500 ? 503 : 409);
    }
    if (!in_array($allocation['state'], $orReplaced ? ['active', 'unresolved', 'replaced'] : ['active', 'unresolved'], true)) {
        throw new MpCbpRefused('replacement_original_unavailable');
    }
    return $allocation;
}

/**
 * One fresh Gateway prepare grant for the step, verified and bound before anything consumes it. A
 * replayed older Gateway observation can never extend a grant: the window is checked on this clock.
 */
function mp_cprp_prepare(array $config, array $step, string $currentRevision, ?callable $transport, ?callable $clock = null): array
{
    $r = mp_cprp_gateway($config, 'replacement_prepare', (string)$step['customer_id'], (string)$step['from_allocation_id'], [
        'identity_tenant' => (string)$step['identity_tenant'], 'request_key' => (string)$step['step_request_key'],
        'new_intent_id' => (string)$step['new_intent_id'], 'new_device_identity_sha256' => (string)$step['new_device_identity_sha256'],
        'relationship_ref' => (string)$step['step_id'], 'current_revision' => $currentRevision], $transport);
    if ($r['status'] !== 200) {
        throw match ($r['status']) {
            403 => new MpCbpRefused('replacement_not_admitted'),
            404 => new MpCbpRefused('replacement_unavailable'),
            409 => new MpCbpRefused('replacement_old_not_free'),
            400 => new MpCbpRefused('replacement_changed'),
            default => new MpCbpRefused('replacement_outcome_unknown', 503),
        };
    }
    $grant = mp_cprp_grant($r['body'], $r['headers']['x-8w-replacement-prepare-signature'] ?? null, (string)$config['bridge_key'],
        ($clock ?? 'time')());
    if (!mp_cprp_grant_binds($grant, $step, $currentRevision)) throw new MpCbpRefused('replacement_grant_invalid', 502);
    return ['grant' => $grant, 'grant_sha256' => hash('sha256', $r['body'])];
}

// ---- stored steps ------------------------------------------------------------------------------

function mp_cprp_step(PDO $pdo, string $stepId): ?array
{
    $row = tenant_query($pdo, 'SELECT * FROM customer_protection_replacement_steps WHERE tenant_id = ? AND step_id = ?',
        [tenant_require(), $stepId])->fetch(PDO::FETCH_ASSOC);
    return is_array($row) ? $row : null;
}

/** The step's append-only history, oldest first. */
function mp_cprp_events(PDO $pdo, string $stepId): array
{
    return tenant_query($pdo, 'SELECT * FROM customer_protection_replacement_step_events WHERE tenant_id = ? AND step_id = ? ORDER BY id',
        [tenant_require(), $stepId])->fetchAll(PDO::FETCH_ASSOC);
}

/** proposed | prepared | job_created | completed | withdrawn, derived only from the history. */
function mp_cprp_state(array $events): string
{
    $kinds = array_column($events, 'event_kind');
    foreach (['completed', 'withdrawn', 'job_created', 'prepared'] as $state) if (in_array($state, $kinds, true)) return $state;
    return 'proposed';
}

/** Does this step's one installation keep the unit and the NEW computer? Not once it failed or was canceled for certain. */
function mp_cprp_underway(PDO $pdo, string $stepId): bool
{
    $events = mp_cprp_events($pdo, $stepId);
    return mp_cprp_state($events) === 'job_created' && tenant_query($pdo, 'SELECT 1 FROM bitdefender_deployments d
        WHERE d.tenant_id = ? AND d.id = ? AND ' . bd_deploy_failed_sql($pdo),
        [tenant_require(), (int)mp_cprp_event($events, 'job_created')['deployment_id']])->fetchColumn() === false;
}

function mp_cprp_event(array $events, string $kind): ?array
{
    foreach ($events as $event) if ($event['event_kind'] === $kind) return $event;
    return null;
}

/** The unit's latest head revision, or null before its first proposal. */
function mp_cprp_head(PDO $pdo, string $resourceId): ?array
{
    $row = tenant_query($pdo, 'SELECT * FROM customer_protection_replacement_heads WHERE tenant_id = ? AND protection_resource_id = ?
        ORDER BY head_revision DESC LIMIT 1', [tenant_require(), $resourceId])->fetch(PDO::FETCH_ASSOC);
    return is_array($row) ? $row : null;
}

function mp_cprp_intent(PDO $pdo, string $intentId): ?array
{
    $row = tenant_query($pdo, 'SELECT * FROM customer_benefit_protection_intents WHERE tenant_id = ? AND intent_id = ?',
        [tenant_require(), $intentId])->fetch(PDO::FETCH_ASSOC);
    return is_array($row) ? $row : null;
}

/** SHA-256 of the immutable step scope: tenant, customer, member, the root, the current leaf and the NEW intent. */
function mp_cprp_scope_sha256(array $step): string
{
    return hash('sha256', json_encode([MP_CPRP_SCOPE_CONTEXT, (int)$step['tenant_id'], (string)$step['customer_id'], (string)$step['identity_tenant'],
        (string)$step['member_subject'], (string)$step['protection_resource_id'], (string)$step['root_intent_id'], (string)$step['root_request_key'],
        (string)$step['root_allocation_id'], (string)$step['from_intent_id'], (string)$step['from_allocation_id'],
        (string)$step['from_device_identity_sha256'], (string)$step['new_intent_id'], (string)$step['new_device_identity_sha256'],
        (string)$step['company_ref'], (int)$step['mapping_revision'], (string)$step['package_ref'], (string)$step['package_facts_hash']],
        JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR));
}

/**
 * The CURRENT leaf on the named OLD computer: the single job-created benefit intent of this tenant,
 * client and verified customer whose agent still holds that intent's physical binding through the same
 * current alias. An intent whose unit is held elsewhere (it moved on, or its installation here failed) is none.
 */
function mp_cprp_leaf_intent(PDO $pdo, array $ctx, int $oldAgentId): array
{
    $rows = tenant_query($pdo, "SELECT i.* FROM customer_benefit_protection_intents i
        JOIN customer_physical_binding_aliases a ON a.tenant_id = i.tenant_id AND a.binding_id = i.physical_binding_id
          AND a.agent_id = i.agent_id AND a.id = i.physical_binding_revision AND a.superseded_at IS NULL
        LEFT JOIN customer_protection_replacement_heads h ON h.tenant_id = i.tenant_id AND h.protection_resource_id = i.protection_resource_id
          AND h.head_revision = (SELECT MAX(n.head_revision) FROM customer_protection_replacement_heads n
            WHERE n.tenant_id = i.tenant_id AND n.protection_resource_id = i.protection_resource_id)
        WHERE i.tenant_id = ? AND i.agent_id = ? AND i.client_id = ? AND i.customer_id = ? AND i.disposition = 'job_created'
          AND (h.current_intent_id IS NULL OR h.current_intent_id = i.intent_id)
          AND i.allocation_id IS NOT NULL AND i.protection_resource_id IS NOT NULL AND i.deployment_id IS NOT NULL",
        [$ctx['tenant_id'], $oldAgentId, $ctx['client_id'], $ctx['customer_id']])->fetchAll(PDO::FETCH_ASSOC);
    if (count($rows) !== 1) throw new MpCbpRefused('replacement_original_unavailable');
    return $rows[0];
}

/** The latest completed step of the unit (the one that produced its current leaf), or null. */
function mp_cprp_last_completed(PDO $pdo, string $resourceId): ?string
{
    $id = tenant_query($pdo, "SELECT s.step_id FROM customer_protection_replacement_steps s
        JOIN customer_protection_replacement_step_events e ON e.tenant_id = s.tenant_id AND e.step_id = s.step_id AND e.event_kind = 'completed'
        WHERE s.tenant_id = ? AND s.protection_resource_id = ? ORDER BY s.head_revision DESC LIMIT 1",
        [tenant_require(), $resourceId])->fetchColumn();
    return is_string($id) ? $id : null;
}

function mp_cprp_append(PDO $pdo, array $step, string $kind, array $facts, ?int $actor, int $now): void
{
    tenant_query($pdo, 'INSERT INTO customer_protection_replacement_step_events (tenant_id, step_id, event_kind, current_allocation_revision,
        grant_sha256, old_evidence_revision, old_evidence_sha256, observed_at, expires_at, deployment_id, allocation_id, allocation_revision,
        commit_sha256, actor_user_id, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)', [(int)$step['tenant_id'], (string)$step['step_id'], $kind,
        $facts['current_allocation_revision'] ?? null, $facts['grant_sha256'] ?? null, $facts['old_evidence_revision'] ?? null,
        $facts['old_evidence_sha256'] ?? null, $facts['observed_at'] ?? null, $facts['expires_at'] ?? null, $facts['deployment_id'] ?? null,
        $facts['allocation_id'] ?? null, $facts['allocation_revision'] ?? null, $facts['commit_sha256'] ?? null, $actor, gmdate('Y-m-d H:i:s', $now)]);
}

/** One immutable head revision: the root, the current leaf and at most one pending or completed step. */
function mp_cprp_head_append(PDO $pdo, array $root, int $revision, string $currentIntent, string $currentAllocation, ?string $pending,
    ?string $completed, int $now): void
{
    tenant_query($pdo, "INSERT INTO customer_protection_replacement_heads (tenant_id, tenant_key, client_id, customer_id, protection_resource_id,
        head_revision, root_intent_id, root_request_key, root_allocation_id, current_intent_id, current_allocation_id, pending_step_id,
        completed_step_id, created_at) VALUES (?,'8west',?,?,?,?,?,?,?,?,?,?,?,?)", [(int)$root['tenant_id'], (int)$root['client_id'],
        (string)$root['customer_id'], (string)$root['protection_resource_id'], $revision, (string)$root['intent_id'],
        (string)$root['allocation_request_key'], (string)$root['allocation_id'], $currentIntent, $currentAllocation, $pending, $completed,
        gmdate('Y-m-d H:i:s', $now)]);
}

/** The grant facts a consumed-grant event retains: digests, the Gateway evidence revision and the window. */
function mp_cprp_grant_facts(array $prepared, string $currentRevision): array
{
    $g = $prepared['grant'];
    return ['current_allocation_revision' => $currentRevision, 'grant_sha256' => $prepared['grant_sha256'],
        'old_evidence_revision' => $g['old_evidence_revision'], 'old_evidence_sha256' => $g['old_evidence_sha256'],
        'observed_at' => $g['observed_at'], 'expires_at' => $g['expires_at']];
}

/**
 * Inside one active-tenant write, under the unit's ROOT intent lock: record (or replay) the staff
 * proposal to move the unit from its CURRENT leaf on the OLD computer to the recorded NEW intent. It
 * creates no job and calls nothing. A pending step of the unit is withdrawn unless its installation is underway
 * (mp_cprp_underway). That blocks the proposal, and so does one of any unit underway on the NEW computer:
 * its page shows the step recorded last. A unit with any legacy immediate relationship is never adopted.
 */
function mp_cprp_record_step(PDO $pdo, array $ctx, array $leaf, array $new, array $user, int $now): array
{
    return mp_active_tenant_write($pdo, $ctx['tenant_id'], static function () use ($pdo, $ctx, $leaf, $new, $user, $now): array {
        $actor = bd_deploy_current_actor($pdo, (int)$user['id'], true);
        if ($actor === null) throw new MpCbpRefused('customer_authorization_changed');
        $resource = (string)$leaf['protection_resource_id'];
        $head = mp_cprp_head($pdo, $resource);
        $root = mp_cbp_intent_lock($pdo, $head === null ? (string)$leaf['intent_id'] : (string)$head['root_intent_id']);
        // A NEW step: refused if replacement admission was switched off while this proposal waited.
        if (!mp_cprp_replacement_enabled()) throw new MpCbpRefused('replacement_not_admitted');
        $head = mp_cprp_head($pdo, $resource);
        if (mp_cpr_storage_ready($pdo) && tenant_query($pdo, 'SELECT 1 FROM customer_protection_replacements
            WHERE tenant_id = ? AND original_protection_resource_id = ? LIMIT 1', [$ctx['tenant_id'], $resource])->fetchColumn() !== false) {
            throw new MpCbpRefused('replacement_legacy_history');
        }
        $old = mp_cbp_intent_lock($pdo, (string)$leaf['intent_id']);
        $next = mp_cbp_intent_lock($pdo, (string)$new['intent_id']);
        $replay = tenant_query($pdo, 'SELECT * FROM customer_protection_replacement_steps WHERE tenant_id = ? AND new_intent_id = ? FOR UPDATE',
            [$ctx['tenant_id'], (string)$next['intent_id']])->fetch(PDO::FETCH_ASSOC);
        if (is_array($replay)) {
            if ($replay['from_intent_id'] !== $old['intent_id'] || (int)$replay['requested_by'] !== $actor['id']) throw new MpCbpRefused('replacement_changed');
            return $replay;
        }
        $last = mp_cprp_last_recorded($pdo, (int)$next['agent_id']);
        if ($last !== null && mp_cprp_underway($pdo, $last)) throw new MpCbpRefused('replacement_started');
        // The OLD computer must hold the unit's CURRENT leaf; the root never changes.
        $currentAllocation = $head === null ? (string)$root['allocation_id'] : (string)$head['current_allocation_id'];
        if (($head === null && $old['intent_id'] !== $root['intent_id']) || ($head !== null && $head['current_intent_id'] !== $old['intent_id'])
            || $root['allocation_id'] === null || $root['protection_resource_id'] !== $resource || $old['protection_resource_id'] !== $resource) {
            throw new MpCbpRefused('replacement_original_unavailable');
        }
        if ($old['disposition'] !== 'job_created' || $old['deployment_id'] === null || $old['customer_id'] !== $ctx['customer_id']
            || (int)$old['client_id'] !== $ctx['client_id']) {
            throw new MpCbpRefused('replacement_original_unavailable');
        }
        if ($next['disposition'] !== 'recorded' || $next['customer_id'] !== $ctx['customer_id'] || (int)$next['client_id'] !== $ctx['client_id']
            || (int)$next['requested_by'] !== $actor['id']) {
            throw new MpCbpRefused('customer_request_changed');
        }
        if ($next['identity_tenant'] !== $old['identity_tenant'] || $next['member_subject'] !== $old['member_subject']) {
            throw new MpCbpRefused('replacement_member_changed');
        }
        if ($next['physical_binding_id'] === $old['physical_binding_id'] || $next['device_identity_sha256'] === $old['device_identity_sha256']
            || (int)$next['agent_id'] === (int)$old['agent_id']) {
            throw new MpCbpRefused('replacement_same_computer');
        }
        if ($next['company_ref'] !== $old['company_ref'] || (int)$next['mapping_revision'] !== (int)$old['mapping_revision']) {
            throw new MpCbpRefused('customer_mapping_changed');
        }
        if ($head !== null && $head['pending_step_id'] !== null) {
            $pending = mp_cprp_step($pdo, (string)$head['pending_step_id']);
            if ($pending === null || mp_cprp_underway($pdo, (string)$head['pending_step_id'])) throw new MpCbpRefused('replacement_pending');
            mp_cprp_append($pdo, $pending, 'withdrawn', [], $actor['id'], $now);
        }
        $revision = $head === null ? 1 : (int)$head['head_revision'] + 1;
        $step = ['step_id' => bin2hex(random_bytes(16)), 'tenant_id' => $ctx['tenant_id'], 'client_id' => $ctx['client_id'],
            'customer_id' => $ctx['customer_id'], 'identity_tenant' => (string)$old['identity_tenant'], 'member_subject' => (string)$old['member_subject'],
            'step_request_key' => bin2hex(random_bytes(16)), 'head_revision' => $revision, 'protection_resource_id' => $resource,
            'root_intent_id' => (string)$root['intent_id'], 'root_request_key' => (string)$root['allocation_request_key'],
            'root_allocation_id' => (string)$root['allocation_id'], 'predecessor_step_id' => mp_cprp_last_completed($pdo, $resource),
            'from_intent_id' => (string)$old['intent_id'], 'from_allocation_id' => $currentAllocation,
            'from_device_identity_sha256' => (string)$old['device_identity_sha256'], 'from_agent_id' => (int)$old['agent_id'],
            'new_intent_id' => (string)$next['intent_id'], 'new_device_identity_sha256' => (string)$next['device_identity_sha256'],
            'new_agent_id' => (int)$next['agent_id'], 'company_ref' => (string)$old['company_ref'], 'mapping_revision' => (int)$old['mapping_revision'],
            'package_ref' => (string)$next['package_ref'], 'package_facts_hash' => (string)$next['package_facts_hash'],
            'review_reference' => (string)$next['confirmation_receipt_ref'], 'review_expires_at' => (string)$next['review_expires_at'],
            'requested_by' => $actor['id'], 'requester_role' => $actor['role']];
        $step['scope_sha256'] = mp_cprp_scope_sha256($step);
        tenant_query($pdo, "INSERT INTO customer_protection_replacement_steps (step_id, tenant_id, tenant_key, client_id, customer_id, identity_tenant,
            member_subject, step_request_key, head_revision, protection_resource_id, root_intent_id, root_request_key, root_allocation_id,
            predecessor_step_id, from_intent_id, from_allocation_id, from_device_identity_sha256, from_agent_id, new_intent_id,
            new_device_identity_sha256, new_agent_id, company_ref, mapping_revision, package_ref, package_facts_hash, review_reference,
            review_expires_at, requested_by, requester_role, scope_sha256, created_at)
            VALUES (?,?,'8west',?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", [$step['step_id'], $step['tenant_id'], $step['client_id'],
            $step['customer_id'], $step['identity_tenant'], $step['member_subject'], $step['step_request_key'], $revision, $resource,
            $step['root_intent_id'], $step['root_request_key'], $step['root_allocation_id'], $step['predecessor_step_id'], $step['from_intent_id'],
            $currentAllocation, $step['from_device_identity_sha256'], $step['from_agent_id'], $step['new_intent_id'],
            $step['new_device_identity_sha256'], $step['new_agent_id'], $step['company_ref'], $step['mapping_revision'], $step['package_ref'],
            $step['package_facts_hash'], $step['review_reference'], $step['review_expires_at'], $actor['id'], $actor['role'], $step['scope_sha256'],
            gmdate('Y-m-d H:i:s', $now)]);
        $stored = mp_cprp_step($pdo, $step['step_id']);
        if ($stored === null) throw new RuntimeException('replacement step was not stored');
        mp_cprp_append($pdo, $stored, 'proposed', [], $actor['id'], $now);
        mp_cprp_head_append($pdo, $root, $revision, (string)$old['intent_id'], $currentAllocation, $stored['step_id'], null, $now);
        return $stored;
    });
}

/**
 * The replacement proposal branch of bd_deploy_handle_request, after the exact package and review
 * checks and the benefit context of the NEW computer: record the NEW intent with the unchanged seam,
 * then the step, both or neither: bd_worker_confirm_included would send an intent without its step to the
 * Gateway as an ordinary request. Never calls the Gateway and creates no job.
 * @return array{0:string,1:string,2:?string,3?:string} [flash level, message, intent id, optional refusal code]
 */
function mp_cprp_handle_propose(PDO $pdo, array $ctx, array $agentRow, array $user, array $customer, array $package, array $review, mixed $replaces): array
{
    try {
        if (!mp_cprp_replacement_enabled()) throw new MpCbpRefused('replacement_not_admitted');
        if (!mp_cprp_storage_ready($pdo)) throw new MpCbpRefused('protection_unavailable', 503);
        $leaf = mp_cprp_leaf_intent($pdo, $ctx, mp_cpr_replaces_agent_id($replaces, (int)$agentRow['id']));
        $new = mp_active_tenant_write($pdo, $ctx['tenant_id'], static function () use ($pdo, $ctx, $agentRow, $user, $customer, $package, $review, $leaf): array {
            $new = mp_cbp_record_intent($pdo, $ctx, $agentRow, $user, $customer, $package, $review, time());
            mp_cprp_record_step($pdo, $ctx, $leaf, $new, $user, time());
            return $new;
        });
    } catch (MpCbpRefused $e) {
        return ['err', mp_cprp_reason_text($e->reason), null, $e->reason];
    } catch (MpBitdefenderDeployRefused $e) {
        return ['err', mp_cprp_reason_text($e->getMessage()), null, $e->getMessage()];
    } catch (Throwable) {
        return ['err', 'The replacement could not be recorded. Nothing was sent to either computer.', null];
    }
    return ['ok', 'Recorded. Nothing was installed. Next: ' . (mp_cprp_uninstalls_here() ? 'uninstall Bitdefender from the old computer, then press' : 'press') . ' Install replacement below. You have 15 minutes, counted from when you opened the page to record it.', (string)$new['intent_id']];
}

/** The step named on a staff form for THIS (NEW) computer, or a refusal. */
function mp_cprp_form_step(PDO $pdo, array $agentRow, mixed $stepRef): array
{
    if (!mp_cprp_storage_ready($pdo)) throw new MpCbpRefused('protection_unavailable', 503);
    if (!is_string($stepRef) || preg_match('/^[a-f0-9]{32}$/D', $stepRef) !== 1) throw new MpCbpRefused('replacement_unavailable');
    $step = mp_cprp_step($pdo, $stepRef);
    if ($step === null || (int)$step['new_agent_id'] !== (int)$agentRow['id'] || (int)$step['client_id'] !== (int)$agentRow['client_id']) {
        throw new MpCbpRefused('replacement_unavailable');
    }
    return $step;
}

/**
 * Why this person cannot install a recorded step, as far as Milepost knows by itself, or null. The page asks before it offers
 * the button, the installation before it asks the Gateway and again under the locks.
 * Another operator never borrows the authority of the one who recorded it.
 * @param ?array $packages the packages the client has now, or null when they were not read
 */
function mp_cprp_step_refusal(PDO $pdo, array $step, int $userId, ?array $packages = null): ?string
{
    $computer = (int)$step['new_agent_id'];
    return match (true) {
        mp_cprp_last_recorded($pdo, $computer) !== $step['step_id'] => 'replacement_not_pending',
        (int)$step['requested_by'] !== $userId => 'replacement_other_requester',
        (int)strtotime((string)$step['review_expires_at'] . ' UTC') <= time() => 'replacement_expired',
        $packages !== null && (array_column($packages, 'facts_hash', 'package_ref')[$step['package_ref']] ?? null) !== $step['package_facts_hash'] => 'customer_package_changed',
        !bd_match_review_holds($pdo, $computer, ['binding' => ['company_ref' => (string)$step['company_ref']], 'reviewed_at' => (string)$step['created_at']],
            (string)$step['review_reference']) => 'review_changed',
        default => null,
    };
}

/** The step recorded last for a computer, or null. That one counts there, whichever old computer it names. */
function mp_cprp_last_recorded(PDO $pdo, int $agentId): ?string
{
    $id = tenant_query($pdo, 'SELECT step_id FROM customer_protection_replacement_steps WHERE tenant_id = ? AND new_agent_id = ? ORDER BY id DESC LIMIT 1',
        [tenant_require(), $agentId])->fetchColumn();
    return is_string($id) ? $id : null;
}

/** The ORIGINAL four facts of the step's current leaf allocation: the root's for a first transfer, else its predecessor's. */
function mp_cprp_leaf_facts(PDO $pdo, array $step): array
{
    $from = mp_cprp_intent($pdo, (string)$step['from_intent_id']);
    $key = (string)$step['root_request_key'];
    if ($step['predecessor_step_id'] !== null) {
        $predecessor = mp_cprp_step($pdo, (string)$step['predecessor_step_id']);
        if ($predecessor === null) throw new MpCbpRefused('replacement_changed');
        $key = (string)$predecessor['step_request_key'];
    }
    if ($from === null) throw new MpCbpRefused('replacement_changed');
    return ['customer_id' => (string)$step['customer_id'], 'identity_tenant' => (string)$step['identity_tenant'],
        'member_subject' => (string)$step['member_subject'], 'device_identity_sha256' => (string)$from['device_identity_sha256'],
        'allocation_request_key' => $key];
}

/**
 * The review of the NEW computer, read again: a step is installed only while an ordinary installation could be, for the
 * same connection of its client and with the recorded package. A computer with its name may have appeared in Bitdefender since.
 */
function mp_cprp_recheck(PDO $pdo, array $agentRow, array $actor, array $step, ?array $rawConfig, ?callable $transport): void
{
    $context = bd_deploy_page_context($pdo, $agentRow, $actor, $rawConfig,
        mp_security_gateway_within(mp_security_gateway_deadline(BD_DEPLOY_SUBMIT_SECONDS), $transport), protection: []);
    if ($context === null) throw new MpBitdefenderDeployRefused('tenant_not_enabled');
    if (!$context['eligibility']['ok']) throw new MpBitdefenderDeployRefused($context['eligibility']['reason']);
    $binding = $context['customer']['binding'] ?? null;
    if ($binding === null || $binding['customer_id'] !== $step['customer_id'] || $binding['company_ref'] !== $step['company_ref']
        || (int)$binding['mapping_revision'] !== (int)$step['mapping_revision']) {
        throw new MpBitdefenderDeployRefused('customer_mapping_changed');
    }
    $refusal = mp_cprp_step_refusal($pdo, $step, $actor['id'], $context['packages']);
    if ($refusal !== null) throw new MpCbpRefused($refusal);
    if (!$context['may_request']) throw new MpBitdefenderDeployRefused('role_not_allowed');
}

/**
 * INSTALL of a proposed step: outside every lock, the NEW computer's review, the current leaf's revision (reconcile) and
 * a fresh prepare grant (the Gateway's current OLD-off read); then, under the unit's ROOT intent lock, the step
 * must still be the unit's pending, unprepared step and the last one recorded for the NEW computer, whose one canonical job is created
 * through bd_deploy_create for the CURRENT leaf's allocation and the ROOT resource, its lease the
 * grant's expiry. A refusal anywhere creates nothing.
 *
 * One actual requester throughout: the caller selects only a step it proposed itself, and under the
 * locks the SAME caller is locked and rechecked again; the job, its events and the deployment's
 * requester (which the first-link handoff and its audit replay) all name that caller. Replacement
 * admission is rechecked under the locks too: a switch turned off during the Gateway waits creates nothing.
 * @return array{0:string,1:string,2:?string} [flash level, message, audit detail]
 */
function mp_cprp_handle_install(PDO $pdo, array $agentRow, array $user, mixed $stepRef, ?callable $transport = null, ?array $rawConfig = null): array
{
    try {
        if (!mp_cprp_replacement_enabled()) throw new MpCbpRefused('replacement_not_admitted');
        $config = mp_cbp_config();
        $actor = bd_deploy_current_actor($pdo, (int)$user['id']);
        if ($actor === null) throw new MpCbpRefused('customer_authorization_changed');
        $step = mp_cprp_form_step($pdo, $agentRow, $stepRef);
        if (!in_array(mp_cprp_state(mp_cprp_events($pdo, (string)$step['step_id'])), ['proposed', 'prepared'], true)) {
            throw new MpCbpRefused('replacement_not_pending');
        }
        $refusal = mp_cprp_step_refusal($pdo, $step, $actor['id']);
        if ($refusal !== null) throw new MpCbpRefused($refusal);   // before anyone is asked
        mp_cprp_recheck($pdo, $agentRow, $actor, $step, $rawConfig, $transport);   // before the grant, which lasts only seconds
        $current = mp_cprp_reconcile($config, mp_cprp_leaf_facts($pdo, $step), (string)$step['from_allocation_id'], $transport);
        $prepared = mp_cprp_prepare($config, $step, $current['allocation_revision'], $transport);
        if (!bd_request_still_allowed($pdo, $user)) throw new MpCbpRefused('customer_authorization_changed');
        $created = mp_active_tenant_write($pdo, (int)$step['tenant_id'], static function () use ($pdo, $step, $actor, $current, $prepared): array {
            // The same actual caller, locked after the Gateway waits: a revoked or demoted caller creates nothing.
            $locked = bd_deploy_current_actor($pdo, $actor['id'], true);
            if ($locked === null || $locked['id'] !== (int)$step['requested_by']) throw new MpCbpRefused('customer_authorization_changed');
            mp_cbp_intent_lock($pdo, (string)$step['root_intent_id']);
            if (!mp_cprp_replacement_enabled()) throw new MpCbpRefused('replacement_not_admitted');
            $head = mp_cprp_head($pdo, (string)$step['protection_resource_id']);
            $events = mp_cprp_events($pdo, (string)$step['step_id']);
            if ($head === null || $head['pending_step_id'] !== $step['step_id'] || $head['current_allocation_id'] !== $step['from_allocation_id']
                || !in_array(mp_cprp_state($events), ['proposed', 'prepared'], true)) {
                throw new MpCbpRefused('replacement_changed');
            }
            $refusal = mp_cprp_step_refusal($pdo, $step, $locked['id']);
            if ($refusal !== null) throw new MpCbpRefused($refusal);
            $now = time();
            if ($now >= $prepared['grant']['expires_at']) throw new MpCbpRefused('replacement_grant_expired');
            $facts = mp_cprp_grant_facts($prepared, $current['allocation_revision']);
            mp_cprp_append($pdo, $step, 'prepared', $facts, $locked['id'], $now);
            $new = mp_cbp_intent_lock($pdo, (string)$step['new_intent_id']);
            $package = json_decode((string)$new['package_facts'], true);
            $customer = ['binding' => ['tenant' => '8west', 'customer_id' => (string)$new['customer_id'], 'company_ref' => (string)$new['company_ref'],
                'mapping_revision' => (int)$new['mapping_revision']], 'client_id' => (int)$new['client_id'], 'reviewed_at' => (string)$new['created_at']];
            $deployment = bd_deploy_create($pdo, (int)$step['new_agent_id'], is_array($package) ? $package : [], $locked['id'],
                (string)$step['review_reference'], (string)$new['correlation_id'], $customer, ['intent_id' => (string)$new['intent_id'],
                    'intent_revision' => (string)$new['intent_revision'], 'allocation_id' => (string)$step['from_allocation_id'],
                    'protection_resource_id' => (string)$step['protection_resource_id'], 'lease_expires_at' => (int)$prepared['grant']['expires_at']]);
            mp_cprp_append($pdo, $step, 'job_created', $facts + ['deployment_id' => (int)$deployment['deployment_id']], $locked['id'], $now);
            return $deployment;
        });
    } catch (MpCbpRefused $e) {
        return ['err', mp_cprp_reason_text($e->reason), null];
    } catch (MpBitdefenderDeployRefused $e) {
        return ['err', mp_cprp_reason_text($e->getMessage()), null];
    } catch (Throwable) {
        return ['err', 'The replacement installation could not be started. Nothing was sent to either computer.', null];
    }
    return ['ok', 'Bitdefender confirmed the old computer no longer has the protection, and the installation on this computer was started. It runs at the next agent check-in. The protection moves when this computer is confirmed protected; then choose Finish replacement.',
        'step=' . (string)$stepRef . ' deployment=' . (int)$created['deployment_id']];
}

/**
 * Finalization of a step with its one job: the Gateway's signed finalization (current OLD-off read and
 * NEW installed, licensed and current), verified here; then, under the unit's ROOT intent lock, the
 * completion is appended and a head revision names the NEW intent and successor allocation. An unknown
 * outcome is retried with the same request key; Milepost never fabricates a completion. A try without
 * proof raises the old allocation's revision at the Gateway, so each try reads the present one first.
 * It needs only the existing Gateway identity, not NEW admission.
 * @return array{0:string,1:string,2:?string} [flash level, message, audit detail]
 */
function mp_cprp_handle_finalize(PDO $pdo, array $agentRow, array $user, mixed $stepRef, ?callable $transport = null): array
{
    try {
        $config = mp_cbp_config();
        if ($config['bridge_key'] === null || $config['gateway'] === null) throw new MpCbpRefused('protection_unavailable', 503);
        if (bd_deploy_current_actor($pdo, (int)$user['id']) === null) throw new MpCbpRefused('customer_authorization_changed');
        $step = mp_cprp_form_step($pdo, $agentRow, $stepRef);
        $events = mp_cprp_events($pdo, (string)$step['step_id']);
        $state = mp_cprp_state($events);
        if ($state === 'completed') return ['ok', 'This replacement is already finished. Nothing was changed.', null];
        $job = mp_cprp_event($events, 'job_created');
        if ($state === 'withdrawn') throw new MpCbpRefused('replacement_not_pending');
        if ($state !== 'job_created' || $job === null) throw new MpCbpRefused('replacement_not_started');
        // Without its link nothing is installed. A try now would only raise the revision that the link still needs.
        if (mp_cprp_event($events, 'link_prepared') === null) throw new MpCbpRefused('replacement_unproven');
        // 'replaced': the Gateway finished before and its answer was lost. The same request key brings that result again.
        $current = mp_cprp_reconcile($config, mp_cprp_leaf_facts($pdo, $step), (string)$step['from_allocation_id'], $transport, true);
        $r = mp_cprp_gateway($config, 'replacement_finalize', (string)$step['customer_id'], (string)$step['from_allocation_id'], [
            'identity_tenant' => (string)$step['identity_tenant'], 'request_key' => (string)$step['step_request_key'],
            'old_revision' => $current['allocation_revision'], 'new_device_identity_sha256' => (string)$step['new_device_identity_sha256']],
            $transport);
        if ($r['status'] !== 200) {
            throw match ($r['status']) {
                409 => new MpCbpRefused('replacement_unproven'),
                400, 404 => new MpCbpRefused('replacement_changed'),
                default => new MpCbpRefused('replacement_outcome_unknown', 503),
            };
        }
        $commit = mp_cprp_commit($r['body'], $r['headers']['x-8w-replacement-commit-signature'] ?? null, (string)$config['bridge_key'], $step);
        mp_active_tenant_write($pdo, (int)$step['tenant_id'], static function () use ($pdo, $step, $user, $commit): void {
            $root = mp_cbp_intent_lock($pdo, (string)$step['root_intent_id']);
            $head = mp_cprp_head($pdo, (string)$step['protection_resource_id']);
            $state = mp_cprp_state(mp_cprp_events($pdo, (string)$step['step_id']));
            if ($state === 'completed') return;
            if ($head === null || $head['pending_step_id'] !== $step['step_id'] || $state !== 'job_created') throw new MpCbpRefused('replacement_changed');
            $now = time();
            mp_cprp_append($pdo, $step, 'completed', $commit, (int)$user['id'], $now);
            mp_cprp_head_append($pdo, $root, (int)$head['head_revision'] + 1, (string)$step['new_intent_id'], $commit['allocation_id'], null,
                (string)$step['step_id'], $now);
        });
    } catch (MpCbpRefused $e) {
        return ['err', mp_cprp_reason_text($e->reason), null];
    } catch (Throwable) {
        return ['err', 'The replacement outcome is not known yet. Choose Finish replacement again later: the same request is read back and the protection never moves twice.', null];
    }
    return ['ok', 'The customer\'s included protection now belongs to this computer. The old computer\'s history is kept.', 'step=' . (string)$stepRef];
}

/** The staff POST forms of the replacement section: CSRF and exact fields before any read or Gateway call. */
function mp_cprp_form_valid(array $post, array $session): bool
{
    $action = $post['action'] ?? null;
    $fields = match ($action) {
        'replacement_propose' => ['csrf', 'action', 'review_token', 'package_ref', 'confirm', 'replaces_agent_id'],
        'replacement_install' => ['csrf', 'action', 'step_ref', 'confirm'],
        'replacement_finalize' => ['csrf', 'action', 'step_ref'],
        default => null,
    };
    if ($fields === null || !mp_security_gateway_keys_exact($post, $fields) || !is_string($post['csrf']) || !is_string($session['csrf'] ?? null)
        || preg_match('/^[a-f0-9]{64}$/D', $session['csrf']) !== 1 || !hash_equals($session['csrf'], $post['csrf'])) {
        return false;
    }
    foreach ($fields as $field) if (!is_string($post[$field])) return false;
    return match ($action) {
        'replacement_propose' => preg_match('/^[a-f0-9]{48}$/D', $post['review_token']) === 1 && mp_security_gateway_reference_valid($post['package_ref'], 'package'),
        default => preg_match('/^[a-f0-9]{32}$/D', $post['step_ref']) === 1,
    };
}

/**
 * Dispatch one validated replacement form for THIS computer. The proposal reuses the exact reviewed
 * install request (package, review token, confirmation); INSTALL needs the same
 * confirmation; finishing needs none. Successful INSTALL and finishing are audited here.
 * @return array{0:string,1:string}
 */
function mp_cprp_handle_post(PDO $pdo, array $agentRow, array $user, array $post, ?array $rawConfig = null, ?callable $transport = null): array
{
    $action = $post['action'] ?? null;
    if ($action === 'replacement_propose') return bd_deploy_handle_request($pdo, $agentRow, $user, $post, $rawConfig);
    if ($action === 'replacement_install' && !hash_equals(bd_deploy_confirmation(), (string)$post['confirm'])) {
        return ['err', bd_deploy_reason_text('confirmation_mismatch')];
    }
    [$level, $message, $detail] = match ($action) {
        'replacement_install' => mp_cprp_handle_install($pdo, $agentRow, $user, $post['step_ref'], $transport, $rawConfig),
        'replacement_finalize' => mp_cprp_handle_finalize($pdo, $agentRow, $user, $post['step_ref'], $transport),
        default => ['err', 'That action is not available.', null],
    };
    if ($detail !== null) {
        audit((int)$user['id'], (int)$agentRow['id'], $action === 'replacement_install' ? 'bitdefender_benefit_replacement_install'
            : 'bitdefender_benefit_replacement_finish', $detail);
    }
    return [$level, $message];
}

/**
 * The replacement section of one computer's installation page: the customer computers whose included
 * protection could move here, and this computer's latest step with its state, the old computer's name, the package it will
 * install and what stops this person from installing it, given the packages the client has now. A step whose
 * installation failed for certain has the state 'failed' here.
 * Both only for $customer, the client and company it belongs to now: a computer can move to another client. Store reads only.
 */
function mp_cprp_view(PDO $pdo, array $agentRow, array $customer, int $userId, array $packages): ?array
{
    if (!mp_cbp_storage_ready($pdo) || !mp_cprp_storage_ready($pdo)) return null;
    $enabled = mp_cprp_replacement_enabled();
    $clientId = (int)$customer['client_id'];
    $binding = $customer['binding'];
    $step = tenant_query($pdo, 'SELECT * FROM customer_protection_replacement_steps WHERE tenant_id = ? AND new_agent_id = ?
            AND client_id = ? AND customer_id = ? AND company_ref = ? AND mapping_revision = ? ORDER BY id DESC LIMIT 1',
        [tenant_require(), (int)$agentRow['id'], $clientId, $binding['customer_id'], $binding['company_ref'], (int)$binding['mapping_revision']])->fetch(PDO::FETCH_ASSOC);
    $names = $pdo->prepare('SELECT hostname, display_name FROM agents WHERE tenant_id = ? AND client_id = ? AND id = ?');
    $name = static function (int $agentId) use ($names, $clientId): ?string {
        $names->execute([tenant_require(), $clientId, $agentId]);
        $agent = $names->fetch(PDO::FETCH_ASSOC);
        return is_array($agent) ? (string)($agent['display_name'] ?: $agent['hostname']) : null;
    };
    $candidates = [];
    if ($enabled) {
        // The computer that has the protection now (the latest head names it once it has moved), while nothing is being installed for another one.
        $rows = tenant_query($pdo, "SELECT i.agent_id, h.pending_step_id FROM customer_benefit_protection_intents i
            JOIN customer_physical_binding_aliases a ON a.tenant_id = i.tenant_id AND a.binding_id = i.physical_binding_id
              AND a.agent_id = i.agent_id AND a.id = i.physical_binding_revision AND a.superseded_at IS NULL
            LEFT JOIN customer_protection_replacement_heads h ON h.tenant_id = i.tenant_id AND h.protection_resource_id = i.protection_resource_id
              AND h.head_revision = (SELECT MAX(n.head_revision) FROM customer_protection_replacement_heads n
                WHERE n.tenant_id = i.tenant_id AND n.protection_resource_id = i.protection_resource_id)
            WHERE i.tenant_id = ? AND i.client_id = ? AND i.customer_id = ? AND i.agent_id <> ? AND i.disposition = 'job_created' AND i.protection_resource_id IS NOT NULL
              AND (h.current_intent_id IS NULL OR h.current_intent_id = i.intent_id)
            ORDER BY i.agent_id", [tenant_require(), $clientId, $binding['customer_id'], (int)$agentRow['id']])->fetchAll(PDO::FETCH_ASSOC);
        $free = array_filter($rows, static fn(array $row): bool => $row['pending_step_id'] === null || !mp_cprp_underway($pdo, (string)$row['pending_step_id']));
        foreach (array_unique(array_map('intval', array_column($free, 'agent_id'))) as $agentId) {
            if (($called = $name($agentId)) !== null) $candidates[] = ['agent_id' => $agentId, 'name' => $called];
        }
    }
    $state = is_array($step) ? mp_cprp_state(mp_cprp_events($pdo, (string)$step['step_id'])) : null;
    if ($state === 'job_created' && !mp_cprp_underway($pdo, (string)$step['step_id'])) $state = 'failed';
    return ['enabled' => $enabled, 'candidates' => $candidates, 'step' => is_array($step) ? ['step_ref' => (string)$step['step_id'],
        'state' => $state, 'from_agent_id' => (int)$step['from_agent_id'],
        'from_name' => $name((int)$step['from_agent_id']),
        'package' => json_decode((string)(mp_cprp_intent($pdo, (string)$step['new_intent_id'])['package_facts'] ?? ''), true) ?: null,
        'refusal' => mp_cprp_step_refusal($pdo, $step, $userId, $packages)] : null];
}

// ---- first installation link of a replacement job (bd_install.php) ---------------------------------

/** The step whose one job this deployment is, or null for every other deployment. */
function mp_cprp_link_step(PDO $pdo, array $deployment): ?array
{
    if (!mp_cprp_storage_ready($pdo)) return null;
    $row = tenant_query($pdo, "SELECT s.* FROM customer_protection_replacement_steps s
        JOIN customer_protection_replacement_step_events e ON e.tenant_id = s.tenant_id AND e.step_id = s.step_id AND e.event_kind = 'job_created'
        WHERE s.tenant_id = ? AND e.deployment_id = ?", [tenant_require(), (int)$deployment['id']])->fetch(PDO::FETCH_ASSOC);
    return is_array($row) ? $row : null;
}

/**
 * Outside every lock, after the agent's wait and before the first installation link: a fresh prepare
 * grant for the same step and keys. The step must still have only its job (not finished, withdrawn or
 * already linked).
 */
function mp_cprp_link_prepare(PDO $pdo, array $step, ?callable $transport = null): array
{
    if (!mp_cprp_replacement_enabled()) throw new MpCbpRefused('replacement_not_admitted');
    $events = mp_cprp_events($pdo, (string)$step['step_id']);
    $job = mp_cprp_event($events, 'job_created');
    if (mp_cprp_state($events) !== 'job_created' || $job === null || mp_cprp_event($events, 'link_prepared') !== null) {
        throw new MpCbpRefused('replacement_changed');
    }
    $prepared = mp_cprp_prepare(mp_cbp_config(), $step, (string)$job['current_allocation_revision'], $transport);
    return ['step' => $step, 'deployment_id' => (int)$job['deployment_id'], 'current_allocation_revision' => (string)$job['current_allocation_revision'],
        'prepared' => $prepared];
}

/**
 * Inside the link handoff transaction: replacement admission still on, the same step, its same job,
 * unlinked, and the grant still unexpired.
 */
function mp_cprp_link_recheck(PDO $pdo, array $link): void
{
    $step = $link['step'];
    mp_cbp_intent_lock($pdo, (string)$step['root_intent_id']);
    // A NEW link effect: refused if replacement admission was switched off during the Gateway waits.
    if (!mp_cprp_replacement_enabled()) throw new MpCbpRefused('replacement_not_admitted');
    $events = mp_cprp_events($pdo, (string)$step['step_id']);
    $job = mp_cprp_event($events, 'job_created');
    $now = time();
    if (mp_cprp_state($events) !== 'job_created' || $job === null || (int)$job['deployment_id'] !== $link['deployment_id']
        || mp_cprp_event($events, 'link_prepared') !== null || $now >= $link['prepared']['grant']['expires_at']) {
        throw new MpCbpRefused('replacement_changed');
    }
    mp_cprp_append($pdo, $step, 'link_prepared', mp_cprp_grant_facts($link['prepared'], $link['current_allocation_revision'])
        + ['deployment_id' => $link['deployment_id']], null, $now);
}

// ---- Gateway → Milepost bridge (replacement-prepare-read | replacement-read-v2) ----------------------

/** The closed 26-key step projection. */
function mp_cprp_step_projection(array $step, string $state): array
{
    return ['step_id' => (string)$step['step_id'], 'step_request_key' => (string)$step['step_request_key'], 'state' => $state,
        'head_revision' => (string)$step['head_revision'], 'identity_tenant' => (string)$step['identity_tenant'],
        'member_subject' => (string)$step['member_subject'], 'protection_resource_id' => (string)$step['protection_resource_id'],
        'root_intent_id' => (string)$step['root_intent_id'], 'root_request_key' => (string)$step['root_request_key'],
        'root_allocation_id' => (string)$step['root_allocation_id'],
        'predecessor_step_id' => $step['predecessor_step_id'] === null ? null : (string)$step['predecessor_step_id'],
        'from_intent_id' => (string)$step['from_intent_id'], 'from_allocation_id' => (string)$step['from_allocation_id'],
        'from_device_identity_sha256' => (string)$step['from_device_identity_sha256'], 'new_intent_id' => (string)$step['new_intent_id'],
        'new_device_identity_sha256' => (string)$step['new_device_identity_sha256'], 'company_ref' => (string)$step['company_ref'],
        'mapping_revision' => (int)$step['mapping_revision'], 'package_ref' => (string)$step['package_ref'],
        'package_facts_hash' => (string)$step['package_facts_hash'], 'review_reference' => (string)$step['review_reference'],
        'review_expires_at' => (int)strtotime((string)$step['review_expires_at'] . ' UTC'), 'requested_by' => (int)$step['requested_by'],
        'requester_role' => (string)$step['requester_role'], 'scope_sha256' => (string)$step['scope_sha256'],
        'created_at' => (int)strtotime((string)$step['created_at'] . ' UTC')];
}

/**
 * Bridge 'replacement-prepare-read' / 'replacement-read-v2': one step of the unit whose ROOT original
 * key the request names, with both closed intent projections and, for v2, the consumed INSTALL grant
 * and the completion. Read-only: no write, no job and no Gateway or provider call. Anything else is a
 * definitive not_found.
 */
function mp_cprp_bridge_read(PDO $pdo, array $root, array $r, bool $v2): array
{
    if (!mp_cprp_storage_ready($pdo)) throw new MpCbpRefused('not_found', 404);
    $step = mp_cprp_step($pdo, $r['relationship_ref']);
    if ($step === null || $step['customer_id'] !== $r['customer_id'] || $step['root_request_key'] !== $r['allocation_request_key']
        || $step['root_intent_id'] !== $root['intent_id']) {
        throw new MpCbpRefused('not_found', 404);
    }
    $from = mp_cprp_intent($pdo, (string)$step['from_intent_id']);
    $new = mp_cprp_intent($pdo, (string)$step['new_intent_id']);
    if ($from === null || $new === null) throw new MpCbpRefused('not_found', 404);
    $view = static fn(array $intent): ?array => $intent['deployment_id'] === null ? null
        : mp_cbp_deployment_view(bd_deploy_by_id($pdo, (int)$intent['deployment_id']));
    $events = mp_cprp_events($pdo, (string)$step['step_id']);
    $out = ['view' => $v2 ? 'replacement-read-v2' : 'replacement-prepare-read', 'step' => mp_cprp_step_projection($step, mp_cprp_state($events)),
        'from_intent' => mp_cbp_projection($from, $view($from)), 'new_intent' => mp_cbp_projection($new, $view($new))];
    if (!$v2) return $out;
    $job = mp_cprp_event($events, 'job_created');
    $completion = mp_cprp_event($events, 'completed');
    $out['job'] = $job === null ? null : ['grant_sha256' => (string)$job['grant_sha256'], 'old_evidence_revision' => (string)$job['old_evidence_revision'],
        'old_evidence_sha256' => (string)$job['old_evidence_sha256'], 'observed_at' => (int)$job['observed_at'], 'expires_at' => (int)$job['expires_at'],
        'created_at' => (int)strtotime((string)$job['created_at'] . ' UTC')];
    $out['completion'] = $completion === null ? null : ['allocation_id' => (string)$completion['allocation_id'],
        'allocation_revision' => (string)$completion['allocation_revision'], 'commit_sha256' => (string)$completion['commit_sha256'],
        'completed_at' => (int)strtotime((string)$completion['created_at'] . ' UTC')];
    return $out;
}

/** Plain-language text for a replacement refusal. Never provider, Gateway or agent text. */
function mp_cprp_reason_text(string $reason): string
{
    return match ($reason) {
        'replacement_not_admitted' => 'Moving included protection to a replacement computer is switched off. Nothing was sent.',
        'replacement_legacy_history' => 'This protection has an earlier replacement record that cannot be continued here. Nothing was sent; it needs review.',
        'replacement_pending' => 'This protection is already being installed on another replacement computer. Finish or review that one first. Nothing was sent.',
        'replacement_started' => 'A replacement is already being installed on this computer. Finish that one first. Nothing was sent.',
        'replacement_not_pending' => 'This replacement is no longer waiting to be installed. Refresh the page. Nothing was sent.',
        'replacement_other_requester' => 'Only the staff member who recorded this replacement can install it. Nothing was sent.',
        'replacement_expired' => 'The review of this replacement is more than 15 minutes old, so it can no longer be installed. Nothing was sent.',
        'replacement_not_started' => 'This replacement has not been installed yet, so it cannot be finished. Nothing was changed.',
        'replacement_old_not_free' => 'Bitdefender still shows the protection installed or licensed on the old computer, or could not confirm it just now. Remove it there and try again. Nothing was sent to this computer.',
        'replacement_grant_invalid', 'replacement_commit_invalid' => 'Milepost could not check with Bitdefender. Nothing was changed.',
        'replacement_grant_expired' => 'The confirmation that the old computer is free expired before it could be used. Try again. Nothing was sent.',
        'replacement_unproven' => 'The move is not proved yet: this computer must show as installed, licensed and current, and the old one as free. Nothing moved; try again after the next check-in.',
        'replacement_outcome_unknown' => 'Milepost could not check with Bitdefender, so the outcome is not known yet. Try again later; the same request is read back and nothing happens twice.',
        'benefit_lease_expired' => 'The confirmation that the old computer is free expired before the installation could be created. Try again. Nothing was sent.',
        default => mp_cpr_reason_text($reason),
    };
}
