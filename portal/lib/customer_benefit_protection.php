<?php
declare(strict_types=1);
/**
 * Milepost — benefit-backed Windows protection (T04 P6). Default off.
 *
 * Three records, each with its own trust:
 *  - a permanent server-owned physical binding: a random 32-hex ID whose SHA-256 under the
 *    milepost-physical-binding-v1 namespace is the device identity the Gateway conserves one
 *    monthly unit on. It never contains a customer, member, offer or enrollment UID;
 *  - enrollment aliases (agent rows) attached to one binding only on the customer owner's explicit
 *    statement. A newly minted agent UID is an alias, never continuity or removal proof;
 *  - UNTRUSTED inventory observations (manufacturer, model, BIOS serial), used only to REFUSE a
 *    statement they contradict, never to attach, replace or prove one.
 *
 * The retained intent is written only at the explicit reviewed install seam
 * (bd_deploy_handle_request). It creates no job and calls nothing remote. The one canonical job is
 * created only by the Gateway's typed bridge start, through bd_deploy_create. Signup, mapping,
 * enrollment, page loads, reconciliation and the bridge's resolve/read never create one.
 *
 * Loaded by bitdefender_customer_deploy_store.php; every caller already has the deployment store.
 */
require_once __DIR__ . '/tenancy.php';
require_once __DIR__ . '/security_gateway.php';
require_once __DIR__ . '/customer_protection_replacements.php';
require_once __DIR__ . '/customer_protection_replacement_prepare.php';
require_once __DIR__ . '/customer_benefit_employee_attribution.php';
require_once __DIR__ . '/customer_benefit_request_notify.php';

const MP_CBP_BINDING_NAMESPACE = 'milepost-physical-binding-v1';
const MP_CBP_CONTEXT = 'milepost-customer-protection-v1';
const MP_CBP_PATH = '/api/svc/customer-protection-v1.php';
const MP_CBP_SERVICE = 'security-gateway-protection-bridge';
const MP_CBP_CANDIDATES_CONTEXT = 'milepost-protection-candidates-v1';
// The PUBLIC documented P3 vector key: the bytes 0x00..0x1f as lowercase hex. Not a credential.
define('MP_CBP_FIXTURE_KEY', bin2hex(implode('', array_map('chr', range(0, 31)))));
const MP_CBP_START_MARGIN = 2;               // seconds; equals Gateway CustomerAllocationStartMargin
const MP_CBP_OBSERVATION_MAX_AGE = 604800;   // owner parameter: an older inventory observation counts as missing
const MP_CBP_SERIAL_PLACEHOLDERS = ['TO BE FILLED BY O.E.M.', 'TO BE FILLED BY OEM', 'SYSTEM SERIAL NUMBER',
    'CHASSIS SERIAL NUMBER', 'BASE BOARD SERIAL NUMBER', 'DEFAULT STRING', 'NOT SPECIFIED', 'NOT APPLICABLE',
    'NOT AVAILABLE', 'NONE', 'NULL', 'INVALID', 'UNKNOWN', 'SERIAL NUMBER', '0123456789', '123456789', '1234567890'];
const MP_CBP_VIRTUAL_MARKERS = ['VMWARE', 'QEMU', 'INNOTEK', 'VIRTUALBOX', 'XEN', 'PARALLELS', 'BOCHS', 'NUTANIX',
    'VIRTUAL MACHINE', 'KVM'];
const MP_CBP_ACTION_KEYS = [
    'resolve' => ['version', 'action', 'tenant_key', 'customer_id', 'allocation_request_key'],
    'read' => ['version', 'action', 'tenant_key', 'customer_id', 'allocation_request_key', 'lease_expires_at'],
    'start' => ['version', 'action', 'tenant_key', 'customer_id', 'allocation_request_key', 'allocation_id',
        'protection_resource_id', 'device_identity_sha256', 'request_sha256', 'allocation_revision', 'lease_expires_at',
        'intent_revision'],
    // Read-only: one original-unit relationship of the ORIGINAL key to the NEW computer's binding digest.
    'replacement-read' => ['version', 'action', 'tenant_key', 'customer_id', 'allocation_request_key', 'new_device_identity_sha256'],
    // Read-only: one replacement step of the unit named by its ROOT original key (W1 R45.4).
    'replacement-prepare-read' => ['version', 'action', 'tenant_key', 'customer_id', 'allocation_request_key', 'relationship_ref'],
    'replacement-read-v2' => ['version', 'action', 'tenant_key', 'customer_id', 'allocation_request_key', 'relationship_ref'],
];

final class MpCbpRefused extends RuntimeException
{
    public function __construct(public readonly string $reason, public readonly int $status = 409)
    { parent::__construct($reason); }
}

/**
 * Two capabilities with their own credentials, both default off.
 *  - admission ('enabled' === true): NEW benefit requests at the reviewed install seam and the
 *    bridge 'start'. It needs both keys below.
 *  - the bridge ('bridge_key'): the Gateway's authenticated resolve/read of requests ALREADY
 *    recorded, by their original key. It stays usable while admission is off, so begun or unknown
 *    work can still be reconciled; '' leaves the bridge unavailable.
 * 'gateway' is Milepost's own customer-allocations identity, used by admission and by replacement
 * finalization. Neither key may reuse the customer portal, reader/deployer or customer-order (including
 * its physical sidecar) material, or the public fixture: compared as literals and as the actual key bytes
 * each channel uses. 'replacement_enabled' is read by mp_cprp_replacement_enabled().
 *
 * @return array{admission:bool,bridge_key:?string,gateway:?array{origin:string,key_id:string,secret:string}}
 */
function mp_cbp_config(?array $raw = null): array
{
    $raw ??= (array)cfg('customer_protection', []);
    $key = $raw['bridge_key'] ?? '';
    $gateway = is_array($raw['gateway'] ?? null) ? $raw['gateway'] : [];
    $given = array_filter([$gateway['origin'] ?? '', $gateway['key_id'] ?? '', $gateway['secret'] ?? ''], static fn(mixed $v): bool => $v !== '');
    $refused = static fn(): MpCbpRefused => new MpCbpRefused('protection_unavailable', 503);
    if (!is_string($key) || ($key !== '' && (preg_match('/^[a-f0-9]{64}$/D', $key) !== 1 || $key === str_repeat('0', 64)
        || $key === MP_CBP_FIXTURE_KEY))) {
        throw $refused();
    }
    $out = ['admission' => false, 'bridge_key' => $key === '' ? null : (string)hex2bin($key), 'gateway' => null];
    if ($given !== []) {
        $origin = $gateway['origin'] ?? null;
        $parts = is_string($origin) ? parse_url($origin) : false;
        if (!is_array($parts) || preg_match('/[\x00-\x20\x7f]/', (string)$origin) === 1 || ($parts['scheme'] ?? '') !== 'https'
            || empty($parts['host']) || !filter_var($parts['host'], FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME)
            || array_diff(array_keys($parts), ['scheme', 'host']) !== []
            || !is_string($gateway['key_id'] ?? null) || preg_match('/^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$/D', $gateway['key_id']) !== 1
            || !is_string($gateway['secret'] ?? null) || strlen($gateway['secret']) < 32 || strlen($gateway['secret']) > 256
            || preg_match('/[\x00-\x20\x7f]/', $gateway['secret']) === 1 || ($key !== '' && hash_equals($key, $gateway['secret']))
            || ($out['bridge_key'] !== null && hash_equals($out['bridge_key'], $gateway['secret']))) {
            throw $refused();
        }
        $out['gateway'] = ['origin' => (string)$origin, 'key_id' => $gateway['key_id'], 'secret' => $gateway['secret']];
    }
    // Neither new key may reuse the customer portal, reader/deployer, customer-order or order physical sidecar
    // material. Those channels and the Gateway identity key with their raw literals; the bridge keys with its
    // decoded bytes, so its literal and its actual key bytes are both compared. A raw value is never decoded.
    $prior = [(string)(((array)cfg('customer_portal', []))['secret'] ?? '')];
    foreach ((array)cfg('security_gateway', []) as $name => $value) {
        if (str_contains((string)$name, 'secret') && is_string($value)) $prior[] = $value;
    }
    $orders = (array)cfg('customer_security_orders', []);
    foreach (['gateway', 'coastmark', 'physical_binding'] as $service) $prior[] = (string)(((array)($orders[$service] ?? []))['secret'] ?? '');
    foreach ($prior as $secret) foreach ([$key, $out['bridge_key'] ?? '', $out['gateway']['secret'] ?? ''] as $new) {
        if ($secret !== '' && $new !== '' && hash_equals($secret, $new)) throw $refused();
    }
    $out['admission'] = ($raw['enabled'] ?? false) === true;
    if ($out['admission'] && ($out['bridge_key'] === null || $out['gateway'] === null)) throw $refused();
    return $out;
}

/** Positive canonical uint64 decimal text. */
function mp_cbp_uint64(mixed $value): bool
{
    return is_string($value) && preg_match('/^[1-9][0-9]{0,19}$/D', $value) === 1
        && (strlen($value) < 20 || strcmp($value, '18446744073709551615') <= 0);
}

/**
 * Closed observation text. A non-string or blank value is '' (missing). Tab/CR/LF/space runs
 * become one space, the result is trimmed and ASCII-uppercased. Any other byte outside
 * 0x20-0x7E, or more than 64 bytes, is false (unusable). Normalizing is not attesting.
 */
function mp_cbp_observation_text(mixed $value): string|false
{
    if (!is_string($value)) return '';
    $text = trim((string)preg_replace('/[\t\r\n ]+/', ' ', $value), ' ');
    if ($text === '') return '';
    if (preg_match('/^[\x20-\x7E]{1,64}$/D', $text) !== 1) return false;
    return strtoupper($text);
}

/** missing | unusable | virtual | placeholder | usable. A class, match or shape is never proof. */
function mp_cbp_serial_class(string|false $manufacturer, string|false $model, string|false $serial): string
{
    if ($serial === '') return 'missing';
    if ($serial === false) return 'unusable';
    foreach (MP_CBP_VIRTUAL_MARKERS as $marker) {
        if (($manufacturer !== false && str_contains($manufacturer, $marker))
            || ($model !== false && str_contains($model, $marker))) return 'virtual';
    }
    if (str_starts_with($serial, 'VMWARE-')) return 'virtual';
    if (strlen($serial) < 4 || in_array($serial, MP_CBP_SERIAL_PLACEHOLDERS, true)
        || preg_match('/^(.)\1*$/D', $serial) === 1) return 'placeholder';
    return 'usable';
}

/** The agent's current inventory observation, normalized. Authenticated but UNTRUSTED endpoint input. */
function mp_cbp_observation(PDO $pdo, int $agentId, int $now): array
{
    // inventory is not seam-registered; the tenant predicate rides on the owning agent.
    $q = $pdo->prepare('SELECT i.data_json, i.updated_at FROM inventory i JOIN agents a ON a.id = i.agent_id
        WHERE i.agent_id = :agent AND a.tenant_id = :tenant');
    $q->execute(['agent' => $agentId, 'tenant' => tenant_require()]);
    $row = $q->fetch(PDO::FETCH_ASSOC);
    $at = is_array($row) ? strtotime((string)$row['updated_at'] . ' UTC') : false;
    $data = is_array($row) ? json_decode((string)$row['data_json'], true) : null;
    $system = is_array($data) && is_array($data['system'] ?? null) ? $data['system'] : [];
    // Freshness: a future or too-old observation is treated as missing, never as a match.
    if ($at === false || $at > $now + 30 || $at < $now - MP_CBP_OBSERVATION_MAX_AGE) $system = [];
    $manufacturer = mp_cbp_observation_text($system['manufacturer'] ?? null);
    $model = mp_cbp_observation_text($system['model'] ?? null);
    $serial = mp_cbp_observation_text($system['serial'] ?? null);
    $class = mp_cbp_serial_class($manufacturer, $model, $serial);
    return ['manufacturer' => is_string($manufacturer) ? $manufacturer : '', 'model' => is_string($model) ? $model : '',
        'serial' => in_array($class, ['missing', 'unusable'], true) ? '' : (string)$serial, 'serial_class' => $class,
        'inventory_updated_at' => $at === false ? null : gmdate('Y-m-d H:i:s', $at)];
}

function mp_cbp_binding_id_valid(mixed $id): bool
{
    return is_string($id) && preg_match('/^[a-f0-9]{32}$/D', $id) === 1 && $id !== str_repeat('0', 32);
}

/** SHA-256 of the namespace, one LF and the canonical binding ID, with no final LF. */
function mp_cbp_binding_sha256(string $bindingId): string
{
    if (!mp_cbp_binding_id_valid($bindingId)) throw new InvalidArgumentException('invalid physical binding');
    return hash('sha256', MP_CBP_BINDING_NAMESPACE . "\n" . $bindingId);
}

/** Byte-identical to Gateway domain.CustomerAllocationRequest.Digest (NUL-separated, tenant 8west). */
function mp_cbp_request_sha256(string $customerId, string $identityTenant, string $member, string $device): string
{
    return hash('sha256', '8west' . "\x00" . $customerId . "\x00" . $identityTenant . "\x00" . $member . "\x00" . $device);
}

/** Absence keeps every existing path unchanged; a benefit-backed job cannot exist without the table. */
function mp_cbp_storage_ready(PDO $pdo): bool
{
    static $ready = null;
    if ($ready !== null) return $ready;
    // Static metadata reads, inline so the tenancy guards can see them; no tenant data is touched.
    $found = (string)$pdo->getAttribute(PDO::ATTR_DRIVER_NAME) === 'sqlite'
        ? $pdo->query("SELECT 1 FROM sqlite_master WHERE type='table' AND name='customer_benefit_protection_intents'")
        : $pdo->query("SELECT 1 FROM information_schema.tables WHERE table_schema=DATABASE() AND table_name='customer_benefit_protection_intents'");
    return $ready = (bool)$found->fetchColumn();
}

/** Local facts only. A current request selects included protection before any member checks. */
function mp_cbp_install_facts(PDO $pdo, array $agentRow, array $customer): array
{
    $tenantId = tenant_require();
    if (bd_deploy_tenant_slug($pdo, $tenantId) !== '8west'
        || (((array)cfg('customer_protection', []))['enabled'] ?? false) !== true) return ['basis' => 'ordinary'];
    $customerId = (string)$customer['binding']['customer_id'];
    // A locking read sees a request committed while the deployment waited for the agent lock,
    // even if its caller's transaction already has an older consistent-read snapshot.
    $lock = $pdo->inTransaction() && $pdo->getAttribute(PDO::ATTR_DRIVER_NAME) === 'mysql' ? ' FOR UPDATE' : '';
    $identity = tenant_query($pdo, 'SELECT identity_tenant_slug FROM managed_customer_identity_bindings
        WHERE tenant_id = ? AND suite_customer_id = ?' . $lock, [$tenantId, $customerId])->fetchColumn();
    if (!is_string($identity)) return ['basis' => 'ordinary'];
    $config = mp_cbp_config();
    if (!mp_cbp_storage_ready($pdo)) throw new MpCbpRefused('protection_unavailable', 503);
    $request = tenant_query($pdo, 'SELECT * FROM customer_benefit_owner_requests
        WHERE tenant_id = ? AND client_id = ? AND customer_id = ? AND agent_id = ? AND superseded_at IS NULL' . $lock,
        [$tenantId, (int)$customer['client_id'], $customerId, (int)$agentRow['id']])->fetch(PDO::FETCH_ASSOC);
    return ['basis' => is_array($request) ? 'included' : 'staff_direct', 'identity' => $identity,
        'request' => $request, 'config' => $config];
}

function mp_cbp_install_basis(PDO $pdo, array $agentRow, array $customer): string
{
    return mp_cbp_install_facts($pdo, $agentRow, $customer)['basis'];
}

/**
 * Does a member's current request or an open replacement name this computer? The answer is the same while included
 * protection is switched off. Installing on several computers at once leaves such a computer out.
 */
function mp_cbp_computer_included(PDO $pdo, int $agentId): bool
{
    if (!mp_cbp_storage_ready($pdo)) return false;
    $tenantId = tenant_require();
    // A locking read, for the same reason as in mp_cbp_install_facts.
    $lock = $pdo->inTransaction() && $pdo->getAttribute(PDO::ATTR_DRIVER_NAME) === 'mysql' ? ' FOR UPDATE' : '';
    if (tenant_query($pdo, 'SELECT 1 FROM customer_benefit_owner_requests
        WHERE tenant_id = ? AND agent_id = ? AND superseded_at IS NULL LIMIT 1' . $lock, [$tenantId, $agentId])->fetchColumn() !== false) return true;
    if (!mp_cprp_storage_ready($pdo)) return false;
    $step = tenant_query($pdo, 'SELECT step_id FROM customer_protection_replacement_steps
        WHERE tenant_id = ? AND (new_agent_id = ? OR from_agent_id = ?) ORDER BY id DESC LIMIT 1', [$tenantId, $agentId, $agentId])->fetchColumn();
    return $step !== false && !in_array(mp_cprp_state(mp_cprp_events($pdo, (string)$step)), ['completed', 'withdrawn'], true);
}

/**
 * The benefit context of one reviewed install, or null when this path does not apply (another
 * provider tenant, admission off, or a customer without an ID tenant binding): the existing path
 * then runs unchanged. The member is the verified signed-in ID principal (sub tNuM, the customer's
 * own identity tenant, client_owner or client_admin, its session generation rechecked now against
 * the suite revocation feed) whose CURRENT owner request names this exact computer. The staff
 * installer is a separate requester and never the member. No device-access invitation or
 * acceptance, first subject, guessed email or role, buyer-as-employee or proxy is used; ID v2
 * revalidates the member and tenant versions on the Gateway's benefit read. Eligibility grants no
 * role, login, device or install authority.
 *
 * An SBE employee request (customer_benefit_employee_attribution.php) names a different member: the
 * ID-verified selected employee becomes the member, and its current session generation is rechecked
 * too. The requesting owner or administrator stays the separate 'actor_subject'.
 *
 * @param ?callable(array):void $authorized test seam; defaults to mp_cp_authorized
 */
function mp_cbp_context(PDO $pdo, array $agentRow, array $customer, ?callable $authorized = null): ?array
{
    $facts = mp_cbp_install_facts($pdo, $agentRow, $customer);
    if ($facts['basis'] === 'ordinary') return null;
    $tenantId = tenant_require();
    $customerId = (string)$customer['binding']['customer_id'];
    ['request' => $request, 'identity' => $identity, 'config' => $config] = $facts;
    if (!is_array($request) || $request['identity_tenant'] !== $identity) throw new MpCbpRefused('benefit_member_unresolved');
    $beneficiary = mp_cbea_beneficiary($pdo, $tenantId, (int)$request['id']);
    if ($authorized === null) {
        require_once __DIR__ . '/customer_portal.php';
        $authorized = static fn(array $principal) => mp_cp_authorized($principal);
    }
    try {
        // Network-capable (the revocation feed): before every transaction and lock.
        $authorized(['subject' => (string)$request['member_subject'], 'session_version' => (string)$request['member_session_version']]);
        if ($beneficiary !== null) {
            $authorized(['subject' => (string)$beneficiary['beneficiary_subject'],
                'session_version' => $beneficiary['beneficiary_member_version'] . '.' . $beneficiary['tenant_version']]);
        }
    } catch (Throwable) {
        throw new MpCbpRefused('benefit_member_unresolved');
    }
    return ['tenant_id' => $tenantId, 'client_id' => (int)$customer['client_id'], 'customer_id' => $customerId,
        'identity_tenant' => $identity, 'member_subject' => (string)($beneficiary['beneficiary_subject'] ?? $request['member_subject']),
        'actor_subject' => (string)$request['member_subject'], 'attribution_id' => $beneficiary['attribution_id'] ?? null,
        'owner_request_id' => (int)$request['id'], 'config' => $config];
}

/** The current agent row under its lock; agents is not seam-registered, so the tenant predicate is explicit. */
function mp_cbp_agent_for_update(PDO $pdo, int $agentId): array
{
    $q = $pdo->prepare('SELECT id, client_id, agent_uid, is_archived, enrolled_at, last_seen_at FROM agents
        WHERE tenant_id = ? AND id = ? FOR UPDATE');
    $q->execute([tenant_require(), $agentId]);
    $agent = $q->fetch(PDO::FETCH_ASSOC);
    if (!is_array($agent) || (int)$agent['is_archived'] !== 0 || !is_string($agent['agent_uid'])
        || preg_match('/^[a-f0-9-]{36}$/Di', $agent['agent_uid']) !== 1) throw new MpCbpRefused('customer_ownership_changed');
    return $agent;
}

function mp_cbp_record_observation(PDO $pdo, array $ctx, int $agentId, string $bindingId, array $o, int $now): void
{
    tenant_query($pdo, 'INSERT INTO customer_physical_observations (tenant_id, customer_id, agent_id, binding_id,
        inventory_updated_at, manufacturer, model, serial, serial_class, recorded_at) VALUES (?,?,?,?,?,?,?,?,?,?)',
        [$ctx['tenant_id'], $ctx['customer_id'], $agentId, $bindingId, $o['inventory_updated_at'], $o['manufacturer'],
            $o['model'], $o['serial'], $o['serial_class'], gmdate('Y-m-d H:i:s', $now)]);
}

/**
 * The owner's statement is bound to the customer's exact current bound computers other than this
 * agent: its (binding, current alias) pairs, ordered. A change after the statement voids it.
 */
function mp_cbp_candidates_sha256(PDO $pdo, int $tenantId, string $customerId, int $agentId): string
{
    $rows = tenant_query($pdo, 'SELECT a.binding_id, a.id FROM customer_physical_binding_aliases a
        JOIN customer_physical_bindings b ON b.binding_id = a.binding_id AND b.tenant_id = a.tenant_id
        WHERE a.tenant_id = ? AND b.customer_id = ? AND a.superseded_at IS NULL AND a.agent_id <> ?
        ORDER BY a.binding_id', [$tenantId, $customerId, $agentId], $tenantId)->fetchAll(PDO::FETCH_NUM);
    return hash('sha256', MP_CBP_CANDIDATES_CONTEXT . "\n" . implode("\n", array_map(static fn(array $r): string => $r[0] . ':' . $r[1], $rows)));
}

/**
 * This agent's permanent physical binding, inside the caller's transaction after the tenant, agent,
 * actor and owner-request locks. An agent keeps the one binding it was first attached to. An
 * unbound agent is attached or bound ONLY on the owner's explicit statement for exactly this
 * computer, made against the customer's current bound computers: "the same computer as X" attaches
 * it to X's binding; "a different computer" binds it newly. The staff INSTALL confirmation, a new
 * agent UID, GUID, serial shape, match, hash or inequality is never that basis. UNTRUSTED inventory
 * can only refuse a statement it contradicts. Anything unresolved is a specific refusal and nothing
 * is written.
 *
 * @return array{binding_id:string,binding_sha256:string,alias_id:int,created:bool}
 */
function mp_cbp_bind_physical(PDO $pdo, array $ctx, array $agent, array $actor, array $observation, array $request, int $now): array
{
    if (!$pdo->inTransaction()) throw new LogicException('physical binding requires the caller transaction');
    $alias = tenant_query($pdo, 'SELECT a.id, a.binding_id, a.superseded_at, b.binding_sha256, b.customer_id
        FROM customer_physical_binding_aliases a JOIN customer_physical_bindings b
          ON b.binding_id = a.binding_id AND b.tenant_id = a.tenant_id
        WHERE a.tenant_id = ? AND a.agent_id = ? FOR UPDATE', [$ctx['tenant_id'], (int)$agent['id']])->fetch(PDO::FETCH_ASSOC);
    if (is_array($alias)) {
        // A superseded alias, or a binding of another customer, is never silently reused or replaced.
        if ($alias['superseded_at'] !== null || $alias['customer_id'] !== $ctx['customer_id']) {
            throw new MpCbpRefused('physical_binding_changed');
        }
        mp_cbp_record_observation($pdo, $ctx, (int)$agent['id'], $alias['binding_id'], $observation, $now);
        return ['binding_id' => $alias['binding_id'], 'binding_sha256' => $alias['binding_sha256'],
            'alias_id' => (int)$alias['id'], 'created' => false];
    }
    // The owner's statement must still describe the customer's exact current bound computers.
    if (!hash_equals((string)$request['candidates_sha256'], mp_cbp_candidates_sha256($pdo, $ctx['tenant_id'], $ctx['customer_id'], (int)$agent['id']))) {
        throw new MpCbpRefused('physical_binding_resolution_required');
    }
    $others = tenant_query($pdo, 'SELECT b.binding_id, a.id AS alias_id, g.is_archived, g.last_seen_at, o.serial_class, o.manufacturer, o.model, o.serial
        FROM customer_physical_bindings b
        JOIN customer_physical_binding_aliases a ON a.binding_id = b.binding_id AND a.tenant_id = b.tenant_id AND a.superseded_at IS NULL
        JOIN agents g ON g.id = a.agent_id AND g.tenant_id = b.tenant_id
        LEFT JOIN customer_physical_observations o ON o.tenant_id = b.tenant_id AND o.id = (SELECT MAX(x.id)
            FROM customer_physical_observations x WHERE x.tenant_id = b.tenant_id AND x.binding_id = b.binding_id)
        WHERE b.tenant_id = ? AND b.customer_id = ? FOR UPDATE', [$ctx['tenant_id'], $ctx['customer_id']])->fetchAll(PDO::FETCH_ASSOC);
    $usable = $observation['serial_class'] === 'usable';
    $equal = static fn(array $o): bool => $usable && $o['serial_class'] === 'usable' && hash_equals((string)$o['serial'], $observation['serial'])
        && $o['manufacturer'] === $observation['manufacturer'] && $o['model'] === $observation['model'];
    $target = null;
    foreach ($others as $other) {
        if ($request['computer'] === 'same_computer' && $other['binding_id'] === $request['same_as_binding_id']) {
            $target = $other;
            continue;
        }
        // Equal to ANOTHER current computer contradicts the statement: a re-enrollment or a copy of
        // that computer. Inventory does not decide which; nothing is written.
        if ($equal($other)) throw new MpCbpRefused('physical_binding_ambiguous');
    }
    $at = gmdate('Y-m-d H:i:s', $now);
    $uid = hash('sha256', strtolower((string)$agent['agent_uid']));
    if ($request['computer'] === 'same_computer') {
        // The earlier enrollment must have stopped speaking for the computer (archived, or not seen
        // since this agent enrolled), and inventory must not contradict the statement (two usable,
        // unequal serials). Then this agent becomes the binding's current alias; the binding, its
        // device identity and its one unit are unchanged.
        $enrolled = $agent['enrolled_at'] === null ? false : strtotime((string)$agent['enrolled_at'] . ' UTC');
        $seen = $target === null || $target['last_seen_at'] === null ? false : strtotime((string)$target['last_seen_at'] . ' UTC');
        if ($target === null || $enrolled === false || ((int)$target['is_archived'] !== 1 && $seen !== false && $seen >= $enrolled)
            || ($usable && $target['serial_class'] === 'usable' && !$equal($target))) {
            throw new MpCbpRefused('physical_binding_conflict');
        }
        tenant_query($pdo, 'UPDATE customer_physical_binding_aliases SET superseded_at = ? WHERE tenant_id = ? AND id = ? AND superseded_at IS NULL',
            [$at, $ctx['tenant_id'], (int)$target['alias_id']]);
        tenant_query($pdo, 'INSERT INTO customer_physical_binding_aliases (tenant_id, binding_id, agent_id, agent_uid_sha256, evidence_kind,
            owner_request_id, attested_by_user_id, attested_by_role, supersedes_id, created_at)
            VALUES (?,?,?,?,\'owner_declared_same_computer\',?,?,?,?,?)',
            [$ctx['tenant_id'], $target['binding_id'], (int)$agent['id'], $uid, (int)$request['id'], $actor['id'], $actor['role'],
                (int)$target['alias_id'], $at]);
        $aliasId = (int)$pdo->lastInsertId();
        mp_cbp_record_observation($pdo, $ctx, (int)$agent['id'], $target['binding_id'], $observation, $now);
        return ['binding_id' => $target['binding_id'], 'binding_sha256' => mp_cbp_binding_sha256($target['binding_id']),
            'alias_id' => $aliasId, 'created' => false];
    }
    $bindingId = bin2hex(random_bytes(16));
    $sha = mp_cbp_binding_sha256($bindingId);
    tenant_query($pdo, 'INSERT INTO customer_physical_bindings (binding_id, tenant_id, client_id, customer_id, binding_sha256,
        evidence_kind, owner_request_id, created_by_user_id, created_by_role, created_at)
        VALUES (?,?,?,?,?,\'owner_declared_new_computer\',?,?,?,?)',
        [$bindingId, $ctx['tenant_id'], $ctx['client_id'], $ctx['customer_id'], $sha, (int)$request['id'], $actor['id'], $actor['role'], $at]);
    tenant_query($pdo, 'INSERT INTO customer_physical_binding_aliases (tenant_id, binding_id, agent_id, agent_uid_sha256, evidence_kind,
        owner_request_id, attested_by_user_id, attested_by_role, created_at) VALUES (?,?,?,?,\'owner_declared_new_computer\',?,?,?,?)',
        [$ctx['tenant_id'], $bindingId, (int)$agent['id'], $uid, (int)$request['id'], $actor['id'], $actor['role'], $at]);
    $aliasId = (int)$pdo->lastInsertId();
    mp_cbp_record_observation($pdo, $ctx, (int)$agent['id'], $bindingId, $observation, $now);
    return ['binding_id' => $bindingId, 'binding_sha256' => $sha, 'alias_id' => $aliasId, 'created' => true];
}

/**
 * Inside the caller's transaction after mp_cp_binding(..., lock: true): records the verified
 * signed-in principal's request for this computer's included protection and the owner's statement
 * of which computer it is, against the customer's exact current bound computers. It is the benefit
 * member attribution and the physical resolution basis. It grants no device, role, install or
 * Milepost access and carries no ID member/tenant versions. One current request per computer: a
 * newer request supersedes it (retained); the same request key replays.
 *
 * @param array $s the verified binding scope: tenant_id, client_id, provider_slug, customer_id,
 *                 identity_tenant_slug, subject, session_version, role
 * @param ?string $requestHash only the SBE employee request passes its own namespaced key hash; the
 *                 Family/self request's hash below is unchanged
 * @param ?bool $created set true only when this call inserted a new request (false on a replay)
 */
function mp_cbp_record_owner_request(PDO $pdo, array $s, array $agent, string $computer, ?string $sameAsBinding, string $requestKey, int $now,
    ?string $requestHash = null, ?bool &$created = null): array
{
    $created = false;
    if (!$pdo->inTransaction()) throw new LogicException('an owner request requires the caller transaction');
    if (array_key_exists('access', $s) || !in_array($s['role'] ?? null, ['client_owner', 'client_admin'], true)
        || ($s['provider_slug'] ?? null) !== '8west'
        || !is_string($s['subject'] ?? null) || strlen($s['subject']) > 32 || preg_match('/^t[1-9][0-9]{0,9}u[1-9][0-9]{0,9}$/D', $s['subject']) !== 1
        || !is_string($s['session_version'] ?? null) || preg_match('/^[1-9][0-9]{0,19}\.[1-9][0-9]{0,19}$/D', $s['session_version']) !== 1
        || !is_string($s['identity_tenant_slug'] ?? null) || preg_match('/^[a-z0-9][a-z0-9-]{1,62}$/D', $s['identity_tenant_slug']) !== 1) {
        throw new MpCbpRefused('owner_request_refused', 403);
    }
    if (!in_array($computer, ['new_computer', 'same_computer'], true) || ($computer === 'same_computer') !== ($sameAsBinding !== null)
        || ($sameAsBinding !== null && !mp_cbp_binding_id_valid($sameAsBinding))
        || preg_match('/^[a-f0-9]{32}$/D', $requestKey) !== 1 || (int)$agent['client_id'] !== (int)$s['client_id']
        || ($requestHash !== null && preg_match('/^[a-f0-9]{64}$/D', $requestHash) !== 1)) {
        throw new MpCbpRefused('invalid_request', 400);
    }
    $hash = $requestHash ?? hash('sha256', json_encode([$s['customer_id'], $s['subject'], $requestKey], JSON_THROW_ON_ERROR));
    $existing = tenant_query($pdo, 'SELECT * FROM customer_benefit_owner_requests WHERE tenant_id = ? AND client_id = ? AND request_hash = ? FOR UPDATE',
        [(int)$s['tenant_id'], (int)$s['client_id'], $hash], (int)$s['tenant_id'])->fetch(PDO::FETCH_ASSOC);
    if (is_array($existing)) {
        if ((int)$existing['agent_id'] !== (int)$agent['id'] || $existing['computer'] !== $computer
            || $existing['same_as_binding_id'] !== $sameAsBinding) {
            throw new MpCbpRefused('owner_request_changed');
        }
        return ['reference' => (string)$existing['reference'], 'computer' => (string)$existing['computer'],
            'state' => $existing['superseded_at'] === null ? 'recorded' : 'superseded'];
    }
    // A Family same-computer statement never relabels a unit recorded for an SBE-attributed employee to
    // another person: refused before any write or supersession. Household bindings without an employee
    // attribution keep their shared-unit behavior; the employee's own request is checked in its own path.
    if ($requestHash === null && $sameAsBinding !== null && mp_cbea_storage_ready($pdo)) {
        $employee = tenant_query($pdo, 'SELECT i.intent_id FROM customer_benefit_protection_intents i
            JOIN customer_benefit_employee_attributions e ON e.tenant_id = i.tenant_id AND e.owner_request_id = i.owner_request_id
            WHERE i.tenant_id = ? AND i.physical_binding_id = ? AND i.member_subject <> ? LIMIT 1 FOR SHARE',
            [(int)$s['tenant_id'], $sameAsBinding, $s['subject']], (int)$s['tenant_id'])->fetchColumn();
        if ($employee !== false) throw new MpCbpRefused('beneficiary_changed', 409);
    }
    $at = gmdate('Y-m-d H:i:s', $now);
    tenant_query($pdo, 'UPDATE customer_benefit_owner_requests SET superseded_at = ? WHERE tenant_id = ? AND agent_id = ? AND superseded_at IS NULL',
        [$at, (int)$s['tenant_id'], (int)$agent['id']], (int)$s['tenant_id']);
    $reference = bin2hex(random_bytes(16));
    tenant_query($pdo, 'INSERT INTO customer_benefit_owner_requests (tenant_id, client_id, customer_id, agent_id, identity_tenant, member_subject,
        member_session_version, member_role, computer, same_as_binding_id, candidates_sha256, reference, request_hash, created_at)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)', [(int)$s['tenant_id'], (int)$s['client_id'], (string)$s['customer_id'], (int)$agent['id'],
        $s['identity_tenant_slug'], $s['subject'], $s['session_version'], $s['role'], $computer, $sameAsBinding,
        mp_cbp_candidates_sha256($pdo, (int)$s['tenant_id'], (string)$s['customer_id'], (int)$agent['id']), $reference, $hash, $at], (int)$s['tenant_id']);
    $created = true;
    return ['reference' => $reference, 'computer' => $computer, 'state' => 'recorded'];
}

/**
 * Safeharbor customer channel action 'protection_request'. Called by
 * public/api/svc/customer_portal.php, which has already loaded customer_portal.php and
 * customer_device_operations.php and rechecked the principal with mp_cp_authorized.
 * A same-computer statement may name only an earlier record whose CURRENT alias is of a binding of
 * this tenant AND this verified customer; anything else is 404 with nothing written (A58).
 * A NEW request emails staff once after its commit (customer_benefit_request_notify.php); a replay or
 * refusal does not, and a failed email never fails the request.
 *
 * @param ?callable(PDO,int,string,string):void $notify test seam; defaults to mp_cbrn_notify
 */
function mp_cbp_owner_request(PDO $pdo, array $config, array $scope, array $input, int $now, ?callable $notify = null): array
{
    // The customer's own owner or administrator, never delegated access: refused before any lock.
    if (array_key_exists('access', $scope) || !in_array($scope['role'] ?? null, MP_CP_WRITE_ROLES, true)) {
        throw new CustomerPortalRefused('owner_request_refused', 403);
    }
    if (!mp_cbp_storage_ready($pdo)) throw new CustomerPortalRefused('protection_unavailable', 503);
    if ($pdo->inTransaction()) throw new CustomerPortalRefused('transaction_unavailable', 503);
    $pdo->beginTransaction();
    try {
        $s = mp_cp_binding($pdo, $config, $scope, true);
        $agent = mp_co_agent($pdo, $s, $input['device_reference'], $config['secret']);
        $sameAs = null;
        if ($input['same_as_device_reference'] !== null) {
            // The earlier record may be archived: its reference is still verified, and only its CURRENT alias counts.
            $m = [];
            if (preg_match('/^([1-9][0-9]{0,9}):[a-f0-9]{64}$/D', $input['same_as_device_reference'], $m) !== 1
                || !hash_equals(mp_cp_device_reference((int)$m[1], $s, $config['secret']), $input['same_as_device_reference'])
                || (int)$m[1] === (int)$agent['id']) {
                throw new CustomerPortalRefused('device_unavailable', 404);
            }
            // An agent moved to this client from another customer keeps that customer's binding: the
            // binding itself must be this verified customer's, in this tenant.
            $sameAs = tenant_query($pdo, 'SELECT a.binding_id FROM customer_physical_binding_aliases a
                JOIN agents g ON g.id = a.agent_id AND g.tenant_id = a.tenant_id
                JOIN customer_physical_bindings b ON b.binding_id = a.binding_id AND b.tenant_id = a.tenant_id
                WHERE a.tenant_id = ? AND a.agent_id = ? AND g.client_id = ? AND b.customer_id = ? AND a.superseded_at IS NULL FOR UPDATE',
                [(int)$s['tenant_id'], (int)$m[1], (int)$s['client_id'], (string)$s['customer_id']], (int)$s['tenant_id'])->fetchColumn();
            if (!is_string($sameAs)) throw new CustomerPortalRefused('device_unavailable', 404);
        }
        $result = mp_cbp_record_owner_request($pdo, $s, $agent, $input['computer'], $sameAs, $input['request_key'], $now, null, $created);
        mp_cp_audit($pdo, $s, 'protection_requested', $result['reference']);
        $pdo->commit();
    } catch (MpCbpRefused $e) {
        if ($pdo->inTransaction()) $pdo->rollBack();
        throw new CustomerPortalRefused($e->reason, $e->status);
    } catch (Throwable $e) {
        if ($pdo->inTransaction()) $pdo->rollBack();
        throw $e;
    }
    if ($created) mp_cbrn_after_commit($notify, $pdo, (int)$s['tenant_id'], $result['reference'], 'owner');
    return $result;
}

/** The intent row under its lock, in the bound tenant. */
function mp_cbp_intent_lock(PDO $pdo, string $intentId): array
{
    $row = tenant_query($pdo, 'SELECT * FROM customer_benefit_protection_intents WHERE tenant_id = ? AND intent_id = ? FOR UPDATE',
        [tenant_require(), $intentId])->fetch(PDO::FETCH_ASSOC);
    if (!is_array($row)) throw new MpCbpRefused('not_found', 404);
    return $row;
}

/** One CAS step: revision + 1, request facts unchanged (the triggers refuse anything else). */
function mp_cbp_intent_update(PDO $pdo, array $row, array $change, int $now): array
{
    $next = array_replace(['disposition' => $row['disposition'], 'gateway_outcome' => $row['gateway_outcome'],
        'allocation_id' => $row['allocation_id'], 'protection_resource_id' => $row['protection_resource_id'],
        'deployment_id' => $row['deployment_id'], 'job_id' => $row['job_id']], $change);
    $st = tenant_query($pdo, 'UPDATE customer_benefit_protection_intents SET disposition = ?, gateway_outcome = ?, allocation_id = ?,
        protection_resource_id = ?, deployment_id = ?, job_id = ?, intent_revision = intent_revision + 1, updated_at = ?
        WHERE tenant_id = ? AND intent_id = ? AND intent_revision = ?',
        [$next['disposition'], $next['gateway_outcome'], $next['allocation_id'], $next['protection_resource_id'],
            $next['deployment_id'], $next['job_id'], gmdate('Y-m-d H:i:s', $now), (int)$row['tenant_id'], $row['intent_id'],
            (int)$row['intent_revision']]);
    if ($st->rowCount() !== 1) throw new RuntimeException('benefit intent changed concurrently');
    return mp_cbp_intent_lock($pdo, (string)$row['intent_id']);
}

/**
 * Record the retained selected-install intent at the explicit install seam, under the tenant,
 * owner, actor, agent and owner-request locks. The same review is the same intent and the same
 * original allocation key, never a new one. Creates no job and calls nothing remote.
 */
function mp_cbp_record_intent(PDO $pdo, array $ctx, array $agentRow, array $user, array $customer, array $package, array $review, int $now): array
{
    if (!is_string($review['idempotency_key'] ?? null) || preg_match('/^bdc-[a-f0-9]{32}$/D', $review['idempotency_key']) !== 1
        || !is_int($review['expires'] ?? null) || $review['expires'] <= $now || !is_string($review['correlation_id'] ?? null)
        || !is_string($package['facts_hash'] ?? null) || !mp_security_gateway_reference_valid($package['package_ref'] ?? null, 'package')) {
        throw new MpCbpRefused('customer_request_changed');
    }
    return mp_active_tenant_write($pdo, $ctx['tenant_id'], static function () use ($pdo, $ctx, $agentRow, $user, $customer, $package, $review, $now): array {
        $owner = bd_customer_agent_owner($pdo, (int)$agentRow['id'], true);
        if ($owner === null || !bd_customer_owner_matches($owner, $customer, bd_deploy_tenant_slug($pdo, $ctx['tenant_id']) ?? '')) {
            throw new MpCbpRefused('customer_ownership_changed');
        }
        $actor = bd_deploy_current_actor($pdo, (int)$user['id'], true);
        if ($actor === null) throw new MpCbpRefused('customer_authorization_changed');
        $existing = tenant_query($pdo, 'SELECT * FROM customer_benefit_protection_intents WHERE tenant_id = ? AND confirmation_receipt_ref = ? FOR UPDATE',
            [$ctx['tenant_id'], $review['idempotency_key']])->fetch(PDO::FETCH_ASSOC);
        if (is_array($existing)) {
            if ((int)$existing['agent_id'] !== (int)$agentRow['id'] || (int)$existing['requested_by'] !== $actor['id']
                || $existing['package_ref'] !== $package['package_ref'] || $existing['package_facts_hash'] !== $package['facts_hash']
                || $existing['member_subject'] !== $ctx['member_subject'] || $existing['identity_tenant'] !== $ctx['identity_tenant']
                || (int)$existing['owner_request_id'] !== $ctx['owner_request_id']) {
                throw new MpCbpRefused('customer_request_changed');
            }
            return $existing;
        }
        if (!bd_match_review_holds($pdo, (int)$agentRow['id'], $customer)) throw new MpCbpRefused('review_changed');
        $agent = mp_cbp_agent_for_update($pdo, (int)$agentRow['id']);
        // The owner request read before these locks must still be this computer's current one, with the
        // same requesting actor and the same (or no) employee attribution.
        $request = tenant_query($pdo, 'SELECT * FROM customer_benefit_owner_requests WHERE tenant_id = ? AND id = ? FOR UPDATE',
            [$ctx['tenant_id'], $ctx['owner_request_id']])->fetch(PDO::FETCH_ASSOC);
        if (!is_array($request) || $request['superseded_at'] !== null || (int)$request['agent_id'] !== (int)$agent['id']
            || $request['member_subject'] !== ($ctx['actor_subject'] ?? $ctx['member_subject']) || $request['identity_tenant'] !== $ctx['identity_tenant']
            || (mp_cbea_beneficiary($pdo, $ctx['tenant_id'], (int)$request['id'], true)['attribution_id'] ?? null) !== ($ctx['attribution_id'] ?? null)) {
            throw new MpCbpRefused('benefit_member_unresolved');
        }
        $binding = mp_cbp_bind_physical($pdo, $ctx, $agent, $actor, mp_cbp_observation($pdo, (int)$agent['id'], $now), $request, $now);
        // The RESOLVED binding may have gained an SBE employee's intent after this computer's request was
        // recorded (a Family same-computer statement made before it). That unit never moves to another
        // person: refused here, which rolls back the alias and observation above; no intent, no Gateway call.
        if (mp_cbea_storage_ready($pdo)) {
            $employee = tenant_query($pdo, 'SELECT i.intent_id FROM customer_benefit_protection_intents i
                JOIN customer_benefit_employee_attributions e ON e.tenant_id = i.tenant_id AND e.owner_request_id = i.owner_request_id
                WHERE i.tenant_id = ? AND i.physical_binding_id = ? AND i.member_subject <> ? LIMIT 1 FOR SHARE',
                [$ctx['tenant_id'], $binding['binding_id'], $ctx['member_subject']])->fetchColumn();
            if ($employee !== false) throw new MpCbpRefused('beneficiary_changed', 409);
        }
        // A live commercial order on ANY current or past enrollment of this physical binding (including
        // the alias just attached) already holds this PC's protection: never a second unit. Claims are
        // never released, so neither is this refusal; nothing is written.
        $commercial = tenant_query($pdo, "SELECT o.id FROM customer_security_orders o
            JOIN customer_physical_binding_aliases a ON a.tenant_id = o.tenant_id AND a.agent_id = o.agent_id AND a.agent_uid_sha256 = o.device_identity_sha256
            WHERE o.tenant_id = ? AND a.binding_id = ? AND o.superseded_by_id IS NULL AND o.state IN ('accepting','accepted') LIMIT 1 FOR SHARE",
            [$ctx['tenant_id'], $binding['binding_id']])->fetchColumn();
        if ($commercial !== false) throw new MpCbpRefused('commercial_protection_exists');
        $intentId = bin2hex(random_bytes(16));
        $key = bin2hex(random_bytes(16));
        $at = gmdate('Y-m-d H:i:s', $now);
        tenant_query($pdo, 'INSERT INTO customer_benefit_protection_intents
            (intent_id, tenant_id, tenant_key, client_id, customer_id, identity_tenant, member_subject, allocation_request_key,
             request_sha256, physical_binding_id, physical_binding_revision, device_identity_sha256, agent_id, requested_by,
             requester_role, company_ref, mapping_revision, package_ref, package_facts_hash, package_facts, review_expires_at,
             confirmation_receipt_ref, correlation_id, owner_request_id, disposition, gateway_outcome, intent_revision, created_at, updated_at)
            VALUES (?,?,\'8west\',?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,\'recorded\',\'pending\',1,?,?)', [
            $intentId, $ctx['tenant_id'], $ctx['client_id'], $ctx['customer_id'], $ctx['identity_tenant'], $ctx['member_subject'],
            $key, mp_cbp_request_sha256($ctx['customer_id'], $ctx['identity_tenant'], $ctx['member_subject'], $binding['binding_sha256']),
            $binding['binding_id'], $binding['alias_id'], $binding['binding_sha256'], (int)$agent['id'], $actor['id'], $actor['role'],
            $customer['binding']['company_ref'], (int)$customer['binding']['mapping_revision'], $package['package_ref'],
            $package['facts_hash'], json_encode($package, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR),
            gmdate('Y-m-d H:i:s', $review['expires']), $review['idempotency_key'], $review['correlation_id'], $ctx['owner_request_id'], $at, $at]);
        // The installation starts later. bd_deploy_create compares what the approval was given with then.
        if (isset($customer['evidence']) && bd_recovery_storage_ready($pdo)) bd_match_save_review($pdo, $review['idempotency_key'], $customer['evidence']);
        return mp_cbp_intent_lock($pdo, $intentId);
    });
}

/** The exact P5 projection for this intent's own submitted key, or null. */
function mp_cbp_allocation_view(mixed $data, array $intent): ?array
{
    $a = is_array($data) ? ($data['allocation'] ?? null) : null;
    $hex = static fn(mixed $v): bool => is_string($v) && preg_match('/^[a-f0-9]{32}$/D', $v) === 1;
    if (!is_array($a) || ($data['allocation_request_key'] ?? null) !== $intent['allocation_request_key']
        || !mp_security_gateway_keys_exact($a, ['allocation_id', 'canonical_allocation_request_key', 'allocation_revision', 'state',
            'allocation_unit', 'offer_key', 'authority_basis', 'lease_expires_at', 'protection_resource_id'])
        || !$hex($a['allocation_id']) || !$hex($a['canonical_allocation_request_key']) || !$hex($a['protection_resource_id'])
        || !mp_cbp_uint64($a['allocation_revision']) || !is_int($a['lease_expires_at'])
        || !in_array($a['state'], ['reserved', 'committing', 'started', 'unknown', 'active', 'unresolved', 'rejected', 'released', 'replaced'], true)) {
        return null;
    }
    return $a;
}

/**
 * What an answered allocation means for the intent. Its state decides: the Gateway answers a repeated request, and one
 * for a shared computer, with 200 and whatever it stored, a refusal too.
 */
function mp_cbp_allocation_status(string $state, bool $own): string
{
    return match ($state) {
        'started' => $own ? 'started' : 'shared',
        'active', 'unresolved' => $own ? 'active' : 'shared',
        'rejected', 'released', 'replaced' => 'refused',
        default => 'unknown',   // reserved, committing, unknown
    };
}

/**
 * One signed POST to the ACKed Gateway allocation route with the intent's ORIGINAL key. Lost,
 * 202 or unreadable outcomes are 'unknown' and are later retried with the SAME key and facts.
 * 'refusal' says what was refused: the 'benefit', this installation's 'start', or an 'earlier' request of the same computer.
 * @return array{status:string,allocation:?array,refusal?:string}
 */
function mp_cbp_gateway_allocate(array $config, array $intent, ?callable $transport = null): array
{
    $path = '/v1/tenants/8west/customers/' . $intent['customer_id'] . '/allocations';
    $body = json_encode(['identity_tenant' => $intent['identity_tenant'], 'member_subject' => $intent['member_subject'],
        'device_identity_sha256' => $intent['device_identity_sha256'], 'allocation_request_key' => $intent['allocation_request_key']],
        JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
    $stamp = (string)time();
    $nonce = bin2hex(random_bytes(16));
    $headers = ['X-8West-Key-Id: ' . $config['gateway']['key_id'], 'X-8West-Timestamp: ' . $stamp, 'X-8West-Nonce: ' . $nonce,
        'X-8West-Signature: ' . mp_security_gateway_sign($config['gateway']['secret'], 'POST', $path, $stamp, $nonce, $body),
        'Content-Type: application/json', 'Accept: application/json'];
    try {
        $r = ($transport ?? 'mp_security_gateway_transport')($config['gateway']['origin'] . $path, $headers, 65, 32768, 'POST', $body);
    } catch (Throwable) {
        return ['status' => 'unknown', 'allocation' => null];
    }
    $status = is_array($r) && ($r['error'] ?? null) === '' && is_int($r['status'] ?? null) ? $r['status'] : 0;
    $data = is_array($r) && is_string($r['body'] ?? null) && strlen($r['body']) <= 32768 ? json_decode($r['body'], true, 8) : null;
    $allocation = mp_cbp_allocation_view($data, $intent);
    if ($status === 200 && $allocation !== null) {
        $own = $allocation['canonical_allocation_request_key'] === $intent['allocation_request_key'];
        return ['status' => mp_cbp_allocation_status($allocation['state'], $own), 'allocation' => $allocation,
            'refusal' => $own && $allocation['state'] === 'rejected' ? 'start' : 'earlier'];
    }
    return match ($status) {
        400, 403, 404, 422 => ['status' => 'refused', 'allocation' => $allocation, 'refusal' => $status === 422 ? 'start' : 'benefit'],
        409 => ['status' => 'conflict', 'allocation' => null],
        default => ['status' => 'unknown', 'allocation' => $allocation],
    };
}

/**
 * Record the observed Gateway outcome on the intent. Job facts are never changed here.
 * @return bool whether nobody had recorded this outcome yet
 */
function mp_cbp_record_outcome(PDO $pdo, array $intent, array $result, int $now): bool
{
    return mp_active_tenant_write($pdo, (int)$intent['tenant_id'], static function () use ($pdo, $intent, $result, $now): bool {
        $row = mp_cbp_intent_lock($pdo, (string)$intent['intent_id']);
        $a = $result['allocation'];
        // The job was there before this confirmation asked: the one that started it still waits for its own answer, and tells of it.
        $change = $intent['disposition'] === 'job_created' && $row['gateway_outcome'] === 'pending' ? [] : ['gateway_outcome' => $result['status']];
        // A projection is bound only when it is a confirmed 200 for this key; 202 rows stay observations.
        if ($a !== null && in_array($result['status'], ['started', 'active', 'shared'], true)) {
            if (($row['allocation_id'] !== null && $row['allocation_id'] !== $a['allocation_id'])
                || ($row['protection_resource_id'] !== null && $row['protection_resource_id'] !== $a['protection_resource_id'])) {
                throw new MpCbpRefused('intent_changed');
            }
            $change += ['allocation_id' => $a['allocation_id'], 'protection_resource_id' => $a['protection_resource_id']];
        }
        if (array_diff_assoc($change, $row) !== []) mp_cbp_intent_update($pdo, $row, $change, $now);
        return $row['gateway_outcome'] !== $result['status'];
    });
}

/**
 * The benefit-backed branch of bd_deploy_handle_request, after the exact package and review
 * checks: record the intent, ask the Gateway for the original allocation once, report truthfully.
 * The job, if any, was created by the Gateway's typed start during that call.
 * @return array{0:string,1:string,2:?string,3?:string} [flash level, message, intent id, refusal code or what became
 *   of an accepted request: 'started', 'recorded' or 'not_needed']
 */
function mp_cbp_handle_request(PDO $pdo, array $ctx, array $agentRow, array $user, array $customer, array $package, array $review, ?callable $transport = null): array
{
    try {
        $intent = mp_cbp_record_intent($pdo, $ctx, $agentRow, $user, $customer, $package, $review, time());
    } catch (MpCbpRefused $e) {
        return ['err', mp_cbp_reason_text($e->reason), null, $e->reason];
    } catch (BdMatchAnswersUnavailable) {
        return ['err', bd_deploy_reason_text('customer_evidence_unavailable'), null, 'customer_evidence_unavailable'];
    }
    // The same confirmation twice, at the same time or later, starts one installation. Whoever records its start first tells of it.
    $new = $intent['disposition'] !== 'job_created';
    $result = mp_cbp_gateway_allocate($ctx['config'], $intent, $transport);
    try {
        $new = mp_cbp_record_outcome($pdo, $intent, $result, time()) && $new;
    } catch (Throwable) {
        // The Gateway outcome stays readable by the same original key; nothing is retried here.
    }
    return match ($result['status']) {
        'started' => $new ? ['ok', 'The installation was started with the client\'s included protection. It runs on this computer at the next agent check-in.', $intent['intent_id'], 'started']
            : ['ok', BD_DEPLOY_ALREADY_RECORDED, $intent['intent_id'], 'recorded'],
        'active' => ['ok', 'This computer already has its included protection. Nothing new was started.', $intent['intent_id'], 'not_needed'],
        'shared' => ['ok', 'This computer already uses its household\'s included protection. Nothing new was started.', $intent['intent_id'], 'not_needed'],
        'refused' => ['err', match (true) {
            $result['refusal'] === 'earlier' => 'An earlier request for this computer has ended, and nothing was sent for this one. Review the installation again.',
            $result['refusal'] === 'benefit' => 'The customer\'s benefit does not cover this computer right now. Nothing was sent to it. An administrator has to check the benefit.',
            // Closed by the Gateway's read-back after a lost answer (mp_cbp_bridge_read): Bitdefender refused nothing.
            (mp_cprp_intent($pdo, (string)$intent['intent_id'])['disposition'] ?? null) === 'start_closed'
                => 'This request was not started in time, so it is closed. Nothing was sent to this computer. Review the installation again.',
            default => 'The installation was refused before it started. Nothing was sent to this computer. Ask an administrator to check this client\'s plan and package in Client setup. Then review the installation again.',
        }, $intent['intent_id']],
        'conflict' => ['err', 'This request conflicts with an earlier one for this computer\'s included protection. Nothing new was started. An administrator has to check it.', $intent['intent_id']],
        default => ['err', (mp_cprp_intent($pdo, (string)$intent['intent_id'])['disposition'] ?? null) === 'job_created'
            ? 'This installation was already started. Only its confirmation is still missing, and Milepost gets that by itself. Nothing was started twice.'
            // bd_worker_confirm_included repeats this request once its review is over: 15 minutes at most, and the next run of the job.
            : 'It is not known yet whether this installation was started. Milepost asks again by itself within about 20 minutes and starts nothing twice. Wait until then, and then review the installation again.', $intent['intent_id']],
    };
}

/** Plain-language text for a benefit refusal. Never provider or agent text. */
function mp_cbp_reason_text(string $reason): string
{
    return match ($reason) {
        'benefit_member_unresolved' => 'No current request from the customer\'s own signed-in ID owner or administrator names this computer, or that person\'s access could not be confirmed now. The customer asks for this computer\'s included protection in their portal; nothing was sent.',
        'physical_binding_resolution_required' => 'The customer\'s statement of which computer this is was made before their list of computers changed. The customer confirms it again in their portal; nothing was sent.',
        'physical_binding_ambiguous' => 'Another computer record of this customer reports the same hardware identity as this one. Milepost will not decide whether it is the same computer, a re-enrollment or a copy; nothing was sent.',
        'physical_binding_conflict' => 'The customer said this is the same computer as an earlier record, but that record is still checking in or reports different hardware. Nothing was sent; the records need review.',
        'physical_binding_changed' => 'This computer\'s protection identity changed. Review it again; nothing was sent.',
        'commercial_protection_exists' => 'This computer already has protection from the customer\'s Secure Plus order. Included protection is not added on top of it; nothing was sent.',
        'beneficiary_changed' => 'The customer\'s statement makes this the same computer as one whose included protection belongs to a different employee. It is not moved to another person; nothing was sent.',
        'protection_unavailable' => 'Included protection is not configured correctly right now. Nothing was sent.',
        'new_admission_off' => 'New included-protection requests are switched off. Nothing was sent.',
        default => bd_deploy_reason_text($reason),
    };
}

// ---- Gateway → Milepost bridge (resolve | read | start) ---------------------------------------

/** Seven LF-separated lines, no final LF; the last is the raw-body SHA-256 as 64 lowercase hex. */
function mp_cbp_preimage(string $timestamp, string $nonce, string $body): string
{
    return implode("\n", [MP_CBP_CONTEXT, 'POST', MP_CBP_PATH, MP_CBP_SERVICE, $timestamp, $nonce, hash('sha256', $body)]);
}

/** Exact signed request: fixed path and service, 60 s skew, single-use nonce, then the closed body. */
function mp_cbp_bridge_auth(PDO $pdo, array $config, string $body, array $server, int $now): array
{
    $ts = $server['HTTP_X_8W_TIMESTAMP'] ?? null;
    $nonce = $server['HTTP_X_8W_NONCE'] ?? null;
    $signature = $server['HTTP_X_8W_SIGNATURE'] ?? null;
    if (($server['REQUEST_METHOD'] ?? '') !== 'POST' || ($server['REQUEST_URI'] ?? '') !== MP_CBP_PATH
        || ($server['HTTP_X_8W_SERVICE'] ?? null) !== MP_CBP_SERVICE || strlen($body) > 4096
        || !is_string($ts) || preg_match('/^[1-9][0-9]{9}$/D', $ts) !== 1 || abs($now - (int)$ts) > 60
        || !is_string($nonce) || preg_match('/^[a-f0-9]{32}$/D', $nonce) !== 1
        || !is_string($signature) || preg_match('/^[a-f0-9]{64}$/D', $signature) !== 1
        || !hash_equals(hash_hmac('sha256', mp_cbp_preimage($ts, $nonce, $body), $config['bridge_key']), $signature)) {
        throw new MpCbpRefused('service_authentication', 401);
    }
    try {
        $pdo->prepare('INSERT INTO service_nonces (nonce) VALUES (?)')->execute([$nonce]);
    } catch (PDOException $e) {
        if ((string)$e->getCode() === '23000') throw new MpCbpRefused('service_replay', 401);
        throw $e;
    }
    return mp_cbp_bridge_request($body);
}

/**
 * The raw body must be byte-identical to its canonical encoding in the fixed key order. That
 * refuses duplicate, escaped-alias and reordered keys, whitespace and re-encoding differences.
 */
function mp_cbp_bridge_request(string $body): array
{
    try {
        $r = json_decode($body, true, 4, JSON_THROW_ON_ERROR);
    } catch (JsonException) {
        throw new MpCbpRefused('invalid_request', 400);
    }
    $keys = is_array($r) && is_string($r['action'] ?? null) ? (MP_CBP_ACTION_KEYS[$r['action']] ?? null) : null;
    if ($keys === null || array_keys($r) !== $keys || json_encode($r, JSON_UNESCAPED_SLASHES) !== $body
        || $r['version'] !== 1 || $r['tenant_key'] !== '8west' || !is_string($r['customer_id'])
        || preg_match('/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/D', $r['customer_id']) !== 1
        || !is_string($r['allocation_request_key']) || preg_match('/^[a-f0-9]{32}$/D', $r['allocation_request_key']) !== 1
        || (array_key_exists('lease_expires_at', $r) && (!is_int($r['lease_expires_at']) || $r['lease_expires_at'] < 1
            || $r['lease_expires_at'] > 999999999999))) {
        throw new MpCbpRefused('invalid_request', 400);
    }
    if ($r['action'] === 'start') {
        foreach (['allocation_id', 'protection_resource_id'] as $k) {
            if (!is_string($r[$k]) || preg_match('/^[a-f0-9]{32}$/D', $r[$k]) !== 1) throw new MpCbpRefused('invalid_request', 400);
        }
        foreach (['device_identity_sha256', 'request_sha256'] as $k) {
            if (!is_string($r[$k]) || preg_match('/^[a-f0-9]{64}$/D', $r[$k]) !== 1) throw new MpCbpRefused('invalid_request', 400);
        }
        if (!mp_cbp_uint64($r['allocation_revision']) || !mp_cbp_uint64($r['intent_revision'])) throw new MpCbpRefused('invalid_request', 400);
    }
    if ($r['action'] === 'replacement-read' && (!is_string($r['new_device_identity_sha256'])
        || preg_match('/^[a-f0-9]{64}$/D', $r['new_device_identity_sha256']) !== 1)) {
        throw new MpCbpRefused('invalid_request', 400);
    }
    if (in_array($r['action'], ['replacement-prepare-read', 'replacement-read-v2'], true)
        && (!is_string($r['relationship_ref']) || preg_match('/^[a-f0-9]{32}$/D', $r['relationship_ref']) !== 1)) {
        throw new MpCbpRefused('invalid_request', 400);
    }
    return $r;
}

/** The deployment facts the bridge may expose: state and opaque Gateway references only. */
function mp_cbp_deployment_view(?array $d): ?array
{
    if ($d === null) return null;
    // pending_verification is Milepost's own open question. The bridge contract has no such state: nothing is known yet.
    return ['state' => $d['state'] === 'pending_verification' ? 'unknown' : (string)$d['state'], 'link_delivered' => $d['link_delivered_at'] !== null,
        'installer_exit_code' => $d['installer_exit_code'] === null ? null : (int)$d['installer_exit_code'],
        'endpoint_ref' => mp_security_gateway_reference_valid($d['endpoint_ref'] ?? null, 'endpoint') ? $d['endpoint_ref'] : null,
        'match_confidence' => in_array($d['match_confidence'] ?? null, bd_deploy_match_confidences(), true) ? $d['match_confidence'] : null];
}

/** The closed intent projection: no ticket, link, supplier ID, key or staff identity. */
function mp_cbp_projection(array $row, ?array $deployment): array
{
    return ['intent_id' => (string)$row['intent_id'], 'intent_revision' => (string)$row['intent_revision'],
        'disposition' => (string)$row['disposition'], 'identity_tenant' => (string)$row['identity_tenant'],
        'member_subject' => (string)$row['member_subject'], 'device_identity_sha256' => (string)$row['device_identity_sha256'],
        'request_sha256' => (string)$row['request_sha256'], 'company_ref' => (string)$row['company_ref'],
        'mapping_revision' => (int)$row['mapping_revision'], 'package_ref' => (string)$row['package_ref'],
        'package_facts_hash' => (string)$row['package_facts_hash'], 'requester_role' => (string)$row['requester_role'],
        'review_expires_at' => (int)strtotime((string)$row['review_expires_at'] . ' UTC'),
        'allocation_id' => $row['allocation_id'] === null ? null : (string)$row['allocation_id'],
        'protection_resource_id' => $row['protection_resource_id'] === null ? null : (string)$row['protection_resource_id'],
        'deployment' => $deployment];
}

/**
 * Dispatch one authenticated bridge request inside the bound 8west tenant. resolve and read answer
 * for every recorded request by its original key, with admission on or off. start is a NEW
 * effect: refused while admission is off, and nothing is created. replacement-read reads one
 * original-unit relationship of this original key, with admission on or off, and writes nothing.
 * replacement-prepare-read and replacement-read-v2 read one replacement step of the unit whose ROOT
 * original key this is, with admission on or off, and write nothing.
 */
function mp_cbp_bridge_dispatch(PDO $pdo, array $r, int $now, bool $admission): array
{
    $row = tenant_query($pdo, 'SELECT * FROM customer_benefit_protection_intents WHERE tenant_id = ? AND allocation_request_key = ?',
        [tenant_require(), $r['allocation_request_key']])->fetch(PDO::FETCH_ASSOC);
    if (!is_array($row) || $row['customer_id'] !== $r['customer_id']) throw new MpCbpRefused('not_found', 404);
    return match ($r['action']) {
        'resolve' => mp_cbp_projection($row, null),
        'read' => mp_cbp_bridge_read($pdo, $row, $r, $now),
        'start' => $admission ? mp_cbp_bridge_start($pdo, $row, $r, $now) : throw new MpCbpRefused('new_admission_off'),
        'replacement-read' => mp_cpr_bridge_read($pdo, $row, $r),
        'replacement-prepare-read' => mp_cprp_bridge_read($pdo, $row, $r, false),
        'replacement-read-v2' => mp_cprp_bridge_read($pdo, $row, $r, true),
    };
}

/**
 * Original-key read-back. Creates no job and calls nothing remote. When no job exists and the
 * Gateway's lease for this key has ended, it closes the intent to any later start under the
 * intent row lock (the start holds that lock until its commit), so absence becomes definitive.
 * Inside the lease, absence is reported as not yet definitive.
 */
function mp_cbp_bridge_read(PDO $pdo, array $row, array $r, int $now): array
{
    return mp_active_tenant_write($pdo, tenant_require(), static function () use ($pdo, $row, $r, $now): array {
        $current = mp_cbp_intent_lock($pdo, (string)$row['intent_id']);
        if ($current['disposition'] === 'recorded' && $now > $r['lease_expires_at'] + MP_CBP_START_MARGIN) {
            $current = mp_cbp_intent_update($pdo, $current, ['disposition' => 'start_closed'], $now);
        }
        $deployment = $current['deployment_id'] === null ? null : bd_deploy_by_id($pdo, (int)$current['deployment_id']);
        return mp_cbp_projection($current, mp_cbp_deployment_view($deployment));
    });
}

/**
 * The typed start for exactly one already reviewed intent. bd_deploy_create rechecks, after every
 * wait and under the tenant/agent/actor/intent locks, the intent, the physical alias, the review
 * window, the Gateway's committing lease, the current admin/tech requester, the client owner and the
 * stored package facts; then it creates or returns the one canonical job. A refusal creates nothing.
 */
function mp_cbp_bridge_start(PDO $pdo, array $row, array $r, int $now): array
{
    if ($row['device_identity_sha256'] !== $r['device_identity_sha256'] || $row['request_sha256'] !== $r['request_sha256']) {
        throw new MpCbpRefused('intent_changed');
    }
    $package = json_decode((string)$row['package_facts'], true);
    $customer = ['binding' => ['tenant' => '8west', 'customer_id' => (string)$row['customer_id'], 'company_ref' => (string)$row['company_ref'],
        'mapping_revision' => (int)$row['mapping_revision']], 'client_id' => (int)$row['client_id'], 'reviewed_at' => (string)$row['created_at']];
    $benefit = ['intent_id' => (string)$row['intent_id'], 'intent_revision' => $r['intent_revision'], 'allocation_id' => $r['allocation_id'],
        'protection_resource_id' => $r['protection_resource_id'], 'lease_expires_at' => $r['lease_expires_at']];
    try {
        $created = bd_deploy_create($pdo, (int)$row['agent_id'], is_array($package) ? $package : [], (int)$row['requested_by'],
            (string)$row['confirmation_receipt_ref'], (string)$row['correlation_id'], $customer, $benefit);
    } catch (MpBitdefenderDeployRefused $e) {
        throw new MpCbpRefused($e->getMessage());
    } catch (InvalidArgumentException) {
        throw new MpCbpRefused('intent_changed');
    }
    $current = tenant_query($pdo, 'SELECT * FROM customer_benefit_protection_intents WHERE tenant_id = ? AND intent_id = ?',
        [tenant_require(), (string)$row['intent_id']])->fetch(PDO::FETCH_ASSOC);
    return mp_cbp_projection(is_array($current) ? $current : $row, mp_cbp_deployment_view(bd_deploy_by_id($pdo, (int)$created['deployment_id'])));
}

// ---- seams inside bd_deploy_create, validate_job and bd_install --------------------------------

/**
 * Inside bd_deploy_create after the tenant, agent and actor locks: the last check before the job.
 * $now is the caller's reading from before the intent and alias locks; the review window and the
 * lease are checked on the clock read after both, and never on an earlier time than $now.
 */
function mp_cbp_start_guard(PDO $pdo, array $benefit, int $agentId, int $userId, string $key, int $now): void
{
    // A NEW effect: refused if admission was switched off while this start waited.
    if (!mp_cbp_config()['admission']) throw new MpBitdefenderDeployRefused('new_admission_off');
    $row = mp_cbp_intent_lock($pdo, (string)$benefit['intent_id']);
    if ($row['disposition'] !== 'recorded' || (string)$row['intent_revision'] !== $benefit['intent_revision']
        || (int)$row['agent_id'] !== $agentId || (int)$row['requested_by'] !== $userId || $row['confirmation_receipt_ref'] !== $key
        || ($row['allocation_id'] !== null && $row['allocation_id'] !== $benefit['allocation_id'])
        || ($row['protection_resource_id'] !== null && $row['protection_resource_id'] !== $benefit['protection_resource_id'])) {
        throw new MpBitdefenderDeployRefused('customer_request_changed');
    }
    $alias = tenant_query($pdo, 'SELECT id FROM customer_physical_binding_aliases
        WHERE tenant_id = ? AND agent_id = ? AND binding_id = ? AND superseded_at IS NULL FOR UPDATE',
        [tenant_require(), $agentId, (string)$row['physical_binding_id']])->fetchColumn();
    if ($alias === false || (int)$alias !== (int)$row['physical_binding_revision']) throw new MpBitdefenderDeployRefused('customer_request_changed');
    // Either lock may have waited: a review or lease that ended during the wait creates nothing.
    $now = max($now, time());
    if (strtotime((string)$row['review_expires_at'] . ' UTC') <= $now) throw new MpBitdefenderDeployRefused('customer_request_changed');
    // The Gateway's committing lease with its own margin: a start that waited past it creates nothing.
    if ($now + MP_CBP_START_MARGIN >= (int)$benefit['lease_expires_at']) throw new MpBitdefenderDeployRefused('benefit_lease_expired');
}

/** An exact create retry returns the canonical job only when it is this intent's job. */
function mp_cbp_duplicate_guard(PDO $pdo, array $benefit, int $deploymentId): void
{
    $row = mp_cbp_intent_lock($pdo, (string)$benefit['intent_id']);
    if ($row['disposition'] !== 'job_created' || (int)$row['deployment_id'] !== $deploymentId
        || $row['allocation_id'] !== $benefit['allocation_id'] || $row['protection_resource_id'] !== $benefit['protection_resource_id']) {
        throw new MpBitdefenderDeployRefused('customer_request_changed');
    }
}

/** Inside bd_deploy_create's transaction after the customer receipt: bind the one job to the intent. */
function mp_cbp_record_start(PDO $pdo, array $benefit, int $deploymentId, int $jobId): void
{
    $row = mp_cbp_intent_lock($pdo, (string)$benefit['intent_id']);
    if ($row['disposition'] !== 'recorded' || (string)$row['intent_revision'] !== $benefit['intent_revision']) {
        throw new MpBitdefenderDeployRefused('customer_request_changed');
    }
    // Whatever an earlier try was told, the answer about this start is still to come.
    mp_cbp_intent_update($pdo, $row, ['disposition' => 'job_created', 'gateway_outcome' => 'pending', 'allocation_id' => $benefit['allocation_id'],
        'protection_resource_id' => $benefit['protection_resource_id'], 'deployment_id' => $deploymentId, 'job_id' => $jobId], time());
}

/**
 * The benefit binding of one deployment at claim and at link delivery: null when the deployment
 * has no intent; the stable binding while the intent and its physical alias are unchanged; false
 * otherwise. Adds nothing to the agent payload.
 */
function mp_cbp_job_binding(PDO $pdo, array $deployment, bool $lock = false): array|false|null
{
    if (!mp_cbp_storage_ready($pdo)) return null;
    $suffix = $lock ? ' FOR UPDATE' : '';
    $row = tenant_query($pdo, 'SELECT intent_id, disposition, agent_id, job_id, requested_by, physical_binding_id, physical_binding_revision
        FROM customer_benefit_protection_intents WHERE tenant_id = ? AND deployment_id = ?' . $suffix,
        [tenant_require(), (int)$deployment['id']])->fetch(PDO::FETCH_ASSOC);
    if (!is_array($row)) return null;
    $alias = tenant_query($pdo, 'SELECT id FROM customer_physical_binding_aliases
        WHERE tenant_id = ? AND agent_id = ? AND binding_id = ? AND superseded_at IS NULL' . $suffix,
        [tenant_require(), (int)$deployment['agent_id'], (string)$row['physical_binding_id']])->fetchColumn();
    if ($row['disposition'] !== 'job_created' || (int)$row['agent_id'] !== (int)$deployment['agent_id']
        || (int)$row['job_id'] !== (int)$deployment['job_id'] || (int)$row['requested_by'] !== (int)$deployment['requested_by']
        || $alias === false || (int)$alias !== (int)$row['physical_binding_revision']) return false;
    return ['intent_id' => (string)$row['intent_id'], 'binding_id' => (string)$row['physical_binding_id'], 'alias_id' => (int)$alias];
}
