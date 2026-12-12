<?php
/** Dedicated Safeharbor customer channel. No technician impersonation. */
declare(strict_types=1);
require_once __DIR__ . '/suite_revocation.php';
require_once __DIR__ . '/installer_delivery.php';
require_once __DIR__ . '/enrollment_evidence.php';
require_once __DIR__ . '/suite_managed_provider.php';
require_once __DIR__ . '/customer_access.php';
require_once __DIR__ . '/computer_clock.php';
require_once __DIR__ . '/customer_device_access.php';

const MP_CP_PATH = '/api/svc/customer_portal.php';
const MP_CP_CONTEXT = 'safeharbor-customer-devices-v1';
const MP_CP_ROLES = ['client_owner', 'client_admin', 'client_staff', 'client_viewer'];
const MP_CP_WRITE_ROLES = ['client_owner', 'client_admin'];
const MP_CP_WFH_SESSION_ACTIONS = ['wfh_connect', 'wfh_progress', 'wfh_viewer', 'wfh_stop'];

final class CustomerPortalRefused extends RuntimeException
{
    public function __construct(public readonly string $reason, public readonly int $status = 403)
    { parent::__construct($reason); }
}

function mp_cp_config(mixed $raw): array
{
    if (!is_array($raw) || ($raw['enabled'] ?? null) !== true
        || !is_string($raw['secret'] ?? null) || preg_match('/^[a-f0-9]{64}$/D', $raw['secret']) !== 1
        || $raw['secret'] === str_repeat('0', 64)
        || !is_array($raw['provider_slugs'] ?? null) || !array_is_list($raw['provider_slugs'])
        || !is_bool($raw['managed_providers_enabled'] ?? false)
        || (count($raw['provider_slugs']) < 1 && ($raw['managed_providers_enabled'] ?? false) !== true)
        || count($raw['provider_slugs']) > 256) {
        throw new CustomerPortalRefused('connection_unavailable', 503);
    }
    foreach ($raw['provider_slugs'] as $slug) {
        if (!is_string($slug) || preg_match('/^[a-z0-9][a-z0-9-]{0,62}$/D', $slug) !== 1) {
            throw new CustomerPortalRefused('connection_unavailable', 503);
        }
    }
    return $raw;
}

function mp_cp_preimage(string $timestamp, string $nonce, string $body): string
{
    return MP_CP_CONTEXT . "\nPOST\n" . MP_CP_PATH . "\n" . $timestamp . "\n" . $nonce . "\n" . hash('sha256', $body);
}

function mp_cp_auth(PDO $pdo, array $config, string $body, array $server, int $now): void
{
    $ts = $server['HTTP_X_PORTAL_TIMESTAMP'] ?? null;
    $nonce = $server['HTTP_X_PORTAL_NONCE'] ?? null;
    $signature = $server['HTTP_X_PORTAL_SIGNATURE'] ?? null;
    if (($server['REQUEST_METHOD'] ?? '') !== 'POST' || ($server['REQUEST_URI'] ?? '') !== MP_CP_PATH
        || strlen($body) > 4096 || !is_string($ts) || preg_match('/^[0-9]{10}$/D', $ts) !== 1
        || abs($now - (int)$ts) > 60 || !is_string($nonce) || preg_match('/^[a-f0-9]{32}$/D', $nonce) !== 1
        || !is_string($signature) || preg_match('/^[a-f0-9]{64}$/D', $signature) !== 1
        || !hash_equals(hash_hmac('sha256', mp_cp_preimage($ts, $nonce, $body), $config['secret']), $signature)) {
        throw new CustomerPortalRefused('service_authentication', 401);
    }
    try { $pdo->prepare('INSERT INTO service_nonces (nonce) VALUES (?)')->execute([$nonce]); }
    catch (PDOException $e) {
        if ($e->getCode() === '23000') throw new CustomerPortalRefused('service_replay', 401);
        throw $e;
    }
}

function mp_cp_request(string $body): array
{
    try { $r = json_decode($body, true, 12, JSON_THROW_ON_ERROR); }
    catch (JsonException) { throw new CustomerPortalRefused('invalid_request', 400); }
    if (is_array($r) && ($r['action']??null)==='access_list') {
        if(!suite_revocation_exact_keys($r,['action','scope','input']) || !is_array($r['scope']) || $r['input']!==[])
            throw new CustomerPortalRefused('invalid_request',400);
        $r['scope']=mp_ca_actor($r['scope']);
        return $r;
    }
    // An actor and one customer: the current access to it, rechecked without the fifty-choice list.
    if (is_array($r) && ($r['action']??null)==='access_resolve') {
        if(!suite_revocation_exact_keys($r,['action','scope','input']) || !is_array($r['scope']) || !is_array($r['input'])
            || (!suite_revocation_exact_keys($r['input'],['provider_slug','customer_id'])
                && !suite_revocation_exact_keys($r['input'],['provider_slug','customer_id','use']))
            || (array_key_exists('use',$r['input']) && $r['input']['use']!==true)
            || !is_string($r['input']['provider_slug']) || preg_match('/^[a-z0-9][a-z0-9-]{0,62}$/D',$r['input']['provider_slug'])!==1
            || !is_string($r['input']['customer_id'])
            || preg_match('/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/D',$r['input']['customer_id'])!==1)
            throw new CustomerPortalRefused('invalid_request',400);
        $r['scope']=mp_ca_actor($r['scope']);
        return $r;
    }
    // A provider staff member's own actor (no customer yet) and one Westy Companion pairing id.
    if (is_array($r) && ($r['action']??null)==='staff_pairing_scope') {
        if(!suite_revocation_exact_keys($r,['action','scope','input']) || !is_array($r['scope']) || !is_array($r['input'])
            || !suite_revocation_exact_keys($r['input'],['session_id']) || !is_string($r['input']['session_id'])
            || preg_match('/\A[a-f0-9]{32}\z/D',$r['input']['session_id'])!==1)
            throw new CustomerPortalRefused('invalid_request',400);
        $r['scope']=mp_ca_actor($r['scope']);
        return $r;
    }
    if (!is_array($r) || !suite_revocation_exact_keys($r, ['action', 'scope', 'input'])
        || !in_array($r['action'], ['devices', 'wfh_devices', 'wfh_check', ...MP_CP_WFH_SESSION_ACTIONS,
            'enrollments', 'enrollment_create', 'enrollment_download', 'enrollment_revoke',
            'operations','health_start','temp_start','repair_propose','repair_approve','operation_cancel',
            'device_access_list','device_access_create','device_access_redeem','device_access_revoke',
            'security_orders','security_review','security_accept','security_continue','security_install','security_refresh',
            'protection_request','employee_protection_choices','employee_protection_request','employee_protection_status'], true)
        || !is_array($r['scope']) || !suite_revocation_exact_keys($r['scope'],
            array_key_exists('access',$r['scope'])
                ? ['provider_slug','customer_id','identity_tenant_slug','subject','session_version','role','access']
                : ['provider_slug', 'customer_id', 'identity_tenant_slug', 'subject', 'session_version', 'role'])
        || !is_array($r['input'])) throw new CustomerPortalRefused('invalid_request', 400);
    $s = $r['scope'];
    if(array_key_exists('access',$s)) $r['scope']['access']=mp_ca_access($s['access']);
    foreach (['provider_slug', 'identity_tenant_slug'] as $field) {
        if (!is_string($s[$field]) || preg_match('/^[a-z0-9][a-z0-9-]{0,62}$/D', $s[$field]) !== 1) {
            throw new CustomerPortalRefused('invalid_request', 400);
        }
    }
    if (!is_string($s['customer_id']) || preg_match('/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/D', $s['customer_id']) !== 1
        || !suite_revocation_subject_valid($s['subject']) || !suite_session_version_valid($s['session_version'])
        || !in_array($s['role'], MP_CP_ROLES, true)) throw new CustomerPortalRefused('invalid_request', 400);
    $keys = match ($r['action']) {
        'enrollment_create' => ['request_key', 'platform'],
        'enrollment_download', 'enrollment_revoke', 'wfh_check', 'wfh_connect' => ['reference'],
        'wfh_progress', 'wfh_viewer', 'wfh_stop' => ['reference', 'attempt'],
        'devices' => ['after'],
        'device_access_list' => ['device_reference','after'],
        'device_access_create' => ['device_reference','request_key'],
        'device_access_redeem' => ['token','display_name'],
        'device_access_revoke' => ['reference'],
        'operations','security_orders' => ['device_reference'],
        'health_start','temp_start','security_review' => ['request_key','device_reference'],
        'repair_propose' => ['request_key','device_reference','health_reference'],
        'repair_approve','security_accept','security_install' => ['reference','approval_fingerprint'],
        'security_continue','security_refresh','operation_cancel' => ['reference'],
        'protection_request' => ['device_reference','request_key','computer','same_as_device_reference'],
        // SBE: the opaque ID cursor/reference is relayed, never decoded; the status readback repeats the five original facts.
        'employee_protection_choices' => ['device_reference','cursor'],
        'employee_protection_request','employee_protection_status'
            => ['device_reference','request_key','computer','same_as_device_reference','employee_reference'],
        default => [],
    };
    if (!suite_revocation_exact_keys($r['input'], $keys)) throw new CustomerPortalRefused('invalid_request', 400);
    if ($r['action'] === 'enrollment_create' && (!mp_cp_reference($r['input']['request_key'])
        || $r['input']['platform'] !== 'windows')) throw new CustomerPortalRefused('unsupported_platform', 422);
    $wfhSession = in_array($r['action'], MP_CP_WFH_SESSION_ACTIONS, true);
    if ($wfhSession) {
        require_once __DIR__ . '/frontera_bridge.php';
        if (!mp_frontera_wfh_unique_members($body, $r)
            || ($r['action'] !== 'wfh_connect' && !mp_frontera_attempt($r['input']['attempt']))) {
            throw new CustomerPortalRefused('invalid_request', 400);
        }
    }
    if (array_key_exists('reference', $r['input'])) {
        $reference = $r['input']['reference'];
        $valid = ($wfhSession || $r['action'] === 'wfh_check')
            ? is_string($reference) && preg_match('/\A[0-9a-f]{64}\z/', $reference) === 1 && $reference !== str_repeat('0', 64)
            : mp_cp_reference($reference);
        if (!$valid) throw new CustomerPortalRefused('invalid_request', 400);
    }
    if (in_array($r['action'], ['devices','device_access_list'], true) && (!is_int($r['input']['after']) || $r['input']['after'] < 0)) throw new CustomerPortalRefused('invalid_request', 400);
    if ($r['action'] === 'device_access_redeem' && (!is_string($r['input']['token'])
        || !preg_match('/\A[a-f0-9]{64}\z/D', $r['input']['token']) || !is_string($r['input']['display_name'])
        || trim($r['input']['display_name']) === '' || strlen($r['input']['display_name']) > 190
        || preg_match('/[\x00-\x1f\x7f]/', $r['input']['display_name']))) throw new CustomerPortalRefused('invalid_request', 400);
    if (in_array($r['action'], ['protection_request','employee_protection_request','employee_protection_status'], true)
        && (!in_array($r['input']['computer'], ['new_computer', 'same_computer'], true)
        || ($r['input']['computer'] === 'same_computer') !== is_string($r['input']['same_as_device_reference'])
        || ($r['input']['same_as_device_reference'] !== null && (!is_string($r['input']['same_as_device_reference'])
            || !preg_match('/^[1-9][0-9]{0,9}:[a-f0-9]{64}$/D', $r['input']['same_as_device_reference'])))))
        throw new CustomerPortalRefused('invalid_request', 400);
    $token = static fn(mixed $v): bool => is_string($v) && strlen($v) <= 3072
        && preg_match('/\A[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\z/D', $v) === 1;
    if (($r['action'] === 'employee_protection_choices' && $r['input']['cursor'] !== null && !$token($r['input']['cursor']))
        || (array_key_exists('employee_reference', $r['input']) && !$token($r['input']['employee_reference'])))
        throw new CustomerPortalRefused('invalid_request', 400);
    foreach (['request_key','health_reference'] as $key) {
        if (array_key_exists($key,$r['input']) && !mp_cp_reference($r['input'][$key])) throw new CustomerPortalRefused('invalid_request',400);
    }
    if (array_key_exists('device_reference',$r['input']) && (!is_string($r['input']['device_reference'])
        || !preg_match('/^[1-9][0-9]{0,9}:[a-f0-9]{64}$/D',$r['input']['device_reference']))) throw new CustomerPortalRefused('invalid_request',400);
    if (array_key_exists('approval_fingerprint',$r['input']) && (!is_string($r['input']['approval_fingerprint'])
        || !preg_match('/^[a-f0-9]{64}$/D',$r['input']['approval_fingerprint']))) throw new CustomerPortalRefused('invalid_request',400);
    return $r;
}

function mp_cp_reference(mixed $value): bool
{ return is_string($value) && preg_match('/^[a-f0-9]{32}$/D', $value) === 1; }

/** A reference identifies a device; current membership and device grants authorize it. */
function mp_cp_device_reference(int $agentId, array $binding, string $secret): string
{
    return $agentId . ':' . hash_hmac('sha256',
        'device:' . $binding['tenant_id'] . ':' . $binding['customer_id'] . ':' . $agentId, $secret);
}

function mp_cp_device_projection(array $row, array $s, string $secret, int $now): array
{
    $state = mp_enrollment_connection_state($row, $now);
    $id = (int)$row['id'];
    $ref = mp_cp_device_reference($id, $s, $secret);
    return ['reference'=>$ref, 'label'=>mb_substr(trim((string)$row['display_name']) ?: (string)$row['hostname'], 0, 128),
        'platform'=>mb_substr((string)$row['os_name'], 0, 128), 'connection'=>$state['state'],
        'connection_label'=>$state['label'], 'connection_help'=>$state['help'],
        'last_seen_at'=>empty($row['last_seen_at']) ? null : gmdate('Y-m-d\\TH:i:s\\Z', strtotime($row['last_seen_at'] . ' UTC')),
        'troubleshooting'=>'support_request','hardware'=>mp_cp_device_hardware($row,$now),
        'computer_time'=>mp_computer_clock_projection(
            is_string($row['inventory_computer_clock']??null)?json_decode($row['inventory_computer_clock'],true):null,
            $row['inventory_at']??null,$now)];
}

/** Persisted inventory is evidence, not a live measurement or arbitrary endpoint data. */
function mp_cp_device_hardware(array $row,int $now): ?array
{
    $observed=is_string($row['inventory_at']??null)?strtotime($row['inventory_at'].' UTC'):false;
    $ram=$row['inventory_ram_gb']??null;
    if($observed===false||$observed>$now+30||!is_numeric($ram)||!is_finite((float)$ram)
        ||(float)$ram<=0||(float)$ram>1048576)return null;
    return ['ram_gb'=>(float)$ram,'observed_at'=>gmdate('Y-m-d\TH:i:s\Z',$observed),'source'=>'agent_inventory'];
}

function mp_cp_devices(PDO $pdo, array $s, string $secret, int $after, int $now): array
{
    $access = mp_da_filter($s);
    $q = tenant_prepare($pdo, 'SELECT a.id,a.hostname,a.display_name,a.os_name,a.enrolled_at,a.last_seen_at,a.heartbeat_secs,i.updated_at AS inventory_at,
        CASE WHEN JSON_VALID(i.data_json) THEN JSON_UNQUOTE(JSON_EXTRACT(i.data_json,\'$.system.ram_gb\')) END AS inventory_ram_gb,
        CASE WHEN JSON_VALID(i.data_json) THEN JSON_EXTRACT(i.data_json,\'$.computer_clock\') END AS inventory_computer_clock
        FROM agents a JOIN clients c ON c.id=a.client_id AND c.tenant_id=?
        LEFT JOIN inventory i ON i.agent_id=a.id
        WHERE a.tenant_id=? AND a.client_id=? AND c.suite_customer_id=? AND a.is_archived=0 AND a.id>? AND ' . $access['sql'] . ' ORDER BY a.id LIMIT 51', $s['tenant_id']);
    $q->execute([$s['tenant_id'], $s['tenant_id'], $s['client_id'], $s['customer_id'], $after, ...$access['params']]);
    $rows = $q->fetchAll(PDO::FETCH_ASSOC); $more = count($rows) > 50; $rows = array_slice($rows, 0, 50);
    foreach ($rows as $row) {
        $check = tenant_prepare($pdo, 'SELECT a.id FROM agents a JOIN clients c ON c.id=a.client_id AND c.tenant_id=?
            WHERE a.tenant_id=? AND a.client_id=? AND a.id=? AND a.is_archived=0 AND c.suite_customer_id=?', $s['tenant_id']);
        $check->execute([$s['tenant_id'], $s['tenant_id'], $s['client_id'], $row['id'], $s['customer_id']]);
        if (!$check->fetchColumn()) throw new CustomerPortalRefused('customer_unavailable');
        mp_da_require($pdo, $s, (int)$row['id']);
    }
    require_once __DIR__.'/desktop_service.php';
    $project=static function()use($pdo,$s,$secret,$now,$rows,$more):array{
        $terminal=endpoint_terminal_installed($pdo);
        return ['items'=>array_map(static function(array $r)use($pdo,$s,$secret,$now,$terminal):array{
                $item=mp_cp_device_projection($r,$s,$secret,$now);
                if($terminal)$item['terminal_capabilities']=endpoint_terminal_capabilities($pdo,$s,(int)$r['id']);
                return $item;
            }, $rows),
            'next_after'=>$more ? (int)end($rows)['id'] : null];
    };
    if(tenant_bound()!==null){
        // Same verified binding stays owned by the caller. tenant_bind refuses
        // a different existing tenant; never unbind it to force this projection.
        tenant_bind((int)$s['tenant_id']);
        return $project();
    }
    return tenant_scope((int)$s['tenant_id'],$project);
}

/** Absence preserves old staff links while a customer-marked key always fails closed. */
function mp_cp_storage_ready(PDO $pdo): bool
{
    if ($pdo->getAttribute(PDO::ATTR_DRIVER_NAME) === 'sqlite') {
        return (bool)$pdo->query("SELECT 1 FROM sqlite_master WHERE type='table' AND name='customer_portal_enrollments'")->fetchColumn();
    }
    return (bool)$pdo->query("SELECT 1 FROM information_schema.tables WHERE table_schema=DATABASE() AND table_name='customer_portal_enrollments'")->fetchColumn();
}

/** Used by the public installer routes, with no customer session or technician user. */
function mp_cp_enrollment_guard(PDO $pdo, array $key, int $now, ?array $feed = null, string $platform = 'windows'): bool
{
    try {
        if (!mp_cp_storage_ready($pdo)) return !str_starts_with((string)($key['label'] ?? ''), 'Customer portal ');
        $resolved = tenant_resolve_by('enrollment_key_id', (int)$key['id'], $pdo);
        $tenant = (int)($resolved['client_tenant_id'] ?? 0);
        if ($tenant < 1) return false;
        $q = tenant_prepare($pdo, 'SELECT g.*, k.is_active FROM customer_portal_enrollments g
            JOIN enrollment_keys k ON k.id=g.enrollment_key_id AND k.client_id=g.client_id
            WHERE g.tenant_id=? AND g.enrollment_key_id=?', $tenant);
        $q->execute([$tenant, (int)$key['id']]); $g = $q->fetch(PDO::FETCH_ASSOC);
        if (!is_array($g)) return !str_starts_with((string)($key['label'] ?? ''), 'Customer portal ');
        $delivery = id_delivery_config(cfg('installer_delivery'));
        if ($platform !== 'windows' || $delivery['mode'] !== 'immutable' || $delivery['require_authenticode'] !== true) return false;
        if ((int)$g['client_id'] !== (int)$key['client_id'] || mp_cp_enrollment_state($g, $now) !== 'ready'
            || (int)($key['use_count'] ?? 0) !== 0) return false;
        $config = mp_cp_config(cfg('customer_portal', []));
        $q = $pdo->prepare('SELECT slug FROM tenants WHERE id=?'); $q->execute([$tenant]);
        $scope = ['provider_slug'=>(string)$q->fetchColumn(), 'customer_id'=>$g['customer_id'],
            'identity_tenant_slug'=>mp_ca_receipt_identity($g), 'subject'=>$g['issuer_subject'],
            'session_version'=>$g['issuer_session_version'], 'role'=>$g['issuer_role']]+mp_ca_receipt_scope($g);
        mp_cp_binding($pdo, $config, $scope);
        mp_cp_authorized($scope, $feed, $now);
        return true;
    } catch (Throwable) { return false; }
}

/** Called after the canonical enrollment receipt, inside the existing tenant/key transaction. */
function mp_cp_enrollment_consume(PDO $pdo, int $tenant, int $keyId, int $now): void
{
    if (!$pdo->inTransaction()) throw new RuntimeException('Customer enrollment consumption requires a transaction');
    if (!mp_cp_storage_ready($pdo)) return;
    $q = tenant_prepare($pdo, 'SELECT id FROM customer_portal_enrollments WHERE tenant_id=? AND enrollment_key_id=? FOR UPDATE', $tenant);
    $q->execute([$tenant, $keyId]); $id = $q->fetchColumn();
    if ($id === false) return;
    $q = tenant_prepare($pdo, 'UPDATE customer_portal_enrollments SET consumed_at=?
        WHERE tenant_id=? AND id=? AND revoked_at IS NULL AND consumed_at IS NULL AND expires_at>?', $tenant);
    $q->execute([gmdate('Y-m-d H:i:s', $now), $tenant, $id, gmdate('Y-m-d H:i:s', $now)]);
    if ($q->rowCount() !== 1) throw new TenantLifecycleInvalid('Customer enrollment changed during use');
    $pdo->prepare('UPDATE enrollment_keys SET is_active=0 WHERE id=?')->execute([$keyId]);
}

function mp_cp_authorized(array $scope, ?array $feed = null, ?int $now = null): void
{
    $now ??= time();
    $feed ??= suite_revocation_current((array)cfg('suite_sso', []), null, $now);
    if (($feed['snapshot']['mode'] ?? '') !== 'versioned'
        || !is_int($feed['snapshot']['generated_at'] ?? null)
        || $feed['snapshot']['generated_at'] < $now - 300
        || $feed['snapshot']['generated_at'] > $now + 60
        || suite_revocation_decision($feed, $scope['subject'], $scope['session_version'])['action'] !== 'allow') {
        throw new CustomerPortalRefused('identity_unavailable', 403);
    }
}

/** Resolve only verified stable identities; numeric IDs never cross the service boundary. */
function mp_cp_binding(
    PDO $pdo,
    array $config,
    array $scope,
    bool $lock = false,
    bool $auditUse = true,
    bool $allowAutomaticAccess = true
): array
{
    $managed = ($config['managed_providers_enabled'] ?? false) === true
        && !in_array($scope['provider_slug'], ['8west', 'internal'], true);
    if (!$managed && !in_array($scope['provider_slug'], $config['provider_slugs'], true)) throw new CustomerPortalRefused('customer_unavailable');
    $q = $pdo->prepare("SELECT id FROM tenants WHERE slug=? AND status='active'" . ($lock ? ' FOR UPDATE' : ''));
    $q->execute([$scope['provider_slug']]);
    $tenant = (int)$q->fetchColumn();
    if ($tenant < 1) throw new CustomerPortalRefused('customer_unavailable');
    return tenant_scope($tenant, static function () use ($pdo, $config, $scope, $tenant, $lock, $managed, $auditUse, $allowAutomaticAccess): array {
        if ($managed) {
            $admission = suite_managed_customer($pdo, $scope['provider_slug'], $scope['customer_id'], $lock);
            if ($admission === null || $admission['identity_tenant_slug'] !== $scope['identity_tenant_slug']) {
                throw new CustomerPortalRefused('customer_unavailable');
            }
        } elseif (suite_managed_provider_enrolled($pdo, $tenant)
            && suite_managed_provider($pdo, $scope['provider_slug'], $lock) === null) {
            throw new CustomerPortalRefused('customer_unavailable');
        }
        $q = tenant_prepare($pdo, 'SELECT c.id, c.tenant_id, c.name, c.notes, c.suite_customer_id
            FROM clients c JOIN managed_customer_identity_bindings b ON b.tenant_id=? AND b.suite_customer_id=c.suite_customer_id
            WHERE c.tenant_id=? AND c.suite_customer_id=? AND b.identity_tenant_slug=?' . ($lock ? ' FOR UPDATE' : ''), $tenant);
        $q->execute([$tenant, $tenant, $scope['customer_id'], $scope['identity_tenant_slug']]);
        $row = $q->fetch(PDO::FETCH_ASSOC);
        if (!is_array($row) || mp_house_reclaim_client_row_reserved($row)) throw new CustomerPortalRefused('customer_unavailable');
        mp_ca_recheck($pdo, $scope, $tenant, (int)$row['id'], $lock, $allowAutomaticAccess ? $config : null, $auditUse);
        return ['tenant_id' => $tenant, 'client_id' => (int)$row['id']] + $scope;
    });
}

function mp_cp_audit(PDO $pdo, array $s, string $action, string $reference): void
{
    mp_audit_write($pdo, $s['tenant_id'], null, null, 'customer_portal_' . $action,
        'subject=' . $s['subject'] . ' client=' . $s['client_id'] . ' reference=' . $reference, null, true);
}

function mp_cp_enrollment_state(array $row, int $now): string
{
    if ($row['revoked_at'] !== null) return 'revoked';
    if ($row['consumed_at'] !== null) return 'enrolled';
    if (strtotime($row['expires_at'] . ' UTC') <= $now) return 'expired';
    if ((int)($row['is_active'] ?? 0) !== 1) return 'revoked';
    return 'ready';
}

function mp_cp_enrollment_projection(array $row, int $now): array
{
    return ['reference' => $row['reference'], 'state' => mp_cp_enrollment_state($row, $now),
        'created_at' => gmdate('Y-m-d\TH:i:s\Z', strtotime($row['created_at'] . ' UTC')),
        'expires_at' => gmdate('Y-m-d\TH:i:s\Z', strtotime($row['expires_at'] . ' UTC'))];
}

function mp_cp_enrollments(PDO $pdo, array $s, int $now): array
{
    $q = tenant_prepare($pdo, 'SELECT g.*, k.is_active FROM customer_portal_enrollments g
        JOIN enrollment_keys k ON k.id=g.enrollment_key_id AND k.client_id=g.client_id
        WHERE g.tenant_id=? AND g.client_id=? AND g.customer_id=? ORDER BY g.id DESC LIMIT 50', $s['tenant_id']);
    $q->execute([$s['tenant_id'], $s['client_id'], $s['customer_id']]);
    $items=[];
    foreach($q->fetchAll(PDO::FETCH_ASSOC) as $r){
        $view=mp_cp_enrollment_projection($r,$now);
        if($view['state']==='ready' && ($r['customer_access_json']??null)!==null){
            try {
                $saved=['provider_slug'=>$s['provider_slug'],'customer_id'=>$r['customer_id'],
                    'identity_tenant_slug'=>mp_ca_receipt_identity($r),'subject'=>$r['issuer_subject'],
                    'session_version'=>$r['issuer_session_version'],'role'=>$r['issuer_role']]+mp_ca_receipt_scope($r);
                mp_cp_binding($pdo,mp_cp_config(cfg('customer_portal',[])),$saved);
            } catch(CustomerPortalRefused) {$view['state']='revoked';}
            finally {tenant_bind($s['tenant_id']);}
        }
        $items[]=$view;
    }
    return $items;
}

/** The tenant lock serializes issuance, rate limiting, revocation and consumption. */
function mp_cp_enrollment_create(PDO $pdo, array $config, array $scope, array $input, int $now): array
{
    if (!in_array($scope['role'], MP_CP_WRITE_ROLES, true)) throw new CustomerPortalRefused('role');
    $delivery = id_delivery_config(cfg('installer_delivery'));
    if ($delivery['mode'] !== 'immutable' || ($delivery['require_authenticode'] ?? false) !== true
        || !id_app_secret_ok(cfg('app_secret', ''))) throw new CustomerPortalRefused('installer_unavailable', 503);
    if ($pdo->inTransaction()) throw new CustomerPortalRefused('transaction_unavailable', 503);
    $pdo->beginTransaction();
    try {
        $s = mp_cp_binding($pdo, $config, $scope, true);
        $requestHash = hash('sha256', json_encode([$scope['provider_slug'], $scope['customer_id'],
            $scope['subject'], $input['request_key']], JSON_THROW_ON_ERROR));
        $q = tenant_prepare($pdo, 'SELECT g.*, k.is_active FROM customer_portal_enrollments g
            JOIN enrollment_keys k ON k.id=g.enrollment_key_id AND k.client_id=g.client_id
            WHERE g.tenant_id=? AND g.client_id=? AND g.request_hash=? FOR UPDATE', $s['tenant_id']);
        $q->execute([$s['tenant_id'], $s['client_id'], $requestHash]);
        $row = $q->fetch(PDO::FETCH_ASSOC);
        if (is_array($row)) {
            if(!mp_ca_same_receipt($row,$s))throw new CustomerPortalRefused('enrollment_unavailable',403);
            $pdo->commit(); return mp_cp_enrollment_projection($row, $now);
        }
        $q = tenant_prepare($pdo, 'SELECT COUNT(*) FROM customer_portal_enrollments WHERE tenant_id=? AND client_id=? AND created_at>=?', $s['tenant_id']);
        $q->execute([$s['tenant_id'], $s['client_id'], gmdate('Y-m-d H:i:s', $now - 86400)]);
        if ((int)$q->fetchColumn() >= 20) throw new CustomerPortalRefused('enrollment_limit', 429);
        $ref = bin2hex(random_bytes(16)); $created = gmdate('Y-m-d H:i:s', $now); $expiry = gmdate('Y-m-d H:i:s', $now + 14400);
        $pdo->prepare('INSERT INTO enrollment_keys (client_id,label,key_value,bundle_rustdesk,expires_at) VALUES (?,?,?,1,?)')
            ->execute([$s['client_id'], 'Customer portal ' . $ref, bin2hex(random_bytes(32)), $expiry]);
        $key = (int)$pdo->lastInsertId();
        $q = tenant_prepare($pdo, 'INSERT INTO customer_portal_enrollments
            (tenant_id,client_id,enrollment_key_id,customer_id,identity_tenant_slug,issuer_subject,issuer_session_version,issuer_role,reference,request_hash,created_at,expires_at)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?)', $s['tenant_id']);
        $q->execute([$s['tenant_id'], $s['client_id'], $key, $s['customer_id'], mp_ca_receipt_identity_for_scope($s),
            $s['subject'], $s['session_version'], $s['role'], $ref, $requestHash, $created, $expiry]);
        mp_ca_bind_receipt($pdo,'customer_portal_enrollments',(int)$pdo->lastInsertId(),$s);
        mp_cp_audit($pdo, $s, 'enrollment_created', $ref);
        $pdo->commit();
        return mp_cp_enrollment_projection(['reference'=>$ref,'created_at'=>$created,'expires_at'=>$expiry,
            'revoked_at'=>null,'consumed_at'=>null,'is_active'=>1], $now);
    } catch (Throwable $e) { if ($pdo->inTransaction()) $pdo->rollBack(); throw $e; }
}

function mp_cp_enrollment_action(PDO $pdo, array $config, array $scope, string $action, string $ref, int $now): array
{
    if (!in_array($scope['role'], MP_CP_WRITE_ROLES, true)) throw new CustomerPortalRefused('role');
    if ($pdo->inTransaction()) throw new CustomerPortalRefused('transaction_unavailable', 503);
    $pdo->beginTransaction();
    try {
        $s = mp_cp_binding($pdo, $config, $scope, true);
        $q = tenant_prepare($pdo, 'SELECT g.*, k.is_active FROM customer_portal_enrollments g
            JOIN enrollment_keys k ON k.id=g.enrollment_key_id AND k.client_id=g.client_id
            WHERE g.tenant_id=? AND g.client_id=? AND g.customer_id=? AND g.reference=? FOR UPDATE', $s['tenant_id']);
        $q->execute([$s['tenant_id'], $s['client_id'], $s['customer_id'], $ref]);
        $row = $q->fetch(PDO::FETCH_ASSOC);
        if (!is_array($row)) throw new CustomerPortalRefused('enrollment_unavailable', 404);
        if ($action === 'enrollment_revoke') {
            if ($row['revoked_at'] === null && $row['consumed_at'] === null) {
                tenant_prepare($pdo, 'UPDATE customer_portal_enrollments SET revoked_at=? WHERE tenant_id=? AND id=?', $s['tenant_id'])
                    ->execute([gmdate('Y-m-d H:i:s', $now), $s['tenant_id'], $row['id']]);
                $pdo->prepare('UPDATE enrollment_keys SET is_active=0 WHERE id=? AND client_id=?')->execute([$row['enrollment_key_id'], $s['client_id']]);
                mp_cp_audit($pdo, $s, 'enrollment_revoked', $ref);
                $row['revoked_at'] = gmdate('Y-m-d H:i:s', $now);
            }
            $result = mp_cp_enrollment_projection($row, $now);
        } else {
            if (mp_cp_enrollment_state($row, $now) !== 'ready') throw new CustomerPortalRefused('enrollment_unavailable', 409);
            $receiptScope=['provider_slug'=>$scope['provider_slug'],'customer_id'=>$row['customer_id'],
                'identity_tenant_slug'=>mp_ca_receipt_identity($row),'subject'=>$row['issuer_subject'],
                'session_version'=>$row['issuer_session_version'],'role'=>$row['issuer_role']]+mp_ca_receipt_scope($row);
            mp_cp_binding($pdo,$config,$receiptScope,true);
            mp_cp_authorized(['subject'=>$row['issuer_subject'], 'session_version'=>$row['issuer_session_version']]);
            $base = rtrim((string)cfg('base_url', ''), '/');
            if (!id_portal_url_is_cmd_safe($base) || !id_app_secret_ok(cfg('app_secret', ''))) throw new CustomerPortalRefused('installer_unavailable', 503);
            $result = mp_cp_enrollment_projection($row, $now) + ['download_url'=>$base . '/download.php?t=' . id_make_share_token(id_derive_subkey((string)cfg('app_secret')), (int)$row['enrollment_key_id'])];
            mp_cp_audit($pdo, $s, 'enrollment_download', $ref);
        }
        $pdo->commit(); return $result;
    } catch (Throwable $e) { if ($pdo->inTransaction()) $pdo->rollBack(); throw $e; }
}
