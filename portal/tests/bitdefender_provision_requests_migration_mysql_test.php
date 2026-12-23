<?php
/** Exercise the real migration, tenant seam, CLI null-admin enqueue, auditing and signed worker routes in a scratch database. */
declare(strict_types=1);
require_once __DIR__ . '/sql_file.php';
require_once __DIR__ . '/agent_update_core_fixture.php';

$fixture = core_test_root();
core_test_put($fixture . '/bootstrap.php', <<<'PHP'
<?php
function cfg($k, $d = null) { return $GLOBALS["CONFIG"][$k] ?? $d; }
function mp_audit_write(PDO $pdo, ?int $tenantId, ?int $userId, ?int $agentId, string $action, string $detail = '', ?string $ip = null, bool $tenantColumnRequired = false): void
{
    $stmt = $pdo->prepare('INSERT INTO audit_log (tenant_id, user_id, agent_id, action, detail, ip) VALUES (?,?,?,?,?,?)');
    $stmt->execute([$tenantId, $userId, $agentId, $action, mb_substr($detail, 0, 512), mb_substr($ip ?? '', 0, 45)]);
}
PHP
);
foreach (['tenancy.php', 'managed_customer.php', 'security_gateway.php', 'bitdefender_customers.php',
    'bitdefender_customer_deployment.php', 'bitdefender_provisioning.php', 'bitdefender_auto_provision.php', 'bitdefender_edr_choice.php'] as $file) {
    if (!copy(__DIR__ . '/../lib/' . $file, $fixture . '/' . $file)) throw new RuntimeException('fixture copy');
}
require_once $fixture . '/managed_customer.php';
require_once $fixture . '/bitdefender_auto_provision.php';
function bdq_check(bool $ok, string $label): void { if (!$ok) throw new RuntimeException($label); }

$host = getenv('MILEPOST_TEST_DB_HOST') ?: '127.0.0.1';
$port = getenv('MILEPOST_TEST_DB_PORT') ?: '3306';
$user = getenv('MILEPOST_TEST_DB_USER') ?: 'root';
$pass = getenv('MILEPOST_TEST_DB_PASS') ?: null;
$opts = [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
    PDO::ATTR_EMULATE_PREPARES => false, PDO::MYSQL_ATTR_INIT_COMMAND => "SET time_zone='+00:00'"];
$dsn = "mysql:host=$host;port=$port;charset=utf8mb4";
$root = new PDO($dsn, $user, $pass, $opts);
$schema = 'milepost_bdq_test_' . bin2hex(random_bytes(6));
$root->exec("CREATE DATABASE `$schema` CHARACTER SET utf8mb4");
try {
    $pdo = new PDO($dsn . ';dbname=' . $schema, $user, $pass, $opts);
    $pdo->exec('CREATE TABLE tenants (id INT UNSIGNED PRIMARY KEY, slug VARCHAR(64) UNIQUE, status VARCHAR(16)) ENGINE=InnoDB');
    $pdo->exec('CREATE TABLE clients (id INT UNSIGNED PRIMARY KEY, tenant_id INT UNSIGNED, name VARCHAR(128), suite_customer_id CHAR(36)) ENGINE=InnoDB');
    $pdo->exec('CREATE TABLE users (id INT UNSIGNED PRIMARY KEY, tenant_id INT UNSIGNED, role VARCHAR(16), is_active TINYINT) ENGINE=InnoDB');
    $pdo->exec("CREATE TABLE audit_log (id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY, tenant_id INT UNSIGNED NULL, user_id INT UNSIGNED NULL, agent_id INT UNSIGNED NULL, action VARCHAR(64) NOT NULL, detail VARCHAR(512) NOT NULL DEFAULT '', ip VARCHAR(45) NOT NULL DEFAULT '', created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP) ENGINE=InnoDB");
    $migration = mp_test_migration('2026-12-07_bitdefender_provision_requests.sql');
    mp_test_execute_sql_file($pdo, $migration);
    mp_test_execute_sql_file($pdo, $migration);
    mp_test_execute_sql_file($pdo, mp_test_migration('2026-12-08_bitdefender_client_protection.sql'));
    $keys = $pdo->query("SELECT CONSTRAINT_NAME, REFERENCED_TABLE_NAME FROM information_schema.KEY_COLUMN_USAGE
        WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='bitdefender_provision_requests' AND REFERENCED_TABLE_NAME IS NOT NULL")->fetchAll(PDO::FETCH_KEY_PAIR);
    foreach (['tenant_id' => 'tenants', 'client_id' => 'clients', 'requested_by' => 'users'] as $col => $parent) {
        bdq_check(($keys['fk_bd_provision_requests_' . $col] ?? null) === $parent, 'parent FK ' . $col);
    }
    $pdo->exec("INSERT INTO tenants VALUES (1,'tenant-a','active'), (2,'tenant-b','active')");
    $pdo->exec("INSERT INTO users VALUES (7,1,'admin',1),(8,2,'admin',1),(9,1,'tech',1),(10,1,'admin',0)");
    $uuid = static fn(int $id): string => sprintf('01234567-89ab-4def-8123-%012d', $id);
    $cmp = static fn(int $id): string => 'cmp_' . sprintf('%032x', $id);
    $gatewayNow = static fn(): string => $pdo->query("SELECT DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ')")->fetchColumn();
    $isoMicros = static fn(int $micros): string => gmdate('Y-m-d\TH:i:s', intdiv($micros, 1_000_000))
        . sprintf('.%06dZ', $micros % 1_000_000);
    $insert = $pdo->prepare('INSERT INTO clients VALUES (?,?,?,?)');
    foreach ([1 => 'Harbor', 2 => 'Foreign', 3 => 'No identity', 4 => 'Mapped empty', 5 => 'Unread packages',
        6 => 'Pending', 7 => str_repeat('é', 65), 8 => 'Held signup', 9 => 'Manual company',
        11 => 'Already set up'] as $id => $name) {
        $insert->execute([$id, $id === 2 ? 2 : 1, $name, $id === 3 ? null : $uuid($id)]);
    }
    $raw = ['enabled' => true, 'base_url' => 'https://gateway.example.test', 'tenant_slugs' => ['tenant-a','tenant-b'],
        'key_id' => 'synthetic-reader', 'hmac_secret' => str_repeat('r', 32), 'customer_companies_enabled' => true,
        'customer_tenant_slugs' => ['tenant-a','tenant-b'], 'customer_provisioning_enabled' => true,
        'customer_provisioning_key_id' => 'synthetic-writer', 'customer_provisioning_hmac_secret' => str_repeat('w', 32),
        'deploy_enabled' => true, 'deploy_key_id' => 'synthetic-deploy', 'deploy_hmac_secret' => str_repeat('d', 32),
        'customer_auto_provision_enabled' => true];
    $CONFIG['security_gateway'] = $raw;
    tenant_bind(1);
    $bound = [4 => 'Mapped empty', 5 => 'Unread packages', 11 => 'Already set up'];
    $extraCompanies = [9 => 'MANUAL COMPANY'];
    $calls = []; $timeouts = []; $ops = []; $packagePayloads = []; $packageReplies = []; $afterRead = null; $onRoute = null; $outcomes = []; $loseReply = null; $conflictReadFails = false;
    $transport = static function ($url, $headers, $timeout, $max, $method, $body)
        use (&$calls, &$timeouts, &$ops, &$packagePayloads, &$packageReplies, &$bound, &$extraCompanies, &$afterRead, &$onRoute, &$outcomes, &$loseReply, &$conflictReadFails, $uuid, $cmp, $gatewayNow): array {
        $path = parse_url($url, PHP_URL_PATH);
        $calls[] = [$method, $path];
        $timeouts[] = [$method, $path, $timeout];
        if ($onRoute !== null) {
            $custom = $onRoute($method, $path, $timeout, $body);
            if ($custom !== null) return $custom;
        }
        $ok = static fn(array $data): array => ['status' => 200, 'error' => '', 'body' => json_encode($data, JSON_THROW_ON_ERROR)];
        $at = gmdate('c');
        if ($method === 'GET' && $path === '/v1/tenants/tenant-a/customer-companies') {
            if ($conflictReadFails) { $conflictReadFails = false; return ['status' => 503, 'error' => '', 'body' => '']; }
            $companies = []; $bindings = [];
            foreach ($bound + $extraCompanies as $id => $name) {
                $companies[] = ['company_ref' => $cmp($id), 'display_name' => $name, 'verified_at' => $at, 'available' => true];
                if (isset($bound[$id])) $bindings[] = ['customer_id' => $uuid($id), 'company_ref' => $cmp($id), 'created_at' => $at, 'mapping_revision' => 1];
            }
            return $ok(['source_mode' => 'live', 'connection' => ['display_name' => 'Partner', 'verified_at' => $at],
                'companies' => $companies, 'bindings' => $bindings]);
        }
        if (!preg_match('~^/v1/tenants/tenant-a/customers/([^/]+)/(.*)$~D', $path, $m)) throw new RuntimeException('unexpected route');
        [, $customer, $route] = $m;
        $id = (int)substr($customer, -12);
        if ($method === 'GET' && $route === 'subscription') return ['status' => 404, 'error' => '', 'body' => ''];
        if ($method === 'GET' && $route === 'provisions') {
            if ($afterRead !== null) { $hook = $afterRead; $afterRead = null; $hook(); }
            return $ok(['operations' => array_values($ops[$id] ?? [])]);
        }
        if ($method === 'GET' && $route === 'packages') {
            if (!isset($bound[$id]) || $id === 5) return ['status' => 503, 'body' => 'PRIVATE-GATEWAY-DETAIL', 'error' => ''];
            $available = $id === 11 || ($ops[$id]['package']['state'] ?? '') === 'succeeded';
            $items = $available ? [['package_ref' => 'pkg_' . sprintf('%032x', $id), 'name' => 'Available for this client',
                'platform' => 'windows', 'modules' => array_fill_keys(['antimalware','advanced_threat_control','advanced_anti_exploit',
                    'network_attack_defense','firewall','content_control','device_control','edr_sensor'], 'unknown'),
                'removes_competitors' => 'unknown', 'warnings' => [], 'observed_at' => $at, 'facts_hash' => str_repeat('f', 64)]] : [];
            return $ok(['binding' => ['tenant' => 'tenant-a', 'customer_id' => $customer, 'company_ref' => $cmp($id), 'mapping_revision' => 1],
                'source_mode' => 'live', 'observed_at' => $at, 'items' => $items]);
        }
        $payload = json_decode($body, true, 32, JSON_THROW_ON_ERROR);
        if ($method !== 'POST' || $payload['actor'] !== ['type' => 'milepost_user','id' => '7','role' => 'admin']) throw new RuntimeException('incorrect actor or method');
        if (preg_match('~^provisions/(op_[a-f0-9]{32})/reconcile$~D', $route, $ref)) {
            foreach ($ops[$id] as $kind => $op) {
                if ($op['operation_ref'] !== $ref[1]) continue;
                $ops[$id][$kind]['state'] = 'succeeded';
                if ($kind === 'company') $bound[$id] = $op['name'];
                return $ok(['operation' => $ops[$id][$kind]]);
            }
            throw new RuntimeException('unknown receipt');
        }
        if (!in_array($route, ['company','packages'], true) || ($route === 'packages' && !isset($bound[$id]))) throw new RuntimeException('unscoped write');
        $kind = $route === 'company' ? 'company' : 'package';
        if ($id === 14 && $kind === 'company') {
            $extraCompanies[14] = 'Conflict during submit';
            $conflictReadFails = true;
            return ['status' => 409, 'error' => '', 'body' => ''];
        }
        $state = $outcomes[$id] ?? 'succeeded';
        $at = $gatewayNow();
        $op = ['operation_ref' => 'op_' . bin2hex(random_bytes(16)), 'customer_id' => $customer, 'kind' => $kind,
            'name' => $payload['name'], 'state' => $state, 'created_at' => $at, 'updated_at' => $at];
        if ($kind === 'company' && $state === 'succeeded') $op['object_ref'] = $cmp($id);
        if ($kind === 'package') {
            $packagePayloads[$id][] = $payload;
            if (!empty($packageReplies[$id])) $op = array_replace($op, array_shift($packageReplies[$id]));
        }
        $ops[$id][$kind] = $op;
        if ($kind === 'company' && $state === 'succeeded') $bound[$id] = $payload['name'];
        if ($loseReply === $id) { $loseReply = null; return ['status' => 0, 'error' => 'transport_error', 'body' => '']; }
        return $ok(['operation' => $op]);
    };
    $off = array_replace($raw, ['customer_auto_provision_enabled' => false, 'customer_auto_provision_protection_model' => '']);
    $planned = mp_bd_auto_plan($pdo, 'tenant-a', $off, $transport);
    $actions = array_column($planned, 'action', 'id');
    bdq_check(!isset($actions[2]) && $actions[1] === 'create_company' && $actions[4] === 'create_package'
        && $actions[3] === 'blocked:missing_customer_id' && $actions[7] === 'blocked:company_name_too_long'
        && $actions[9] === 'blocked:company_name_exists' && $actions[5] === 'blocked:catalogue_unavailable'
        && $actions[11] === 'none', 'truthful plan while off');
    bdq_check(array_unique(array_column($calls, 0)) === ['GET'] && (int)$pdo->query('SELECT COUNT(*) FROM bitdefender_provision_requests')->fetchColumn() === 0, 'plan only reads');
    $output = json_encode($planned, JSON_THROW_ON_ERROR);
    foreach (['cmp_', 'op_', 'pkg_', $uuid(4), 'https://', 'synthetic-writer', str_repeat('r', 32), 'PRIVATE-'] as $private) {
        bdq_check(!str_contains($output, $private), 'plan output excludes private evidence');
    }
    $CONFIG['security_gateway'] = $off;
    bdq_check(!mp_bd_auto_enqueue($pdo, 1, 1, 'company', 7), 'off leaves the queue empty');
    $CONFIG['security_gateway'] = $raw;
    bdq_check(!mp_bd_auto_enqueue($pdo, 1, 2, 'company', 7) && !mp_bd_auto_enqueue($pdo, 2, 2, 'company', 8)
        && !mp_bd_auto_enqueue($pdo, 1, 1, 'company', 8), 'foreign client, tenant and actor refused');
    bdq_check(mp_bd_auto_enqueue($pdo, 1, 1, 'company', 7) && !mp_bd_auto_enqueue($pdo, 1, 1, 'company', 7), 'second enqueue is a no-op');
    // Unavailable queue storage returns normally to the client-add caller; operator-CLI null-admin enqueue lands in needs_admin.
    $brokenPdo = new class extends PDO {
        public function __construct() {}
        public function prepare(string $query, array $options = []): PDOStatement|false { throw new PDOException('queue unavailable'); }
    };
    bdq_check(!mp_bd_auto_enqueue($brokenPdo, 1, 8, 'company', null), 'unavailable enqueue returns normally to the client-add caller');
    bdq_check(mp_bd_auto_enqueue($pdo, 1, 8, 'company', null), 'operator-CLI null-admin enqueue');
    $row = static function (int $id, string $kind = 'company') use ($pdo): array {
        $q = $pdo->prepare('SELECT * FROM bitdefender_provision_requests WHERE tenant_id=1 AND client_id=? AND kind=?');
        $q->execute([$id,$kind]); return $q->fetch() ?: [];
    };
    $packageDisplay = static function (int $id) use ($pdo): array {
        $requests = array_column(mp_bd_auto_client_requests($pdo, $id), null, 'kind');
        return $requests['package'] ?? [];
    };
    $checkEdrReason = static function (int $id, ?string $reason, bool $visible = true) use ($pdo, $packageDisplay): void {
        $prefix = "client=$id kind=package state=submitted";
        $audit = $pdo->prepare("SELECT detail FROM audit_log WHERE tenant_id=1 AND user_id=7
            AND action='bitdefender_auto_submit' AND detail LIKE ? ORDER BY id DESC LIMIT 1");
        $audit->execute([$prefix . '%']);
        bdq_check($audit->fetchColumn() === $prefix . ($reason === null ? '' : ' reason=' . $reason)
            && $packageDisplay($id)['template_reason'] === ($visible ? $reason : null),
            'the worker audit and Protection identify the same EDR choice for client ' . $id);
    };
    bdq_check($row(8)['state'] === 'needs_admin' && $row(8)['requested_by'] === null, 'null-admin enqueue needs a real administrator');
    $calls = [];
    $pdo->beginTransaction();
    $refused = false;
    try { mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport); } catch (LogicException) { $refused = true; }
    $pdo->rollBack();
    bdq_check($refused && $calls === [], 'creation cannot escape an uncommitted client transaction');
    $counts = mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
    bdq_check($row(1)['state'] === 'done' && $row(1,'package')['state'] === 'done'
        && array_filter($counts, 'is_int') === $counts, 'company binds and client package follows in the same run; counts only');
    $posts = array_column(array_filter($calls, static fn($call) => $call[0] === 'POST'), 1);
    bdq_check($posts === ['/v1/tenants/tenant-a/customers/' . $uuid(1) . '/company', '/v1/tenants/tenant-a/customers/' . $uuid(1) . '/packages'], 'exactly two client-specific writes');
    bdq_check($packagePayloads[1][0]['modules']['edrSensor'] === true, 'the package for the verified company just created with Secure Plus includes EDR');
    bdq_check(($packageDisplay(1)['template_reason'] ?? null) === null, 'confirmed Plus has no EDR-off notice');
    bdq_check(mp_bd_auto_enqueue($pdo, 1, 6, 'company', 7), 'pending fixture');
    $outcomes[6] = 'created';
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
    bdq_check($row(6)['state'] === 'submitted', 'reference persisted for reconciliation');
    $pdo->exec("UPDATE bitdefender_provision_requests SET next_attempt_at=UTC_TIMESTAMP() WHERE client_id=6");
    $calls = [];
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
    bdq_check($row(6)['state'] === 'done' && in_array(['POST','/v1/tenants/tenant-a/customers/' . $uuid(6) . '/provisions/' . $ops[6]['company']['operation_ref'] . '/reconcile'], $calls, true)
        && !in_array(['POST','/v1/tenants/tenant-a/customers/' . $uuid(6) . '/company'], $calls, true), 'created receipt reconciled without resubmission');
    bdq_check($packagePayloads[6][0]['modules']['edrSensor'] === true, 'EDR defaults on after reconciling a prior company receipt');
    $checkEdrReason(6, null);
    foreach ([8,9,10] as $wrong) bdq_check(!mp_bd_auto_retry($pdo, 'tenant-a', $raw, 8, 'company', $wrong), 'only an active local admin can take over');
    bdq_check(mp_bd_auto_retry($pdo, 'tenant-a', $raw, 8, 'company', 7), 'admin takes over null-admin hold');
    bdq_check($row(8)['state'] === 'queued' && $row(8)['reason_code'] === '', 'retry resets display reason on normal hold');
    $afterRead = static fn() => $pdo->exec("UPDATE users SET role='tech' WHERE id=7");
    $calls = [];
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
    bdq_check($row(8)['reason_code'] === 'admin_required' && !in_array('POST', array_column($calls,0), true), 'demotion between preflight and write blocks transport');
    $pdo->exec("UPDATE users SET role='admin' WHERE id=7");
    $outcomes[8] = 'unknown';
    bdq_check(mp_bd_auto_retry($pdo, 'tenant-a', $raw, 8, 'company', 7), 'admin resumes');
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
    bdq_check($row(8)['reason_code'] === 'outcome_unknown', 'unknown quarantined');
    mp_bd_auto_retry($pdo, 'tenant-a', $raw, 8, 'company', 7);
    bdq_check($row(8)['state'] === 'queued' && $row(8)['reason_code'] === 'checking_receipt', 'retry clears stale unknown reason while keeping receipt guard');
    $calls = [];
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
    bdq_check($row(8)['state'] === 'needs_admin' && !in_array('POST', array_column($calls,0), true), 'manual retry rechecks an unknown receipt without replay');
    $before = count($calls);
    mp_bd_auto_run_tenant($pdo, 'tenant-b', $raw, 40, $transport);
    bdq_check(count($calls) === $before, 'bound tenant cannot drive another allowlisted slug');
    foreach ([[$off,7],[$raw,8],[$raw,9],[$raw,10]] as [$settings,$actor]) {
        $refused = false;
        try { mp_bd_auto_apply($pdo, 'tenant-a', $settings, $actor, $transport); }
        catch (RuntimeException) { $refused = true; }
        bdq_check($refused && count($calls) === $before, 'apply refuses before transport with disabled settings or invalid admin');
    }
    // Held queues can outlive a manual connection. Apply should report their actual state.
    mp_bd_auto_enqueue($pdo, 1, 9, 'company', null);
    mp_bd_auto_enqueue($pdo, 1, 11, 'company', null);
    $applied = mp_bd_auto_apply($pdo, 'tenant-a', $raw, 7, $transport);
    bdq_check($row(4,'package')['state'] === 'done' && $row(5,'package') === []
        && $row(3)['reason_code'] === 'missing_customer_id' && $row(9)['reason_code'] === 'company_name_exists'
        && $row(11)['state'] === 'done' && $row(11,'package') === [],
        'apply fills verified empty catalogues and records actionable local blockers');
    bdq_check(array_column($applied['plan'], 'action', 'id')[8] === 'blocked:outcome_unknown', 'dry-run review exposes prior unknown');

    $insert->execute([12,1,'Lost reply',$uuid(12)]);
    mp_bd_auto_enqueue($pdo, 1, 12, 'company', 7);
    $second = new PDO($dsn . ';dbname=' . $schema, $user, $pass, $opts);
    $second->query("SELECT GET_LOCK('milepost:bd-provision:1', 0)")->fetchColumn();
    $calls = [];
    bdq_check(array_sum(mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport)) === 0 && $calls === [], 'another worker owns the tenant lock');
    $second->query("SELECT RELEASE_LOCK('milepost:bd-provision:1')")->fetchColumn();
    $loseReply = 12;
    $essentials = array_replace($raw, ['customer_auto_provision_protection_model' => 'mspSecureEssentials']);
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $essentials, 40, $transport);
    bdq_check($row(12)['state'] === 'submitted' && $row(12)['reason_code'] === 'gateway_unavailable'
        && $row(12)['operation_ref'] === null, 'lost reply retains the submitted intent');
    $due = $pdo->prepare("UPDATE bitdefender_provision_requests SET next_attempt_at=UTC_TIMESTAMP() WHERE tenant_id=1 AND client_id=? AND kind='company'");
    $due->execute([12]);
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
    $companyWrites = static fn(int $id, array $traffic): array => array_filter($traffic,
        static fn($call) => $call === ['POST','/v1/tenants/tenant-a/customers/' . $uuid($id) . '/company']);
    bdq_check($row(12)['state'] === 'done' && $row(12,'package')['state'] === 'done'
        && count($companyWrites(12, $calls)) === 1, 'read-back recovers both steps without a second company create');
    bdq_check(count($packagePayloads[12]) === 1 && $packagePayloads[12][0]['modules']['edrSensor'] === true,
        'a lost Essentials POST reply leaves the model unknown and EDR on');
    $checkEdrReason(12, null);
    $insert->execute([13,1,'Rejected',$uuid(13)]);
    mp_bd_auto_enqueue($pdo, 1, 13, 'company', 7);
    $outcomes[13] = 'failed'; $calls = [];
    for ($i = 0; $i < 3; ++$i) {
        $due->execute([13]);
        mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
    }
    bdq_check($row(13)['reason_code'] === 'attempts_exhausted' && (int)$row(13)['attempts'] === 3
        && count($companyWrites(13, $calls)) === 3, 'only three rejected creates before an administrator must intervene');
    $insert->execute([14,1,'Conflict during submit',$uuid(14)]);
    mp_bd_auto_enqueue($pdo, 1, 14, 'company', 7); $calls = [];
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
    bdq_check($row(14)['state'] === 'submitted' && $row(14)['next_attempt_at'] !== null, '409 followed by an unavailable catalogue must wait for a read');
    $due->execute([14]);
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
    bdq_check($row(14)['reason_code'] === 'company_name_exists' && count($companyWrites(14, $calls)) === 1,
        'retry a failed conflict read without issuing another creation');
    $insert->execute([15,1,'Removed during preflight',$uuid(15)]);
    mp_bd_auto_enqueue($pdo, 1, 15, 'company', 7); $calls = [];
    $afterRead = static fn() => $pdo->exec('DELETE FROM clients WHERE tenant_id=1 AND id=15');
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
    bdq_check($row(15) === [] && !in_array('POST', array_column($calls, 0), true), 'a removed client cannot trigger a write after its preflight read');

    // Finding 1: create POSTs always send with the full 90 s timeout even with 1 s of budget left; out-of-budget stops cleanly.
    $insert->execute([16,1,'Tight budget',$uuid(16)]);
    mp_bd_auto_enqueue($pdo, 1, 16, 'company', 7);
    $timeouts = []; $calls = [];
    $fixedNow = 500.0;
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 1, $transport, static fn(): float => $fixedNow);
    $postTimeouts = array_values(array_map(static fn($t) => $t[2], array_filter($timeouts, static fn($t) => $t[0] === 'POST')));
    bdq_check($row(16)['state'] === 'done' && $row(16, 'package')['state'] === 'done' && $postTimeouts === [90, 90],
        'create POSTs receive the full 90 s timeout when 1 s of budget is left');

    $insert->execute([17,1,'Budget expires on preflight',$uuid(17)]);
    mp_bd_auto_enqueue($pdo, 1, 17, 'company', 7);
    $pdo->exec("UPDATE bitdefender_provision_requests SET next_attempt_at='2026-01-01 00:00:00' WHERE tenant_id=1 AND client_id=17");
    $before17 = $row(17);
    $fakeNow = 1000.0;
    $clock = static function () use (&$fakeNow): float { return $fakeNow; };
    $calls = [];
    $onRoute = static function (string $m, string $p) use (&$fakeNow): ?array {
        if ($m === 'GET' && str_ends_with($p, '/provisions')) $fakeNow += 50.0;
        return null;
    };
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport, $clock);
    $onRoute = null;
    $after17 = $row(17);
    bdq_check($after17['state'] === $before17['state'] && $after17['reason_code'] === $before17['reason_code']
        && $after17['next_attempt_at'] === $before17['next_attempt_at'] && (int)$after17['attempts'] === 0
        && !in_array(['GET', '/v1/tenants/tenant-a/customer-companies'], $calls, true)
        && !in_array('POST', array_column($calls, 0), true),
        'budget expiring during preflight leaves row untouched without gateway_unavailable or intent');

    // Budget expiring right after catalogue read and before intent write writes no intent and leaves row untouched.
    $fakeNow = 2000.0;
    $calls = [];
    $onRoute = static function (string $m, string $p) use (&$fakeNow): ?array {
        if ($m === 'GET' && $p === '/v1/tenants/tenant-a/customer-companies') $fakeNow += 50.0;
        return null;
    };
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport, $clock);
    $onRoute = null;
    $after17b = $row(17);
    bdq_check($after17b['state'] === $before17['state'] && $after17b['reason_code'] === $before17['reason_code']
        && $after17b['next_attempt_at'] === $before17['next_attempt_at'] && (int)$after17b['attempts'] === 0
        && !in_array('POST', array_column($calls, 0), true),
        'budget expiring before intent write leaves row untouched and sends no POST');
    $pdo->exec('DELETE FROM bitdefender_provision_requests WHERE tenant_id=1 AND client_id=17');

    // Budget expiring after row 1 leaves row 2 completely untouched.
    $insert->execute([18,1,'Budget row one',$uuid(18)]);
    $insert->execute([19,1,'Budget row two',$uuid(19)]);
    mp_bd_auto_enqueue($pdo, 1, 18, 'company', 7);
    mp_bd_auto_enqueue($pdo, 1, 19, 'company', 7);
    $pdo->exec("UPDATE bitdefender_provision_requests SET next_attempt_at='2026-01-01 00:00:01' WHERE tenant_id=1 AND client_id=18");
    $pdo->exec("UPDATE bitdefender_provision_requests SET next_attempt_at='2026-01-01 00:00:02' WHERE tenant_id=1 AND client_id=19");
    $before19 = $row(19);
    $fakeNow = 3000.0;
    $onRoute = static function (string $m, string $p) use (&$fakeNow): ?array {
        if ($m === 'POST' && str_ends_with($p, '/company')) $fakeNow += 50.0;
        return null;
    };
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $essentials, 40, $transport, $clock);
    $onRoute = null;
    $after19 = $row(19);
    bdq_check($row(18)['state'] === 'done' && $after19['state'] === 'queued'
        && $after19['reason_code'] === $before19['reason_code'] && $after19['next_attempt_at'] === $before19['next_attempt_at'],
        'budget expiring after first row leaves second row untouched');
    $pdo->exec('DELETE FROM bitdefender_provision_requests WHERE tenant_id=1 AND client_id=19');
    bdq_check($row(18, 'package')['state'] === 'queued', 'confirmed company POST queued its package before the pass ended');
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $essentials, 40, $transport);
    bdq_check($row(18, 'package')['state'] === 'done' && $packagePayloads[18][0]['modules']['edrSensor'] === true,
        'even a confirmed Essentials POST has no remembered model for a later pass');
    $checkEdrReason(18, null);
    $pdo->exec('DELETE FROM bitdefender_provision_requests WHERE tenant_id=1 AND client_id=18');

    // Finding 2: Protection "Set up now" inserts a queued row or takes over an existing needs_admin row.
    $insert->execute([20,1,'Discovered client',$uuid(20)]);
    foreach ([8,9,10] as $wrong) bdq_check(!mp_bd_auto_setup($pdo, 'tenant-a', $raw, 20, 'company', $wrong), 'setup requires active tenant admin');
    bdq_check(!mp_bd_auto_setup($pdo, 'tenant-a', $raw, 2, 'company', 7), 'setup refuses foreign client');
    bdq_check(mp_bd_auto_setup($pdo, 'tenant-a', $raw, 20, 'company', 7), 'setup queues client with no row');
    bdq_check($row(20)['state'] === 'queued' && (int)$row(20)['requested_by'] === 7, 'setup sets queued state and acting admin');
    bdq_check(!mp_bd_auto_setup($pdo, 'tenant-a', $raw, 20, 'company', 7), 'setup refuses duplicate while already queued');
    $pdo->exec("UPDATE bitdefender_provision_requests SET state='needs_admin', reason_code='admin_required', requested_by=NULL WHERE tenant_id=1 AND client_id=20");
    bdq_check(mp_bd_auto_setup($pdo, 'tenant-a', $raw, 20, 'company', 7), 'setup takes over an existing needs_admin row');
    bdq_check($row(20)['state'] === 'queued' && (int)$row(20)['requested_by'] === 7 && $row(20)['reason_code'] === '', 'setup takeover resets reason and claims admin');
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
    bdq_check($row(20)['state'] === 'done' && $row(20, 'package')['state'] === 'done', 'setup row finishes end-to-end');

    // Finding 3: package 409 handling across packages read and package POST re-read cases.
    $pkgItem = static fn(int $id, string $name): array => [
        'package_ref' => 'pkg_' . sprintf('%032x', $id), 'name' => $name, 'platform' => 'windows',
        'modules' => array_fill_keys(['antimalware','advanced_threat_control','advanced_anti_exploit',
            'network_attack_defense','firewall','content_control','device_control','edr_sensor'], 'unknown'),
        'removes_competitors' => 'unknown', 'warnings' => [], 'observed_at' => gmdate('c'), 'facts_hash' => str_repeat('e', 64),
    ];
    $pkgEnvelope = static fn(int $id, array $items): array => [
        'status' => 200, 'error' => '', 'body' => json_encode([
            'binding' => ['tenant' => 'tenant-a', 'customer_id' => $uuid($id), 'company_ref' => $cmp($id), 'mapping_revision' => 1],
            'source_mode' => 'live', 'observed_at' => gmdate('c'), 'items' => $items,
        ], JSON_THROW_ON_ERROR),
    ];
    // 3a: 409 on GET /packages gives not_bound.
    $insert->execute([21,1,'Unbound pkg read',$uuid(21)]);
    mp_bd_auto_enqueue($pdo, 1, 21, 'package', 7);
    $calls = [];
    $onRoute = static fn(string $m, string $p): ?array => ($m === 'GET' && str_ends_with($p, '/packages')) ? ['status' => 409, 'error' => '', 'body' => ''] : null;
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
    $onRoute = null;
    bdq_check($row(21, 'package')['state'] === 'needs_admin' && $row(21, 'package')['reason_code'] === 'not_bound'
        && !in_array('POST', array_column($calls, 0), true), '409 on packages read and a company list without the client gives not_bound');

    // 3a2: the same 409 while the company list shows the client, or with a busy reason, is only "check again".
    foreach (['', '{"error":{"message":"x","reason":"busy"}}'] as $n => $body) {
        $id = 210 + $n;
        $insert->execute([$id,1,'Interrupted ' . $id,$uuid($id)]);
        if ($body === '') $bound[$id] = 'Interrupted ' . $id;
        mp_bd_auto_enqueue($pdo, 1, $id, 'package', 7);
        $onRoute = static fn(string $m, string $p): ?array => ($m === 'GET' && str_ends_with($p, '/packages')) ? ['status' => 409, 'error' => '', 'body' => $body] : null;
        mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
        $onRoute = null;
        bdq_check($row($id, 'package')['state'] === 'queued' && $row($id, 'package')['reason_code'] === 'catalogue_unavailable',
            'an interrupted package read never holds setup as not connected');
        $pdo->prepare('DELETE FROM bitdefender_provision_requests WHERE client_id = ?')->execute([$id]);
    }

    // 3b: POST /packages 409 + re-read contains matching name -> package_name_exists.
    $insert->execute([22,1,'Pkg Exists',$uuid(22)]);
    $bound[22] = 'Pkg Exists';
    mp_bd_auto_enqueue($pdo, 1, 22, 'package', 7);
    $pkgReadCount = 0;
    $onRoute = static function (string $m, string $p) use (&$pkgReadCount, $pkgEnvelope, $pkgItem): ?array {
        if ($m === 'GET' && str_ends_with($p, '/packages')) {
            return ++$pkgReadCount === 1 ? $pkgEnvelope(22, []) : $pkgEnvelope(22, [$pkgItem(22, 'PKG EXISTS - WINDOWS')]);
        }
        if ($m === 'POST' && str_ends_with($p, '/packages')) return ['status' => 409, 'error' => '', 'body' => ''];
        return null;
    };
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
    $onRoute = null;
    bdq_check($row(22, 'package')['state'] === 'needs_admin' && $row(22, 'package')['reason_code'] === 'package_name_exists',
        'package POST 409 with matching name in re-read gives package_name_exists');

    // 3c: POST /packages 409 + re-read contains only a different package name -> gateway_refused.
    $insert->execute([23,1,'Pkg Other Name',$uuid(23)]);
    $bound[23] = 'Pkg Other Name';
    mp_bd_auto_enqueue($pdo, 1, 23, 'package', 7);
    $pkgReadCount = 0;
    $onRoute = static function (string $m, string $p) use (&$pkgReadCount, $pkgEnvelope, $pkgItem): ?array {
        if ($m === 'GET' && str_ends_with($p, '/packages')) {
            return ++$pkgReadCount === 1 ? $pkgEnvelope(23, []) : $pkgEnvelope(23, [$pkgItem(23, 'Something Else - Windows')]);
        }
        if ($m === 'POST' && str_ends_with($p, '/packages')) return ['status' => 409, 'error' => '', 'body' => ''];
        return null;
    };
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
    $onRoute = null;
    bdq_check($row(23, 'package')['state'] === 'needs_admin' && $row(23, 'package')['reason_code'] === 'gateway_refused',
        'package POST 409 without that name in re-read gives gateway_refused');

    // 3d: POST /packages 409 + re-read returns empty list -> gateway_refused.
    $insert->execute([24,1,'Pkg Empty Reread',$uuid(24)]);
    $bound[24] = 'Pkg Empty Reread';
    mp_bd_auto_enqueue($pdo, 1, 24, 'package', 7);
    $onRoute = static function (string $m, string $p) use ($pkgEnvelope): ?array {
        if ($m === 'GET' && str_ends_with($p, '/packages')) return $pkgEnvelope(24, []);
        if ($m === 'POST' && str_ends_with($p, '/packages')) return ['status' => 409, 'error' => '', 'body' => ''];
        return null;
    };
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
    $onRoute = null;
    bdq_check($row(24, 'package')['state'] === 'needs_admin' && $row(24, 'package')['reason_code'] === 'gateway_refused',
        'package POST 409 with empty re-read gives gateway_refused');

    // 3e: POST /packages 409 + re-read returns 409 for a client the company list still holds -> check again.
    $insert->execute([25,1,'Pkg Unbound Reread',$uuid(25)]);
    $bound[25] = 'Pkg Unbound Reread';
    mp_bd_auto_enqueue($pdo, 1, 25, 'package', 7);
    $pkgReadCount = 0;
    $onRoute = static function (string $m, string $p) use (&$pkgReadCount, $pkgEnvelope): ?array {
        if ($m === 'GET' && str_ends_with($p, '/packages')) {
            return ++$pkgReadCount === 1 ? $pkgEnvelope(25, []) : ['status' => 409, 'error' => '', 'body' => ''];
        }
        if ($m === 'POST' && str_ends_with($p, '/packages')) return ['status' => 409, 'error' => '', 'body' => ''];
        return null;
    };
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
    $onRoute = null;
    bdq_check($row(25, 'package')['state'] !== 'needs_admin' && $row(25, 'package')['reason_code'] === 'catalogue_unavailable',
        'package POST 409 followed by 409 on re-read is checked again');
    $pdo->exec('DELETE FROM bitdefender_provision_requests WHERE client_id = 25');

    // Finding 7: an op stuck in created for >24 h becomes needs_admin receipt_unavailable.
    $insert->execute([26,1,'Stuck created',$uuid(26)]);
    $stuckRef = 'op_' . str_repeat('6', 32);
    $stuckAt = gmdate('c', time() - 90000);
    $ops[26]['company'] = ['operation_ref' => $stuckRef, 'customer_id' => $uuid(26), 'kind' => 'company',
        'name' => 'Stuck created', 'state' => 'created', 'created_at' => $stuckAt, 'updated_at' => $stuckAt];
    mp_bd_auto_enqueue($pdo, 1, 26, 'company', 7);
    $onRoute = static function (string $m, string $p) use ($ops): ?array {
        if ($m === 'POST' && str_ends_with($p, '/reconcile')) {
            return ['status' => 200, 'error' => '', 'body' => json_encode(['operation' => $ops[26]['company']], JSON_THROW_ON_ERROR)];
        }
        return null;
    };
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
    $onRoute = null;
    bdq_check($row(26)['state'] === 'needs_admin' && $row(26)['reason_code'] === 'receipt_unavailable'
        && $row(26)['next_attempt_at'] === null && $row(26)['operation_ref'] === $stuckRef,
        'op stuck in created past 24h stops reconciling and needs admin');

    // Finding 8: succeeded company receipt without binding in catalogue gives needs_admin not_bound (both POST and read-back).
    $insert->execute([27,1,'Unbound POST success',$uuid(27)]);
    mp_bd_auto_enqueue($pdo, 1, 27, 'company', 7);
    $onRoute = static function (string $m, string $p) use ($uuid): ?array {
        if ($m === 'POST' && str_ends_with($p, '/company')) {
            $at = gmdate('c');
            return ['status' => 200, 'error' => '', 'body' => json_encode(['operation' => [
                'operation_ref' => 'op_' . str_repeat('7', 32), 'customer_id' => $uuid(27), 'kind' => 'company',
                'name' => 'Unbound POST success', 'state' => 'succeeded', 'created_at' => $at, 'updated_at' => $at,
            ]], JSON_THROW_ON_ERROR)];
        }
        return null;
    };
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
    $onRoute = null;
    bdq_check($row(27)['state'] === 'needs_admin' && $row(27)['reason_code'] === 'not_bound' && $row(27, 'package') === [],
        'succeeded company POST without binding needs admin not_bound');

    $insert->execute([28,1,'Unbound ledger success',$uuid(28)]);
    $at28 = gmdate('c');
    $ops[28]['company'] = ['operation_ref' => 'op_' . str_repeat('8', 32), 'customer_id' => $uuid(28), 'kind' => 'company',
        'name' => 'Unbound ledger success', 'state' => 'succeeded', 'created_at' => $at28, 'updated_at' => $at28];
    mp_bd_auto_enqueue($pdo, 1, 28, 'company', 7);
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
    bdq_check($row(28)['state'] === 'needs_admin' && $row(28)['reason_code'] === 'not_bound' && $row(28, 'package') === [],
        'succeeded company receipt on read-back without binding needs admin not_bound');

    // Finding 9(a) & 9(b): retry clears stale display reason while preserving unknown/receipt guard across 503;
    // once manually bound, a needs_admin receipt_unavailable row with no gateway op closes as done.
    $insert->execute([29,1,'Stale receipt row',$uuid(29)]);
    $pdo->exec("INSERT INTO bitdefender_provision_requests (tenant_id,client_id,kind,state,reason_code,operation_ref,requested_by,attempts)
        VALUES (1,29,'company','needs_admin','receipt_unavailable',NULL,7,1)");
    bdq_check(mp_bd_auto_retry($pdo, 'tenant-a', $raw, 29, 'company', 7), 'retry receipt_unavailable hold');
    bdq_check($row(29)['state'] === 'queued' && $row(29)['reason_code'] === 'checking_receipt',
        'retry replaces stale receipt_unavailable display reason with checking_receipt');
    $onRoute = static fn(string $m, string $p): ?array => ($m === 'GET' && str_ends_with($p, '/provisions')) ? ['status' => 503, 'error' => '', 'body' => ''] : null;
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
    $onRoute = null;
    bdq_check($row(29)['state'] === 'queued' && $row(29)['reason_code'] === 'checking_receipt',
        'transient 503 preserves receipt-check guard on ref-less retry');
    $due->execute([29]);
    $calls = [];
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
    bdq_check($row(29)['state'] === 'needs_admin' && $row(29)['reason_code'] === 'receipt_unavailable'
        && !in_array('POST', array_column($calls, 0), true),
        'without a binding, empty ledger still refuses replay');
    // Now admin manually connects the company; retry + worker closes the company row as done and queues its package.
    $bound[29] = 'Stale receipt row';
    bdq_check(mp_bd_auto_retry($pdo, 'tenant-a', $raw, 29, 'company', 7), 'retry after manual connect');
    $calls = [];
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
    bdq_check($row(29)['state'] === 'done' && $row(29)['reason_code'] === 'verified'
        && $row(29, 'package')['state'] === 'done'
        && !in_array(['POST', '/v1/tenants/tenant-a/customers/' . $uuid(29) . '/company'], $calls, true),
        'verified binding closes no-op receipt_unavailable company row as done without recreating company');

    // Round 3 Finding 1: manual connect helper closes company hold AND queues package row; next worker creates or sees existing package.
    $insert->execute([30,1,'Manual connect close',$uuid(30)]);
    $pdo->exec("INSERT INTO bitdefender_provision_requests (tenant_id,client_id,kind,state,reason_code,operation_ref,requested_by,attempts)
        VALUES (1,30,'company','needs_admin','receipt_unavailable',NULL,7,1)");
    $bound[30] = 'Manual connect close';
    bdq_check(mp_bd_auto_close_bound_company($pdo, 30, 7), 'manual connect helper closes receipt_unavailable company hold');
    bdq_check($row(30)['state'] === 'done' && $row(30)['reason_code'] === 'verified'
        && $row(30, 'package')['state'] === 'queued' && (int)$row(30, 'package')['requested_by'] === 7,
        'manual connect helper marks company done and queues package row');
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
    bdq_check($row(30, 'package')['state'] === 'done' && $row(30, 'package')['reason_code'] === 'verified',
        'worker creates queued package after manual connect close');

    $insert->execute([33,1,'Manual connect existing pkg',$uuid(33)]);
    $pdo->exec("INSERT INTO bitdefender_provision_requests (tenant_id,client_id,kind,state,reason_code,operation_ref,requested_by,attempts)
        VALUES (1,33,'company','needs_admin','company_name_exists',NULL,7,0)");
    $bound[33] = 'Manual connect existing pkg';
    bdq_check(mp_bd_auto_close_bound_company($pdo, 33, 7), 'helper closes company_name_exists hold');
    bdq_check($row(33, 'package')['state'] === 'queued', 'helper queues package row before checking catalogue');
    $calls = [];
    $onRoute = static fn(string $m, string $p): ?array => ($m === 'GET' && str_ends_with($p, '/packages'))
        ? $pkgEnvelope(33, [$pkgItem(33, 'Existing Windows')]) : null;
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
    $onRoute = null;
    bdq_check($row(33, 'package')['state'] === 'done' && $row(33, 'package')['reason_code'] === 'package_available'
        && !in_array('POST', array_column($calls, 0), true),
        'worker finishes queued package as package_available when catalogue is non-empty');

    // Round 3 Finding 2: company POST 409 without matching name in re-read catalogue gives gateway_refused (not company_name_exists).
    $insert->execute([35,1,'Company 409 refused',$uuid(35)]);
    mp_bd_auto_enqueue($pdo, 1, 35, 'company', 7);
    $onRoute = static fn(string $m, string $p): ?array => ($m === 'POST' && str_ends_with($p, '/company'))
        ? ['status' => 409, 'error' => '', 'body' => ''] : null;
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
    $onRoute = null;
    bdq_check($row(35)['state'] === 'needs_admin' && $row(35)['reason_code'] === 'gateway_refused',
        'company POST 409 without name in re-read catalogue gives gateway_refused');

    // Round 3 Finding 3: a verified binding closes a company row whose op is stuck in created or creating without re-creating.
    $insert->execute([36,1,'Bound stuck created',$uuid(36)]);
    $ref36 = 'op_' . str_repeat('4', 32);
    $at36 = gmdate('c', time() - 90000);
    $ops[36]['company'] = ['operation_ref' => $ref36, 'customer_id' => $uuid(36), 'kind' => 'company',
        'name' => 'Bound stuck created', 'state' => 'created', 'created_at' => $at36, 'updated_at' => $at36];
    $pdo->exec("INSERT INTO bitdefender_provision_requests (tenant_id,client_id,kind,state,reason_code,operation_ref,requested_by,attempts)
        VALUES (1,36,'company','needs_admin','receipt_unavailable','$ref36',7,1)");
    $bound[36] = 'Bound stuck created';
    bdq_check(mp_bd_auto_retry($pdo, 'tenant-a', $raw, 36, 'company', 7), 'retry bound stuck created company');
    $calls = [];
    $onRoute = static function (string $m, string $p) use ($ops): ?array {
        if ($m === 'POST' && str_ends_with($p, '/reconcile')) {
            return ['status' => 200, 'error' => '', 'body' => json_encode(['operation' => $ops[36]['company']], JSON_THROW_ON_ERROR)];
        }
        return null;
    };
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
    $onRoute = null;
    bdq_check($row(36)['state'] === 'done' && $row(36)['reason_code'] === 'verified'
        && $row(36, 'package')['state'] === 'done'
        && !in_array(['POST', '/v1/tenants/tenant-a/customers/' . $uuid(36) . '/company'], $calls, true),
        'verified binding closes stuck created company op as done without re-creating');

    $insert->execute([37,1,'Bound stuck creating',$uuid(37)]);
    $ref37 = 'op_' . str_repeat('5', 32);
    $at37 = gmdate('c', time() - 600);
    $ops[37]['company'] = ['operation_ref' => $ref37, 'customer_id' => $uuid(37), 'kind' => 'company',
        'name' => 'Bound stuck creating', 'state' => 'creating', 'created_at' => $at37, 'updated_at' => $at37];
    $pdo->exec("INSERT INTO bitdefender_provision_requests (tenant_id,client_id,kind,state,reason_code,operation_ref,requested_by,attempts,next_attempt_at)
        VALUES (1,37,'company','submitted','checking_receipt','$ref37',7,1,UTC_TIMESTAMP())");
    $bound[37] = 'Bound stuck creating';
    $calls = [];
    $onRoute = static function (string $m, string $p) use ($ops): ?array {
        if ($m === 'POST' && str_ends_with($p, '/reconcile')) {
            return ['status' => 200, 'error' => '', 'body' => json_encode(['operation' => $ops[37]['company']], JSON_THROW_ON_ERROR)];
        }
        return null;
    };
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
    $onRoute = null;
    bdq_check($row(37)['state'] === 'done' && $row(37)['reason_code'] === 'verified'
        && $row(37, 'package')['state'] === 'done'
        && !in_array(['POST', '/v1/tenants/tenant-a/customers/' . $uuid(37) . '/company'], $calls, true),
        'verified binding closes creating company op as done without re-creating');

    // Round 3 Finding 4: a ref-less needs_admin receipt_unavailable package row with no op closes as package_available when non-empty.
    $insert->execute([38,1,'Stale pkg receipt',$uuid(38)]);
    $bound[38] = 'Stale pkg receipt';
    $pdo->exec("INSERT INTO bitdefender_provision_requests (tenant_id,client_id,kind,state,reason_code,operation_ref,requested_by,attempts)
        VALUES (1,38,'package','needs_admin','receipt_unavailable',NULL,7,1)");
    bdq_check(mp_bd_auto_retry($pdo, 'tenant-a', $raw, 38, 'package', 7), 'retry ref-less receipt_unavailable package while empty');
    $calls = [];
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
    bdq_check($row(38, 'package')['state'] === 'needs_admin' && $row(38, 'package')['reason_code'] === 'receipt_unavailable'
        && !in_array('POST', array_column($calls, 0), true),
        'ref-less receipt_unavailable package stays needs_admin when package list is empty');
    bdq_check(mp_bd_auto_retry($pdo, 'tenant-a', $raw, 38, 'package', 7), 'retry ref-less receipt_unavailable package once package exists');
    $calls = [];
    $onRoute = static fn(string $m, string $p): ?array => ($m === 'GET' && str_ends_with($p, '/packages'))
        ? $pkgEnvelope(38, [$pkgItem(38, 'Manual Windows')]) : null;
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
    $onRoute = null;
    bdq_check($row(38, 'package')['state'] === 'done' && $row(38, 'package')['reason_code'] === 'package_available'
        && !in_array('POST', array_column($calls, 0), true),
        'non-empty package list closes ref-less receipt_unavailable package row without re-creating');

    $insert->execute([31,1,'Backfill unknown ref',$uuid(31)]);
    $at31 = gmdate('c');
    $unknownRef31 = 'op_' . str_repeat('9', 32);
    $ops[31]['company'] = ['operation_ref' => $unknownRef31, 'customer_id' => $uuid(31), 'kind' => 'company',
        'name' => 'Backfill unknown ref', 'state' => 'unknown', 'created_at' => $at31, 'updated_at' => $at31];
    $insert->execute([32,1,'Backfill close receipt',$uuid(32)]);
    $pdo->exec("INSERT INTO bitdefender_provision_requests (tenant_id,client_id,kind,state,reason_code,operation_ref,requested_by,attempts)
        VALUES (1,32,'company','needs_admin','receipt_unavailable',NULL,7,1)");
    $bound[32] = 'Backfill close receipt';
    // Round 3 Finding 1 (apply gap): bound client with needs_admin company row and blocked:catalogue_unavailable package plan still gets package queued.
    $insert->execute([34,1,'Apply pkg unread',$uuid(34)]);
    $pdo->exec("INSERT INTO bitdefender_provision_requests (tenant_id,client_id,kind,state,reason_code,operation_ref,requested_by,attempts)
        VALUES (1,34,'company','needs_admin','admin_required',NULL,7,0)");
    $bound[34] = 'Apply pkg unread';
    $onRoute = static fn(string $m, string $p): ?array => ($m === 'GET' && str_contains($p, $uuid(34)) && str_ends_with($p, '/packages'))
        ? ['status' => 503, 'error' => '', 'body' => ''] : null;
    $applied2 = mp_bd_auto_apply($pdo, 'tenant-a', $raw, 7, $transport);
    $onRoute = null;
    bdq_check(!str_contains(json_encode($applied2['plan'], JSON_THROW_ON_ERROR), 'op_'), 'apply plan output never leaks operation_ref');
    bdq_check($row(31)['state'] === 'needs_admin' && $row(31)['reason_code'] === 'outcome_unknown'
        && $row(31)['operation_ref'] === $unknownRef31, 'backfill stores operation_ref on blocked:outcome_unknown');
    bdq_check($row(32)['state'] === 'done' && $row(32)['reason_code'] === 'verified',
        'backfill apply closes no-op receipt_unavailable company hold once bound');
    bdq_check($row(34)['state'] === 'done' && $row(34)['reason_code'] === 'verified'
        && $row(34, 'package')['state'] === 'queued' && $row(34, 'package')['reason_code'] === 'gateway_unavailable',
        'backfill apply queues package row when closing company hold despite blocked:catalogue_unavailable');
    $pdo->exec("UPDATE bitdefender_provision_requests SET next_attempt_at=UTC_TIMESTAMP() WHERE tenant_id=1 AND client_id=34 AND kind='package'");
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
    bdq_check($row(34, 'package')['state'] === 'done' && $row(34, 'package')['reason_code'] === 'verified',
        'queued package from blocked apply finishes once catalogue recovers');

    // Historical Essentials company. The tenant now creates Secure Plus companies. The public company
    // receipt hides its original specification. The failed package can receive a new request and ref.
    $insert->execute([39,1,'Nexgen',$uuid(39)]);
    $bound[39] = 'Nexgen';
    $oldRef = 'op_' . str_repeat('b', 32);
    $ops[39]['company'] = ['customer_id' => $uuid(39), 'kind' => 'company', 'name' => 'Nexgen',
        'state' => 'succeeded', 'operation_ref' => 'op_' . str_repeat('c', 32), 'object_ref' => $cmp(39),
        'created_at' => '2026-09-23T12:00:00Z', 'updated_at' => '2026-09-23T12:01:00Z'];
    $ops[39]['package'] = ['customer_id' => $uuid(39), 'kind' => 'package', 'name' => 'Nexgen - Windows',
        'state' => 'failed', 'error_code' => 'provider_rejected_creation', 'operation_ref' => $oldRef,
        'created_at' => gmdate('c'), 'updated_at' => gmdate('c')];
    $held = $pdo->prepare("INSERT INTO bitdefender_provision_requests
        (tenant_id,client_id,kind,state,reason_code,operation_ref,requested_by,attempts)
        VALUES (1,?,'package','needs_admin',?,?,7,3)");
    $held->execute([39, 'attempts_exhausted', $oldRef]);
    bdq_check(mp_bd_auto_insert($pdo, 39, 'company', 7, 'done', 'verified', $ops[39]['company']['operation_ref']), 'historical company row');
    $oldRejection = $ops[39]['package'];
    foreach ([[], ['rejection_code' => 'provider_rejected_parameters']] as $detail) {
        $ops[39]['package'] = $oldRejection + $detail;
        $pdo->prepare("UPDATE bitdefender_provision_requests SET state='needs_admin', reason_code='attempts_exhausted',
            operation_ref=?, attempts=3 WHERE tenant_id=1 AND client_id=39 AND kind='package'")->execute([$oldRef]);
        $calls = []; $packagePayloads[39] = [];
        bdq_check(mp_bd_auto_retry($pdo, 'tenant-a', $raw, 39, 'package', 7, true, $transport), 'admin retries the exhausted package');
        mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
        $retried = $row(39, 'package');
        bdq_check(array_values(array_filter($calls, static fn($call) => $call[0] === 'POST')) === [
            ['POST', '/v1/tenants/tenant-a/customers/' . $uuid(39) . '/packages']],
            'one fresh create for the rejected package, without reconcile or adoption');
        bdq_check(count($packagePayloads[39]) === 1 && $packagePayloads[39][0]['modules']['edrSensor'] === true
            && $retried['state'] === 'done' && $retried['operation_ref'] !== $oldRef && (int)$retried['attempts'] === 1,
            'a historical rejection without proof of an EDR-on POST takes the ordinary admin retry');
    }

    $insert->execute([40,1,'Held package',$uuid(40)]);
    $wanted = 'Held package - Windows';
    $bound[40] = 'Held package';
    $unknownRef = 'op_' . str_repeat('d', 32);
    $ops[40]['package'] = ['customer_id' => $uuid(40), 'kind' => 'package', 'name' => $wanted, 'state' => 'unknown',
        'error_code' => 'creation_outcome_unknown', 'operation_ref' => $unknownRef, 'created_at' => gmdate('c'), 'updated_at' => gmdate('c')];
    $held->execute([40, 'outcome_unknown', $unknownRef]);
    $exact = $pkgItem(40, $wanted);
    $other = $pkgItem(41, 'Another package');
    $wrongCompany = $pkgEnvelope(40, [$exact]);
    $wrongData = json_decode($wrongCompany['body'], true, 32, JSON_THROW_ON_ERROR);
    $wrongData['binding']['company_ref'] = $cmp(41);
    $wrongCompany['body'] = json_encode($wrongData, JSON_THROW_ON_ERROR);
    $resultAudits = static fn(): int => (int)$pdo->query("SELECT COUNT(*) FROM audit_log WHERE tenant_id=1
        AND action='bitdefender_auto_result' AND detail='client=40 kind=package state=done reason=package_available'")->fetchColumn();
    foreach (['worker', 'retry'] as $entry) {
        foreach (['zero' => $pkgEnvelope(40, []), 'two' => $pkgEnvelope(40, [$exact, $pkgItem(42, $wanted)]),
            'case' => $pkgEnvelope(40, [$pkgItem(40, strtoupper($wanted))]),
            'whitespace' => $pkgEnvelope(40, [$pkgItem(40, $wanted . ' ')]), 'other' => $pkgEnvelope(40, [$other]),
            'read failure' => ['status' => 503, 'error' => '', 'body' => ''], 'other customer' => $pkgEnvelope(41, [$exact]),
            'other company' => $wrongCompany, 'one exact' => $pkgEnvelope(40, [$other, $exact])] as $case => $response) {
            $before = $row(40, 'package'); $beforeAudits = $resultAudits(); $calls = [];
            $onRoute = static fn(string $method, string $path): ?array => $method === 'GET'
                && $path === '/v1/tenants/tenant-a/customers/' . $uuid(40) . '/packages' ? $response : null;
            if ($entry === 'worker') mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
            else mp_bd_auto_retry($pdo, 'tenant-a', $raw, 40, 'package', 7, true, $transport);
            $onRoute = null;
            $after = $row(40, 'package');
            bdq_check(in_array(['GET','/v1/tenants/tenant-a/customers/' . $uuid(40) . '/packages'], $calls, true)
                && !in_array('POST', array_column($calls, 0), true), "$entry checks only by reading: $case");
            if ($case === 'one exact') {
                bdq_check($after['state'] === 'done' && $after['reason_code'] === 'package_available'
                    && $after['operation_ref'] === $unknownRef && $after['attempts'] === $before['attempts']
                    && $resultAudits() === $beforeAudits + 1, "$entry closes and audits one exact match among other packages");
            } else {
                bdq_check($after === $before && $resultAudits() === $beforeAudits, "$entry leaves the whole held row untouched: $case");
            }
        }
        $pdo->exec("UPDATE bitdefender_provision_requests SET state='needs_admin', reason_code='outcome_unknown'
            WHERE tenant_id=1 AND client_id=40 AND kind='package'");
    }

    // The current catalogue can contain exactly one new template name while the held receipt still names the old client.
    $rename = $pdo->prepare('UPDATE clients SET name=? WHERE tenant_id=1 AND id=40');
    foreach (['Renamed client', 'HELD PACKAGE'] as $newName) {
        $rename->execute([$newName]);
        $currentPackage = $pkgEnvelope(40, [$pkgItem(40, $newName . ' - Windows')]);
        $onRoute = static fn(string $method, string $path): ?array => $method === 'GET'
            && $path === '/v1/tenants/tenant-a/customers/' . $uuid(40) . '/packages' ? $currentPackage : null;
        foreach (['unknown', 'created', 'succeeded'] as $gatewayState) {
            $ops[40]['package']['state'] = $gatewayState;
            if ($gatewayState === 'unknown') $ops[40]['package']['error_code'] = 'creation_outcome_unknown';
            else unset($ops[40]['package']['error_code']);
            $before = $row(40, 'package'); $beforeAudits = $resultAudits(); $calls = [];
            mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
            bdq_check($row(40, 'package') === $before && $resultAudits() === $beforeAudits, 'worker preserves the held receipt after rename');
            $outcome = null;
            bdq_check(!mp_bd_auto_retry($pdo, 'tenant-a', $raw, 40, 'package', 7, true, $transport, $outcome)
                && $outcome === 'outcome_unknown' && $row(40, 'package') === $before && $resultAudits() === $beforeAudits
                && !in_array('POST', array_column($calls, 0), true), 'Retry preserves the held receipt and audit after rename');
        }
    }
    $onRoute = null;
    $rename->execute(['Held package']);
    bdq_check(mp_bd_auto_retry($pdo, 'tenant-a', $raw, 40, 'package', 7, true, $transport),
        'Retry can still follow a recovered receipt with the original template name');
    $calls = [];
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
    bdq_check($row(40, 'package')['state'] === 'done' && $row(40, 'package')['operation_ref'] === $unknownRef
        && !in_array('POST', array_column($calls, 0), true), 'a matching succeeded receipt completes without another write');

    $insert->execute([41,1,'Known Essentials',$uuid(41)]);
    bdq_check(mp_bd_auto_enqueue($pdo, 1, 41, 'company', 7), 'queue an Essentials company');
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $essentials, 40, $transport);
    bdq_check($row(41, 'package')['state'] === 'done' && count($packagePayloads[41]) === 1 && $packagePayloads[41][0]['modules']['edrSensor'] === false,
        'the current pass created the Essentials company and requested its package with EDR off');
    $checkEdrReason(41, 'edr_off_essentials');
    $pdo->beginTransaction();
    try {
        $submit = $pdo->prepare("INSERT INTO audit_log (tenant_id,user_id,action,detail,created_at)
            VALUES (?,7,'bitdefender_auto_submit',?,?)");
        $when = $row(41, 'package')['updated_at'];
        $submit->execute([2, 'client=41 kind=package state=submitted', $when]);
        $submit->execute([1, 'client=410 kind=package state=submitted', $when]);
        bdq_check($packageDisplay(41)['template_reason'] === 'edr_off_essentials', 'other tenants and clients cannot supply an EDR notice');
        $submit->execute([1, 'client=41 kind=package state=submitted', $when]);
        bdq_check($packageDisplay(41)['template_reason'] === null, 'a later package submission supersedes the earlier EDR notice');
    } finally {
        $pdo->rollBack();
    }

    // The POST can return an earlier receipt, even when the first ledger read was empty.
    foreach ([42 => 'submitted', 45 => 'queued'] as $id => $state) {
        $name = 'Prior company intent ' . $id;
        $insert->execute([$id, 1, $name, $uuid($id)]);
        $pdo->prepare("INSERT INTO bitdefender_provision_requests (tenant_id,client_id,kind,state,requested_by,attempts,next_attempt_at)
            VALUES (1,?,'company',?,7,?,UTC_TIMESTAMP())")->execute([$id, $state, $state === 'submitted' ? 1 : 0]);
        $at = $state === 'submitted' ? gmdate('c') : gmdate('c', time() - 600);
        $prior = ['operation_ref' => 'op_' . sprintf('%032x', $id), 'customer_id' => $uuid($id), 'kind' => 'company',
            'name' => $name, 'state' => 'succeeded', 'object_ref' => $cmp($id), 'created_at' => $at, 'updated_at' => $at];
        $onRoute = static function (string $method, string $path) use ($id, $uuid, $prior, &$bound, &$ops): ?array {
            if ($method !== 'POST' || $path !== '/v1/tenants/tenant-a/customers/' . $uuid($id) . '/company') return null;
            $bound[$id] = $prior['name'];
            $ops[$id]['company'] = $prior;
            return ['status' => 200, 'error' => '', 'body' => json_encode(['operation' => $prior], JSON_THROW_ON_ERROR)];
        };
        mp_bd_auto_run_tenant($pdo, 'tenant-a', $essentials, 40, $transport);
        $onRoute = null;
        bdq_check($row($id)['operation_ref'] === $prior['operation_ref'] && $row($id, 'package')['state'] === 'done'
            && $packagePayloads[$id][0]['modules']['edrSensor'] === true, 'an interrupted intent or historical POST receipt cannot supply the model');
        $checkEdrReason($id, null);
    }

    // A company POST receipt and a package read must also agree with the binding observed at confirmation.
    $insert->execute([44,1,'Changed binding',$uuid(44)]);
    bdq_check(mp_bd_auto_enqueue($pdo, 1, 44, 'company', 7), 'queue a company whose binding changes');
    $onRoute = static function (string $method, string $path) use ($pkgEnvelope, $uuid, $cmp, &$bound, &$ops): ?array {
        if ($method === 'POST' && $path === '/v1/tenants/tenant-a/customers/' . $uuid(44) . '/company') {
            $bound[44] = 'Changed binding'; // The company catalogue confirms cmp(44).
            $ops[44]['company'] = ['operation_ref' => 'op_' . str_repeat('f', 32), 'customer_id' => $uuid(44),
                'kind' => 'company', 'name' => $bound[44], 'state' => 'succeeded', 'object_ref' => $cmp(45),
                'created_at' => gmdate('c'), 'updated_at' => gmdate('c')];
            return ['status' => 200, 'error' => '', 'body' => json_encode(['operation' => $ops[44]['company']], JSON_THROW_ON_ERROR)];
        }
        if ($method !== 'GET' || $path !== '/v1/tenants/tenant-a/customers/' . $uuid(44) . '/packages') return null;
        $reply = $pkgEnvelope(44, []);
        $catalogue = json_decode($reply['body'], true, 32, JSON_THROW_ON_ERROR);
        $catalogue['binding']['company_ref'] = $cmp(45);
        $reply['body'] = json_encode($catalogue, JSON_THROW_ON_ERROR);
        return $reply;
    };
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $essentials, 40, $transport);
    $onRoute = null;
    bdq_check($packagePayloads[44][0]['modules']['edrSensor'] === true, 'a different bound company cannot inherit the posted Essentials model');
    $checkEdrReason(44, null);

    $insert->execute([43,1,'Pending package',$uuid(43)]);
    $bound[43] = 'Pending package';
    $outcomes[43] = 'created';
    bdq_check(mp_bd_auto_enqueue($pdo, 1, 43, 'package', 7), 'queue a package whose receipt will stay created');
    $calls = [];
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
    $pendingRef = $ops[43]['package']['operation_ref'];
    $base43 = '/v1/tenants/tenant-a/customers/' . $uuid(43);
    $reconcile43 = $base43 . '/provisions/' . $pendingRef . '/reconcile';
    $onRoute = static function (string $method, string $path) use ($reconcile43, &$ops): ?array {
        if ($method !== 'POST' || $path !== $reconcile43) return null;
        return ['status' => 200, 'error' => '', 'body' => json_encode(['operation' => $ops[43]['package']], JSON_THROW_ON_ERROR)];
    };
    $duePackage = $pdo->prepare("UPDATE bitdefender_provision_requests SET next_attempt_at=UTC_TIMESTAMP()
        WHERE tenant_id=1 AND client_id=? AND kind='package'");
    $duePackage->execute([43]);
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
    $pending = $row(43, 'package');
    bdq_check($pending['state'] === 'submitted' && $packageDisplay(43)['reason_code'] === 'checking_receipt'
        && $pending['operation_ref'] === $pendingRef && $pending['next_attempt_at'] !== null && (int)$pending['attempts'] === 1
        && $packageDisplay(43)['state'] === 'submitted', 'created package remains pending on its original receipt');
    $checkEdrReason(43, null);
    $ops[43]['package']['created_at'] = gmdate('c', time() - 90000);
    $duePackage->execute([43]);
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
    $heldPackage = $row(43, 'package');
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
    $display = $packageDisplay(43);
    $writes43 = array_values(array_filter($calls, static fn($call) => $call[0] === 'POST' && str_starts_with($call[1], $base43 . '/')));
    bdq_check($heldPackage['state'] === 'needs_admin'
        && $display['state'] === 'needs_admin' && $display['reason_code'] === 'receipt_unavailable'
        && $heldPackage['next_attempt_at'] === null && $heldPackage['operation_ref'] === $pendingRef
        && $row(43, 'package') === $heldPackage && (int)$heldPackage['attempts'] === 1
        && $writes43 === [['POST', $base43 . '/packages'], ['POST', $reconcile43], ['POST', $reconcile43]]
        && count($packagePayloads[43]) === 1, 'a package still created after 24 hours is held without another create');
    $checkEdrReason(43, null);
    $calls = [];
    bdq_check(mp_bd_auto_retry($pdo, 'tenant-a', $raw, 43, 'package', 7, true, $transport), 'admin can recheck the held package receipt');
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
    $afterRetry = $row(43, 'package');
    bdq_check($afterRetry['state'] === 'needs_admin' && $packageDisplay(43)['reason_code'] === 'receipt_unavailable'
        && $afterRetry['operation_ref'] === $pendingRef && (int)$afterRetry['attempts'] === 1
        && array_values(array_filter($calls, static fn($call) => $call[0] === 'POST')) === [['POST', $reconcile43]]
        && count($packagePayloads[43]) === 1, 'Retry checks the same created receipt and never issues a fresh creation');
    $onRoute = null;

    $queuePackage = static function (int $id, array $replies) use ($pdo, $insert, $uuid, &$bound, &$packageReplies): void {
        $name = 'EDR fixture ' . $id;
        $insert->execute([$id, 1, $name, $uuid($id)]);
        $bound[$id] = $name;
        $packageReplies[$id] = $replies;
        bdq_check(mp_bd_auto_enqueue($pdo, 1, $id, 'package', 7), 'queue EDR fixture');
    };
    $rejected = ['state' => 'failed', 'error_code' => 'provider_rejected_creation'];
    $parameters = $rejected + ['rejection_code' => 'provider_rejected_parameters'];
    $checkFallbackPosts = static function (int $id) use (&$packagePayloads): void {
        bdq_check(count($packagePayloads[$id]) === 2, 'one initial POST and exactly one fallback');
        [$first, $second] = $packagePayloads[$id];
        bdq_check($first['modules']['edrSensor'] === true && $second['modules']['edrSensor'] === false
            && $first['correlation_id'] !== $second['correlation_id'], 'fresh EDR-off package create');
        $first['modules']['edrSensor'] = false;
        unset($first['correlation_id'], $second['correlation_id']);
        bdq_check($first === $second, 'every other package setting and the actor are identical');
    };
    $queuePackage(50, [$parameters, ['state' => 'succeeded']]);
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
    $checkFallbackPosts(50);
    bdq_check($row(50, 'package')['state'] === 'done' && (int)$row(50, 'package')['attempts'] === 2,
        'a confirmed parameter rejection of the EDR-on request completes with one EDR-off POST');
    $checkEdrReason(50, 'edr_off_license');

    $queuePackage(51, [$parameters, $parameters]);
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
    $duePackage->execute([51]);
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
    $checkFallbackPosts(51);
    bdq_check($row(51, 'package')['state'] === 'needs_admin' && (int)$row(51, 'package')['attempts'] === 2,
        'the second rejection goes to administrator retry without a third create');
    $checkEdrReason(51, 'edr_off_license', false);
    $packageReplies[51] = [$parameters];
    bdq_check(mp_bd_auto_retry($pdo, 'tenant-a', $raw, 51, 'package', 7), 'administrator can retry a rejected fallback');
    bdq_check(mp_bd_auto_unpack_request($row(51, 'package'))['edr_attempt'] === 'fallback_used',
        'Retry now keeps a provider-rejected fallback spent');
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
    bdq_check(count($packagePayloads[51]) === 3 && $packagePayloads[51][2]['modules']['edrSensor'] === true
        && $packageDisplay(51)['reason_code'] === 'provider_rejected', 'an explicit ordinary retry cannot rearm the fallback');

    foreach ([null, 'provider_rejected_access', 'provider_rejected_request', 'provider_rejected_rate_limit',
        'provider_rejected_creation'] as $i => $code) {
        $id = 52 + $i;
        $queuePackage($id, [$code === null ? $rejected : $rejected + ['rejection_code' => $code]]);
        mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
        bdq_check(count($packagePayloads[$id]) === 1 && $packageDisplay($id)['reason_code'] === 'provider_rejected',
            'absent detail or another rejection follows the ordinary delay');
        $duePackage->execute([$id]);
        mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
        bdq_check(count($packagePayloads[$id]) === 2 && $packagePayloads[$id][1]['modules']['edrSensor'] === true,
            'ordinary retry still requests EDR');
    }
    foreach (['unknown', 'creating', 'created', 'succeeded'] as $i => $state) {
        $id = 57 + $i;
        $queuePackage($id, [['state' => $state]]);
        mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
        $duePackage->execute([$id]);
        mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
        bdq_check(count($packagePayloads[$id]) === 1 && $packagePayloads[$id][0]['modules']['edrSensor'] === true
            && $row($id, 'package')['state'] === ($state === 'unknown' ? 'needs_admin' : 'done'),
            'only the original create for a ' . $state . ' receipt');
    }
    $insert->execute([61, 1, 'Essentials rejection', $uuid(61)]);
    $packageReplies[61] = [$parameters];
    mp_bd_auto_enqueue($pdo, 1, 61, 'company', 7);
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $essentials, 40, $transport);
    bdq_check(count($packagePayloads[61]) === 1 && $packagePayloads[61][0]['modules']['edrSensor'] === false
        && $packageDisplay(61)['reason_code'] === 'provider_rejected', 'an EDR-off first POST cannot trigger fallback');
    $checkEdrReason(61, 'edr_off_essentials');
    $duePackage->execute([61]);
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $essentials, 40, $transport);
    bdq_check(count($packagePayloads[61]) === 2 && $packagePayloads[61][1]['modules']['edrSensor'] === true,
        'reading the earlier EDR-off rejection in a new pass takes the ordinary EDR-on retry');

    $queuePackage(62, [['state' => 'creating']]);
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
    $ops[62]['package'] = array_replace($ops[62]['package'], $parameters);
    $duePackage->execute([62]);
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
    $checkFallbackPosts(62);
    $checkEdrReason(62, 'edr_off_license');

    // A matching failed ledger entry alone says nothing about its original module settings.
    $queuePackage(63, []);
    $ops[63]['package'] = array_replace($ops[62]['package'], $parameters, ['name' => $bound[63] . ' - Windows',
        'customer_id' => $uuid(63), 'operation_ref' => 'op_' . sprintf('%032x', 63)]);
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
    bdq_check(count($packagePayloads[63]) === 1 && $packagePayloads[63][0]['modules']['edrSensor'] === true,
        'a historical failure without proof that EDR was requested uses the normal template');

    $catalogueItem = $pkgItem(64, 'EDR fixture 64 - Windows');
    $catalogueItem['modules']['edr_sensor'] = 'disabled';
    $queuePackage(64, [$parameters, ['state' => 'created', 'object_ref' => $catalogueItem['package_ref']]]);
    $savedBeforeSend = false;
    $onRoute = static function ($method, $path, $timeout, $body) use ($uuid, $second, &$ops, &$savedBeforeSend, &$loseReply): ?array {
        if ($method === 'POST' && $path === '/v1/tenants/tenant-a/customers/' . $uuid(64) . '/packages'
            && json_decode($body, true, 32, JSON_THROW_ON_ERROR)['modules']['edrSensor'] === false) {
            $intent = $second->query("SELECT reason_code, operation_ref FROM bitdefender_provision_requests
                WHERE tenant_id=1 AND client_id=64 AND kind='package'")->fetch();
            $savedBeforeSend = isset(mp_bd_auto_unpack_request($intent)['fallback_intent_at'])
                && $intent['operation_ref'] === $ops[64]['package']['operation_ref'];
            $loseReply = 64;
        }
        return null;
    };
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
    $onRoute = null;
    $checkFallbackPosts(64);
    bdq_check($savedBeforeSend, 'a separate database connection sees the fallback reservation before the POST');
    $checkEdrReason(64, 'edr_off_license', false);
    $intentAt = mp_bd_auto_unpack_request($row(64, 'package'))['fallback_intent_at'];
    $ops[64]['package']['created_at'] = $isoMicros($intentAt - 5_000_000);
    $ops[64]['older'] = array_replace($ops[64]['package'], ['operation_ref' => 'op_' . sprintf('%032x', 640),
        'created_at' => $isoMicros($intentAt - 5_000_001)]);
    $duePackage->execute([64]);
    $onRoute = static fn($method, $path): ?array => $method === 'GET' && $path === '/v1/tenants/tenant-a/customers/' . $uuid(64) . '/packages'
        ? $pkgEnvelope(64, [$catalogueItem]) : null;
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
    $onRoute = null;
    bdq_check($row(64, 'package')['operation_ref'] === $ops[64]['package']['operation_ref']
        && $packageDisplay(64)['state'] === 'submitted' && count($packagePayloads[64]) === 2,
        'the receipt exactly five seconds before intent is recovered alongside an exact-name operation one microsecond too old');
    $checkEdrReason(64, 'edr_off_license');

    $queuePackage(65, [$parameters]);
    $offPosts = 0;
    $onRoute = static function ($method, $path, $timeout, $body) use ($uuid, &$offPosts): ?array {
        if ($method === 'POST' && $path === '/v1/tenants/tenant-a/customers/' . $uuid(65) . '/packages'
            && json_decode($body, true, 32, JSON_THROW_ON_ERROR)['modules']['edrSensor'] === false) {
            ++$offPosts;
            return ['status' => 0, 'body' => '', 'error' => 'transport_error'];
        }
        return null;
    };
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
    // The scheduling timestamps can move independently of the durable intent.
    $pdo->exec("UPDATE bitdefender_provision_requests SET updated_at=UTC_TIMESTAMP() - INTERVAL 10 MINUTE
        WHERE tenant_id=1 AND client_id=65 AND kind='package'");
    $intent65 = mp_bd_auto_unpack_request($row(65, 'package'));
    $ops[65]['older'] = array_replace($ops[65]['package'], ['operation_ref' => 'op_' . sprintf('%032x', 650),
        'created_at' => $isoMicros($intent65['fallback_intent_at'] - 5_000_001)]);
    $duePackage->execute([65]);
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
    $held65 = $row(65, 'package');
    bdq_check($offPosts === 1 && $held65['reason_code'] === 'receipt_unavailable|fallback@' . $intent65['fallback_intent_at']
        && $held65['operation_ref'] === $intent65['operation_ref'],
        'neither the original nor an earlier same-name op is taken as the fallback receipt');
    $ops[65] = [];
    bdq_check(mp_bd_auto_retry($pdo, 'tenant-a', $raw, 65, 'package', 7), 'admin can recheck the missing fallback receipt');
    bdq_check(mp_bd_auto_unpack_request($row(65, 'package'))['fallback_intent_at'] === $intent65['fallback_intent_at'],
        'Retry keeps the time of the original intent');
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
    $onRoute = null;
    bdq_check($offPosts === 1 && count($packagePayloads[65]) === 1 && $packageDisplay(65)['state'] === 'needs_admin',
        'even an empty ledger and Retry cannot submit an uncertain fallback twice');
    $held65 = $row(65, 'package');
    $checkEdrReason(65, 'edr_off_license', false);

    $exact65 = $pkgItem(65, $bound[65] . ' - Windows');
    $wrongBinding = $pkgEnvelope(65, [$exact65]);
    $data = json_decode($wrongBinding['body'], true, 32, JSON_THROW_ON_ERROR);
    $stale = $wrongBinding;
    $stale['body'] = json_encode(array_replace($data, ['observed_at' => gmdate('c', time() - 1800)]), JSON_THROW_ON_ERROR);
    $data['binding']['company_ref'] = $cmp(66);
    $wrongBinding['body'] = json_encode($data, JSON_THROW_ON_ERROR);
    foreach (['unreadable' => ['status' => 503, 'body' => '', 'error' => ''], 'stale' => $stale, 'wrong company' => $wrongBinding,
        'wrong customer' => $pkgEnvelope(66, [$exact65]), 'different case' => $pkgEnvelope(65, [$pkgItem(65, strtoupper($exact65['name']))]),
        'duplicate' => $pkgEnvelope(65, [$exact65, $pkgItem(66, $exact65['name'])]),
        'available' => $pkgEnvelope(65, [$pkgItem(66, 'Different package'), $exact65])] as $case => $reply) {
        $calls = [];
        $onRoute = static fn($method, $path): ?array => $method === 'GET' && $path === '/v1/tenants/tenant-a/customers/' . $uuid(65) . '/packages'
            ? $reply : null;
        mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
        $after = $row(65, 'package');
        bdq_check(array_filter($calls, static fn(array $call): bool => $call[0] === 'POST' && str_contains($call[1], $uuid(65))) === []
            && $after['operation_ref'] === $intent65['operation_ref'] && $after['attempts'] === $intent65['attempts'],
            'catalogue-only recovery preserves the existing evidence without another POST: ' . $case);
        if ($case === 'available') {
            bdq_check($after['state'] === 'done' && $after['reason_code'] === 'package_available' && $after['next_attempt_at'] === null,
                'one exact package in the current binding closes the held fallback even with an empty ledger');
        } else {
            bdq_check($after === $held65, 'a missing or ambiguous package leaves the fallback held: ' . $case);
        }
    }
    $onRoute = null;
    $checkEdrReason(65, 'edr_off_license', false);

    $queuePackage(66, [$rejected, $rejected, $parameters]);
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
    for ($i = 0; $i < 2; ++$i) {
        $duePackage->execute([66]);
        mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
    }
    bdq_check(array_column(array_column($packagePayloads[66], 'modules'), 'edrSensor') === [true, true, true, false]
        && $packageDisplay(66)['state'] === 'done', 'a qualifying rejection on the last ordinary attempt still gets one fallback');

    $queuePackage(67, [$parameters, ['state' => 'unknown', 'error_code' => 'creation_outcome_unknown']]);
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
    bdq_check($packageDisplay(67)['reason_code'] === 'outcome_unknown', 'an unknown fallback goes to the existing hold');
    $available = $pkgEnvelope(67, [$pkgItem(67, $bound[67] . ' - Windows')]);
    $onRoute = static fn($method, $path): ?array => $method === 'GET' && $path === '/v1/tenants/tenant-a/customers/' . $uuid(67) . '/packages'
        ? $available : null;
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
    $onRoute = null;
    $checkFallbackPosts(67);
    bdq_check($packageDisplay(67)['reason_code'] === 'package_available', 'the ordinary unknown-receipt closeout still works after fallback');
    $checkEdrReason(67, 'edr_off_license', false);

    // A POST returning the ref already in the ledger cannot attribute those old settings to the new request.
    $priorRef = 'op_' . sprintf('%032x', 68);
    $queuePackage(68, [$parameters + ['operation_ref' => $priorRef]]);
    $ops[68]['package'] = array_replace($ops[63]['package'], $rejected, ['name' => $bound[68] . ' - Windows',
        'customer_id' => $uuid(68), 'operation_ref' => $priorRef]);
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
    bdq_check(count($packagePayloads[68]) === 1 && $packageDisplay(68)['reason_code'] === 'provider_rejected',
        'returning the previous receipt for a fresh create cannot authorize the downgrade');

    foreach ([69 => 'receipt', 78 => 'catalogue'] as $id => $recovery) {
        $queuePackage($id, [$parameters]);
        $packagePath = '/v1/tenants/tenant-a/customers/' . $uuid($id) . '/packages';
        $calls = [];
        $onRoute = static fn($method, $path, $timeout, $body): ?array => $method === 'POST' && $path === $packagePath
            && json_decode($body, true, 32, JSON_THROW_ON_ERROR)['modules']['edrSensor'] === false
            ? ['status' => 409, 'error' => '', 'body' => ''] : null;
        mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
        $onRoute = null;
        $reserved = mp_bd_auto_unpack_request($row($id, 'package'));
        $rejectedRef = $ops[$id]['package']['operation_ref'];
        bdq_check($reserved['state'] === 'submitted' && $reserved['edr_attempt'] === 'fallback_intent'
            && isset($reserved['fallback_intent_at']) && $reserved['operation_ref'] === $rejectedRef
            && (int)$reserved['attempts'] === 2, 'a fallback 409 keeps the timestamped reservation and the rejected ref');
        $expectedRef = $rejectedRef;
        if ($recovery === 'receipt') {
            $expectedRef = 'op_' . sprintf('%032x', $id);
            $ops[$id]['replacement'] = ['operation_ref' => $expectedRef, 'customer_id' => $uuid($id), 'kind' => 'package',
                'name' => $bound[$id] . ' - Windows', 'state' => 'succeeded', 'created_at' => $isoMicros($reserved['fallback_intent_at']),
                'updated_at' => $gatewayNow()];
        }
        $duePackage->execute([$id]);
        mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
        if ($recovery === 'catalogue') {
            $heldConflict = mp_bd_auto_unpack_request($row($id, 'package'));
            bdq_check($heldConflict['state'] === 'needs_admin' && $heldConflict['reason_code'] === 'receipt_unavailable'
                && $heldConflict['fallback_intent_at'] === $reserved['fallback_intent_at'] && $heldConflict['operation_ref'] === $rejectedRef,
                'without a replacement receipt or matching package the conflict stays held');
            bdq_check(mp_bd_auto_retry($pdo, 'tenant-a', $raw, $id, 'package', 7), 'Retry now rechecks the reserved conflict');
            $available = $pkgEnvelope($id, [$pkgItem($id, $bound[$id] . ' - Windows')]);
            $onRoute = static fn($method, $path): ?array => $method === 'GET' && $path === $packagePath ? $available : null;
            mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
            $onRoute = null;
        }
        $closed = mp_bd_auto_unpack_request($row($id, 'package'));
        bdq_check($closed['state'] === 'done' && $closed['reason_code'] === ($recovery === 'receipt' ? 'verified' : 'package_available')
            && $closed['operation_ref'] === $expectedRef && (int)$closed['attempts'] === 2
            && count(array_filter($calls, static fn($call) => $call === ['POST', $packagePath])) === 2,
            'the initial create and conflicting fallback are the only package POSTs across ' . $recovery . ' recovery');
        $checkEdrReason($id, 'edr_off_license', false);
    }

    // Another writer can win the same package name while a fallback reply is lost.
    $otherItem = $pkgItem(70, 'EDR fixture 70 - Windows');
    $otherItem['modules']['edr_sensor'] = 'enabled';
    $queuePackage(70, [$parameters]);
    $onRoute = static function ($method, $path, $timeout, $body) use ($uuid, $otherItem, $gatewayNow, &$ops): ?array {
        if ($method === 'POST' && $path === '/v1/tenants/tenant-a/customers/' . $uuid(70) . '/packages'
            && json_decode($body, true)['modules']['edrSensor'] === false) {
            $ops[70]['package'] = array_replace($ops[70]['package'], ['operation_ref' => 'op_' . sprintf('%032x', 70),
                'object_ref' => $otherItem['package_ref'], 'state' => 'succeeded', 'created_at' => $gatewayNow(), 'updated_at' => $gatewayNow()]);
            unset($ops[70]['package']['error_code'], $ops[70]['package']['rejection_code']);
            return ['status' => 0, 'error' => 'transport_error', 'body' => ''];
        }
        return null;
    };
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
    $onRoute = static fn($method, $path): ?array => $method === 'GET' && $path === '/v1/tenants/tenant-a/customers/' . $uuid(70) . '/packages'
        ? $pkgEnvelope(70, [$otherItem]) : null;
    $duePackage->execute([70]);
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
    $onRoute = null;
    bdq_check($packageDisplay(70)['state'] === 'done', 'the replacement receipt verifies package availability');
    $checkEdrReason(70, 'edr_off_license', false);

    $insert->execute([71, 1, 'Old gateway', $uuid(71)]);
    $packageReplies[71] = [$rejected, ['state' => 'succeeded']];
    $legacyRaw = ['base_url' => 'https://old-gateway.example.test'] + $raw;
    $probes = [];
    $legacyTransport = static function ($url, $headers, $timeout, $max, $method, $body) use (&$probes, $transport): array {
        if (parse_url($url, PHP_URL_QUERY) !== null) {
            $probes[] = [$method, parse_url($url, PHP_URL_PATH), parse_url($url, PHP_URL_QUERY)];
            return ['status' => 400, 'body' => '{"error":{"message":"query strings are not accepted"}}' . "\n", 'error' => ''];
        }
        return $transport($url, $headers, $timeout, $max, $method, $body);
    };
    bdq_check(mp_bd_auto_enqueue($pdo, 1, 71, 'company', 7), 'queue company on an old gateway');
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $legacyRaw, 40, $legacyTransport);
    bdq_check($row(71)['state'] === 'done' && $row(71, 'package')['state'] === 'queued'
        && $packageDisplay(71)['reason_code'] === 'provider_rejected' && count($packagePayloads[71]) === 1,
        'the old gateway binds the company and schedules an ordinary package retry without a hold');
    $duePackage->execute([71]);
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $legacyRaw, 40, $legacyTransport);
    bdq_check($probes === [['GET', '/v1/tenants/tenant-a/customers/' . $uuid(71) . '/provisions', 'rejection_detail=1']]
        && $row(71, 'package')['state'] === 'done'
        && array_column(array_column($packagePayloads[71], 'modules'), 'edrSensor') === [true, true],
        'one compatibility probe covers both routes and later rows; a legacy receipt never triggers an EDR-off create');

    foreach ([429, 401, 403, 404] as $i => $status) {
        $id = 72 + $i;
        $queuePackage($id, [$parameters, ['state' => 'succeeded']]);
        $packagePath = '/v1/tenants/tenant-a/customers/' . $uuid($id) . '/packages';
        $offCorrelations = [];
        $onRoute = static function ($method, $path, $timeout, $body) use ($packagePath, $status, &$offCorrelations): ?array {
            if ($method !== 'POST' || $path !== $packagePath) return null;
            $payload = json_decode($body, true, 32, JSON_THROW_ON_ERROR);
            if ($payload['modules']['edrSensor']) return null;
            $offCorrelations[] = $payload['correlation_id'];
            return ['status' => $status, 'body' => '', 'error' => ''];
        };
        mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
        $waiting = mp_bd_auto_unpack_request($row($id, 'package'));
        $delay = strtotime($waiting['next_attempt_at'] . ' UTC') - strtotime($waiting['updated_at'] . ' UTC');
        bdq_check($waiting['state'] === 'queued' && $waiting['reason_code'] === 'gateway_unavailable'
            && $waiting['edr_attempt'] === 'fallback_retry' && ($waiting['fallback_refusals'] ?? 0) === ($status === 429 ? 0 : 1)
            && $waiting['operation_ref'] === $ops[$id]['package']['operation_ref'] && (int)$waiting['attempts'] === 1
            && abs($delay - 300) <= 2 && count($packagePayloads[$id]) === 1 && count($offCorrelations) === 1,
            'a gateway ' . $status . ' preserves the original rejection and the unused fallback on normal backoff');
        mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
        bdq_check(mp_bd_auto_unpack_request($row($id, 'package')) === $waiting && count($offCorrelations) === 1,
            'no retry before the backoff expires');
        if ($status === 429) {
            $pdo->prepare("UPDATE bitdefender_provision_requests SET next_attempt_at=UTC_TIMESTAMP(), updated_at=UTC_TIMESTAMP() - INTERVAL 5 MINUTE
                WHERE tenant_id=1 AND client_id=? AND kind='package'")->execute([$id]);
            mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
            $again = $row($id, 'package');
            $delay = strtotime($again['next_attempt_at'] . ' UTC') - strtotime($again['updated_at'] . ' UTC');
            bdq_check(abs($delay - 600) <= 2 && (int)$again['attempts'] === 1 && count($offCorrelations) === 2
                && count($packagePayloads[$id]) === 1, 'repeated pre-provider refusals double the backoff without spending another attempt');
        }
        $onRoute = null;
        // Lose the reply to the first POST that actually reached Bitdefender.
        $loseReply = $id;
        $duePackage->execute([$id]);
        mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
        $checkFallbackPosts($id);
        bdq_check(mp_bd_auto_unpack_request($row($id, 'package'))['edr_attempt'] === 'fallback_intent'
            && !in_array($packagePayloads[$id][1]['correlation_id'], $offCorrelations, true)
            && count(array_unique($offCorrelations)) === count($offCorrelations), 'only a fresh reservation sends after a confirmed refusal');
        $duePackage->execute([$id]);
        mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
        $checkFallbackPosts($id);
        bdq_check($row($id, 'package')['state'] === 'done' && (int)$row($id, 'package')['attempts'] === 2
            && $row($id, 'package')['operation_ref'] === $ops[$id]['package']['operation_ref'],
            'the accepted fallback is recovered after a lost reply and reaches the provider exactly once');
    }

    $queuePackage(79, [$parameters, $parameters, $parameters]);
    $customerPath = '/v1/tenants/tenant-a/customers/' . $uuid(79);
    $packagePath = $customerPath . '/packages';
    $refusedPosts = 0;
    foreach ([[401, 1], [429, 1], [403, 2], [404, 3]] as $i => [$status, $expectedCount]) {
        $onRoute = static function ($method, $path, $timeout, $body) use ($packagePath, $status, &$refusedPosts): ?array {
            if ($method !== 'POST' || $path !== $packagePath || json_decode($body, true, 32, JSON_THROW_ON_ERROR)['modules']['edrSensor']) return null;
            ++$refusedPosts;
            return ['status' => $status, 'body' => '', 'error' => ''];
        };
        $duePackage->execute([79]);
        mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
        $waiting = mp_bd_auto_unpack_request($row(79, 'package'));
        bdq_check($refusedPosts === $i + 1 && $waiting['edr_attempt'] === 'fallback_retry'
            && $waiting['fallback_refusals'] === $expectedCount && (int)$waiting['attempts'] === 1
            && $waiting['operation_ref'] === $ops[79]['package']['operation_ref'], 'only 401/403/404 reservations count toward the hold');
        if ($expectedCount < 3) {
            bdq_check($waiting['state'] === 'queued' && $waiting['next_attempt_at'] !== null, 'the unused fallback remains scheduled');
        }
        if ($expectedCount === 2) {
            $onRoute = static fn($method, $path): ?array => $method === 'GET' && $path === $customerPath . '/provisions'
                ? ['status' => 401, 'body' => '', 'error' => ''] : null;
            $duePackage->execute([79]);
            mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
            $readDenied = mp_bd_auto_unpack_request($row(79, 'package'));
            bdq_check($readDenied['state'] === 'queued' && $readDenied['fallback_refusals'] === 2 && $refusedPosts === 3,
                'a refused receipt read preserves the count without reserving a fallback');
        }
    }
    bdq_check($waiting['state'] === 'needs_admin' && $waiting['reason_code'] === 'fallback_access_refused'
        && $waiting['next_attempt_at'] === null, 'the third access refusal holds the fallback with a fixed reason');
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
    bdq_check($refusedPosts === 4 && mp_bd_auto_unpack_request($row(79, 'package')) === $waiting, 'the hold stops further reservations');
    bdq_check(mp_bd_auto_retry($pdo, 'tenant-a', $raw, 79, 'package', 7), 'an administrator can retry after correcting gateway access');
    $reset = mp_bd_auto_unpack_request($row(79, 'package'));
    bdq_check($reset['state'] === 'queued' && $reset['edr_attempt'] === 'fallback_retry' && ($reset['fallback_refusals'] ?? 0) === 0
        && $reset['operation_ref'] === $waiting['operation_ref'] && $reset['attempts'] === $waiting['attempts'],
        'Retry now clears the refusal count while retaining the original provider attempt');
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
    $waiting = mp_bd_auto_unpack_request($row(79, 'package'));
    bdq_check($waiting['state'] === 'queued' && $waiting['fallback_refusals'] === 1 && $refusedPosts === 5,
        'the first refused reservation after Retry now starts a new count');
    $onRoute = null;
    $duePackage->execute([79]);
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
    $checkFallbackPosts(79);
    bdq_check($packageDisplay(79)['reason_code'] === 'edr_fallback_rejected'
        && mp_bd_auto_retry($pdo, 'tenant-a', $raw, 79, 'package', 7), 'a provider receipt spends the available fallback after the reset');
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
    bdq_check(array_column(array_column($packagePayloads[79], 'modules'), 'edrSensor') === [true, false, true]
        && mp_bd_auto_unpack_request($row(79, 'package'))['edr_attempt'] === 'fallback_used',
        'Retry now after the provider rejection can send only the ordinary template');

    $queuePackage(76, [$parameters, ['state' => 'succeeded', 'created_at' => gmdate('c', time() - 3600)]]);
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
    $checkFallbackPosts(76);
    $staleReply = mp_bd_auto_unpack_request($row(76, 'package'));
    bdq_check($staleReply['state'] === 'needs_admin' && $staleReply['reason_code'] === 'receipt_unavailable' && isset($staleReply['fallback_intent_at'])
        && $staleReply['operation_ref'] !== null && $staleReply['operation_ref'] !== $ops[76]['package']['operation_ref'],
        'a direct fallback POST response cannot supply a same-name receipt older than the clock tolerance');

    // Previously stored intents have no fractional timestamp or fallback receipt.
    $insert->execute([77, 1, 'Legacy hold', $uuid(77)]);
    $bound[77] = 'Legacy hold';
    $held->execute([77, 'receipt_unavailable|fallback_intent', 'op_' . sprintf('%032x', 77)]);
    $onRoute = static fn($method, $path): ?array => $method === 'GET' && $path === '/v1/tenants/tenant-a/customers/' . $uuid(77) . '/packages'
        ? $pkgEnvelope(77, [$pkgItem(77, 'Legacy hold - Windows')]) : null;
    $calls = [];
    mp_bd_auto_run_tenant($pdo, 'tenant-a', $raw, 40, $transport);
    $onRoute = null;
    bdq_check($row(77, 'package')['state'] === 'done' && $row(77, 'package')['reason_code'] === 'package_available'
        && array_filter($calls, static fn(array $call): bool => $call[0] === 'POST' && str_contains($call[1], $uuid(77))) === [],
        'an existing receipt_unavailable|fallback_intent hold closes on its verified catalogue without a write to the gateway');

    // Finding 4: audit trail covers setup, retry, backfill, submit and terminal results without refs, names or URLs.
    $auditRows = $pdo->query('SELECT tenant_id, user_id, agent_id, action, detail FROM audit_log ORDER BY id')->fetchAll();
    $auditActions = array_unique(array_column($auditRows, 'action'));
    foreach (['bitdefender_auto_setup', 'bitdefender_auto_retry', 'bitdefender_auto_backfill',
        'bitdefender_auto_submit', 'bitdefender_auto_result'] as $expectedAction) {
        bdq_check(in_array($expectedAction, $auditActions, true), 'audit recorded ' . $expectedAction);
    }
    foreach ($auditRows as $auditRow) {
        bdq_check((int)$auditRow['tenant_id'] === 1 && (int)$auditRow['user_id'] === 7 && $auditRow['agent_id'] === null,
            'audit row carries tenant and acting admin id');
        bdq_check(preg_match('/^client=[1-9][0-9]* kind=(?:company|package) state=(?:queued|submitted|done|needs_admin)(?: reason=[a-z_]+)?$/D', $auditRow['detail']) === 1,
            'audit detail contains only client id, kind, state and reason: ' . $auditRow['detail']);
        foreach (['op_', 'cmp_', 'pkg_', 'https://', 'Harbor', 'Discovered'] as $forbidden) {
            bdq_check(!str_contains($auditRow['detail'], $forbidden), 'audit detail excludes ' . $forbidden);
        }
    }
    tenant_unbind();
} finally {
    $root->exec("DROP DATABASE `$schema`");
}
echo "BITDEFENDER PROVISION REQUESTS MYSQL TESTS PASSED\n";
