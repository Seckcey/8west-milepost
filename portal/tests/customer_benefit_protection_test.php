<?php
declare(strict_types=1);
/* T04 P6 benefit-backed protection: the owner reference vectors, then an SQLite fixture of the real
   application paths (owner request, member attribution, physical resolution, intent, bridge auth,
   decode, start and read with admission on and off, claim binding and the Gateway loop through a
   fake transport). MySQL DDL, CHECKs and triggers are validated separately. */
define('MP_BOOTSTRAP_THROW_ON_MISSING_CONFIG', true);
try { require_once __DIR__ . '/../lib/tenancy.php'; } catch (RuntimeException $e) {
    if ($e->getMessage() !== 'configuration unavailable') throw $e;
}
$CONFIG = ['tenancy' => ['mode' => 'pool'], 'customer_protection' => ['enabled' => true, 'bridge_key' => str_repeat('ab', 32),
    'gateway' => ['origin' => 'https://gateway.example.invalid', 'key_id' => 'milepost-customer-allocations', 'secret' => str_repeat('g', 40)]]];
if (!defined('MP_SQL_NOT_AN_ALIAS')) {
    preg_match('/^const MP_SQL_NOT_AN_ALIAS = \[(.*?)\];/ms', (string)file_get_contents(__DIR__ . '/../lib/tenancy.php'), $match);
    preg_match_all("/'([A-Z_]+)'/", $match[1], $words); define('MP_SQL_NOT_AN_ALIAS', $words[1]);
}
require_once __DIR__ . '/../lib/bitdefender_reconcile_worker.php';
require_once __DIR__ . '/../lib/customer_benefit_protection.php';
// Execute the real SQL with only MySQL's locking suffixes removed.
class BenefitFixturePDO extends PDO {
    public function prepare(string $query, array $options = []): PDOStatement|false {
        return parent::prepare(str_replace([' FOR UPDATE', ' FOR SHARE'], '', $query), $options);
    }
}
function benefit_check(bool $ok, string $name): void { global $checks; if (!$ok) throw new RuntimeException($name); $checks++; }
function benefit_refused(callable $run, string $reason, string $name): void
{
    try { $run(); } catch (MpCbpRefused|MpBitdefenderDeployRefused $e) { benefit_check($e->getMessage() === $reason, $name . ': ' . $e->getMessage()); return; }
    throw new RuntimeException($name . ': accepted');
}
function benefit_count(PDO $pdo, string $table): int { return (int)$pdo->query('SELECT COUNT(*) FROM ' . $table)->fetchColumn(); }
$checks = 0;

// 1. Observation normalization and serial classes (report R10.7 N1-N7, C1-C7).
foreach ([[' PF2ABCDE ', 'PF2ABCDE'], ['pf2abcde', 'PF2ABCDE'], ["AB\tC  D", 'AB C D'], ['', ''], [null, ''], [42, ''],
    ["\xC3\x84BC123", false], [str_repeat('A', 65), false], ["A\x01B", false]] as [$in, $out]) {
    benefit_check(mp_cbp_observation_text($in) === $out, 'observation text ' . bin2hex((string)$in));
}
foreach ([['LENOVO', '20XW', 'PF2ABCDE', 'usable'], ['TO BE FILLED BY O.E.M.', 'TO BE FILLED BY O.E.M.', 'TO BE FILLED BY O.E.M.', 'placeholder'],
    ['DELL INC.', 'OPTIPLEX 7090', '0000000000', 'placeholder'], ['DELL INC.', 'OPTIPLEX 7090', 'ABC', 'placeholder'],
    ['VMWARE, INC.', 'VMWARE7,1', 'VMWARE-56 4D 12', 'virtual'], ['MICROSOFT CORPORATION', 'VIRTUAL MACHINE', '1234-5678-9012', 'virtual'],
    ['HP', 'ELITEBOOK', 'SYSTEM SERIAL NUMBER', 'placeholder'], ['LENOVO', '20XW', '', 'missing'], ['LENOVO', '20XW', false, 'unusable']] as [$m, $model, $s, $class]) {
    benefit_check(mp_cbp_serial_class($m, $model, $s) === $class, 'serial class ' . $class . ' ' . (string)$s);
}

// 2. The owner's independent reference values (A48). Proposal expectations only: frozen once PHP, Go
//    and MySQL 8.0.46 all agree; a changed input voids them. Never derived from this implementation.
const BENEFIT_VECTOR_B1 = 'b2520739d6babed6b68c86ba15767db50d91b3c169b059b2464439e29f3292a9';
const BENEFIT_VECTOR_B2 = 'bada871706f3768b98a7969fbdd3880a6eb683424ec8bbd8e8a15b1b38c207a9';
const BENEFIT_VECTOR_R1 = '064ecebcd3714771917e34263416ba7c05212e49c265841fe101706d3ac89002';
const BENEFIT_VECTOR_P1_SHA256 = '97748c8a12c6ef2a528303054b5abd523561eb53f4196790d39bc96f4074759d';
const BENEFIT_VECTOR_P3 = 'f3c7371342270399e64e41527e0a9b7cf4654440e00cea4ef1d9d279ba633f20';
$b1 = MP_CBP_BINDING_NAMESPACE . "\n" . '0123456789abcdef0123456789abcdef';
benefit_check(strlen($b1) === 61 && bin2hex($b1)
    === '6d696c65706f73742d706879736963616c2d62696e64696e672d76310a3031323334353637383961626364656630313233343536373839616263646566',
    'B1 preimage: namespace, one LF, ID, no final LF (61 bytes)');
benefit_check(mp_cbp_binding_sha256('0123456789abcdef0123456789abcdef') === BENEFIT_VECTOR_B1, 'B1 equals the owner reference');
benefit_check(mp_cbp_binding_sha256(str_repeat('f', 32)) === BENEFIT_VECTOR_B2, 'B2 equals the owner reference');
benefit_check(hash('sha256', $b1 . "\n") !== BENEFIT_VECTOR_B1, 'a final LF is a different preimage');
foreach (['0123456789ABCDEF0123456789ABCDEF', str_repeat('a', 31), str_repeat('a', 33), str_repeat('0', 32)] as $bad) {
    try { mp_cbp_binding_sha256($bad); throw new RuntimeException('invalid binding ID accepted'); }
    catch (InvalidArgumentException) { benefit_check(true, 'invalid binding ID refused'); }
}
$uuid = '01234567-89ab-4def-8123-456789abcdef';
$r1 = '8west' . chr(0) . $uuid . chr(0) . 'client-example' . chr(0) . 't5u1' . chr(0) . str_repeat('a', 64);
benefit_check(strlen($r1) === 127 && mp_cbp_request_sha256($uuid, 'client-example', 't5u1', str_repeat('a', 64)) === BENEFIT_VECTOR_R1,
    'R1: the Gateway Digest preimage equals the owner reference');

// 3. Bridge body, preimage and signature (P1, P2, P3), the closed decoder and the configuration.
$p1 = '{"version":1,"action":"resolve","tenant_key":"8west","customer_id":"' . $uuid . '","allocation_request_key":"0123456789abcdef0123456789abcdef"}';
$p2 = mp_cbp_preimage('1700000000', '000102030405060708090a0b0c0d0e0f', $p1);
benefit_check(strlen($p1) === 166 && hash('sha256', $p1) === BENEFIT_VECTOR_P1_SHA256 && mp_cbp_bridge_request($p1)['action'] === 'resolve',
    'P1 is the 166-byte canonical resolve body with the owner reference digest');
benefit_check(strlen($p2) === 216 && array_map('strlen', explode("\n", $p2)) === [31, 4, 35, 34, 10, 32, 64] && !str_ends_with($p2, "\n")
    && substr($p2, -64) === BENEFIT_VECTOR_P1_SHA256, 'P2: lines of 31/4/35/34/10/32/64 bytes, 216 bytes, no final LF');
benefit_check(hash_hmac('sha256', $p2, (string)hex2bin(MP_CBP_FIXTURE_KEY)) === BENEFIT_VECTOR_P3, 'P3 equals the owner reference');
benefit_check('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f' === MP_CBP_FIXTURE_KEY, 'the derived P3 vector key is the exact documented 64 lowercase hex');
$escaped = str_replace('"action"', '"' . chr(92) . 'u0061ction"', $p1);
benefit_check(str_contains($escaped, chr(92) . 'u0061ction'), 'the escaped-alias fixture keeps its backslash');
foreach (['duplicate key' => str_replace('{"version":1,', '{"version":1,"version":1,', $p1), 'escaped key alias' => $escaped,
    'reordered keys' => str_replace('"version":1,"action":"resolve"', '"action":"resolve","version":1', $p1),
    'whitespace' => str_replace('","', '", "', $p1), 'extra key' => str_replace('"}', '","extra":1}', $p1),
    'string version' => str_replace('"version":1', '"version":"1"', $p1), 'uppercase customer' => str_replace($uuid, strtoupper($uuid), $p1),
    'short key' => str_replace('0123456789abcdef0123456789abcdef', '0123456789abcdef0123456789abcde', $p1),
    'unknown action' => str_replace('"resolve"', '"install"', $p1)] as $name => $bad) {
    benefit_refused(fn() => mp_cbp_bridge_request($bad), 'invalid_request', 'the bridge refuses ' . $name);
}
// replacement-read: the closed, read-only fifth action names the ORIGINAL key and the NEW binding digest only.
$rr = str_replace('"}', '","new_device_identity_sha256":"' . str_repeat('c', 64) . '"}', str_replace('"resolve"', '"replacement-read"', $p1));
benefit_check(mp_cbp_bridge_request($rr)['new_device_identity_sha256'] === str_repeat('c', 64), 'replacement-read is one closed canonical body');
foreach (['uppercase digest' => str_replace(str_repeat('c', 64), str_repeat('C', 64), $rr), 'short digest' => str_replace(str_repeat('c', 64), str_repeat('c', 63), $rr),
    'numeric digest' => str_replace('"' . str_repeat('c', 64) . '"', '1', $rr), 'missing digest' => str_replace('"resolve"', '"replacement-read"', $p1),
    'a lease' => str_replace('"}', '","lease_expires_at":1}', $rr), 'reordered keys' => str_replace('"allocation_request_key":"0123456789abcdef0123456789abcdef","new_device',
        '"new_device', str_replace('"}', '","allocation_request_key":"0123456789abcdef0123456789abcdef"}', $rr))] as $name => $bad) {
    benefit_refused(fn() => mp_cbp_bridge_request($bad), 'invalid_request', 'replacement-read refuses ' . $name);
}
benefit_check(mp_cbp_config(['enabled' => false]) === ['admission' => false, 'bridge_key' => null, 'gateway' => null], 'the default configures nothing');
$bridgeOnly = mp_cbp_config(['enabled' => false, 'bridge_key' => str_repeat('ab', 32), 'gateway' => ['origin' => '', 'key_id' => '', 'secret' => '']]);
benefit_check($bridgeOnly['admission'] === false && strlen((string)$bridgeOnly['bridge_key']) === 32 && $bridgeOnly['gateway'] === null,
    'admission off keeps the bridge key usable on its own');
benefit_refused(fn() => mp_cbp_config(['enabled' => true, 'bridge_key' => str_repeat('ab', 32)]), 'protection_unavailable', 'admission needs the Gateway identity');
benefit_refused(fn() => mp_cbp_config(['enabled' => false, 'bridge_key' => MP_CBP_FIXTURE_KEY]), 'protection_unavailable', 'the public P3 key is never a configured key');
benefit_refused(fn() => mp_cbp_config(['enabled' => false, 'gateway' => ['origin' => 'http://gateway.example.invalid', 'key_id' => 'k', 'secret' => str_repeat('g', 40)]]),
    'protection_unavailable', 'a non-https Gateway identity is refused');
// The actual key bytes per channel (A175). PUBLIC derived fixture: the bridge keys with its hex decoding and every
// other channel with its raw literal, so a bridge '67' x 32 and a raw 'g' x 32 are one HMAC key under two literals.
$rawG = str_repeat('g', 32);
$bridgeG = ['enabled' => false, 'bridge_key' => bin2hex($rawG)];
$ownGateway = static fn(string $secret): array => ['origin' => 'https://gateway.example.invalid', 'key_id' => 'milepost-customer-allocations', 'secret' => $secret];
benefit_check(bin2hex($rawG) === str_repeat('67', 32) && mp_cbp_config($bridgeG)['bridge_key'] === $rawG && !hash_equals($rawG, bin2hex($rawG)),
    'the public fixture: the bridge 67 x 32 keys with the 32 g bytes while the literals differ');
$saved = $CONFIG;
foreach (['the reader secret' => [['security_gateway' => ['hmac_secret' => $rawG]], $bridgeG],
    'the reader secret, with admission on' => [['security_gateway' => ['hmac_secret' => $rawG]], ['enabled' => true, 'gateway' => $ownGateway(str_repeat('h', 40))] + $bridgeG],
    'the order physical sidecar secret' => [['customer_security_orders' => ['physical_binding' => ['secret' => $rawG]]], $bridgeG],
    'the commercial Gateway secret' => [['customer_security_orders' => ['gateway' => ['secret' => $rawG]]], $bridgeG],
    'the Coastmark secret' => [['customer_security_orders' => ['coastmark' => ['secret' => $rawG]]], $bridgeG],
    'the customer portal secret' => [['customer_portal' => ['secret' => $rawG]], $bridgeG],
    'its own benefit Gateway secret' => [[], ['gateway' => $ownGateway($rawG)] + $bridgeG],
    'a raw benefit Gateway secret equal to the physical sidecar secret' => [['customer_security_orders' => ['physical_binding' => ['secret' => $rawG]]],
        ['enabled' => false, 'gateway' => $ownGateway($rawG)]],
] as $name => [$change, $raw]) {
    $CONFIG = array_replace($saved, $change);
    benefit_refused(fn() => mp_cbp_config($raw), 'protection_unavailable', 'equal actual key bytes are refused: ' . $name);
}
$CONFIG = array_replace($saved, ['customer_portal' => ['secret' => str_repeat('G', 32)], 'security_gateway' => ['hmac_secret' => str_repeat('G', 32)],
    'customer_security_orders' => ['gateway' => ['secret' => str_repeat('G', 32)], 'coastmark' => ['secret' => str_repeat('G', 32)],
        'physical_binding' => ['secret' => str_repeat('h', 32)]]]);
benefit_check(mp_cbp_config(['enabled' => true, 'gateway' => $ownGateway(str_repeat('h', 40))] + $bridgeG)
    === ['admission' => true, 'bridge_key' => $rawG, 'gateway' => $ownGateway(str_repeat('h', 40))],
    'the valid DISTINCT positive: raw G priors, a raw h sidecar and an h Gateway beside the decoded g bridge');
$CONFIG = array_replace($saved, ['security_gateway' => ['hmac_secret' => str_repeat('6A', 32)]]);
benefit_check(mp_cbp_config(['enabled' => false, 'bridge_key' => str_repeat('6a', 32)])['bridge_key'] === str_repeat('j', 32),
    'a hex-looking RAW prior is used raw, never decoded: 6A x 32 beside a bridge decoding to j x 32 is distinct');
$CONFIG = array_replace($saved, ['security_gateway' => ['hmac_secret' => str_repeat('ab', 32)]]);
benefit_refused(fn() => mp_cbp_config(['enabled' => false, 'bridge_key' => str_repeat('ab', 32)]), 'protection_unavailable', 'the existing literal refusal stays');
$CONFIG = array_replace($saved, ['customer_portal' => ['secret' => $rawG], 'security_gateway' => ['hmac_secret' => $rawG],
    'customer_security_orders' => ['gateway' => ['secret' => $rawG], 'coastmark' => ['secret' => $rawG], 'physical_binding' => ['secret' => $rawG]]]);
benefit_check(mp_cbp_config(['enabled' => false]) === ['admission' => false, 'bridge_key' => null, 'gateway' => null],
    'absent bridge and Gateway keys beside raw g priors configure nothing and refuse nothing');
benefit_check(mp_cbp_config(['enabled' => false, 'bridge_key' => str_repeat('68', 32)]) === ['admission' => false, 'bridge_key' => str_repeat('h', 32), 'gateway' => null],
    'admission off keeps a DISTINCT bridge key (decoded h) usable beside raw g priors');
$CONFIG = $saved;

// 4. Fixture: the 8west tenant, an ID-bound household client and seven computers. There is NO
//    customer_device_access table: attribution never depends on device-access invitations.
$pdo = new BenefitFixturePDO('sqlite::memory:', null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]);
$pdo->sqliteCreateFunction('NOW', static fn(): string => gmdate('Y-m-d H:i:s'));
$pdo->sqliteCreateFunction('ADDTIME', static fn(?string $at, string $add): ?string => $at === null ? null : gmdate('Y-m-d H:i:s', strtotime("$at UTC") + strtotime("1970-01-01 $add UTC")));
foreach ([
    'CREATE TABLE tenants (id INTEGER PRIMARY KEY, slug TEXT, status TEXT)',
    'CREATE TABLE clients (id INTEGER PRIMARY KEY, tenant_id INTEGER, suite_customer_id TEXT, name TEXT)',
    'CREATE TABLE agents (id INTEGER PRIMARY KEY, tenant_id INTEGER, client_id INTEGER, is_archived INTEGER, hostname TEXT, display_name TEXT, os_name TEXT, agent_version TEXT, capabilities_json TEXT, agent_uid TEXT, last_seen_at TEXT, enrolled_at TEXT)',
    'CREATE TABLE users (id INTEGER PRIMARY KEY, tenant_id INTEGER, role TEXT, is_active INTEGER)',
    "CREATE TABLE jobs (id INTEGER PRIMARY KEY AUTOINCREMENT, agent_id INTEGER, created_by INTEGER, job_type TEXT, payload TEXT, status TEXT DEFAULT 'queued', queued_at TEXT, picked_at TEXT, finished_at TEXT, exit_code INTEGER, output TEXT)",
    'CREATE TABLE bitdefender_deployments (id INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id INTEGER, agent_id INTEGER, package_ref TEXT, package_name TEXT, removes_competitors TEXT, state TEXT, state_reason TEXT, job_id INTEGER, correlation_id TEXT, idempotency_key TEXT, requested_by INTEGER, ticket_hash TEXT, link_issued_at TEXT, link_delivered_at TEXT, installer_exit_code INTEGER, endpoint_ref TEXT, match_confidence TEXT, created_at TEXT, updated_at TEXT, UNIQUE(tenant_id,idempotency_key))',
    "CREATE UNIQUE INDEX deployment_one_active ON bitdefender_deployments(tenant_id,agent_id) WHERE state NOT IN ('succeeded','failed','canceled','unknown')",
    'CREATE TABLE bitdefender_customer_deployments (tenant_id INTEGER, deployment_id INTEGER, client_id INTEGER, job_id INTEGER, tenant_slug TEXT, customer_id TEXT, company_ref TEXT, mapping_revision INTEGER, package_facts TEXT, created_at TEXT, PRIMARY KEY(tenant_id,deployment_id), UNIQUE(tenant_id,job_id))',
    'CREATE TABLE bitdefender_deployment_events (id INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id INTEGER, deployment_id INTEGER, from_state TEXT, to_state TEXT, reason_code TEXT, actor_user_id INTEGER, source TEXT, occurred_at TEXT)',
    'CREATE TABLE inventory (agent_id INTEGER PRIMARY KEY, data_json TEXT, updated_at TEXT)',
    'CREATE TABLE managed_customer_identity_bindings (tenant_id INTEGER, suite_customer_id TEXT, identity_tenant_slug TEXT, PRIMARY KEY (tenant_id, suite_customer_id))',
    'CREATE TABLE service_nonces (nonce TEXT PRIMARY KEY)',
    // Only the columns the commercial-order predicate reads; the full order ledger has its own MySQL suite.
    'CREATE TABLE customer_security_orders (id INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id INTEGER, agent_id INTEGER, device_identity_sha256 TEXT, superseded_by_id INTEGER, state TEXT)',
    'CREATE TABLE customer_benefit_owner_requests (id INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id INTEGER, client_id INTEGER, customer_id TEXT, agent_id INTEGER, identity_tenant TEXT, member_subject TEXT, member_session_version TEXT, member_role TEXT, computer TEXT, same_as_binding_id TEXT, candidates_sha256 TEXT, reference TEXT, request_hash TEXT, created_at TEXT, superseded_at TEXT, UNIQUE (tenant_id, reference), UNIQUE (tenant_id, client_id, request_hash))',
    'CREATE UNIQUE INDEX owner_request_one_current ON customer_benefit_owner_requests (tenant_id, agent_id) WHERE superseded_at IS NULL',
    'CREATE TABLE customer_physical_bindings (binding_id TEXT PRIMARY KEY, tenant_id INTEGER, client_id INTEGER, customer_id TEXT, binding_sha256 TEXT UNIQUE, evidence_kind TEXT, owner_request_id INTEGER, created_by_user_id INTEGER, created_by_role TEXT, created_at TEXT)',
    'CREATE TABLE customer_physical_binding_aliases (id INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id INTEGER, binding_id TEXT, agent_id INTEGER, agent_uid_sha256 TEXT, evidence_kind TEXT, owner_request_id INTEGER, attested_by_user_id INTEGER, attested_by_role TEXT, supersedes_id INTEGER UNIQUE, created_at TEXT, superseded_at TEXT, UNIQUE (tenant_id, agent_id))',
    'CREATE UNIQUE INDEX alias_one_current ON customer_physical_binding_aliases (binding_id) WHERE superseded_at IS NULL',
    'CREATE TABLE customer_physical_observations (id INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id INTEGER, customer_id TEXT, agent_id INTEGER, binding_id TEXT, inventory_updated_at TEXT, manufacturer TEXT, model TEXT, serial TEXT, serial_class TEXT, recorded_at TEXT)',
    'CREATE TABLE customer_benefit_protection_intents (intent_id TEXT PRIMARY KEY, tenant_id INTEGER, tenant_key TEXT, client_id INTEGER, customer_id TEXT, identity_tenant TEXT, member_subject TEXT, allocation_request_key TEXT, request_sha256 TEXT, physical_binding_id TEXT, physical_binding_revision INTEGER, device_identity_sha256 TEXT, agent_id INTEGER, requested_by INTEGER, requester_role TEXT, company_ref TEXT, mapping_revision INTEGER, package_ref TEXT, package_facts_hash TEXT, package_facts TEXT, review_expires_at TEXT, confirmation_receipt_ref TEXT, correlation_id TEXT, owner_request_id INTEGER, allocation_id TEXT, protection_resource_id TEXT, deployment_id INTEGER, job_id INTEGER, disposition TEXT, gateway_outcome TEXT, intent_revision INTEGER, created_at TEXT, updated_at TEXT, UNIQUE (tenant_id, allocation_request_key), UNIQUE (tenant_id, confirmation_receipt_ref), UNIQUE (tenant_id, deployment_id))',
] as $ddl) $pdo->exec($ddl);
$now = gmdate('Y-m-d H:i:s');
$earlier = gmdate('Y-m-d H:i:s', time() - 86400);
$recent = gmdate('Y-m-d H:i:s', time() - 60);
$quiet = gmdate('Y-m-d H:i:s', time() - 3600);
$pdo->exec("INSERT INTO tenants VALUES (7,'8west','active')");
$pdo->exec("INSERT INTO clients VALUES (21,7,'$uuid','Household')");
$pdo->exec("INSERT INTO users VALUES (7,7,'admin',1),(8,7,'tech',1)");
$pdo->exec("INSERT INTO managed_customer_identity_bindings VALUES (7,'$uuid','client-example')");
$agentInsert = $pdo->prepare("INSERT INTO agents VALUES (?,7,21,0,?,'','Windows 11','1.25.2','[\"bitdefender_install\"]',?,?,?)");
$inventoryInsert = $pdo->prepare('INSERT INTO inventory VALUES (?,?,?)');
// 12 is PC-A re-enrolled, 15 a live copy of PC-B, 16 PC-B re-enrolled reporting another serial, 17 never stated.
foreach ([11 => ['PC-A', 'pf2abcde', $earlier], 12 => ['PC-A', ' PF2ABCDE ', $recent], 13 => ['PC-B', 'XYZ98765', $earlier],
    14 => ['PC-C', 'To be filled by O.E.M.', $earlier], 15 => ['PC-B-COPY', 'XYZ98765', $earlier], 16 => ['PC-B2', 'ZZZ11111', $recent],
    17 => ['PC-D', 'QWE12345', $earlier]] as $id => [$host, $serial, $enrolled]) {
    $agentInsert->execute([$id, $host, sprintf('aaaaaaaa-0000-4000-8000-%012d', $id), $now, $enrolled]);
    $inventoryInsert->execute([$id, json_encode(['system' => ['manufacturer' => 'Lenovo', 'model' => '20XW', 'serial' => $serial]]), $now]);
}
tenant_bind(7);
$binding = ['tenant' => '8west', 'customer_id' => $uuid, 'company_ref' => 'cmp_' . str_repeat('a', 32), 'mapping_revision' => 1];
$modules = array_fill_keys(array_keys(mp_bd_workspace_module_labels()), 'disabled'); $modules['antimalware'] = 'enabled';
$package = bd_customer_package(['package_ref' => 'pkg_' . str_repeat('a', 32), 'name' => 'AV package', 'description' => 'Fixture', 'platform' => 'windows',
    'modules' => $modules, 'removes_competitors' => 'unknown', 'warnings' => [], 'observed_at' => gmdate('c'), 'facts_hash' => str_repeat('a', 64)]);
benefit_check($package !== null, 'fresh fixture package');
$customer = ['binding' => $binding, 'client_id' => 21];
$review = static fn(): array => ['expires' => time() + 900, 'idempotency_key' => 'bdc-' . bin2hex(random_bytes(16)), 'correlation_id' => mp_security_gateway_intent_id('corr')];
$row = static fn(int $id): array => $pdo->query('SELECT * FROM agents WHERE id = ' . $id)->fetch();
$tech = ['id' => 8];
// A SYNTHETIC verified Safeharbor scope, as mp_cp_binding returns it; the channel itself is exercised by the MySQL portal suite.
$scope = ['tenant_id' => 7, 'client_id' => 21, 'provider_slug' => '8west', 'customer_id' => $uuid, 'identity_tenant_slug' => 'client-example',
    'subject' => 't5u1', 'session_version' => '1.1', 'role' => 'client_owner'];
$owner = static function (int $agentId, string $computer = 'new_computer', ?string $sameAs = null, array $change = []) use ($pdo, $scope, $row): array {
    $pdo->beginTransaction();
    try {
        $result = mp_cbp_record_owner_request($pdo, array_replace($scope, $change), $row($agentId), $computer, $sameAs, bin2hex(random_bytes(16)), time());
        $pdo->commit();
        return $result;
    } catch (Throwable $e) {
        $pdo->rollBack();
        throw $e;
    }
};
$allow = static function (array $principal): void {};
$revoked = static function (array $principal): void { throw new RuntimeException('synthetic revoked session'); };
$ctxFor = static fn(int $id, ?callable $authorized = null): ?array => mp_cbp_context($pdo, $row($id), $customer, $authorized ?? $allow);
$record = static fn(int $id): array => mp_cbp_record_intent($pdo, $ctxFor($id), $row($id), $tech, $customer, $package, $review(), time());
$counts = static fn(): array => [benefit_count($pdo, 'customer_physical_bindings'), benefit_count($pdo, 'customer_physical_binding_aliases'),
    benefit_count($pdo, 'customer_benefit_protection_intents')];

// 4a. Member attribution: the verified signed-in owner/admin of the customer's own ID tenant whose
//     current request names this computer. Never the installer, a device-access recipient or a first subject.
benefit_refused(fn() => $ctxFor(11), 'benefit_member_unresolved', 'a staff INSTALL with no owner request attributes no member');
foreach (['client_staff' => ['role' => 'client_staff'], 'client_viewer' => ['role' => 'client_viewer'],
    'a delegated principal of another identity tenant' => ['access' => ['identity_tenant_slug' => 'msp-example']],
    'another provider tenant' => ['provider_slug' => 'another-msp']] as $name => $change) {
    benefit_refused(fn() => $owner(11, 'new_computer', null, $change), 'owner_request_refused', 'owner request refused for ' . $name);
}
benefit_check(benefit_count($pdo, 'customer_benefit_owner_requests') === 0, 'refused owner requests wrote nothing');
$owner(11);
$ctx = $ctxFor(11);
benefit_check(is_array($ctx) && $ctx['member_subject'] === 't5u1' && $ctx['identity_tenant'] === 'client-example' && $ctx['config']['admission'] === true
    && strlen((string)$ctx['config']['bridge_key']) === 32, 'the member is the verified requesting principal');
benefit_refused(fn() => $ctxFor(11, $revoked), 'benefit_member_unresolved', 'a revoked or superseded session attributes no member');
$pdo->exec("UPDATE managed_customer_identity_bindings SET identity_tenant_slug = 'client-other'");
benefit_refused(fn() => $ctxFor(11), 'benefit_member_unresolved', 'a request from another identity tenant attributes no member');
$pdo->exec("UPDATE managed_customer_identity_bindings SET identity_tenant_slug = 'client-example'");

// 4b. The retained intent: no job, exact bindings, one original key per review.
$first = $review();
$intentA = mp_cbp_record_intent($pdo, $ctx, $row(11), $tech, $customer, $package, $first, time());
benefit_check($intentA['disposition'] === 'recorded' && $intentA['gateway_outcome'] === 'pending' && benefit_count($pdo, 'jobs') === 0,
    'the reviewed intent creates no job');
benefit_check($intentA['device_identity_sha256'] === mp_cbp_binding_sha256($intentA['physical_binding_id'])
    && $intentA['request_sha256'] === mp_cbp_request_sha256($uuid, 'client-example', 't5u1', $intentA['device_identity_sha256'])
    && (int)$intentA['requested_by'] === 8 && $intentA['requester_role'] === 'tech' && $intentA['member_subject'] === 't5u1'
    && (int)$intentA['owner_request_id'] === $ctx['owner_request_id'],
    'the intent binds the namespaced device identity, the Gateway digest, the member, its request and the separate staff requester');
$again = mp_cbp_record_intent($pdo, $ctx, $row(11), $tech, $customer, $package, $first, time());
benefit_check($again['intent_id'] === $intentA['intent_id'] && $again['allocation_request_key'] === $intentA['allocation_request_key'],
    'the same review keeps the same original key');
benefit_refused(fn() => mp_cbp_record_intent($pdo, $ctx, $row(11), ['id' => 7], $customer, $package, $first, time()), 'customer_request_changed',
    'the same review cannot change its requester');

// 4c. Physical resolution: only the owner's explicit statement, bound to the customer's exact current
//     computers, binds an unbound agent. Untrusted inventory can only refuse a contradiction.
$same = $record(11);
benefit_check($same['physical_binding_id'] === $intentA['physical_binding_id'] && benefit_count($pdo, 'customer_physical_bindings') === 1,
    'same computer, same enrollment: a new review reuses the binding; nothing is minted');
$owner(13);
$intentB = $record(13);
benefit_check($intentB['physical_binding_id'] !== $intentA['physical_binding_id'], 'an owner-stated different computer gets its own permanent binding');
$before = $counts();
$owner(15);
benefit_refused(fn() => $record(15), 'physical_binding_ambiguous', 'clone: a live copy reporting PC-B\'s hardware, stated as different, is refused');
$owner(12);
benefit_refused(fn() => $record(12), 'physical_binding_ambiguous', 're-enrollment: PC-A re-enrolled but stated as different is refused');
$owner(12, 'same_computer', $intentA['physical_binding_id']);
benefit_refused(fn() => $record(12), 'physical_binding_conflict', 'stated as the same computer while the earlier enrollment still checks in');
$pdo->exec("UPDATE agents SET last_seen_at = '$quiet' WHERE id = 13");
$owner(16, 'same_computer', $intentB['physical_binding_id']);
benefit_refused(fn() => $record(16), 'physical_binding_conflict', 'changed serial: stated as the same computer but two usable serials differ');
$pdo->exec("UPDATE agents SET last_seen_at = '$now' WHERE id = 13");
benefit_refused(fn() => $ctxFor(17), 'benefit_member_unresolved', 'no owner statement: a staff INSTALL alone attributes and binds nothing');
benefit_check($counts() === $before, 'no refusal minted a binding, moved an alias or wrote an intent');
$owner(16);                       // stated as different while PC-A and PC-B are the customer's computers
$owner(14);
$intentC = $record(14);
benefit_check($intentC['physical_binding_id'] !== $intentB['physical_binding_id'] && benefit_count($pdo, 'customer_physical_bindings') === 3,
    'a placeholder serial stated as different is bound on the statement alone, never on its serial');
benefit_refused(fn() => $record(16), 'physical_binding_resolution_required', 'a statement made before another computer was bound must be renewed');
$pdo->exec('UPDATE inventory SET data_json = \'{"system":{"manufacturer":"Lenovo","model":"20XW","serial":"NEWSERIAL1"}}\' WHERE agent_id = 13');
$observations = benefit_count($pdo, 'customer_physical_observations');
$intentB2 = $record(13);
benefit_check($intentB2['physical_binding_id'] === $intentB['physical_binding_id'] && benefit_count($pdo, 'customer_physical_bindings') === 3
    && benefit_count($pdo, 'customer_physical_observations') === $observations + 1,
    'changed serial on a bound enrollment: the binding is kept and the new observation only recorded');

// 4c'. A live commercial Secure Plus order on this PC's enrollment already holds its protection: a
//      benefit intent is refused and nothing is written. A released (needs_review) order holds nothing.
$commercial = $pdo->prepare("INSERT INTO customer_security_orders (tenant_id, agent_id, device_identity_sha256, superseded_by_id, state) VALUES (7,?,?,NULL,?)");
$commercial->execute([14, hash('sha256', sprintf('aaaaaaaa-0000-4000-8000-%012d', 14)), 'accepted']);
$before = $counts();
$observations = benefit_count($pdo, 'customer_physical_observations');
benefit_refused(fn() => $record(14), 'commercial_protection_exists', 'a live commercial order on this computer refuses a benefit unit');
benefit_check($counts() === $before && benefit_count($pdo, 'customer_physical_observations') === $observations, 'the commercial refusal wrote nothing');
$pdo->exec("UPDATE customer_security_orders SET state = 'needs_review' WHERE agent_id = 14");
$intentC2 = $record(14);
benefit_check($intentC2['physical_binding_id'] === $intentC['physical_binding_id'], 'an order that never became accepted holds no unit');
$pdo->exec('DELETE FROM customer_security_orders');

// 4d. Bridge authentication: dedicated key, service, single-use nonce.
$config = $ctx['config'];
$signed = static function (string $body, string $nonce, ?string $signature = null) use ($config): array {
    $ts = (string)time();
    return ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => MP_CBP_PATH, 'HTTP_X_8W_SERVICE' => MP_CBP_SERVICE, 'HTTP_X_8W_TIMESTAMP' => $ts,
        'HTTP_X_8W_NONCE' => $nonce, 'HTTP_X_8W_SIGNATURE' => $signature ?? hash_hmac('sha256', mp_cbp_preimage($ts, $nonce, $body), $config['bridge_key'])];
};
$resolveA = str_replace('0123456789abcdef0123456789abcdef', $intentA['allocation_request_key'], $p1);
benefit_check(mp_cbp_bridge_auth($pdo, $config, $resolveA, $signed($resolveA, str_repeat('1', 32)), time())['allocation_request_key'] === $intentA['allocation_request_key'],
    'a signed resolve is accepted');
benefit_refused(fn() => mp_cbp_bridge_auth($pdo, $config, $resolveA, $signed($resolveA, str_repeat('1', 32)), time()), 'service_replay', 'a nonce is single-use');
benefit_refused(fn() => mp_cbp_bridge_auth($pdo, $config, $resolveA, $signed($resolveA, str_repeat('2', 32), str_repeat('0', 64)), time()),
    'service_authentication', 'a forged signature is refused');
$wrongService = $signed($resolveA, str_repeat('3', 32)); $wrongService['HTTP_X_8W_SERVICE'] = 'security-gateway-benefit-v2';
benefit_refused(fn() => mp_cbp_bridge_auth($pdo, $config, $resolveA, $wrongService, time()), 'service_authentication', 'another service identity is refused');

// 4e. Typed start and read: lease, actor, facts; one job; retries return it; reads never create.
$dispatch = static fn(string $body): array => mp_cbp_bridge_dispatch($pdo, mp_cbp_bridge_request($body), time(), true);
$start = static fn(array $i, int $lease, string $allocation = '11111111111111111111111111111111'): string => json_encode(['version' => 1,
    'action' => 'start', 'tenant_key' => '8west', 'customer_id' => $uuid, 'allocation_request_key' => $i['allocation_request_key'],
    'allocation_id' => $allocation, 'protection_resource_id' => str_repeat('2', 32), 'device_identity_sha256' => $i['device_identity_sha256'],
    'request_sha256' => $i['request_sha256'], 'allocation_revision' => '2', 'lease_expires_at' => $lease,
    'intent_revision' => (string)$i['intent_revision']], JSON_UNESCAPED_SLASHES);
$read = static fn(array $i, int $lease): array => $dispatch(json_encode(['version' => 1, 'action' => 'read', 'tenant_key' => '8west',
    'customer_id' => $uuid, 'allocation_request_key' => $i['allocation_request_key'], 'lease_expires_at' => $lease], JSON_UNESCAPED_SLASHES));
benefit_refused(fn() => $dispatch($start($intentA, time() + 1)), 'benefit_lease_expired', 'a start at the lease edge creates nothing');
// A105: the guard checks the review window and lease on the clock read after its intent and alias locks. The $now
// that bd_deploy_create read before those waits (here an hour stale) is only a floor; a later injected $now still counts.
$guard = static fn(array $i, int $lease, int $now) => mp_cbp_start_guard($pdo, ['intent_id' => $i['intent_id'],
    'intent_revision' => (string)$i['intent_revision'], 'allocation_id' => str_repeat('1', 32), 'protection_resource_id' => str_repeat('2', 32),
    'lease_expires_at' => $lease], (int)$i['agent_id'], (int)$i['requested_by'], (string)$i['confirmation_receipt_ref'], $now);
benefit_refused(fn() => $guard($intentA, time() + 1, time() - 3600), 'benefit_lease_expired', 'a stale pre-wait clock never admits a lease at its edge');
$shortIntent = mp_cbp_record_intent($pdo, $ctx, $row(11), $tech, $customer, $package, ['expires' => time() + 2] + $review(), time());
sleep(3);
benefit_refused(fn() => $guard($shortIntent, time() + 50, time() - 3600), 'customer_request_changed', 'a stale pre-wait clock never admits an expired review');
$guard($intentA, time() + 50, time() - 3600);
benefit_check(true, 'a still-valid review and lease pass the guard on the current clock');
benefit_refused(fn() => $guard($intentA, time() + 50, time() + 100), 'benefit_lease_expired', 'a later injected clock is still honored');
benefit_check(benefit_count($pdo, 'jobs') === 0 && benefit_count($pdo, 'bitdefender_deployments') === 0, 'no guard case created a job or deployment');
$pdo->exec("UPDATE users SET role = 'viewer' WHERE id = 8");
benefit_refused(fn() => $dispatch($start($intentA, time() + 50)), 'customer_authorization_changed', 'a demoted requester creates nothing');
$pdo->exec("UPDATE users SET role = 'tech' WHERE id = 8");
$moved = $intentA; $moved['device_identity_sha256'] = str_repeat('c', 64);
benefit_refused(fn() => $dispatch($start($moved, time() + 50)), 'intent_changed', 'other device facts create nothing');
benefit_check(benefit_count($pdo, 'jobs') === 0 && benefit_count($pdo, 'bitdefender_deployments') === 0, 'no refusal left a job or deployment');
$started = $dispatch($start($intentA, time() + 50));
benefit_check($started['disposition'] === 'job_created' && $started['allocation_id'] === str_repeat('1', 32) && benefit_count($pdo, 'jobs') === 1,
    'the typed start creates the one canonical job');
$payload = json_decode((string)$pdo->query('SELECT payload FROM jobs')->fetchColumn(), true);
benefit_check(array_keys($payload) === ['deployment_id', 'package_ref', 'ticket'], 'the agent payload stays exactly three keys');
$wire = json_encode($started);
benefit_check(count($started) === 16 && !str_contains($wire, 'ticket') && !str_contains($wire, 'http') && !str_contains($wire, 'requested_by'),
    'the projection carries no ticket, link or staff user ID');
benefit_check($dispatch($start($intentA, time() + 50))['deployment'] !== null && benefit_count($pdo, 'jobs') === 1, 'an exact start retry returns the same job');
benefit_refused(fn() => $dispatch($start($intentA, time() + 50, str_repeat('9', 32))), 'customer_request_changed', 'another allocation cannot claim this job');
$seen = $read($intentA, time() - 100);
benefit_check($seen['disposition'] === 'job_created' && $seen['deployment']['state'] === 'authorized' && $seen['deployment']['link_delivered'] === false
    && $seen['deployment']['endpoint_ref'] === null, 'read returns the original job facts');
benefit_check($read($intentB, time() + 50)['disposition'] === 'recorded', 'inside the lease, absence is not definitive');
benefit_check($read($intentB, time() - 10)['disposition'] === 'start_closed', 'after the lease, a read closes the never-started intent');
$closed = tenant_query($pdo, 'SELECT * FROM customer_benefit_protection_intents WHERE tenant_id = ? AND intent_id = ?', [7, $intentB['intent_id']])->fetch();
benefit_refused(fn() => $dispatch($start($closed, time() + 50)), 'customer_request_changed', 'a closed intent can never start');
benefit_check(benefit_count($pdo, 'jobs') === 1, 'reads never create jobs');

// 4e'. Admission OFF: resolve and read of recorded requests keep answering by the original key; every
//      start is refused and nothing new is recorded. Turning admission off is containment.
$CONFIG['customer_protection']['enabled'] = false;
$off = mp_cbp_config();
benefit_check($off['admission'] === false && strlen((string)$off['bridge_key']) === 32, 'admission off keeps the bridge key');
benefit_check(mp_cbp_context($pdo, $row(14), $customer, $allow) === null, 'admission off: a reviewed install records no new benefit request');
$jobs = benefit_count($pdo, 'jobs');
$offDispatch = static fn(string $body): array => mp_cbp_bridge_dispatch($pdo, mp_cbp_bridge_request($body), time(), $off['admission']);
benefit_check($offDispatch($resolveA)['intent_id'] === $intentA['intent_id'], 'admission off: resolve answers');
benefit_check($offDispatch(json_encode(['version' => 1, 'action' => 'read', 'tenant_key' => '8west', 'customer_id' => $uuid,
    'allocation_request_key' => $intentA['allocation_request_key'], 'lease_expires_at' => time() - 100], JSON_UNESCAPED_SLASHES))['deployment']['state'] === 'authorized',
    'admission off: the original read-back answers');
benefit_refused(fn() => $offDispatch($start($intentC, time() + 50)), 'new_admission_off', 'admission off: the bridge refuses a start');
benefit_refused(fn() => mp_cbp_bridge_start($pdo, $intentC, json_decode($start($intentC, time() + 50), true), time()), 'new_admission_off',
    'admission off: the last check inside bd_deploy_create refuses a start that raced the switch');
benefit_check(benefit_count($pdo, 'jobs') === $jobs, 'admission off created no job');
// Without the relationship table there is no relationship: replacement-read is definitive not_found and writes nothing.
$replacementRead = json_encode(['version' => 1, 'action' => 'replacement-read', 'tenant_key' => '8west', 'customer_id' => $uuid,
    'allocation_request_key' => $intentA['allocation_request_key'], 'new_device_identity_sha256' => str_repeat('c', 64)], JSON_UNESCAPED_SLASHES);
$history = benefit_count($pdo, 'customer_benefit_protection_intents');
benefit_refused(fn() => $offDispatch($replacementRead), 'not_found', 'admission off, no relationship table: replacement-read is not found');
benefit_check(benefit_count($pdo, 'customer_benefit_protection_intents') === $history && benefit_count($pdo, 'jobs') === $jobs, 'replacement-read wrote nothing');
$CONFIG['customer_protection']['enabled'] = true;

// 4f. Claim and delivery carry the benefit binding without touching the agent payload.
$intentRow = tenant_query($pdo, 'SELECT * FROM customer_benefit_protection_intents WHERE tenant_id = ? AND intent_id = ?', [7, $intentA['intent_id']])->fetch();
$deployment = bd_deploy_by_id($pdo, (int)$intentRow['deployment_id']);
$readPackages = static fn($t, $u): array => ['ok' => true, 'binding' => $binding, 'data' => [$package]];
$claim = bd_customer_validate_job($pdo, $deployment, [], false, $readPackages);
benefit_check($claim['ok'] && $claim['benefit']['intent_id'] === $intentA['intent_id'], 'claim and delivery carry the benefit binding');

// 4g. Re-enrollment resolved by the owner: the earlier enrollment is archived, the owner states that the
//     new agent is the same computer; the binding, its device identity and its one unit stay.
$pdo->exec('UPDATE agents SET is_archived = 1 WHERE id = 11');
$owner(12, 'same_computer', $intentA['physical_binding_id']);
$aliases = benefit_count($pdo, 'customer_physical_binding_aliases');
$intentD = $record(12);
benefit_check($intentD['physical_binding_id'] === $intentA['physical_binding_id'] && $intentD['device_identity_sha256'] === $intentA['device_identity_sha256']
    && benefit_count($pdo, 'customer_physical_bindings') === 3 && benefit_count($pdo, 'customer_physical_binding_aliases') === $aliases + 1,
    'the re-enrolled agent becomes the binding\'s current alias; nothing is minted');
benefit_check(mp_cbp_job_binding($pdo, $deployment) === false, 'the superseded enrollment can no longer claim or receive the link');
$intentE = $record(12);
benefit_check($intentE['physical_binding_id'] === $intentA['physical_binding_id'] && benefit_count($pdo, 'customer_physical_binding_aliases') === $aliases + 1,
    'a further review of the attached agent changes no binding or alias');
// A live commercial order on the PAST enrollment of the same physical binding still holds that PC.
$commercial->execute([11, hash('sha256', sprintf('aaaaaaaa-0000-4000-8000-%012d', 11)), 'accepted']);
$before = $counts();
benefit_refused(fn() => $record(12), 'commercial_protection_exists', 'a commercial order on an earlier enrollment of the same PC refuses a benefit unit');
benefit_check($counts() === $before, 'the past-enrollment refusal wrote nothing');
$pdo->exec('DELETE FROM customer_security_orders');

// 4h. The Gateway loop: its typed start runs inside the allocation call; a lost response stays unknown.
$transport = static function (string $url, array $headers, int $timeout, int $max, string $method, string $body) use ($pdo, $uuid, $start, $dispatch): array {
    $sent = json_decode($body, true);
    benefit_check(str_ends_with($url, '/v1/tenants/8west/customers/' . $uuid . '/allocations') && $method === 'POST' && $timeout === 65
        && array_keys($sent) === ['identity_tenant', 'member_subject', 'device_identity_sha256', 'allocation_request_key']
        && count(array_filter($headers, static fn(string $h): bool => str_starts_with($h, 'X-8West-Signature: '))) === 1,
        'one signed four-string POST to the allocation route');
    $intent = tenant_query($pdo, 'SELECT * FROM customer_benefit_protection_intents WHERE tenant_id = ? AND allocation_request_key = ?', [7, $sent['allocation_request_key']])->fetch();
    $started = $dispatch($start($intent, time() + 50, str_repeat('5', 32)));
    return ['status' => 200, 'error' => '', 'body' => json_encode(['allocation_request_key' => $sent['allocation_request_key'], 'allocation' => [
        'allocation_id' => $started['allocation_id'], 'canonical_allocation_request_key' => $sent['allocation_request_key'], 'allocation_revision' => '3',
        'state' => 'started', 'allocation_unit' => 'household_device', 'offer_key' => 'home_family_care_2', 'authority_basis' => 'trial',
        'lease_expires_at' => time() + 50, 'protection_resource_id' => $started['protection_resource_id']]])];
};
$loopReview = $review();
[$level, , $loopId, $outcome] = mp_cbp_handle_request($pdo, $ctxFor(13), $row(13), $tech, $customer, $package, $loopReview, $transport);
$loop = tenant_query($pdo, 'SELECT * FROM customer_benefit_protection_intents WHERE tenant_id = ? AND intent_id = ?', [7, $loopId])->fetch();
benefit_check($level === 'ok' && $outcome === 'started' && $loop['disposition'] === 'job_created' && $loop['gateway_outcome'] === 'started' && benefit_count($pdo, 'jobs') === 2,
    'the Gateway start inside the allocation call creates exactly one job, and the outcome is recorded');
benefit_check(mp_cbp_handle_request($pdo, $ctxFor(13), $row(13), $tech, $customer, $package, $loopReview, $transport) === ['ok', BD_DEPLOY_ALREADY_RECORDED, $loopId, 'recorded']
    && benefit_count($pdo, 'jobs') === 2, 'the same confirmation again says that its installation was recorded before');
$unknownReview = $review();
$lost = static function (): array { throw new RuntimeException('connection reset'); };
[$level, , $unknownId] = mp_cbp_handle_request($pdo, $ctxFor(14), $row(14), $tech, $customer, $package, $unknownReview, $lost);
$unknown = tenant_query($pdo, 'SELECT * FROM customer_benefit_protection_intents WHERE tenant_id = ? AND intent_id = ?', [7, $unknownId])->fetch();
benefit_check($level === 'err' && $unknown['gateway_outcome'] === 'unknown' && $unknown['disposition'] === 'recorded' && benefit_count($pdo, 'jobs') === 2,
    'a lost Gateway response is recorded as unknown and starts nothing here');
$keys = [];
$accepted = static function (string $url, array $headers, int $timeout, int $max, string $method, string $body) use (&$keys): array {
    $keys[] = json_decode($body, true)['allocation_request_key'];
    return ['status' => 202, 'error' => '', 'body' => json_encode(['allocation_request_key' => end($keys), 'retry_same_key' => true, 'allocation_is_observation' => true])];
};
mp_cbp_handle_request($pdo, $ctxFor(14), $row(14), $tech, $customer, $package, $unknownReview, $accepted);
benefit_check($keys === [$unknown['allocation_request_key']], 'the same review retries with the same original key, never a new one');
// The same confirmation twice at the same time: both find nothing started and get the same answer. One of them started it, the other says so.
$owner(16);
[$together, $other] = [$review(), null];
$meanwhile = static function (mixed ...$sent) use (&$other, $pdo, $ctxFor, $row, $tech, $customer, $package, $together, $transport): array {
    $other = mp_cbp_handle_request($pdo, $ctxFor(16), $row(16), $tech, $customer, $package, $together, $transport);
    return $transport(...$sent);
};
$first = mp_cbp_handle_request($pdo, $ctxFor(16), $row(16), $tech, $customer, $package, $together, $meanwhile);
benefit_check([$first[0], $first[3], $other[0], $other[3]] === ['ok', 'recorded', 'ok', 'started'] && $first[1] === BD_DEPLOY_ALREADY_RECORDED && $first[2] === $other[2]
    && benefit_count($pdo, 'jobs') === 3, 'two confirmations at the same time tell of one new installation');
// The first of them loses its answer after the installation was started. The second got one, so that is where it is told.
$pdo->exec("UPDATE bitdefender_deployments SET state = 'canceled' WHERE agent_id = 16");
[$together, $other] = [$review(), null];
$lostAnswer = static function (mixed ...$sent) use (&$other, $pdo, $ctxFor, $row, $tech, $customer, $package, $together, $transport): array {
    $other = mp_cbp_handle_request($pdo, $ctxFor(16), $row(16), $tech, $customer, $package, $together, $transport);
    throw new RuntimeException('connection reset');
};
$first = mp_cbp_handle_request($pdo, $ctxFor(16), $row(16), $tech, $customer, $package, $together, $lostAnswer);
$again = mp_cbp_handle_request($pdo, $ctxFor(16), $row(16), $tech, $customer, $package, $together, $transport);
benefit_check([$first[0], $other[3], $again[3]] === ['err', 'started', 'recorded'] && benefit_count($pdo, 'jobs') === 4,
    'an answer that is lost and asked for again starts and tells nothing twice');
benefit_check($first[1] === 'This installation was already started. Only its confirmation is still missing, and Milepost gets that by itself. Nothing was started twice.', 'and whoever lost it is told what Milepost knows itself');
// The installation is there already, and only the answer about it is still on its way to the first. The second finds it and leaves the telling to the first.
$outcome = static fn(string $id): array => tenant_query($pdo, 'SELECT gateway_outcome, allocation_id IS NOT NULL AS allocated FROM customer_benefit_protection_intents WHERE tenant_id = ? AND intent_id = ?', [7, $id])->fetch(PDO::FETCH_NUM);
foreach (['arrives' => [['ok', 'started'], 'started'], 'is lost' => [['err', null], 'unknown']] as $label => [$told, $stored]) foreach (['', ' after a try that reached nobody'] as $tried) {
    $pdo->exec("UPDATE bitdefender_deployments SET state = 'canceled' WHERE agent_id = 16");
    $jobs = benefit_count($pdo, 'jobs');
    [$together, $other] = [$review(), null];
    if ($tried !== '') benefit_check(mp_cbp_handle_request($pdo, $ctxFor(16), $row(16), $tech, $customer, $package, $together, $lost)[0] === 'err'
        && benefit_count($pdo, 'jobs') === $jobs, 'a try that reached nobody starts nothing');
    $underway = static function (mixed ...$sent) use (&$other, $label, $pdo, $ctxFor, $row, $tech, $customer, $package, $together, $transport): array {
        $answer = $transport(...$sent);
        $other = mp_cbp_handle_request($pdo, $ctxFor(16), $row(16), $tech, $customer, $package, $together, $transport);
        return $label === 'arrives' ? $answer : throw new RuntimeException('connection reset');
    };
    $first = mp_cbp_handle_request($pdo, $ctxFor(16), $row(16), $tech, $customer, $package, $together, $underway);
    benefit_check([$first[0], $first[3] ?? null] === $told && [$other[0], $other[3]] === ['ok', 'recorded'] && $first[2] === $other[2] && $outcome($first[2]) === [$stored, 1],
        "the answer about an installation started$tried $label: the second confirmation says it was recorded, the first what became of it");
    $again = mp_cbp_handle_request($pdo, $ctxFor(16), $row(16), $tech, $customer, $package, $together, $transport);
    benefit_check($again[3] === 'recorded' && $outcome($first[2]) === ['started', 1] && benefit_count($pdo, 'jobs') === $jobs + 1, "the answer $label: asking again tells of no other one");
}

// 4h'. The state of the allocation decides, not the HTTP status: a repeated request is answered 200 with whatever the Gateway stored.
$rejected = '';
$answers = static function (string $state, bool $own = true, int $status = 200) use (&$rejected): callable {
    return static function (string $url, array $headers, int $timeout, int $max, string $method, string $body) use ($state, $own, $status, &$rejected): array {
        $key = $rejected = json_decode($body, true)['allocation_request_key'];
        return ['status' => $status, 'error' => '', 'body' => json_encode(['allocation_request_key' => $key, 'allocation' => ['allocation_id' => str_repeat('6', 32),
            'canonical_allocation_request_key' => $own ? $key : str_repeat('7', 32), 'allocation_revision' => '3', 'state' => $state, 'allocation_unit' => 'household_device',
            'offer_key' => 'home_family_care_2', 'authority_basis' => 'trial', 'lease_expires_at' => time() + 50, 'protection_resource_id' => str_repeat('8', 32)]])];
    };
};
foreach (['active' => ['active', 'shared'], 'unresolved' => ['active', 'shared'], 'started' => ['started', 'shared'], 'reserved' => ['unknown', 'unknown'],
    'committing' => ['unknown', 'unknown'], 'unknown' => ['unknown', 'unknown'], 'rejected' => ['refused', 'refused'], 'released' => ['refused', 'refused'],
    'replaced' => ['refused', 'refused']] as $state => $expected) {
    benefit_check([mp_cbp_gateway_allocate($config, $intentC, $answers($state))['status'], mp_cbp_gateway_allocate($config, $intentC, $answers($state, false))['status']] === $expected,
        "an allocation that is $state, its own and a shared one");
}
// Bitdefender's side is the reason. The same confirmation again is answered 200, and still nothing was started.
$jobs = benefit_count($pdo, 'jobs');
$refusedReview = $review();
$provider = 'The installation was refused before it started. Nothing was sent to this computer. Ask an administrator to check this client\'s plan and package in Client setup. Then review the installation again.';
foreach (['the first answer' => 422, 'the same confirmation again' => 200] as $label => $status) {
    $told = mp_cbp_handle_request($pdo, $ctxFor(14), $row(14), $tech, $customer, $package, $refusedReview, $answers('rejected', true, $status));
    benefit_check($told === ['err', $provider, $told[2]] && $outcome($told[2]) === ['refused', 0] && benefit_count($pdo, 'jobs') === $jobs, "$label: refused, and it says why");
}
// The refusal belongs to another request of the same computer. It says nothing about this one.
foreach (['rejected', 'released', 'replaced'] as $state) {
    benefit_check(mp_cbp_handle_request($pdo, $ctxFor(14), $row(14), $tech, $customer, $package, $review(), $answers($state, false))[1]
        === 'An earlier request for this computer has ended, and nothing was sent for this one. Review the installation again.', "an earlier request that is $state says so");
}
$benefitText = static fn(int $status): array => mp_cbp_handle_request($pdo, $ctxFor(14), $row(14), $tech, $customer, $package, $review(),
    static fn(): array => ['status' => $status, 'error' => '', 'body' => '{"error":"refused"}']);
benefit_check($benefitText(403)[1] === 'The customer\'s benefit does not cover this computer right now. Nothing was sent to it. An administrator has to check the benefit.', 'the benefit itself is the reason of a 403');
// Its first answer was lost and nothing was started in time. Bitdefender has nothing to do with that.
$lateReview = $review();
$lateId = mp_cbp_handle_request($pdo, $ctxFor(14), $row(14), $tech, $customer, $package, $lateReview, $lost)[2];
$late = tenant_query($pdo, 'SELECT * FROM customer_benefit_protection_intents WHERE tenant_id = ? AND intent_id = ?', [7, $lateId])->fetch();
$closes = static function (mixed ...$sent) use ($read, $late, $answers): array { $read($late, time() - 10); return $answers('rejected', true, 422)(...$sent); };
$told = mp_cbp_handle_request($pdo, $ctxFor(14), $row(14), $tech, $customer, $package, $lateReview, $closes);
benefit_check($told === ['err', 'This request was not started in time, so it is closed. Nothing was sent to this computer. Review the installation again.', $lateId],
    'a request that was closed because it never started says that');
// Corrected: a new review is a new request with a new key, and starts normally.
$new = mp_cbp_handle_request($pdo, $ctxFor(14), $row(14), $tech, $customer, $package, $review(), $transport);
benefit_check([$new[0], $new[3]] === ['ok', 'started'] && $outcome($new[2]) === ['started', 1] && benefit_count($pdo, 'jobs') === $jobs + 1,
    'after the correction a new review starts one installation');

// 4h''. The five-minute job asks the Gateway to confirm included protection while Bitdefender is on the computer.
$clock = time();   // one clock for these cases, so that a slow run compares equal times
$ago = static fn(int $seconds): string => gmdate('Y-m-d H:i:s', $clock - $seconds);
$pdo->exec("UPDATE customer_benefit_protection_intents SET gateway_outcome = 'refused' WHERE intent_id = '{$shortIntent['intent_id']}'");   // its review is over, and it has its own case below
$place = static function (string $id, int $waiting, int $succeeded, string $state = 'succeeded', bool $link = true) use ($pdo, $ago): void {
    $pdo->prepare("UPDATE customer_benefit_protection_intents SET gateway_outcome = 'started', updated_at = ? WHERE intent_id = ?")->execute([$ago($waiting), $id]);
    $pdo->prepare('UPDATE bitdefender_deployments SET state = ?, link_delivered_at = ?, updated_at = ? WHERE id = (SELECT deployment_id FROM customer_benefit_protection_intents WHERE intent_id = ?)')
        ->execute([$state, $link ? $ago($succeeded + 60) : null, $ago($succeeded), $id]);
};
$keyOf = static fn(string $id): string => (string)$pdo->query("SELECT allocation_request_key FROM customer_benefit_protection_intents WHERE intent_id = '$id'")->fetchColumn();
[$older, $younger] = [$loopId, $new[2]];
$place($older, 10800, 10000);
$place($younger, 7200, 7000);
$asked = [];
$says = [];
$confirms = static function (string $url, array $headers, int $timeout, int $max, string $method, string $body) use (&$asked, &$says, $pdo, $uuid): array {
    $in = json_decode($body, true);
    $asked[] = $key = $in['allocation_request_key'];
    $intent = tenant_query($pdo, 'SELECT * FROM customer_benefit_protection_intents WHERE tenant_id = ? AND allocation_request_key = ?', [7, $key])->fetch();
    benefit_check(!$pdo->inTransaction() && $method === 'POST' && $url === 'https://gateway.example.invalid/v1/tenants/8west/customers/' . $uuid . '/allocations/' . $intent['allocation_id'] . '/reconcile'
        && $in === ['identity_tenant' => $intent['identity_tenant'], 'member_subject' => $intent['member_subject'],
            'device_identity_sha256' => $intent['device_identity_sha256'], 'allocation_request_key' => $key], 'the confirmation asks with the original four facts, and holds no lock');
    $state = $says[$key] ?? 'active';
    if ($state === 'lost') throw new RuntimeException('connection reset');
    return ['status' => $state === 'unproven' ? 202 : 200, 'error' => '', 'headers' => [], 'body' => json_encode(['allocation_request_key' => $key, 'allocation' => [
        'allocation_id' => $intent['allocation_id'], 'canonical_allocation_request_key' => $key, 'allocation_revision' => '4', 'state' => $state === 'unproven' ? 'started' : $state,
        'allocation_unit' => 'household_device', 'offer_key' => 'home_family_care_2', 'authority_basis' => 'trial', 'lease_expires_at' => time(),
        'protection_resource_id' => $intent['protection_resource_id']]])];
};
$confirm = static function () use (&$asked, $pdo, $confirms): array { $asked = []; return array_values(bd_worker_confirm_included($pdo, $confirms)); };
$work = static fn(): array => [benefit_count($pdo, 'jobs'), benefit_count($pdo, 'bitdefender_deployments'),
    $pdo->query('SELECT intent_id, disposition, deployment_id, job_id FROM customer_benefit_protection_intents ORDER BY intent_id')->fetchAll(PDO::FETCH_NUM),
    $pdo->query('SELECT id, state, updated_at FROM bitdefender_deployments ORDER BY id')->fetchAll(PDO::FETCH_NUM)];
$before = $work();
$settings = $CONFIG['customer_protection'];
foreach (['switched off' => ['enabled' => false] + $settings, 'not configured' => ['enabled' => true], 'configured wrongly' => ['bridge_key' => 'x'] + $settings] as $label => $changed) {
    $CONFIG['customer_protection'] = $changed;
    benefit_check($confirm() === [0, 0] && $asked === [], "included protection $label: nobody is asked");
}
$CONFIG['customer_protection'] = $settings;
$says[$keyOf($older)] = 'unproven';
benefit_check($confirm() === [2, 1] && $asked === [$keyOf($older), $keyOf($younger)] && $outcome($older)[0] === 'started' && $outcome($younger)[0] === 'active',
    'the longest waiting first; one without proof does not keep the next from being confirmed');
benefit_check($confirm() === [0, 0] && $asked === [], 'a confirmed one is never asked about again, the other not right away');
foreach (['lost', 'started', 'rejected'] as $answer) {
    $place($older, 3700, 10000);
    $says[$keyOf($older)] = $answer;
    benefit_check($confirm() === [1, 0] && $outcome($older)[0] === 'started', "about an hour later it is asked again; an answer that is $answer confirms nothing");
}
$says = [];
$place($older, 600, 700);
benefit_check($confirm() === [0, 0], 'tried ten minutes ago, after the installation succeeded: not yet');
$place($older, 600, 60, 'awaiting_enrollment');
benefit_check($confirm() === [0, 0], 'an installation that has not succeeded is not asked about');
$place($older, 600, 60, 'succeeded', false);
benefit_check($confirm() === [0, 0] && $asked === [], 'nor one that never got a link because Bitdefender was there already: the Gateway can never confirm it');
$place($older, 600, 60);
$pdo->exec('UPDATE agents SET is_archived = 1 WHERE id = 13');
benefit_check($confirm() === [0, 0], 'nor an archived computer');
$pdo->exec('UPDATE agents SET is_archived = 0 WHERE id = 13');
benefit_check($confirm() === [1, 1] && $outcome($older) === ['active', 1], 'an installation that just succeeded is asked about in the next run');
foreach (['unresolved', 'replaced'] as $state) {
    $place($older, 7200, 7000);
    $says = [$keyOf($older) => $state];
    benefit_check($confirm() === [1, 1] && $outcome($older)[0] === 'active', "an allocation that is $state was confirmed before");
}
$place($older, 10000, 10000);
$place($younger, 7000, 7000);
benefit_check($work() === $before, 'confirming started, repeated and changed no installation');
// More than one run can ask about: the rest has its turn in the next one.
$says = [];
$copy = static function (string $table, string $key, mixed $id, array $change) use ($pdo): void {
    $source = array_replace($pdo->query("SELECT * FROM $table WHERE $key = " . $pdo->quote((string)$id))->fetch(), $change);
    $pdo->prepare("INSERT INTO $table (" . implode(',', array_keys($source)) . ') VALUES (' . implode(',', array_fill(0, count($source), '?')) . ')')->execute(array_values($source));
};
foreach (range(1, BD_WORKER_CONFIRMS) as $i) {
    $copy('bitdefender_deployments', 'id', $pdo->query("SELECT deployment_id FROM customer_benefit_protection_intents WHERE intent_id = '$older'")->fetchColumn(),
        ['id' => 900 + $i, 'job_id' => 900 + $i, 'idempotency_key' => "copy-$i"]);
    $copy('customer_benefit_protection_intents', 'intent_id', $older, ['intent_id' => str_repeat('0', 31) . $i, 'deployment_id' => 900 + $i, 'job_id' => 900 + $i,
        'allocation_request_key' => str_repeat('0', 31) . $i, 'confirmation_receipt_ref' => "copy-$i", 'updated_at' => $ago(20000 - $i)]);
}
benefit_check($confirm() === [BD_WORKER_CONFIRMS, BD_WORKER_CONFIRMS] && !in_array($keyOf($older), $asked, true) && $confirm() === [2, 2], 'a few in each run, the longest waiting first');
$pdo->exec('DELETE FROM customer_benefit_protection_intents WHERE deployment_id > 900');
$pdo->exec('DELETE FROM bitdefender_deployments WHERE id > 900');
// Two computers of one client whose answer never comes, both waiting longest. The next client still has its turn in the same run.
$slowUuid = '11111111-89ab-4def-8123-456789abcdef';
foreach ([950 => '9', 951 => '8'] as $id => $digit) {
    $copy('bitdefender_deployments', 'id', $pdo->query("SELECT deployment_id FROM customer_benefit_protection_intents WHERE intent_id = '$older'")->fetchColumn(),
        ['id' => $id, 'job_id' => $id, 'idempotency_key' => "copy-slow-$id"]);
    $copy('customer_benefit_protection_intents', 'intent_id', $older, ['intent_id' => str_repeat($digit, 32), 'deployment_id' => $id, 'job_id' => $id, 'customer_id' => $slowUuid,
        'allocation_request_key' => str_repeat($digit, 32), 'confirmation_receipt_ref' => "copy-slow-$id", 'gateway_outcome' => 'started', 'updated_at' => $ago(30000)]);
}
$place($older, 7200, 7000);
$limits = [];
$slow = static function (string $url, array $headers, int $timeout, mixed ...$sent) use (&$limits, $slowUuid, $confirms): array {
    $limits[] = $timeout;
    if (!str_contains($url, $slowUuid)) return $confirms($url, $headers, $timeout, ...$sent);
    sleep($timeout);
    return ['status' => 0, 'error' => 'transport_error', 'body' => ''];
};
benefit_check(array_values(bd_worker_confirm_included($pdo, $slow, 23)) === [3, 1] && $limits[0] === 20 && $limits[2] <= 3 && $outcome($older)[0] === 'active',
    'a slow computer takes at most twenty seconds, and the next client is confirmed before the second one of the same client is asked about');
$pdo->prepare('UPDATE customer_benefit_protection_intents SET updated_at = ? WHERE deployment_id = 950')->execute([$ago(30000)]);
$limits = [];
benefit_check(array_values(bd_worker_confirm_included($pdo, $slow, 2)) === [1, 0] && $limits === [2], 'and never more than what is left of the run');
$pdo->exec('DELETE FROM customer_benefit_protection_intents WHERE deployment_id > 900');
$pdo->exec('DELETE FROM bitdefender_deployments WHERE id > 900');

// 4h'''. Bitdefender did not answer, so the outcome of a request stayed open. The Gateway ties every later request of that computer to it, and settles it
//        only when the first one is repeated with its own key. The five-minute job does that once its review has ended. It can start nothing.
$pdo->exec("UPDATE bitdefender_deployments SET state = 'canceled' WHERE agent_id = 16");
$gateway = ['bitdefender' => false, 'keys' => [], 'units' => [], 'asked' => [], 'refusals' => []];
$service = static function (string $url, array $headers, int $timeout, int $max, string $method, string $body) use (&$gateway, $pdo, $uuid, $start, $read, $dispatch): array {
    $in = json_decode($body, true);
    $gateway['asked'][] = $key = $in['allocation_request_key'];
    benefit_check(str_ends_with($url, "/customers/$uuid/allocations") && !$pdo->inTransaction(), 'the original request is repeated, and no lock is held');
    $intent = tenant_query($pdo, 'SELECT * FROM customer_benefit_protection_intents WHERE tenant_id = ? AND allocation_request_key = ?', [7, $key])->fetch();
    benefit_check($in === ['identity_tenant' => $intent['identity_tenant'], 'member_subject' => $intent['member_subject'],
        'device_identity_sha256' => $intent['device_identity_sha256'], 'allocation_request_key' => $key], 'with its own four facts');
    $status = 200;
    if (!isset($gateway['keys'][$key])) {
        $live = array_filter($gateway['units'], static fn(array $unit): bool => $unit['device'] === $in['device_identity_sha256'] && $unit['state'] !== 'rejected');
        $gateway['keys'][$key] = (string)(array_key_first($live) ?? $key);
        if ($live === []) {
            $gateway['units'][$key] = ['device' => $in['device_identity_sha256'], 'state' => 'unknown'];
            if ($gateway['bitdefender']) try {
                $dispatch($start($intent, time() + 50, $key));
                $gateway['units'][$key]['state'] = 'started';
            } catch (MpCbpRefused $e) {
                $gateway['refusals'][] = $e->reason;
                [$gateway['units'][$key]['state'], $status] = ['rejected', 422];
            }
        }
    } elseif ($gateway['keys'][$key] === $key && $gateway['units'][$key]['state'] === 'unknown') {   // read back, never started
        [$gateway['units'][$key]['state'], $status] = $read($intent, time() - 10)['disposition'] === 'job_created' ? ['started', 200] : ['rejected', 422];
    }
    $canonical = $gateway['keys'][$key];
    $state = $gateway['units'][$canonical]['state'];
    if ($canonical === $key && $state === 'unknown') $status = 202;
    return ['status' => $status, 'error' => '', 'body' => json_encode(['allocation_request_key' => $key, 'allocation' => ['allocation_id' => $canonical,
        'canonical_allocation_request_key' => $canonical, 'allocation_revision' => '3', 'state' => $state, 'allocation_unit' => 'household_device',
        'offer_key' => 'home_family_care_2', 'authority_basis' => 'trial', 'lease_expires_at' => time() + 50, 'protection_resource_id' => str_repeat('2', 32)]])];
};
$asks = static fn(): array => mp_cbp_handle_request($pdo, $ctxFor(16), $row(16), $tech, $customer, $package, $review(), $service);
$ends = static fn(string $id): bool => $pdo->prepare('UPDATE customer_benefit_protection_intents SET review_expires_at = ? WHERE intent_id = ?')->execute([$ago(1), $id]);
$repeats = static function () use (&$gateway, $pdo, $service): array { $gateway['asked'] = []; return array_values(bd_worker_confirm_included($pdo, $service)); };
$jobs = benefit_count($pdo, 'jobs');
$open = 'It is not known yet whether this installation was started. Milepost asks again by itself within about 20 minutes and starts nothing twice. Wait until then, and then review the installation again.';
$one = $asks();
benefit_check($one === ['err', $open, $one[2]] && $outcome($one[2]) === ['unknown', 0] && $repeats() === [0, 0], 'the outcome is open, and while its review lasts the job leaves it alone');
$ends($one[2]);
$two = $asks();
benefit_check($two === ['err', $open, $two[2]] && $outcome($two[2]) === ['unknown', 0], 'a fresh review alone does not help');
benefit_check($repeats() === [1, 0] && $gateway['asked'] === [$keyOf($one[2])] && $outcome($one[2]) === ['refused', 0] && benefit_count($pdo, 'jobs') === $jobs,
    'the job repeats the first request: now it is known that nothing was started');
$gateway['bitdefender'] = true;
$three = $asks();
benefit_check([$three[0], $three[3]] === ['ok', 'started'] && benefit_count($pdo, 'jobs') === $jobs + 1, 'and the next review installs');
$ends($two[2]);
benefit_check($repeats() === [1, 0] && $outcome($two[2]) === ['refused', 0] && $repeats() === [0, 0] && $gateway['asked'] === [], 'the second one is settled the same way, and nobody is asked again');
// A request that never reached the Gateway: now it asks Milepost for the start. The review is over, so there is none.
$never = $record(12);
$ends($never['intent_id']);
benefit_check($gateway['refusals'] === [] && $repeats() === [1, 0] && $gateway['asked'] === [$never['allocation_request_key']] && $gateway['refusals'] === ['customer_request_changed']
    && $outcome($never['intent_id']) === ['refused', 0] && benefit_count($pdo, 'jobs') === $jobs + 1, 'a start asked for by the repeated request is refused and creates nothing');
// No answer at all: it stays open and has its turn again in the next run.
$never = $record(12);
$ends($never['intent_id']);
benefit_check(array_values(bd_worker_confirm_included($pdo, $lost)) === [1, 0] && $outcome($never['intent_id']) === ['unknown', 0] && $repeats() === [1, 0]
    && $outcome($never['intent_id']) === ['refused', 0], 'an answer that does not come is asked for again in the next run');

// 4i. One current statement per computer: a newer request supersedes (retained); the member is never
//     chosen among several. The same request key replays and cannot change its statement.
$owner(13, 'new_computer', null, ['subject' => 't5u2', 'role' => 'client_admin', 'session_version' => '1.2']);
benefit_check($ctxFor(13)['member_subject'] === 't5u2'
    && (int)$pdo->query('SELECT COUNT(*) FROM customer_benefit_owner_requests WHERE agent_id = 13 AND superseded_at IS NULL')->fetchColumn() === 1
    && (int)$pdo->query('SELECT COUNT(*) FROM customer_benefit_owner_requests WHERE agent_id = 13')->fetchColumn() === 2,
    'the newer request is the current one; the earlier is retained');
$fixedKey = str_repeat('7', 32);
$fixed = static function (string $computer, ?string $sameAs) use ($pdo, $scope, $row, $fixedKey): array {
    $pdo->beginTransaction();
    try {
        $result = mp_cbp_record_owner_request($pdo, $scope, $row(17), $computer, $sameAs, $fixedKey, time());
        $pdo->commit();
        return $result;
    } catch (Throwable $e) {
        $pdo->rollBack();
        throw $e;
    }
};
$firstRequest = $fixed('new_computer', null);
benefit_check($fixed('new_computer', null)['reference'] === $firstRequest['reference'], 'the same request key replays');
benefit_refused(fn() => $fixed('same_computer', $intentB['physical_binding_id']), 'owner_request_changed', 'the same request key cannot change its statement');

// 4j. SBE employee attribution (joint v2): the Family/self request bytes are unchanged; an attributed
//     request's member is the ID-verified selected employee, the requesting owner stays the actor.
benefit_check(array_keys($firstRequest) === ['reference', 'computer', 'state']
    && $pdo->query("SELECT request_hash FROM customer_benefit_owner_requests WHERE reference = '" . $firstRequest['reference'] . "'")->fetchColumn()
        === hash('sha256', '["' . $uuid . '","t5u1","' . $fixedKey . '"]'),
    'the Family request keeps its exact three-key result and its request hash of [customer, subject, key]');
benefit_check(mp_cbea_request_hash($uuid, 't5u1', $fixedKey) !== hash('sha256', '["' . $uuid . '","t5u1","' . $fixedKey . '"]'),
    'an employee request under the same key lives in its own namespace');
$beforeTable = $ctxFor(13);
benefit_check(!mp_cbea_storage_ready($pdo) && $beforeTable['actor_subject'] === $beforeTable['member_subject'] && $beforeTable['attribution_id'] === null,
    'without the attribution table every request is Family/self: the member is the requesting principal');
$pdo->exec('CREATE TABLE customer_benefit_employee_attributions (id INTEGER PRIMARY KEY AUTOINCREMENT, attribution_id TEXT UNIQUE, tenant_id INTEGER,
    client_id INTEGER, customer_id TEXT, agent_id INTEGER, owner_request_id INTEGER, owner_request_reference TEXT, request_hash TEXT,
    identity_tenant TEXT, actor_subject TEXT, actor_session_version TEXT, actor_role TEXT, actor_member_version TEXT, beneficiary_subject TEXT,
    beneficiary_member_version TEXT, tenant_version TEXT, computer TEXT, device_reference_sha256 TEXT, same_as_device_reference_sha256 TEXT,
    employee_reference_sha256 TEXT, reference_expires_at TEXT, selection_issued_at TEXT, selection_expires_at TEXT, attribution_revision INTEGER,
    created_at TEXT, UNIQUE (tenant_id, owner_request_id), UNIQUE (tenant_id, client_id, request_hash))');
$agentInsert->execute([18, 'PC-E', sprintf('aaaaaaaa-0000-4000-8000-%012d', 18), $now, $earlier]);
$inventoryInsert->execute([18, json_encode(['system' => ['manufacturer' => 'Lenovo', 'model' => '20XW', 'serial' => 'EMP18SERIAL']]), $now]);
$employeeKey = str_repeat('8', 32);
$employeeHash = mp_cbea_request_hash($uuid, 't5u1', $employeeKey);
$pdo->beginTransaction();
$employeeRequest = mp_cbp_record_owner_request($pdo, $scope, $row(18), 'new_computer', null, $employeeKey, time(), $employeeHash);
$pdo->commit();
$ownerRow = $pdo->query("SELECT * FROM customer_benefit_owner_requests WHERE reference = '" . $employeeRequest['reference'] . "'")->fetch();
benefit_check($ownerRow['request_hash'] === $employeeHash && $ownerRow['member_subject'] === 't5u1' && $ownerRow['member_role'] === 'client_owner',
    'the employee owner request keeps the actual requester, role and its namespaced key; nothing about the employee is written there');
$pdo->prepare('INSERT INTO customer_benefit_employee_attributions (attribution_id, tenant_id, client_id, customer_id, agent_id, owner_request_id,
    owner_request_reference, request_hash, identity_tenant, actor_subject, actor_session_version, actor_role, actor_member_version, beneficiary_subject,
    beneficiary_member_version, tenant_version, computer, device_reference_sha256, employee_reference_sha256, attribution_revision, created_at)
    VALUES (?,7,21,?,18,?,?,?,\'client-example\',\'t5u1\',\'1.1\',\'client_owner\',\'1\',\'t5u9\',\'23\',\'1\',\'new_computer\',?,?,1,?)')
    ->execute([str_repeat('e', 32), $uuid, (int)$ownerRow['id'], $employeeRequest['reference'], $employeeHash, str_repeat('d', 64), str_repeat('c', 64), $now]);
$principals = [];
$recording = static function (array $principal) use (&$principals): void { $principals[] = $principal; };
$employeeCtx = mp_cbp_context($pdo, $row(18), $customer, $recording);
benefit_check($employeeCtx['member_subject'] === 't5u9' && $employeeCtx['actor_subject'] === 't5u1' && $employeeCtx['attribution_id'] === str_repeat('e', 32)
    && $principals === [['subject' => 't5u1', 'session_version' => '1.1'], ['subject' => 't5u9', 'session_version' => '23.1']],
    'the attributed member is the selected employee; the actor and the employee are each rechecked on the revocation feed');
$beneficiaryRevoked = static function (array $principal): void { if ($principal['subject'] === 't5u9') throw new RuntimeException('synthetic revoked employee'); };
benefit_refused(fn() => mp_cbp_context($pdo, $row(18), $customer, $beneficiaryRevoked), 'benefit_member_unresolved',
    'a revoked or re-versioned selected employee attributes no member');
$employeeIntent = mp_cbp_record_intent($pdo, $employeeCtx, $row(18), $tech, $customer, $package, $review(), time());
benefit_check($employeeIntent['member_subject'] === 't5u9'
    && $employeeIntent['request_sha256'] === mp_cbp_request_sha256($uuid, 'client-example', 't5u9', $employeeIntent['device_identity_sha256'])
    && (int)$employeeIntent['requested_by'] === 8 && $employeeIntent['requester_role'] === 'tech' && (int)$employeeIntent['owner_request_id'] === (int)$ownerRow['id'],
    'the intent and the Gateway digest name the employee; the staff installer stays the separate requester');
$allocated = [];
$observe = static function (string $url, array $headers, int $timeout, int $max, string $method, string $body) use (&$allocated): array {
    $allocated[] = json_decode($body, true);
    return ['status' => 202, 'error' => '', 'body' => json_encode(['allocation_request_key' => end($allocated)['allocation_request_key'], 'retry_same_key' => true])];
};
$jobs = benefit_count($pdo, 'jobs');
mp_cbp_handle_request($pdo, $employeeCtx, $row(18), $tech, $customer, $package, $review(), $observe);
benefit_check(count($allocated) === 1 && $allocated[0]['member_subject'] === 't5u9' && $allocated[0]['identity_tenant'] === 'client-example'
    && benefit_count($pdo, 'jobs') === $jobs, 'the unchanged four-string Gateway request carries the selected employee and starts nothing here');
$pdo->exec("UPDATE customer_benefit_employee_attributions SET attribution_id = '" . str_repeat('f', 32) . "' WHERE agent_id = 18");
$intents = benefit_count($pdo, 'customer_benefit_protection_intents');
benefit_refused(fn() => mp_cbp_record_intent($pdo, $employeeCtx, $row(18), $tech, $customer, $package, $review(), time()), 'benefit_member_unresolved',
    'an attribution that differs under the lock from the one read before it records nothing');
benefit_check(benefit_count($pdo, 'customer_benefit_protection_intents') === $intents, 'the locked attribution recheck wrote no intent');
$familyCtx = $ctxFor(13);
benefit_check($familyCtx['member_subject'] === 't5u2' && $familyCtx['actor_subject'] === 't5u2' && $familyCtx['attribution_id'] === null,
    'a Family/self request beside the table is unchanged: no attribution, the requester is the member');
// SBE -> Family (A151): a Family same-computer statement for another person never relabels the employee's unit.
$employeeBinding = $employeeIntent['physical_binding_id'];
$requests = benefit_count($pdo, 'customer_benefit_owner_requests');
$current17 = $pdo->query('SELECT reference FROM customer_benefit_owner_requests WHERE agent_id = 17 AND superseded_at IS NULL')->fetchColumn();
benefit_refused(fn() => $owner(17, 'same_computer', $employeeBinding), 'beneficiary_changed',
    'a Family same-computer statement by the owner onto an SBE employee\'s unit');
benefit_refused(fn() => $owner(17, 'same_computer', $employeeBinding, ['subject' => 't5u2', 'role' => 'client_admin', 'session_version' => '1.2']),
    'beneficiary_changed', 'a Family same-computer statement by an administrator onto an SBE employee\'s unit');
benefit_check(benefit_count($pdo, 'customer_benefit_owner_requests') === $requests
    && $pdo->query('SELECT reference FROM customer_benefit_owner_requests WHERE agent_id = 17 AND superseded_at IS NULL')->fetchColumn() === $current17,
    'the SBE-to-Family refusals wrote and superseded nothing');
$sameBeneficiary = $owner(17, 'same_computer', $employeeBinding, ['subject' => 't5u9', 'role' => 'client_admin', 'session_version' => '23.1']);
benefit_check($sameBeneficiary['computer'] === 'same_computer' && $sameBeneficiary['state'] === 'recorded'
    && $pdo->query("SELECT same_as_binding_id FROM customer_benefit_owner_requests WHERE reference = '" . $sameBeneficiary['reference'] . "'")->fetchColumn() === $employeeBinding,
    'the control: the same person as the employee beneficiary may state the same computer');
$household = $owner(16, 'same_computer', $intentB['physical_binding_id'], ['subject' => 't5u2', 'role' => 'client_admin', 'session_version' => '1.2']);
benefit_check($intentB['member_subject'] === 't5u1' && $household['state'] === 'recorded',
    'pure Family: another member\'s same-computer statement onto a household binding is unchanged beside the table');

// 5. What staff saw of the computer's Bitdefender records. Without the tables of the install recovery it is checked but not
//    kept. While the answers about old records cannot be read, nothing is recorded and the Gateway is not asked.
$seen = $customer + ['evidence' => ['hostname' => (string)$row(13)['hostname'], 'answers' => [], 'owners' => []]];
$request = static fn(array $given): array => mp_cbp_handle_request($pdo, $ctxFor(13), $row(13), $tech, $given, $package, $review(), $observe);
$asked = count($allocated);
benefit_check($request($seen)[2] !== null && count($allocated) === $asked + 1, 'a request made before the new tables exist is recorded and sent as before');
$other = array_replace_recursive($seen, ['evidence' => ['hostname' => 'ANOTHER-NAME']]);
benefit_check($request($other)[3] === 'review_changed' && count($allocated) === $asked + 1, 'what staff saw is compared all the same');
$pdo->exec('CREATE TABLE bitdefender_match_decisions (id INTEGER, tenant_id INTEGER)');
$before = $counts();
$refused = $request($seen);
benefit_check($refused[0] === 'err' && $refused[2] === null && $refused[3] === 'customer_evidence_unavailable' && $counts() === $before && count($allocated) === $asked + 1,
    'unreadable answers refuse the request, record nothing and ask nobody');
tenant_unbind();
echo "CUSTOMER BENEFIT PROTECTION TESTS PASSED ($checks checks)\n";
