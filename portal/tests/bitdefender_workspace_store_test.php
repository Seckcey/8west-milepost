<?php
/** Executes the workspace's real SQL and tenancy seam against isolated adversarial rows. */
declare(strict_types=1);
define('MP_BOOTSTRAP_THROW_ON_MISSING_CONFIG', true);
try { require_once __DIR__ . '/../lib/tenancy.php'; } catch (RuntimeException $e) {
    if ($e->getMessage() !== 'configuration unavailable') throw $e;
}
$CONFIG = ['tenancy' => ['mode' => 'pool']];
if (!defined('MP_SQL_NOT_AN_ALIAS')) {
    $source = (string)file_get_contents(__DIR__ . '/../lib/tenancy.php');
    if (!preg_match('/^const MP_SQL_NOT_AN_ALIAS = \[(.*?)\];/ms', $source, $match)
        || !preg_match("/^[\\s,]*(?:'[A-Z_]+'[\\s,]*)+$/", $match[1])) throw new RuntimeException('SQL vocabulary unavailable');
    preg_match_all("/'([A-Z_]+)'/", $match[1], $words);
    define('MP_SQL_NOT_AN_ALIAS', $words[1]);
}
require_once __DIR__ . '/../lib/bitdefender_workspace_store.php';
// The real SQL with only MySQL's locking suffix removed.
class WorkspaceFixturePDO extends PDO {
    public function prepare(string $query, array $options = []): PDOStatement|false { return parent::prepare(str_replace(' FOR UPDATE', '', $query), $options); }
}
$pdo = new WorkspaceFixturePDO('sqlite::memory:', null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]);
$pdo->exec('CREATE TABLE clients (id INTEGER, tenant_id INTEGER, name TEXT, suite_customer_id TEXT)');
$pdo->exec('CREATE TABLE agents (id INTEGER, tenant_id INTEGER, client_id INTEGER, hostname TEXT, display_name TEXT, os_name TEXT, agent_version TEXT, capabilities_json TEXT, last_seen_at TEXT, is_archived INTEGER)');
$pdo->exec('CREATE TABLE bitdefender_deployments (id INTEGER, tenant_id INTEGER, agent_id INTEGER, package_name TEXT, state TEXT, state_reason TEXT, created_at TEXT, updated_at TEXT, endpoint_ref TEXT)');
$pdo->exec("INSERT INTO clients VALUES (21,7,'North','customer-a'),(22,7,'South','customer-b'),(23,8,'Other tenant','customer-c')");
$agent = $pdo->prepare('INSERT INTO agents VALUES (?,?,?, ?,?, ?,?,?,?,?)');
foreach ([[11,7,21,0],[12,7,22,0],[13,8,23,0],[14,7,21,1]] as [$id,$tenant,$client,$archived]) {
    $agent->execute([$id,$tenant,$client,'computer-'.$id,'','Windows','1.25.2','[]','2026-09-13 12:00:00',$archived]);
}
$row = $pdo->prepare('INSERT INTO bitdefender_deployments VALUES (?,?,?, ?,?,?, ?,?,?)');
// Include inconsistent foreign-key ownership: neither side of the join can widen tenant scope.
foreach ([[1,7,11],[2,7,12],[3,8,13],[4,8,11],[5,7,13]] as [$id,$tenant,$idAgent]) {
    $row->execute([$id,$tenant,$idAgent,'Approved package','succeeded','','2026-09-13 12:00:00','2026-09-13 12:00:00',null]);
}
$checks = 0;
function workspace_store_check(bool $ok, string $name): void {
    global $checks;
    if (!$ok) throw new RuntimeException($name);
    $checks++;
}
tenant_bind(7);
workspace_store_check(array_column(mp_bd_workspace_clients($pdo), 'id') === [21,22], 'client query isolates tenants');
workspace_store_check(array_column(mp_bd_workspace_agents($pdo), 'id') === [11,12], 'inventory excludes other tenant and archived devices');
workspace_store_check(array_column(mp_bd_workspace_agents($pdo,21), 'id') === [11], 'selected client inventory is scoped');
workspace_store_check(mp_bd_workspace_agents($pdo,23) === [], 'foreign client inventory is empty');
workspace_store_check(array_column(mp_bd_workspace_deployments($pdo,0), 'id') === [2,1], 'both ledger and joined device ownership are enforced');
workspace_store_check(array_column(mp_bd_workspace_deployments($pdo,21), 'id') === [1], 'history is client scoped');
workspace_store_check(mp_bd_workspace_deployments($pdo,23) === [], 'foreign client history is empty');
tenant_unbind();
tenant_bind(8);
workspace_store_check(array_column(mp_bd_workspace_deployments($pdo,0), 'id') === [3], 'second tenant cannot see first tenant receipts');
tenant_unbind();
try { mp_bd_workspace_clients($pdo); throw new RuntimeException('unbound query succeeded'); }
catch (TenantScopeMissing $e) { $checks++; }
require_once __DIR__ . '/../lib/bitdefender_reconcile_worker.php';
foreach (['idempotency_key','package_ref','removes_competitors','job_id','correlation_id','requested_by','link_issued_at','link_delivered_at','installer_exit_code','match_confidence'] as $column) {
    $pdo->exec('ALTER TABLE bitdefender_deployments ADD COLUMN ' . $column . ' TEXT');
}
$pdo->exec('CREATE TABLE bitdefender_deployment_events (tenant_id INTEGER, deployment_id INTEGER, from_state TEXT, to_state TEXT, reason_code TEXT, actor_user_id INTEGER, source TEXT, occurred_at TEXT)');
$pdo->sqliteCreateFunction('NOW', static fn(): string => '2026-09-13 12:01:00');
$pdo->sqliteCreateFunction('ADDTIME', static fn(?string $at, string $add): ?string => $at === null ? null : gmdate('Y-m-d H:i:s', strtotime("$at UTC") + strtotime("1970-01-01 $add UTC")));
$ref = 'ep_' . str_repeat('a', 32);
$pdo->prepare("UPDATE bitdefender_deployments SET state='awaiting_enrollment', endpoint_ref=?")->execute([$ref]);
tenant_bind(7);
workspace_store_check(array_column(bd_worker_candidates($pdo), 'id') === [1,2], 'worker excludes wrong-tenant ledger or device ownership');
$pdo->exec('UPDATE bitdefender_deployments SET endpoint_ref=NULL WHERE id IN (2,5)');
workspace_store_check(array_column(bd_worker_candidates($pdo), 'id') === [1,2], 'an old installation without a linked endpoint still gets its interruption check');
$pdo->exec('CREATE TABLE jobs (id INTEGER, agent_id INTEGER, status TEXT, exit_code INTEGER, output TEXT, picked_at TEXT)');
$pdo->exec('CREATE TABLE tenants (id INTEGER, slug TEXT, status TEXT)');
$pdo->exec("INSERT INTO tenants VALUES (7,'tenant-seven','active')");
$pdo->exec('CREATE TABLE bitdefender_match_decisions (id INTEGER, tenant_id INTEGER, agent_id INTEGER, client_id INTEGER, company_ref TEXT, endpoint_ref TEXT, decision TEXT, decided_at TEXT)');
$pdo->exec('CREATE TABLE bitdefender_match_reviews (tenant_id INTEGER, review_key TEXT, evidence TEXT, created_at TEXT)');
$pdo->exec('CREATE TABLE bitdefender_install_exchanges (tenant_id INTEGER, deployment_id INTEGER, claim_failures INTEGER DEFAULT 0, claim_retry_at TEXT, claim_reason TEXT DEFAULT \'\', claimed_at TEXT,
    phase TEXT DEFAULT \'idle\', workflow TEXT DEFAULT \'\', actor_role TEXT DEFAULT \'\', exchange_owner TEXT, reserved_at TEXT, contacted_at TEXT, settled_at TEXT, checked_at TEXT,
    PRIMARY KEY (tenant_id, deployment_id))');
$pdo->exec("INSERT INTO bitdefender_install_exchanges (tenant_id, deployment_id, checked_at) VALUES (7,1,'2026-09-13 11:00:00'),(8,2,'2026-09-01 00:00:00')");
workspace_store_check(array_column(bd_worker_candidates($pdo), 'id') === [2,1], 'the installation checked longest ago goes first, and another tenant\'s row changes nothing');
$pdo->exec("UPDATE bitdefender_deployments SET state='succeeded' WHERE id=2");
$pdo->exec("UPDATE bitdefender_deployments SET updated_at='" . gmdate('Y-m-d H:i:s') . "' WHERE id=1");
$calls = 0;
$stale = bd_worker_run_tenant($pdo, 'tenant-seven', static function (string $slug, string $requestedRef) use (&$calls,$ref): array {
    workspace_store_check($slug === 'tenant-seven' && $requestedRef === $ref, 'worker reads the bound tenant and exact opaque endpoint');
    $calls++;
    return ['ok'=>true, 'data'=>['detail_state'=>'stale','endpoint_ref'=>$requestedRef,'name'=>'computer-11','fqdn'=>'','observed_at'=>'2026-09-13T12:00:30Z']];
});
workspace_store_check($stale['checked'] === 1 && $stale['advanced'] === 0 && $stale['unavailable'] === 1, 'stale evidence never advances or fails an installation');
workspace_store_check(bd_deploy_by_id($pdo,1)['state'] === 'awaiting_enrollment', 'stale receipt remains pending');
$good = static fn(string $slug,string $requestedRef,string $observed='2026-09-13T12:00:30Z'): array => ['ok'=>true,'data'=>[
    'detail_state'=>'complete','endpoint_ref'=>$requestedRef,'name'=>'computer-11','fqdn'=>'','observed_at'=>$observed,'online_state'=>'online','protection_state'=>'agent_current','product_outdated'=>false,
    'policy'=>['state'=>'applied'],'modules'=>['antimalware'=>'enabled','edr_sensor'=>'enabled']]];
$early = bd_worker_run_tenant($pdo,'tenant-seven',static fn(string $slug,string $requestedRef): array => $good($slug,$requestedRef,'2026-09-13T11:59:59Z'));
workspace_store_check($early['advanced'] === 0 && bd_deploy_by_id($pdo,1)['state'] === 'awaiting_enrollment', 'what Bitdefender saw before the installation proves nothing about it');
$completed = bd_worker_run_tenant($pdo,'tenant-seven',$good);
workspace_store_check($completed['advanced'] === 3 && bd_deploy_by_id($pdo,1)['state'] === 'succeeded', 'worker reaches provider-confirmed completion without a browser');
workspace_store_check((int)$pdo->query('SELECT COUNT(*) FROM bitdefender_deployment_events WHERE tenant_id=7 AND deployment_id=1')->fetchColumn() === 3, 'every provider transition has a scoped event');
workspace_store_check((int)$pdo->query('SELECT COUNT(*) FROM bitdefender_deployment_events WHERE tenant_id<>7')->fetchColumn() === 0, 'worker creates no foreign-tenant event');
$again = bd_worker_run_tenant($pdo,'tenant-seven',$good);
workspace_store_check($again['checked'] === 0 && $again['advanced'] === 0, 'a repeated pass does not advance or re-check terminal receipts');
tenant_unbind();
echo "BITDEFENDER WORKSPACE STORE AND WORKER TESTS PASSED ($checks checks)\n";
