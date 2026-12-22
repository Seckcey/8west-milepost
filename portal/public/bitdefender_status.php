<?php
declare(strict_types=1);
require_once __DIR__ . '/../lib/auth.php';
require_once __DIR__ . '/../lib/bitdefender_protection_store.php';

enforce_https();
header('Cache-Control: no-store');
$user = current_user();
if (!$user) json_err('Unauthorized', 401);
if (!in_array($user['role'] ?? '', ['admin', 'tech'], true)) json_err('Forbidden', 403);
if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'GET') {
    header('Allow: GET');
    json_err('Method not allowed', 405);
}
if (array_keys($_GET) !== ['client_id'] || mp_bd_workspace_query($_GET) === null) json_err('Invalid client', 400);
$clientId = (int)$_GET['client_id'];
$tenantId = tenant_require();
$pdo = db();
$client = null;
if ($clientId > 0) {
    $st = tenant_prepare($pdo, 'SELECT id, suite_customer_id FROM clients WHERE tenant_id = :tenant AND id = :client');
    $st->execute(['tenant' => $tenantId, 'client' => $clientId]);
    $client = $st->fetch(PDO::FETCH_ASSOC);
    if (!$client) json_err('Not found', 404);
}
$st = $pdo->prepare("SELECT slug FROM tenants WHERE id = :tenant AND status = 'active'");
$st->execute(['tenant' => $tenantId]);
$slug = $st->fetchColumn();
if (!$slug) json_err('Not found', 404);
$local = mp_bd_protection_local($pdo, $clientId);
$raw = cfg('security_gateway', []);
if (!is_array($raw)) $raw = [];
if (session_status() === PHP_SESSION_ACTIVE) session_write_close();

$result = tenant_scope($tenantId, static function () use ($slug, $client, $raw, $local, $tenantId): array {
    $report = mp_bd_protection_report($slug, $client, $raw);
    [$report, $account] = mp_bd_protection_sources($report, $slug, $raw);
    return mp_bd_protection_client($local, $report, $account, $tenantId);
});
$report = $result['report'];
$computers = [];
foreach ($result['computers'] as $id => $status) {
    $computers[] = ['agent_id' => $id, 'key' => $status['key'], 'label' => $status['label'],
        'why' => $status['why'], 'notes' => $status['notes'], 'other_av' => $status['other_av'],
        'av_status' => $status['av_status'], 'next' => mp_bd_protection_next($local['agents'][$id], $status)];
}
json_out(['client_id' => $clientId, 'report' => ['state' => $report['state'], 'checked_at' => $report['checked_at'],
    'retry' => $report['state'] === 'unavailable' && ($report['retry'] ?? false) === true],
    'computers' => $computers, 'counts' => $result['counts']]);
