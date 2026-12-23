<?php
/** A Protection tab asks for newer saved status. It only reads from Bitdefender; it can change and install nothing. */
declare(strict_types=1);
require_once __DIR__ . '/../lib/auth.php';
require_once __DIR__ . '/../lib/bitdefender_deploy_store.php';
require_once __DIR__ . '/../lib/bitdefender_saved_refresh.php';

enforce_https();
header('Cache-Control: no-store');
$user = current_user();
if (!$user) json_err('Unauthorized', 401);
if (!in_array($user['role'] ?? '', ['admin', 'tech'], true)) json_err('Forbidden', 403);
if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    header('Allow: POST');
    json_err('Method not allowed', 405);
}
csrf_check();
$tab = $_POST['tab'] ?? null;
$client = $_POST['client_id'] ?? null;
if (!is_string($tab) || !isset(MP_BD_SAVED_TABS[$tab]) || !is_string($client) || preg_match('/^(?:0|[1-9][0-9]{0,9})$/D', $client) !== 1) {
    json_err('Invalid request', 400);
}
$clientId = (int)$client;
$tenantId = tenant_require();
$pdo = db();
if ($clientId > 0) {
    $st = tenant_prepare($pdo, 'SELECT 1 FROM clients WHERE tenant_id = :tenant AND id = :client');
    $st->execute(['tenant' => $tenantId, 'client' => $clientId]);
    if (!$st->fetchColumn()) json_err('Not found', 404);
}
// Only an administrator sees a client's plan and what was created for it. Everyone else sees which company is connected.
if ($tab === 'setup' && $user['role'] !== 'admin') $clientId = 0;
$slug = bd_deploy_tenant_slug($pdo, $tenantId);
if ($slug === null) json_err('Not found', 404);
$raw = cfg('security_gateway', []);
$raw = is_array($raw) ? $raw : [];
$checkNow = ($_POST['now'] ?? '') === '1';
// Bitdefender may take a while. The person's other pages must not wait for it.
if (session_status() === PHP_SESSION_ACTIVE) session_write_close();
set_time_limit(MP_BD_SAVED_VISIT_SECONDS + 35);
try {
    $done = tenant_scope($tenantId, static fn(): array => mp_bd_saved_visit($pdo, $slug, $raw, $tab, $clientId, $checkNow));
} catch (Throwable $e) {
    error_log('Bitdefender status could not be refreshed. ' . get_class($e));
    json_err('Could not check Bitdefender. Try again.', 503);
}
json_out(['result' => $done['result'], 'checked_at' => $done['checked_at'] === null ? null : gmdate('c', $done['checked_at']), 'failure' => $done['failure']]);
