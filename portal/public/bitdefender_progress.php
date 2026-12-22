<?php
declare(strict_types=1);
require_once __DIR__ . '/../lib/auth.php';
require_once __DIR__ . '/../lib/bitdefender_progress.php';
require_once __DIR__ . '/../lib/bitdefender_deploy_store.php';

// Return installation progress for one computer.
enforce_https();
$user = current_user();
header('Cache-Control: no-store');
if (!$user) json_err('Unauthorized', 401);
if (!in_array($user['role'], ['admin', 'tech'], true)) json_err('Forbidden', 403);
if ($_SERVER['REQUEST_METHOD'] !== 'GET') {
    header('Allow: GET');
    json_err('Method not allowed', 405);
}
$id = client_dashboard_positive_id($_GET['id'] ?? null);
$since = client_dashboard_positive_id($_GET['since'] ?? null);
if (!$id || (isset($_GET['since']) && !$since)) json_err('Invalid progress request', 400);
$tenant = tenant_require();
session_write_close();
$view = tenant_scope($tenant, static function () use ($id, $since, $tenant): ?array {
    $agent = bd_progress_computer(db(), $id, $tenant);
    if (!$agent) return null;
    $deployment = bd_deploy_latest_for_agent(db(), $id);
    if ($deployment && $since !== null && strtotime($deployment['created_at'] . ' UTC') < $since - 5) {
        $deployment = null;
    }
    $events = $deployment ? bd_deploy_history(db(), (int)$deployment['id'], 50) : [];
    return bd_progress_view($deployment, $events, $agent, time(), $deployment ? bd_claim_wait_reason(db(), $deployment) : '');
});
if (!$view) json_err('Not found', 404);
json_out($view);
