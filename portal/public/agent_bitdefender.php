<?php
declare(strict_types=1);
require_once __DIR__ . '/../lib/auth.php';
require_once __DIR__ . '/../lib/bitdefender_deploy_panel.php';
enforce_https();
$user = require_login();

security_headers();
header('Cache-Control: no-store');
header('Content-Type: text/plain; charset=utf-8');
if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'GET') {
    header('Allow: GET');
    http_response_code(405);
    exit('Method not allowed.');
}
if (array_diff(array_keys($_GET), ['id']) !== []) {
    http_response_code(400);
    exit('Only a computer id is accepted.');
}

$id = filter_var($_GET['id'] ?? null, FILTER_VALIDATE_INT, FILTER_NULL_ON_FAILURE);
$tenantId = tenant_require();
$stmt = tenant_prepare(db(), 'SELECT a.*, c.name AS client_name FROM agents a
       LEFT JOIN clients c ON c.id = a.client_id AND c.tenant_id = ?
      WHERE a.id = ? AND a.is_archived = 0 AND a.tenant_id = ?', $tenantId);
$stmt->execute([$tenantId, $id, $tenantId]);
$agent = $stmt->fetch();
if (!$agent || mp_agent_platform($agent) !== 'windows') {
    http_response_code(404);
    exit('Agent not found.');
}

$csrf = csrf_token();
$notice = $_SESSION['bd_deploy_notice'] ?? [];
$flash = null;
if (($notice['tenant'] ?? null) === $tenantId && ($notice['agent'] ?? null) === $id) {
    $flash = $notice['flash'];
    unset($_SESSION['bd_deploy_notice']);
}
if (session_status() === PHP_SESSION_ACTIVE) session_write_close();
header('Content-Type: text/html; charset=utf-8');
header('X-Milepost-Fragment: bitdefender-panel');
try {
    // Reuse the authenticated scope so tenant_require() cannot reopen the session during reconciliation.
    $context = tenant_scope($tenantId, static fn(): ?array => bd_deploy_page_context(db(), $agent, $user));
    echo bd_deploy_render_panel($context, $csrf, $agent, $flash, $user);
} catch (Throwable $e) {
    http_response_code(503);
    echo bd_deploy_render_panel_error($user);
}
