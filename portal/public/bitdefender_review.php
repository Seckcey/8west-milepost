<?php
declare(strict_types=1);
/**
 * The live review of one computer: what Bitdefender answers now, and the only place that offers an installation.
 * It only reads; its forms go to bitdefender.php. The Protection page loads it into itself (fragment=1) once it
 * is open. Without a script it is a page of its own.
 */
require_once __DIR__ . '/../lib/render.php';
require_once __DIR__ . '/../lib/bitdefender_workspace_store.php';
require_once __DIR__ . '/../lib/bitdefender_customer_install_view.php';

enforce_https();
$user = require_login();
if (!in_array((string)($user['role'] ?? ''), ['admin', 'tech'], true)) {
    http_response_code(403);
    exit('Unavailable');
}
if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'GET') {
    header('Allow: GET');
    http_response_code(405);
    exit('Method not allowed');
}
header('Cache-Control: no-store, private');
$id = static fn(string $name): int => is_string($_GET[$name] ?? null) && preg_match('/^[1-9][0-9]{0,9}$/D', $_GET[$name]) === 1 ? (int)$_GET[$name] : 0;
$tenantId = tenant_require();
$clientId = $id('client_id');
$fragment = isset($_GET['fragment']);
$agent = null;
if (array_diff(array_keys($_GET), ['client_id', 'agent_id', 'fragment']) === [] && (!$fragment || $_GET['fragment'] === '1')) {
    $st = tenant_prepare(db(), 'SELECT a.id, a.tenant_id, a.client_id, a.hostname, a.display_name, a.os_name, a.agent_version,
            a.capabilities_json, a.last_seen_at, a.heartbeat_secs, a.is_archived, c.name AS client_name
        FROM agents a JOIN clients c ON c.id = a.client_id AND c.tenant_id = :client_tenant
        WHERE a.id = :agent AND a.client_id = :client AND a.tenant_id = :tenant AND a.is_archived = 0');
    $st->execute(['agent' => $id('agent_id'), 'client' => $clientId, 'tenant' => $tenantId, 'client_tenant' => $tenantId]);
    $agent = $st->fetch() ?: null;
}
if ($agent === null) {
    http_response_code(404);
    exit('Computer not found.');
}

$context = $review = $basis = $flash = $replacement = null;
$failed = false;
// Bitdefender can take many seconds to answer. The person's other pages must not wait for it.
tenant_bind($tenantId);
session_write_close();
try {
    $context = bd_deploy_page_context(db(), $agent, $user);
    // Every Bitdefender answer is in. The review and its forms need the session again.
    session_start_secure();
    header('Cache-Control: no-store, private');
    if (!bd_request_still_allowed(db(), $user)) { http_response_code(403); exit('Unavailable'); }
    $customer = $context['customer'] ?? null;
    if ($customer !== null && $context['may_request']) {
        try {
            $basis = mp_cbp_install_basis(db(), $agent, $customer);
            $review = bd_customer_review($_SESSION, $customer['owner'], $customer['binding'], $context['packages'],
                basis: $basis, evidence: $customer['evidence']);
        } catch (MpCbpRefused $e) {
            $flash = ['err', mp_cbp_reason_text($e->reason)];
        }
    }
    // Store reads only: no Gateway or provider call happens for the replacement section.
    if ($customer !== null) $replacement = mp_cprp_view(db(), $agent);
} catch (Throwable $e) {
    error_log('The live Bitdefender review failed. ' . get_class($e));
    http_response_code(503);
    $failed = true;
}
$model = ['clientId' => $clientId, 'client' => ['name' => $agent['client_name']], 'installationAgent' => $agent, 'installationOnline' => agent_is_online($agent), 'installationContext' => $context,
    'installationReview' => $review, 'installationFlash' => $flash, 'installationReplacement' => $replacement, 'basis' => $basis];
if ($fragment) {
    security_headers();
    header('Content-Type: text/html; charset=utf-8');
    header('X-Milepost-Fragment: bitdefender-review');
} else {
    layout_header('Protection', $user, false, true);
    echo '<link rel="stylesheet" href="assets/css/bitdefender.css?v=15"><div class="bd-workspace"><p><a href="'
        . e(mp_bd_workspace_url('computers', $clientId)) . '">← Computers</a></p><h1>Protection</h1>';
}
if ($failed) echo '<section id="client-installation" class="bd-package"><p role="alert" class="alert">The live Bitdefender report could not be read. Open it again in a moment.</p></section>';
else bd_customer_install_render($model);
if (!$fragment) {
    echo '</div><script src="assets/js/bitdefender-panel.js?v=' . e(MP_ASSET_VER) . '" defer></script>';
    layout_footer(true);
}
