<?php
declare(strict_types=1);
/**
 * Bitdefender on up to ten computers of one client. A GET shows what Bitdefender answers about them now and creates
 * nothing. A POST is the person's confirmation. What came of it waits in the session for the client's Computers list.
 */
require_once __DIR__ . '/../lib/render.php';
require_once __DIR__ . '/../lib/bitdefender_group_view.php';

enforce_https();
$user = require_login();
if (!in_array((string)($user['role'] ?? ''), ['admin', 'tech'], true)) {
    http_response_code(403);
    exit('Unavailable');
}
$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
if (!in_array($method, ['GET', 'POST'], true)) {
    header('Allow: GET, POST');
    http_response_code(405);
    exit('Method not allowed');
}
header('Cache-Control: no-store, private');
$tenantId = tenant_require();
$clientId = is_string($_GET['client_id'] ?? null) && preg_match('/^[1-9][0-9]{0,9}$/D', $_GET['client_id']) === 1 ? (int)$_GET['client_id'] : 0;
$client = array_diff(array_keys($_GET), ['client_id', 'agent_ids']) === []
    ? tenant_query(db(), 'SELECT name FROM clients WHERE tenant_id = ? AND id = ?', [$tenantId, $clientId])->fetch() : false;
if ($client === false) {
    http_response_code(404);
    exit('Client not found.');
}
if ($method === 'POST') csrf_check();

// Bitdefender can take many seconds to answer. The person's other pages must not wait for it. The bound tenant
// keeps the session from reopening.
tenant_bind($tenantId);
session_write_close();
if ($method === 'POST') {
    $result = bd_group_handle_request(db(), $user, $clientId, $_POST);
    session_start_secure();
    header('Cache-Control: no-store, private');
    // Whoever signed out meanwhile leaves no result behind.
    if (!bd_request_still_allowed(db(), $user)) {
        http_response_code(403);
        exit('Unavailable');
    }
    bd_group_keep_result($_SESSION, $tenantId, $clientId, $result);
    header('Location: ' . mp_bd_workspace_url('computers', $clientId), true, 303);
    exit;
}

$model = null;
try {
    $view = bd_group_review_context(db(), $user, $clientId, $_GET['agent_ids'] ?? null);
    // Every Bitdefender answer is in. The review needs the session again.
    session_start_secure();
    header('Cache-Control: no-store, private');
    if (!bd_request_still_allowed(db(), $user)) {
        http_response_code(403);
        exit('Unavailable');
    }
    $model = ['clientId' => $clientId, 'client' => $client, 'view' => $view, 'facts' => bd_group_facts(db(), $clientId, array_keys($view['computers'])),
        'token' => $view['computers'] === [] ? null : bd_customer_group_review($_SESSION, $view['binding'], $view['packages'], $view['computers'])];
} catch (Throwable $e) {
    error_log('The Bitdefender review of several computers failed. ' . $e::class);
    http_response_code(503);
}
// The review's token is on this page, so it is drawn as a secret page: no Westy, no search, nothing cached.
layout_header('Protection', $user, false, true);
?>
<link rel="stylesheet" href="assets/css/bitdefender.css?v=15">
<div class="bd-workspace">
  <p><a href="<?= e(mp_bd_workspace_url('computers', $clientId)) ?>">← Computers</a></p>
  <h1>Protection</h1>
  <?php if ($model !== null) bd_group_review_render($model);
  else echo '<p role="alert" class="alert">The live Bitdefender report could not be read. Open it again in a moment.</p>'; ?>
</div>
<?php
layout_footer(true);
