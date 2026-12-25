<?php
declare(strict_types=1);
/**
 * Asks Westy to look at one Bitdefender threat, or stops it. It only saves the wish: cron/westy_workflow.php does the work,
 * so nobody has to wait here. It always leads back to the page of that threat, never to an address from the request.
 */
require_once __DIR__ . '/../lib/auth.php';
require_once __DIR__ . '/../lib/bitdefender_workspace_store.php';
require_once __DIR__ . '/../lib/bitdefender_saved_status.php';
require_once __DIR__ . '/../lib/bitdefender_saved_view.php';
require_once __DIR__ . '/../lib/westy_threat_view.php';

enforce_https();
$user = require_login();
if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    header('Allow: POST');
    http_response_code(405);
    exit('POST required');
}
csrf_check();
if (!in_array((string)($user['role'] ?? ''), ['admin', 'tech'], true)) {
    http_response_code(403);
    exit('Unavailable');
}
$tenantId = tenant_require();
$action = $_POST['action'] ?? null;
$extra = ['start' => 'agent_id', 'stop' => 'id'][is_string($action) ? $action : ''] ?? null;
$given = array_keys($_POST);
$wanted = ['action', 'client_id', 'csrf', 'incident', $extra];
sort($given);
sort($wanted);
$number = static fn(mixed $value): int => is_string($value) && preg_match('/^[1-9][0-9]{0,9}$/D', $value) === 1 ? (int)$value : 0;
$ref = $_POST['incident'] ?? null;
$clientId = $number($_POST['client_id'] ?? null);
if ($extra === null || $given !== $wanted || $clientId === 0 || !mp_security_gateway_reference_valid($ref, 'incident')) {
    http_response_code(400);
    exit('Open the threat again and try once more.');
}
$st = tenant_prepare(db(), 'SELECT id, name, suite_customer_id FROM clients WHERE id = :client AND tenant_id = :tenant');
$st->execute(['client' => $clientId, 'tenant' => $tenantId]);
$client = $st->fetch() ?: null;
$raw = cfg('security_gateway', []);
$raw = is_array($raw) ? $raw : [];
$slug = (string)bd_deploy_tenant_slug(db(), $tenantId);
if ($client === null || !mp_bd_customer_uuid_valid($client['suite_customer_id']) || !westy_threat_enabled($slug, $raw) || !westy_threat_installed(db())) {
    http_response_code(404);
    exit('Threat not found.');
}
$chosen = $number($_POST[$extra]);
if ($action === 'stop') {
    // The number of an investigation counts only together with the threat it belongs to.
    $mine = in_array($chosen, array_map('intval', array_column(westy_threat_rows(db(), $clientId, $ref), 'id')), true);
    $ok = $mine && westy_threat_stop(db(), $chosen, $user);
    $said = $ok ? 'Westy stopped. A check that already runs on the computer still finishes.' : 'Westy was not stopped. It may be done already, or someone else asked for it.';
} else {
    // The incident's number is Milepost's own knowledge, never the form's. Unknown is fine: the job reads the threat itself.
    $saved = mp_bd_saved_read(db(), mp_bd_saved_source($slug, $raw), [$clientId], ['incidents'], time())[$clientId]['incidents'] ?? null;
    $incident = mp_bd_saved_usable($saved) && $saved['state'] === 'ok' ? array_column($saved['payload']['items'], null, 'incident_ref')[$ref] ?? null : null;
    // Bitdefender may have refused this threat since the button was drawn.
    $closed = westy_threat_live($clientId, $ref, time()) ?? '';
    $code = $closed !== '' ? $closed : ($chosen === 0 ? 'computer' : westy_threat_start(db(), $clientId, $ref, isset($incident['number']) ? (int)$incident['number'] : null, $chosen, (int)$user['id']));
    $ok = $code === '';
    $said = $closed !== '' ? westy_threat_reason_words($closed) : westy_threat_start_words($code);
}
westy_threat_notice_save($clientId, $ref, $ok, $said);
header('Location: ' . westy_threat_url($clientId, $ref) . '#westy-threat', true, 303);
