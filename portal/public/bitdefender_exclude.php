<?php
declare(strict_types=1);
/**
 * Exclude one alert that Milepost's own Agent set off. The threat is read again, here and when the form comes back: the
 * alert's name is taken from Bitdefender's answer, never from the form or the address.
 */
require_once __DIR__ . '/../lib/render.php';
require_once __DIR__ . '/../lib/bitdefender_workspace_store.php';
require_once __DIR__ . '/../lib/bitdefender_exclusions.php';

enforce_https();
$user = require_login();
if (($user['role'] ?? '') !== 'admin') {
    http_response_code(403);
    exit('Administrator access required');
}
$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
if (!in_array($method, ['GET', 'POST'], true)) {
    header('Allow: GET, POST');
    http_response_code(405);
    exit('Method not allowed');
}
header('Cache-Control: no-store, private');
$tenantId = tenant_require();
$ref = $_GET['incident'] ?? null;
$raw = cfg('security_gateway', []);
$raw = is_array($raw) ? $raw : [];
$slug = (string)bd_deploy_tenant_slug(db(), $tenantId);
$clientId = mp_security_gateway_keys_exact($_GET, ['client_id', 'incident']) && mp_security_gateway_reference_valid($ref, 'incident') && is_string($_GET['client_id'])
    && preg_match('/^[1-9][0-9]{0,9}$/D', $_GET['client_id']) === 1 && mp_bd_actions_config($slug, $raw, 'exclusions') !== null
    && mp_bd_incidents_config($slug, $raw) !== null ? (int)$_GET['client_id'] : 0;
$clients = $clientId > 0 ? mp_bd_exclusion_clients(db(), $slug, $raw, $clientId) : [];
if (!isset($clients[$clientId])) {
    http_response_code(404);
    exit('Threat not found.');
}
$chosen = [$clientId => $clients[$clientId]];
$error = null;
if ($method === 'POST') {
    csrf_check();
    $chosen = mp_bd_exclusion_form($_POST, $clients);
    if ($chosen === null) {
        http_response_code(400);
        exit('The form could not be verified. Nothing was changed.');
    }
    if ($chosen === []) $error = 'Choose at least one client.';
    if (count($chosen) > MP_BD_EXCLUSION_CLIENTS) $error = 'Choose at most ' . MP_BD_EXCLUSION_CLIENTS . ' clients.';
}
$csrf = csrf_token();
// Bitdefender can take many seconds to answer. The person's other pages must not wait for it.
tenant_bind($tenantId);
session_write_close();
$read = mp_bd_incident_read($slug, $clients[$clientId]['suite_customer_id'], $ref, $raw);
$alerts = $read['ok'] ? mp_bd_exclusion_alerts($read['data']) : [];
$notice = null;
if ($method === 'POST' && $error === null && $read['ok']) {
    $alert = $alerts[$_POST['alert']] ?? null;
    if ($alert === null) $error = 'Choose one of the alerts.';
    else {
        $answer = mp_bd_action_ask(db(), $slug, $raw, $user, ['kind' => 'exclusion_add', 'client' => reset($chosen), 'agent_id' => null, 'subject' => $alert, 'target_ref' => '', 'form' => $_POST['form'],
            'request' => ['alert' => $alert, 'customers' => array_column($chosen, 'suite_customer_id'), 'client_ids' => array_keys($chosen)]]);
        $notice = ['ok' => $answer['ok'], 'text' => $answer['text']];
    }
}
bd_session_reopen(db(), $user, ['admin']);
if ($notice !== null) {
    $_SESSION['bd_exclusion_notice'] = ['tenant' => $tenantId] + $notice;
    header('Location: bitdefender_exclusions.php', true, 303);
    exit;
}
if (!$read['ok']) http_response_code(503);
// Drawn as a secret page, like the threat itself: no other script beside what Bitdefender reports.
layout_header('Exclude an alert', $user, false, true);
?>
<link rel="stylesheet" href="assets/css/bitdefender.css?v=19">
<div class="bd-workspace">
  <p><a href="<?= e(mp_bd_threat_url($clientId, $ref)) ?>">← Threat</a></p>
  <h1>Exclude an alert</h1>
  <p class="bd-subtitle">From a threat at <?= e($clients[$clientId]['name']) ?></p>
  <?php if ($error !== null): ?><p class="bd-notice" role="alert"><?= e($error) ?></p><?php endif; ?>
  <?php if (!$read['ok']): ?><p class="bd-notice" role="alert">Milepost could not read this threat from Bitdefender just now. Nothing was changed. Open this page again in a moment.</p>
  <?php elseif ($alerts === []): ?><p class="bd-notice"><?= e(mp_bd_exclusion_none($read['data'])) ?></p>
  <?php else: mp_bd_exclude_render(['alerts' => $alerts, 'clients' => $clients, 'clientId' => $clientId, 'incident' => $ref, 'chosen' => array_keys($chosen), 'csrf' => $csrf, 'warning' => mp_bd_exclusion_warning($read['data'])]); endif; ?>
</div>
<script src="assets/js/bitdefender-action.js?v=<?= e(MP_ASSET_VER) ?>" defer></script>
<?php
layout_footer(true);
