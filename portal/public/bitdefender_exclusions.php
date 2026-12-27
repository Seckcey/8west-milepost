<?php
declare(strict_types=1);
/** Every alert that Bitdefender no longer reports, read live from Bitdefender, also what someone added there by hand. An administrator removes the ones made here. */
require_once __DIR__ . '/../lib/render.php';
require_once __DIR__ . '/../lib/bitdefender_workspace_store.php';
require_once __DIR__ . '/../lib/bitdefender_exclusions.php';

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
$raw = cfg('security_gateway', []);
$raw = is_array($raw) ? $raw : [];
$slug = (string)bd_deploy_tenant_slug(db(), $tenantId);
if (!in_array($_GET, [[], ['fragment' => '1'], ['live' => '1']], true) || mp_bd_actions_config($slug, $raw, 'exclusions') === null) {
    http_response_code(404);
    exit('Unavailable');
}
$admin = $user['role'] === 'admin';
$clients = mp_bd_workspace_clients(db());
$names = array_column($clients, 'name', 'suite_customer_id');

if ($method === 'POST') {
    csrf_check();
    if (!$admin) {
        http_response_code(403);
        exit('Administrator access required');
    }
    if ($_GET !== [] || !mp_security_gateway_keys_exact($_POST, ['csrf', 'form', 'rule_ref']) || !mp_bd_action_form_valid($_POST['form']) || !mp_security_gateway_reference_valid($_POST['rule_ref'], 'exclusion')) {
        http_response_code(400);
        exit('The form could not be verified. Nothing was changed.');
    }
    tenant_bind($tenantId);
    session_write_close();
    $read = mp_bd_exclusions_read($slug, $raw);
    $rule = $read['ok'] ? array_column($read['data'], null, 'rule_ref')[$_POST['rule_ref']] ?? null : null;
    if ($rule !== null && mp_bd_exclusion_removable($rule, $names)) {
        $about = array_values(array_filter($clients, static fn(array $client): bool => in_array($client['suite_customer_id'], $rule['customers'], true)));
        $answer = mp_bd_action_ask(db(), $slug, $raw, $user, ['kind' => 'exclusion_remove', 'client' => $about[0] ?? null, 'agent_id' => null, 'subject' => $rule['alert'],
            'target_ref' => $rule['rule_ref'], 'form' => $_POST['form'], 'request' => ['alert' => $rule['alert'], 'customers' => $rule['customers'], 'client_ids' => array_map('intval', array_column($about, 'id')), 'other_companies' => $rule['other_companies']]]);
        $notice = ['ok' => $answer['ok'], 'text' => $answer['text']];
    } else {
        $notice = ['ok' => false, 'text' => match (true) {
            // Trying again does not help when Bitdefender doesn't allow it.
            !$read['ok'] => ($read['reason'] ?? '') === 'refused_right' ? MP_BD_ACTION_REASONS['refused_right'] . ' Nothing was changed.'
                : 'Milepost could not read the exclusions from Bitdefender. Nothing was changed. Try again.',
            $rule === null => MP_BD_ACTION_REASONS['exclusion_not_listed'],
            !$rule['ours'] => MP_BD_ACTION_REASONS['exclusion_not_ours'],
            default => 'This exclusion is also for a client that is not in Milepost. Nothing was changed. Remove it in GravityZone.',
        }];
    }
    bd_session_reopen(db(), $user, ['admin']);
    $_SESSION['bd_exclusion_notice'] = ['tenant' => $tenantId] + $notice;
    header('Location: bitdefender_exclusions.php', true, 303);
    exit;
}

$csrf = csrf_token();
$rules = $refusal = null;
$threats = mp_bd_incidents_config($slug, $raw) !== null;   // a switch of its own: without it there is no page of a threat
if ($_GET !== []) {
    tenant_bind($tenantId);
    session_write_close();
    $read = mp_bd_exclusions_read($slug, $raw);
    bd_session_reopen(db(), $user);
    if ($read['ok']) $rules = $read['data'];
    else {
        http_response_code(503);
        $refusal = isset(MP_BD_ACTION_REASONS[$read['reason'] ?? '']) ? MP_BD_ACTION_REASONS[$read['reason']] : 'Milepost could not read the exclusions from Bitdefender just now.';
    }
}
$model = ['rules' => $rules, 'refusal' => $refusal, 'names' => $names, 'admin' => $admin, 'csrf' => $csrf, 'now' => time(), 'threats' => $threats,
    'open' => mp_bd_actions_unsettled(db(), MP_BD_EXCLUSION_KINDS)];
if (isset($_GET['fragment'])) {
    security_headers();
    header('Content-Type: text/html; charset=utf-8');
    header('X-Milepost-Fragment: bitdefender-exclusions');
    mp_bd_exclusions_render($model);
    exit;
}
$notice = $_SESSION['bd_exclusion_notice'] ?? null;
$notice = is_array($notice) && ($notice['tenant'] ?? null) === $tenantId ? $notice : null;
if ($notice !== null) unset($_SESSION['bd_exclusion_notice']);
layout_header('Excluded alerts', $user);
?>
<link rel="stylesheet" href="assets/css/bitdefender.css?v=19">
<div class="bd-workspace">
  <p><a href="<?= e(mp_bd_workspace_url($threats ? 'threats' : 'computers')) ?>">← <?= $threats ? 'Threats' : 'Protection' ?></a></p>
  <h1>Excluded alerts</h1>
  <p class="bd-subtitle">Alerts that Bitdefender's EDR is asked not to turn into threats.</p>
  <?php if ($notice !== null): ?><p class="bd-notice" role="<?= $notice['ok'] ? 'status' : 'alert' ?>"><?= e((string)$notice['text']) ?></p><?php endif; ?>
  <p class="sr-only" aria-live="polite" data-bd-announce></p>
<?php mp_bd_exclusions_render($model); ?>
</div>
<script src="assets/js/bitdefender-action.js?v=<?= e(MP_ASSET_VER) ?>" defer></script>
<?php
layout_footer();
