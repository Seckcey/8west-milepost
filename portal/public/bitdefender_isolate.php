<?php
declare(strict_types=1);
/**
 * Cut one computer off the network through Bitdefender, or reconnect it. The page opens at once; whether the computer is cut
 * off is read live, by its script (fragment=1) or with it (live=1). A submitted request reads it again before anything is sent.
 */
require_once __DIR__ . '/../lib/render.php';
require_once __DIR__ . '/../lib/bitdefender_isolation.php';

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
$fragment = isset($_GET['fragment']);
$live = $fragment || isset($_GET['live']);
$raw = cfg('security_gateway', []);
$raw = is_array($raw) ? $raw : [];
$slug = (string)bd_deploy_tenant_slug(db(), $tenantId);
$agent = array_diff(array_keys($_GET), ['id', 'fragment', 'live']) === [] && ($_GET['fragment'] ?? '1') === '1' && ($_GET['live'] ?? '1') === '1'
    && mp_bd_actions_config($slug, $raw, 'isolation') !== null ? mp_bd_isolation_computer(db(), $_GET['id'] ?? null) : null;
if ($agent === null) {
    http_response_code(404);
    exit('Computer not found.');
}
$agentId = (int)$agent['id'];
$admin = $user['role'] === 'admin';
$record = mp_bd_isolation_record(db(), $slug, $raw, $agent);
$url = mp_bd_isolation_url($agentId);

if ($method === 'POST') {
    csrf_check();
    if (!$admin) {
        http_response_code(403);
        exit('Administrator access required');
    }
    $kind = mp_bd_isolation_form($_POST, $_SESSION);
    if ($kind === null || $live) {
        http_response_code(400);
        exit('The form could not be verified. Nothing was sent.');
    }
    // Bitdefender can take a while to answer. The person's other pages must not wait for it.
    tenant_bind($tenantId);
    session_write_close();
    $notice = $record['why'];
    if ($record['ref'] !== null) {
        $read = mp_bd_control_read($slug, (string)$agent['suite_customer_id'], $record['ref'], $raw);
        $notice = $read['ok'] ? mp_bd_isolation_refusal($kind, $read['data'], $agent, $_POST)
            : 'Milepost could not read from Bitdefender whether this computer is cut off. Nothing was sent. Try again.';
        // The list of computers may have been refreshed while Bitdefender was asked.
        if ($notice === null && mp_bd_isolation_ref(db(), $agentId) !== $record['ref']) $notice = MP_BD_ISOLATION_MOVED;
        if ($notice === null) {
            $answer = mp_bd_action_ask(db(), $slug, $raw, $user, ['kind' => $kind, 'client' => ['id' => (int)$agent['client_id'], 'suite_customer_id' => $agent['suite_customer_id']],
                'agent_id' => $agentId, 'subject' => mp_bd_isolation_name($agent), 'target_ref' => $record['ref'], 'form' => $_POST['form'], 'request' => ['computer_name' => $read['data']['computer']['name']]]);
            // What came of a saved request is on the page itself, except when the same form was sent before.
            $notice = $answer['row'] === null || ($answer['again'] ?? false) ? $answer['text'] : null;
        }
    }
    bd_session_reopen(db(), $user, ['admin']);
    if ($notice !== null) $_SESSION['bd_isolate_notice'] = ['tenant' => $tenantId, 'agent' => $agentId, 'text' => $notice];
    header('Location: ' . $url, true, 303);
    exit;
}

// A request for the record it was linked to before says nothing about this one.
$row = $record['ref'] === null ? null : mp_bd_action_latest(db(), $agentId, MP_BD_ISOLATION_KINDS, $record['ref']);
$csrf = csrf_token();
$control = $refusal = null;
if ($live && $record['ref'] !== null) {
    tenant_bind($tenantId);
    session_write_close();
    if ($row !== null && mp_bd_action_open($row)) $row = mp_bd_action_check(db(), $slug, $raw, $row);
    // While Bitdefender works on it only the receipt is asked for, every few seconds. The computer itself is read once that is over.
    $read = mp_bd_isolation_waiting($row) ? null : mp_bd_control_read($slug, (string)$agent['suite_customer_id'], $record['ref'], $raw);
    bd_session_reopen(db(), $user);
    if ($read === null) {
        $control = [];
    } elseif ($read['ok']) {
        $control = $read['data'];
        // Reconnected in GravityZone: Milepost's own record follows what Bitdefender says.
        if ($control['computer']['isolated'] === false && ($row === null || !mp_bd_action_open($row))) mp_bd_action_isolation_seen(db(), $record['ref'], false);
    } else {
        http_response_code(503);
        $refusal = isset(MP_BD_ACTION_REASONS[$read['reason'] ?? '']) ? MP_BD_ACTION_REASONS[$read['reason']] : 'Milepost could not read this from Bitdefender just now. Try again in a moment.';
    }
}
$model = ['agent' => $agent, 'record' => $record, 'row' => $row, 'live' => $control, 'refusal' => $refusal, 'admin' => $admin, 'csrf' => $csrf, 'now' => time()];
if ($fragment) {
    security_headers();
    header('Content-Type: text/html; charset=utf-8');
    header('X-Milepost-Fragment: bitdefender-isolation');
    mp_bd_isolation_render($model);
    exit;
}
$notice = $_SESSION['bd_isolate_notice'] ?? null;
$notice = is_array($notice) && ($notice['tenant'] ?? null) === $tenantId && ($notice['agent'] ?? null) === $agentId ? (string)$notice['text'] : null;
if ($notice !== null) unset($_SESSION['bd_isolate_notice']);
layout_header('Cut off from the network', $user);
?>
<link rel="stylesheet" href="assets/css/bitdefender.css?v=17">
<div class="bd-workspace">
  <p><a href="agent.php?id=<?= $agentId ?>">← <?= e(mp_bd_isolation_name($agent)) ?></a></p>
  <h1>Network of <?= e(mp_bd_isolation_name($agent)) ?></h1>
  <p class="bd-subtitle"><?= e((string)$agent['client_name']) ?></p>
  <?php if ($notice !== null): ?><p class="bd-notice" role="alert"><?= e($notice) ?></p><?php endif; ?>
  <p class="sr-only" aria-live="polite" data-bd-announce></p>
<?php mp_bd_isolation_render($model); ?>
</div>
<script src="assets/js/bitdefender-action.js?v=<?= e(MP_ASSET_VER) ?>" defer></script>
<?php
layout_footer();
