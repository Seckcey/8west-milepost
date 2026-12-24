<?php
declare(strict_types=1);
/**
 * Bitdefender's agent on one computer, for administrators: switch a module, collect its logs, uninstall it. The page opens at
 * once; what is on is read live, by its script (fragment=1) or with it (live=1). A submitted change reads it again before
 * anything is sent. While someone looks at logs they asked for, the page also moves that collection on.
 */
require_once __DIR__ . '/../lib/render.php';
require_once __DIR__ . '/../lib/bitdefender_agent_view.php';
require_once __DIR__ . '/../lib/bitdefender_agent_follow.php';

enforce_https();
$user = require_login();
$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
if (!in_array($method, ['GET', 'POST'], true)) {
    header('Allow: GET, POST');
    http_response_code(405);
    exit('Method not allowed');
}
header('Cache-Control: no-store, private');
$tenantId = tenant_require();
$admin = ($user['role'] ?? '') === 'admin';
$fragment = isset($_GET['fragment']);
$live = $fragment || isset($_GET['live']);
$raw = cfg('security_gateway', []);
$raw = is_array($raw) ? $raw : [];
$slug = (string)bd_deploy_tenant_slug(db(), $tenantId);
$parts = $admin ? mp_bd_agent_parts(db(), $slug, $raw) : [];
$agent = array_diff(array_keys($_GET), ['id', 'client', 'fragment', 'live']) === [] && ($_GET['fragment'] ?? '1') === '1' && ($_GET['live'] ?? '1') === '1'
    && $parts !== [] ? mp_bd_isolation_computer(db(), $_GET['id'] ?? null) : null;
if ($agent === null) {
    http_response_code(404);
    exit('Computer not found.');
}
$agentId = (int)$agent['id'];
$userId = (int)$user['id'];
$customer = (string)$agent['suite_customer_id'];
$record = mp_bd_isolation_record(db(), $slug, $raw, $agent);
$url = mp_bd_agent_page_url($agentId);
if ($fragment && ($_GET['client'] ?? null) !== (string)$agent['client_id']) {
    // The page around it has the name of the client the computer had when it was opened. Nothing of another one goes under that.
    security_headers();
    header('Content-Type: text/html; charset=utf-8');
    header('X-Milepost-Fragment: bitdefender-agent');
    mp_bd_agent_moved_render($agentId);
    exit;
}

if ($method === 'POST') {
    csrf_check();
    $action = $live ? null : mp_bd_agent_form($_POST, $_SESSION, $parts);
    if ($action === null) {
        http_response_code(400);
        exit('The form could not be verified. Nothing was sent.');
    }
    // Bitdefender can take a while to answer. The person's other pages must not wait for it.
    tenant_bind($tenantId);
    session_write_close();
    // The page may have been open while someone moved the computer to another client or linked it to another record.
    $notice = match (true) {
        $_POST['client'] !== (string)$agent['client_id'] => MP_BD_AGENT_OTHER_CLIENT,
        $record['ref'] === null => $record['why'],
        $_POST['record'] !== $record['ref'] => MP_BD_AGENT_MOVED,
        default => null,
    };
    if ($notice === null && $action === 'logs') {
        $notice = mp_bd_agent_logs_begin(db(), $user, $agent, $_POST['last']);
    } elseif ($notice === null) {
        $read = mp_bd_control_read($slug, $customer, $record['ref'], $raw);
        $plan = $read['ok'] && $action === 'module_change' && $_POST['module'] === 'edr_sensor' ? mp_bd_agent_plan($slug, $customer, $raw, $read['data']['modules']) : null;
        $notice = $read['ok'] ? mp_bd_agent_refusal($read['data'], $agent, $plan, $_POST)
            : 'Milepost could not read from Bitdefender how this computer is now. Nothing was sent. Try again.';
        $change = $action === 'module_change' ? ['kind' => 'set_module', 'request' => ['module' => $_POST['module'], 'enabled' => $_POST['enabled'] === '1']] : ['kind' => 'uninstall', 'request' => []];
        // The list of computers may have been refreshed while Bitdefender was asked.
        if ($notice === null && !mp_bd_agent_record_same(db(), $slug, $raw, $agent, $record['ref'])) $notice = MP_BD_AGENT_MOVED;
        if ($notice === null && $action === 'uninstall') {
            // Whether it may go can change until this moment: an installation, an order or a replacement may have begun meanwhile.
            $sent = mp_bd_agent_known(db(), $agent, ['uninstall'], $record)['uninstall'];
            $check = mp_bd_uninstall_check(db(), $agent, $raw, $record['ref']);
            $why = mp_bd_agent_uninstall_refusal($read['data'], $agent, $check, $sent);
            if ($why === '' && $_POST['successor'] !== mp_bd_agent_successor($check)) $why = MP_BD_AGENT_OTHER_SUCCESSOR;
            $notice = $why === '' ? null : "$why Nothing was sent.";
        }
        if ($notice === null) {
            $answer = mp_bd_action_ask(db(), $slug, $raw, $user, ['client' => ['id' => (int)$agent['client_id'], 'suite_customer_id' => $customer], 'agent_id' => $agentId,
                'subject' => mp_bd_isolation_name($agent), 'target_ref' => $record['ref'], 'form' => $_POST['form'],
                'request' => ['computer_name' => $read['data']['computer']['name']] + $change['request']] + $change);
            // What came of a saved request is on the page itself, except when the same form was sent before.
            $notice = $answer['row'] === null || ($answer['again'] ?? false) ? $answer['text'] : null;
        }
    }
    bd_session_reopen(db(), $user, ['admin']);
    if ($notice !== null) $_SESSION['bd_agent_notice'] = ['tenant' => $tenantId, 'agent' => $agentId, 'text' => $notice];
    header('Location: ' . $url, true, 303);
    exit;
}

$known = mp_bd_agent_known(db(), $agent, $parts, $record, $userId);
$csrf = csrf_token();
$control = $refusal = $plan = null;
if ($live) {
    tenant_bind($tenantId);
    session_write_close();
    foreach (['module', 'uninstall'] as $part) {
        if ($known[$part] !== null && mp_bd_action_open($known[$part])) mp_bd_action_check(db(), $slug, $raw, $known[$part]);
    }
    // In the name of who asked, so only for them. For everyone else the background job goes on with it.
    foreach (['logs', 'removal'] as $part) {
        if ($known[$part] !== null && $known[$part]['ended_at'] === null && (int)$known[$part]['requested_by'] === $userId) {
            mp_bd_agent_work_step(db(), $known[$part], mp_bd_agent_logs_collect(db(), $slug, $raw));
        }
    }
    $known = mp_bd_agent_known(db(), $agent, $parts, $record, $userId);
    // While something is under way only that is asked for, every few seconds. The computer itself is read once it is over.
    if (mp_bd_agent_waiting($known)) {
        $control = [];
    } elseif ($record['ref'] !== null && !mp_bd_agent_gone($known)) {
        $read = mp_bd_control_read($slug, $customer, $record['ref'], $raw);
        $control = $read['ok'] ? $read['data'] : null;
        if ($control !== null && in_array('modules', $parts, true)) $plan = mp_bd_agent_plan($slug, $customer, $raw, $control['modules']);
        if (!$read['ok']) {
            http_response_code(503);
            $refusal = MP_BD_ACTION_REASONS[$read['reason'] ?? ''] ?? 'Milepost could not read this from Bitdefender just now. Try again in a moment.';
        }
    }
    bd_session_reopen(db(), $user, ['admin']);
}
if (mp_bd_agent_uninstall_sent($known['uninstall'])) $record['named'] = mp_bd_isolation_named_seen(db(), $slug, $raw, $agent);
$model = ['agent' => $agent, 'parts' => $parts, 'record' => $record, 'known' => $known, 'live' => $control, 'refusal' => $refusal, 'plan' => $plan,
    // Also without Bitdefender's answer once it is uninstalled: what comes next depends on it.
    'check' => in_array('uninstall', $parts, true) && ($live || mp_bd_agent_gone($known))
        ? mp_bd_uninstall_check(db(), $agent, $raw, $record['ref'] ?? $known['uninstall']['target_ref'] ?? null) : null,
    'logs_refusal' => $live && in_array('logs', $parts, true) ? mp_bd_agent_work_refusal(mp_bd_agent_work_agent(db(), $agentId, false), 'logs') : '',
    'asking' => !$live && ($record['ref'] !== null || mp_bd_agent_again($known, $userId) !== null), 'user' => $userId, 'csrf' => $csrf, 'now' => time()];
if ($fragment) {
    security_headers();
    header('Content-Type: text/html; charset=utf-8');
    header('X-Milepost-Fragment: bitdefender-agent');
    mp_bd_agent_render($model);
    exit;
}
$notice = $_SESSION['bd_agent_notice'] ?? null;
$notice = is_array($notice) && ($notice['tenant'] ?? null) === $tenantId && ($notice['agent'] ?? null) === $agentId ? (string)$notice['text'] : null;
if ($notice !== null) unset($_SESSION['bd_agent_notice']);
layout_header('Bitdefender on a computer', $user);
?>
<link rel="stylesheet" href="assets/css/bitdefender.css?v=18">
<div class="bd-workspace">
  <p><a href="agent.php?id=<?= $agentId ?>">← <?= e(mp_bd_isolation_name($agent)) ?></a></p>
  <h1>Bitdefender on <?= e(mp_bd_isolation_name($agent)) ?></h1>
  <p class="bd-subtitle"><?= e((string)$agent['client_name']) ?></p>
  <?php if ($notice !== null): ?><p class="bd-notice" role="alert"><?= e($notice) ?></p><?php endif; ?>
  <p class="sr-only" aria-live="polite" data-bd-announce></p>
<?php mp_bd_agent_render($model); ?>
</div>
<script src="assets/js/bitdefender-action.js?v=<?= e(MP_ASSET_VER) ?>" defer></script>
<?php
layout_footer();
