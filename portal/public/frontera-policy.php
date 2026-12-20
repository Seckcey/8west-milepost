<?php
declare(strict_types=1);
require_once __DIR__ . '/../lib/render.php';
require_once __DIR__ . '/../lib/frontera_tunnel_staff.php';
require_once __DIR__ . '/../lib/frontera_switch.php';

security_headers();
header('Cache-Control: no-store');
if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST' || !mp_frontera_is_https()) {
    http_response_code(403);
    exit;
}
enforce_https();
csrf_check();
$config = mp_frontera_tunnel_config();
if (!isset($config['fleet'])) {
    http_response_code(403);
    exit;
}
$off = ($_POST['disabled'] ?? null) === '1';
if (!$off && ($_POST['disabled'] ?? null) !== '0') {
    http_response_code(400);
    exit;
}
// Emergency withdrawal is the only action here that may use the existing
// Milepost session without contacting ID. Re-read its active, local admin row.
// mp_fleet_change also locks and checks the actor, tenant and target together.
if ($off) {
    $uid = (int)($_SESSION['uid'] ?? 0);
    $user = $uid > 0 ? tenant_query(db(),
        "SELECT id,tenant_id,role FROM users WHERE tenant_id=? AND id=? AND role='admin' AND is_active=1 AND removed_at IS NULL",
        [$config['tenant_id'], $uid], $config['tenant_id'])->fetch(PDO::FETCH_ASSOC) : null;
    if (!$user) {
        http_response_code(403);
        exit;
    }
} else {
    $user = require_login();
}
$actor = mp_frontera_tunnel_staff_actor($user);
if (!$actor || $actor['role'] !== 'admin'
    || (!$off && (!mp_frontera_tunnel_staff_post_origin($_SERVER, $config['viewer_origin'], false)
        || mp_fleet_fresh_claims() === null))) {
    http_response_code(403);
    exit($off ? 'An administrator is required.' : 'A recent administrator sign-in through 8 West ID is required.');
}
foreach ($off ? ['client_id', 'agent_id'] : ['client_id', 'agent_id', 'revision'] as $key) {
    if (!is_string($_POST[$key] ?? null) || !ctype_digit($_POST[$key])) {
        http_response_code(400);
        exit;
    }
}
tenant_bind($actor['tenant_id']);
$id = (int)$_POST['agent_id'];
try {
    $confirmed = mp_fleet_change(db(), $config, $actor, (int)$_POST['client_id'], $id,
        $_POST['scope'] ?? '', $off ? 0 : (int)$_POST['revision'], $off);
} catch (Throwable) {
    http_response_code(409);
    exit('Could not verify the change. Reload the computer page to check the current setting.');
}
if (!$confirmed) {
    http_response_code(503);
    exit('Frontera is off. The relay has not confirmed withdrawal. Verify active sessions and retry shutdown.');
}
header('Location: agent.php?id=' . $id . '&frontera_check=1', true, 303);
