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
$actor = mp_frontera_tunnel_staff_actor(require_login());
csrf_check();
$config = mp_frontera_tunnel_config();
if (!$actor || $actor['role'] !== 'admin' || !$config || !isset($config['fleet'])
    || !mp_frontera_tunnel_staff_post_origin($_SERVER, $config['viewer_origin'], false)
    || !in_array($_POST['disabled'] ?? '', ['0', '1'], true) || mp_fleet_fresh_claims() === null) {
    http_response_code(403);
    exit('A recent administrator sign-in through 8 West ID is required.');
}
foreach (['client_id', 'agent_id', 'revision'] as $key) {
    if (!is_string($_POST[$key] ?? null) || !ctype_digit($_POST[$key])) {
        http_response_code(400);
        exit;
    }
}
tenant_bind($actor['tenant_id']);
$id = (int)$_POST['agent_id'];
try {
    $confirmed = mp_fleet_change(db(), $config, $actor, (int)$_POST['client_id'], $id,
        $_POST['scope'] ?? '', (int)$_POST['revision'], $_POST['disabled'] === '1');
} catch (Throwable) {
    http_response_code(409);
    exit('Could not verify the change. Reload the computer page to check the current setting.');
}
if (!$confirmed) {
    http_response_code(503);
    exit('Frontera is off. The relay has not confirmed withdrawal. Verify active sessions and retry shutdown.');
}
header('Location: agent.php?id=' . $id . '&frontera_check=1', true, 303);
