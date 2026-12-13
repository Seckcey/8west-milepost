<?php
/** Loopback-only view of the real computer head against the launch fixture. */
declare(strict_types=1);

if (PHP_SAPI !== 'cli-server' || !str_starts_with(basename(dirname(__DIR__)), 'mp-frontera-')
    || ($_SERVER['REMOTE_ADDR'] ?? '') !== '127.0.0.1') {
    http_response_code(404);
    exit;
}

require_once __DIR__ . '/../lib/render.php';
require_once __DIR__ . '/../lib/computer_head.php';
require_once __DIR__ . '/../lib/frontera_access.php';
require_once __DIR__ . '/../lib/scripts.php';

$user = require_login();
security_headers();
$agent = db()->query('SELECT a.*, c.name AS client_name FROM agents a JOIN clients c ON a.client_id = c.id WHERE a.id = 31')->fetch();
$platform = ($_GET['platform'] ?? '') === 'macos' ? 'macos' : mp_agent_platform($agent);
if ($platform === 'windows' && in_array($user['role'], ['admin', 'tech'], true) && cfg('frontera', []) !== []) {
    $agent['frontera'] = mp_frontera_staff_status(db(), (int)$user['id'], tenant_require(), (int)$agent['client_id'], (int)$agent['id']);
}
?>
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Milepost Frontera test fixture</title>
  <link rel="stylesheet" href="assets/w365/w365.css">
  <link rel="stylesheet" href="assets/css/app.css">
  <link rel="stylesheet" href="assets/css/endpoint.css">
  <link rel="stylesheet" href="assets/css/computer.css">
</head>
<body>
<main class="container">
<div class="ep-workspace cp-workspace">
<?php mp_computer_head([
    'agent' => $agent,
    'platform' => $platform,
    'online' => agent_is_online($agent),
    'isAdmin' => $user['role'] === 'admin',
    'remoteDecision' => ['launch_allowed' => agent_is_online($agent) && !isset($_GET['rustdesk_setup'])],
    'csrf' => csrf_token(),
]); ?>
</div>
</main>
</body>
</html>
