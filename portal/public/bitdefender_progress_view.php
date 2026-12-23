<?php
declare(strict_types=1);
require_once __DIR__ . '/../lib/render.php';
require_once __DIR__ . '/../lib/help_page.php';
require_once __DIR__ . '/../lib/bitdefender_progress.php';

// Show installation progress in a standalone window.
enforce_https();
$id = client_dashboard_positive_id($_GET['id'] ?? null);
$since = client_dashboard_positive_id($_GET['since'] ?? null);
$query = http_build_query(['id' => $id, 'since' => $since]);
$user = require_login('bitdefender_progress_view.php?' . $query);
security_headers();
header('Cache-Control: no-store');
if (!in_array($user['role'], ['admin', 'tech'], true)) {
    http_response_code(403);
    exit('Only an admin or technician can view installation progress.');
}
if ($_SERVER['REQUEST_METHOD'] !== 'GET') {
    header('Allow: GET');
    http_response_code(405);
    exit('Method not allowed.');
}
$tenant = tenant_require();
session_write_close();
if (!$id || (isset($_GET['since']) && !$since) || !bd_progress_computer(db(), $id, $tenant)) {
    http_response_code(404);
    exit('Computer not found.');
}
?>
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Bitdefender installation progress</title>
  <link rel="stylesheet" href="assets/css/bitdefender-progress.css?v=<?= e(MP_ASSET_VER) ?>">
  <script defer src="assets/js/bitdefender-progress.js?v=<?= e(MP_ASSET_VER) ?>"></script>
</head>
<body>
  <main data-progress-url="bitdefender_progress.php?<?= e($query) ?>">
    <header>
      <h1>Bitdefender installation</h1>
      <?= mp_help_link($user, 'mp-bitdefender-install', newTab: true) ?>
    </header>
    <p id="bd-status" role="status">Checking installation progress…</p>
    <p id="bd-detail"></p>
    <p id="bd-open" hidden><a href="agent.php?id=<?= (int)$id ?>&amp;tab=actions#bitdefender-deploy" target="_blank" rel="noopener">Open this computer</a></p>
    <ol id="bd-steps"></ol>
    <details hidden><summary>Installation history</summary><ul id="bd-history"></ul></details>
  </main>
</body>
</html>
