<?php
declare(strict_types=1);
require_once __DIR__ . '/../lib/render.php';
require_once __DIR__ . '/../lib/tenancy.php';
require_once __DIR__ . '/../lib/file_transfer.php';

enforce_https();
$user = current_user();
$agentId = filter_var($_GET['id'] ?? null, FILTER_VALIDATE_INT, ['options'=>['min_range'=>1]]);
if (!$user || $user['role'] !== 'admin' || !$agentId || ($_SERVER['REQUEST_METHOD'] ?? '') !== 'GET') {
    http_response_code(404);
    exit;
}
$tenant = tenant_require();
$agent = tenant_query(db(),'SELECT a.* FROM agents a JOIN clients c ON c.id=a.client_id AND c.tenant_id=?
    WHERE a.id=? AND a.is_archived=0 AND a.tenant_id=?',[$tenant,$agentId,$tenant])->fetch();
if (!$agent || mp_agent_platform($agent)!=='windows' || !ft_pilot_allows($tenant,$agentId)) {
    http_response_code(404);
    exit;
}
$name = $agent['display_name'] ?: $agent['hostname'];
$online = agent_is_online($agent);
layout_header('Files · '.$name, $user, sensitiveResponse: true, allowSensitiveLocalPolling: true);
?>
<link rel="stylesheet" href="assets/css/file-transfer.css?v=<?= e(MP_ASSET_VER) ?>">
<div id="ft-files" data-agent="<?= $agentId ?>" data-csrf="<?= e(csrf_token()) ?>">
  <?= mp_crumbs([['Back to computer', 'agent.php?id='.$agentId]]) ?>
  <div class="page-head ep-heading">
    <div class="ep-title-line"><h1 id="ft-name"><?= e($name) ?></h1>
      <span id="ft-presence" class="ep-presence<?= $online ? ' is-online' : '' ?>"><i></i><span><?= $online ? 'Online' : 'Offline' ?></span></span>
    </div>
  </div>
  <p id="ft-status" role="status" hidden></p>
  <div class="ft-cards">
    <form id="ft-send" class="card" method="post">
      <h2>Send a file</h2>
      <p>Send one file (up to 100 MB) to this computer. It lands in <?= e(FT_SEND_DIR) ?>, a folder only administrators can open. Milepost never opens or runs it. A file with the same name there is replaced.</p>
      <label>File<input type="file" id="ft-file" required></label>
      <label>Type this computer's name to confirm:<input type="text" id="ft-send-confirm" autocomplete="off" autocapitalize="off" spellcheck="false" required></label>
      <button type="submit" class="btn-primary" disabled>Send</button>
      <div id="ft-send-error" role="alert"></div>
    </form>
    <form id="ft-get" class="card" method="post">
      <h2>Get a file</h2>
      <p>Fetch one file (up to 100 MB) from this computer. Type its full path, like C:\Logs\app.log. Folders, shortcuts and password or key stores are never fetched. The copy is kept here for 24 hours, then deleted.</p>
      <label>Full path<input type="text" id="ft-path" placeholder="C:\Logs\app.log" autocomplete="off" autocapitalize="off" spellcheck="false" required></label>
      <label>Type this computer's name to confirm:<input type="text" id="ft-get-confirm" autocomplete="off" autocapitalize="off" spellcheck="false" required></label>
      <button type="submit" class="btn-primary" disabled>Get</button>
      <div id="ft-get-error" role="alert"></div>
    </form>
  </div>
  <section id="ft-history" class="card" aria-labelledby="ft-title">
    <h2 id="ft-title">Last 24 hours</h2>
    <p id="ft-empty" class="muted" hidden>No files sent or fetched in the last 24 hours.</p>
    <table class="grid" aria-labelledby="ft-title" hidden>
      <thead><tr><th>File</th><th>Requested by</th><th>Status</th><th>Action</th></tr></thead>
      <tbody></tbody>
    </table>
    <div id="ft-action-error" role="alert"></div>
  </section>
</div>
<script src="assets/js/sha256_stream.js?v=<?= e(MP_ASSET_VER) ?>"></script>
<script src="assets/js/file_transfer.js?v=<?= e(MP_ASSET_VER) ?>"></script>
<?php layout_footer(true); ?>
