<?php
/** Printable, read-only network map for one client in the administrator's workspace. */
declare(strict_types=1);
require_once __DIR__ . '/../lib/render.php';
require_once __DIR__ . '/../lib/help_page.php';
require_once __DIR__ . '/../lib/client_dashboard.php';
require_once __DIR__ . '/../lib/network_map_store.php';
require_once __DIR__ . '/../lib/network_map_edits_store.php';
require_once __DIR__ . '/../lib/network_map_presentation.php';
enforce_https();

$clientId = client_dashboard_requested_id($_GET, $_SERVER['QUERY_STRING'] ?? null);
$user = require_admin($clientId === null ? null : 'network_map_view.php?id=' . $clientId);
$client = $clientId === null ? null : client_dashboard_find_client(db(), $clientId);
if ($client === null) http_response_code(404);
// Keep the printable response free of chat forms and tokens, including in the shared footer.
layout_header('Network map', $user, false, true);
if ($client === null) {
    mp_page_head('Network map unavailable');
    layout_footer(true);
    exit;
}
$tenantId = tenant_require();
$current = network_map_for_page(db(), $tenantId, $clientId);
?>
<div class="nm-view">
  <?php mp_page_head('Network map', ['summary' => $client['name'], 'actions' => static function () use ($clientId, $user): void { ?>
    <?= mp_help_link($user, 'mp-network-map', newTab: true) ?>
    <a class="btn-ghost" href="<?= e(network_integrations_return_path($clientId)) ?>#network-diagram">Back to Network</a>
  <?php }]); ?>
  <?php if ($current['state'] === 'unavailable'): ?>
    <p role="status">The network map is unavailable. Try again later.</p>
  <?php else:
      try {
          $edits = $current['state'] === 'ready' ? network_map_edits_for_page(db(), $tenantId, $clientId) : [];
          render_network_map_card($current, null, $clientId, $edits);
      } catch (NetworkMapEditRefused $e) {
          echo '<p role="status">', e($e->getMessage()), '</p>';
      }
  endif; ?>
</div>
<?php layout_footer(true); ?>
