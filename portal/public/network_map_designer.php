<?php
/** Administrator-only network map designer page. */
declare(strict_types=1);
require_once __DIR__ . '/../lib/render.php';
require_once __DIR__ . '/../lib/help_page.php';
require_once __DIR__ . '/../lib/client_dashboard.php';
require_once __DIR__ . '/../lib/network_map_store.php';
require_once __DIR__ . '/../lib/network_map_edits_store.php';
require_once __DIR__ . '/../lib/network_map_presentation.php';
enforce_https();

$fragment = ($_GET['part'] ?? null) === 'canvas';
$query = $_GET;
if ($fragment) unset($query['part']);
$clientId = client_dashboard_requested_id($query);
$canonical = 'id=' . $clientId . ($fragment ? '&part=canvas' : '');
if (($_SERVER['QUERY_STRING'] ?? '') !== $canonical) $clientId = null;
$user = require_admin($clientId === null ? null : 'network_map_designer.php?id=' . $clientId);
security_headers();
header('Cache-Control: private, no-store');
$client = $clientId === null ? null : client_dashboard_find_client(db(), $clientId);
if ($client === null) {
    http_response_code(404);
    exit('Not found.');
}
$tenantId = tenant_require();
$current = network_map_for_page(db(), $tenantId, $clientId);
$notice = null;
if ($current['state'] === 'ready') {
    try {
        $map = network_map_apply_edits($current['map'], network_map_edits_for_page(db(), $tenantId, $clientId));
    } catch (NetworkMapEditRefused $e) {
        $notice = $e->getMessage();
    }
} else {
    $notice = $current['state'] === 'building' ? network_map_building_message()['body'] : 'The network map is unavailable. Try again later.';
}
if ($notice !== null) {
    if ($fragment) { http_response_code(503); exit(e($notice)); }
    layout_header('Network map designer', $user, false);
    mp_page_head('Network map designer', ['summary' => $client['name']]);
    echo '<p role="status">', e($notice), '</p>';
    layout_footer();
    exit;
}

/** The initial drawing and every authenticated refresh share one self-contained selection model. */
function network_map_designer_canvas(array $current, array $map, int $clientId): void
{
    $newSince = network_map_new_since($current, $map);
    $links = [];
    foreach ($map['links'] as $link) {
        $links[$link['key']] = ['media' => network_map_display_media($link), 'class' => $link['class'],
            'manual' => !empty($link['manual']), 'confirmed' => !empty($link['confirmed_by_person'])];
    }
    $names = array_column($map['nodes'], 'name', 'key');
    ?>
    <figure id="nm-designer-canvas" data-client-id="<?= $clientId ?>" data-map-version="<?= (int)$current['map_version'] ?>"
            data-locked="<?= $map['edits']['locked'] ? '1' : '0' ?>"
            data-names="<?= e(json_encode($names, JSON_THROW_ON_ERROR)) ?>" data-links="<?= e(json_encode($links, JSON_THROW_ON_ERROR)) ?>">
      <?php if ($map['nodes']): ?>
        <?php render_network_map_svg($map, MP_NETWORK_MAP_VIEW_WIDE, 'wide', 'Network map', $newSince, true, ['designer' => true]); ?>
      <?php else: // Keep a drop target even after the last visible device is removed. ?>
        <svg class="nm-svg is-wide" viewBox="0 0 1076 480" role="group" aria-label="Empty network map"
             data-nm-node-w="<?= MP_NETWORK_MAP_VIEW_WIDE['node_w'] ?>" data-nm-node-h="<?= MP_NETWORK_MAP_VIEW_WIDE['node_h'] ?>"></svg>
      <?php endif; ?>
      <?php render_network_map_legend($map, $newSince); ?>
    </figure>
    <?php
}

if ($fragment) {
    network_map_designer_canvas($current, $map, $clientId);
    exit;
}
layout_header('Network map designer', $user, false);
?>
<link rel="stylesheet" href="assets/css/network-map-designer.css?v=<?= e(MP_ASSET_VER) ?>">
<div id="nm-designer" data-csrf="<?= e(csrf_token()) ?>" data-label-limit="<?= MP_NETWORK_MAP_LABEL_MAX ?>"
     data-media="<?= e(json_encode(array_map(static fn(array $kind): string => $kind['label'], MP_NETWORK_MAP_MEDIA_KINDS), JSON_THROW_ON_ERROR)) ?>">
  <?php mp_page_head('Network map designer', ['summary' => $client['name'], 'actions' => static function () use ($clientId, $user): void { ?>
    <?= mp_help_link($user, 'mp-network-map-design', newTab: true) ?>
    <a class="btn-ghost" href="<?= e(network_integrations_return_path($clientId)) ?>#network-diagram">Back</a>
    <a class="btn-ghost" href="network_map_view.php?id=<?= $clientId ?>" target="_blank" rel="noopener">View map</a>
  <?php }]); ?>
  <div class="nm-design-bar" role="group" aria-label="Map controls">
    <button type="button" id="nm-connect" aria-pressed="false">Connect</button>
    <button type="button" id="nm-lock"><?= $map['edits']['locked'] ? 'Unlock layout' : 'Lock layout' ?></button>
    <button type="button" id="nm-reset">Reset layout</button>
    <button type="button" id="nm-review">Mark reviewed</button>
    <button type="button" id="nm-zoom-in">Zoom in</button>
    <button type="button" id="nm-zoom-out">Zoom out</button>
    <button type="button" id="nm-fit">Fit</button>
    <div id="nm-designer-status" role="status" aria-atomic="true" data-state="saved">All changes saved</div>
  </div>
  <?php render_network_map_symbols(); ?>
  <div class="nm-design-grid">
    <section id="nm-palette" aria-labelledby="nm-palette-title">
      <h2 id="nm-palette-title">Add a device</h2>
      <p>Drag onto the map or press Enter to add at the centre.</p>
      <div class="nm-palette-items">
      <?php foreach (MP_NETWORK_MAP_NODE_TYPES as $type => $definition): $picture = network_map_device_image_url($type); ?>
        <button type="button" draggable="true" data-nm-palette-type="<?= e($type) ?>">
          <?php if ($picture !== null): ?>
            <img src="<?= e($picture) ?>" width="36" height="36" alt="" draggable="false">
          <?php else: ?>
            <svg width="28" height="28" viewBox="0 0 16 16" aria-hidden="true"><use class="nm-icon" href="#nm-icon-<?= e($type) ?>"/></svg>
          <?php endif; ?>
          <span><?= e($definition['label']) ?></span>
        </button>
      <?php endforeach; ?>
      </div>
    </section>
    <?php network_map_designer_canvas($current, $map, $clientId); ?>
    <section id="nm-inspector" aria-label="Selection">
      <h2>Details</h2>
      <p>Select a device or link to edit it. Drag the background to pan.</p>
    </section>
  </div>
</div>
<script src="assets/js/network_map_designer.js?v=<?= e(MP_ASSET_VER) ?>" defer></script>
<?php layout_footer(); ?>
