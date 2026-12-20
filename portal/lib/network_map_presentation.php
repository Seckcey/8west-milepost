<?php
/**
 * The automatic network map on a client's network page: plain SVG drawn on the server, a legend and
 * the same facts as a text list. No library or outside script draws it.
 *
 * Every icon, line pattern and legend entry comes from network_map_types.php. The drawing and the
 * legend both call network_map_link_dash() and use the same icon symbols, so they cannot disagree. The
 * legend lists only what this map draws, with "Show all" for the full set. Line types differ by dash
 * pattern as well as colour, and every marker is also written out in words.
 *
 * Positions come from snmp_topology_layout(), the same deterministic grid layout and line routing as
 * the SNMP diagram. Every string shown came from the saved map, where device text is already cleaned;
 * here it is escaped with e(), because it stays untrusted.
 */
declare(strict_types=1);
require_once __DIR__ . '/network_map_types.php';
require_once __DIR__ . '/network_map_build.php';
require_once __DIR__ . '/snmp_topology_presentation.php';
require_once __DIR__ . '/network_map_edits.php';

const MP_NETWORK_MAP_VIEW_WIDE = ['columns' => 4, 'node_w' => 224, 'node_h' => 72, 'gap_x' => 44, 'gap_y' => 86,
    'pad' => 24, 'name_chars' => 22, 'line_chars' => 26, 'port_chars' => 16];
const MP_NETWORK_MAP_VIEW_NARROW = ['columns' => 2, 'node_w' => 184, 'node_h' => 72, 'gap_x' => 20, 'gap_y' => 86,
    'pad' => 24, 'name_chars' => 16, 'line_chars' => 19, 'port_chars' => 12];

/** Return the public device picture path when installed, otherwise null for the glyph. */
function network_map_device_image(string $type): ?string
{
    if (!network_map_node_type_valid($type)) return null;
    $path = 'assets/img/network-devices/' . $type . '.webp';
    return is_file(__DIR__ . '/../public/' . $path) ? $path : null;
}

/** Use the same cache version for pictures in the palette and the drawing. */
function network_map_device_image_url(string $type): ?string
{
    $path = network_map_device_image($type);
    return $path === null ? null : $path . '?v=' . rawurlencode(defined('MP_ASSET_VER') ? (string)MP_ASSET_VER : '1');
}

/** The displayed connection, including the wireless default for older discovery data. */
function network_map_display_media(array $link): string
{
    $media = $link['media'] ?? null;
    if (is_string($media) && $media !== 'unknown' && isset(MP_NETWORK_MAP_MEDIA_KINDS[$media])) return $media;
    return ($link['medium'] ?? '') === 'wireless' ? 'wireless' : 'unknown';
}

/** A stable, markup-safe anchor for one node's entry in the text list. */
function network_map_dom_id(string $key): string
{
    return 'nm-node-' . substr(hash('sha256', $key), 0, 12);
}

function network_map_day(?string $iso): string
{
    $ts = network_map_ts($iso);
    return $ts === null ? '' : gmdate('j M Y', $ts);
}

/** Markers for one node. A device is new when first seen after $newSince (the map's start or last review). */
function network_map_node_markers(array $node, ?int $newSince): array
{
    if (($node['manual'] ?? false) === true) return [];
    if (($node['state'] ?? '') === 'not_seen') return ['not_seen'];
    $first = network_map_ts($node['first_seen_at'] ?? null);
    return $newSince !== null && $first !== null && $first > $newSince ? ['new'] : [];
}

/**
 * Since when a device counts as new: the later of the map's first save and its last "mark reviewed".
 * $current is network_map_current()'s record and $map the map with edits applied. Shared by the page
 * and Westy, so both call the same devices new.
 */
function network_map_new_since(array $current, array $map): ?int
{
    return max(network_map_ts($current['created_at'] ?? null) ?? 0, network_map_ts($map['edits']['reviewed_at'] ?? null) ?? 0) ?: null;
}

/** The words drawn in one device's box, for one drawing size. Shared by the page and Westy's drawing. */
function network_map_box_text(array $node, array $view, ?int $newSince): array
{
    $markers = network_map_node_markers($node, $newSince);
    $sub = (string)($node['ip'] ?? '') !== '' ? (string)$node['ip'] : (string)($node['detail'] ?? '');
    return ['markers' => $markers,
        'name' => snmp_topology_clip((string)($node['name'] ?? ''), max(6, (int)$view['name_chars'] - 2)),
        'sub' => snmp_topology_clip($sub, (int)$view['line_chars']),
        'note' => snmp_topology_clip(network_map_node_note($node, $markers), (int)$view['line_chars'])];
}

/** The short note under a device: the one thing a reader most needs. */
function network_map_node_note(array $node, array $markers): string
{
    if (in_array('not_seen', $markers, true)) {
        $day = network_map_day($node['last_seen_at'] ?? null);
        return $day !== '' ? 'Not seen since ' . $day : 'Not seen recently';
    }
    if (in_array('new', $markers, true)) return MP_NETWORK_MAP_MARKERS['new']['label'];
    if (($node['status'] ?? '') === 'offline') return 'Offline in UniFi';
    if (($node['state'] ?? '') === 'stale') return 'Not refreshed recently';
    $clients = is_array($node['clients'] ?? null) ? $node['clients'] : null;
    if ($clients !== null) {
        $total = (int)($clients['wired'] ?? 0) + (int)($clients['wireless'] ?? 0) + (int)($clients['other'] ?? 0);
        if ($total > 0) return $total . ' other connected ' . ($total === 1 ? 'client' : 'clients');
    }
    return '';
}

/** Definition keys on this map, in definition order, shared with Westy's drawing. */
function network_map_legend_keys(array $map, ?int $newSince): array
{
    $seen = ['types' => [], 'markers' => [], 'classes' => [], 'states' => [], 'media' => []];
    foreach (is_array($map['nodes'] ?? null) ? $map['nodes'] : [] as $node) {
        if (!is_array($node)) continue;
        if (network_map_node_type_valid($node['type'] ?? null)) $seen['types'][$node['type']] = true;
        foreach (network_map_node_markers($node, $newSince) as $marker) $seen['markers'][$marker] = true;
    }
    foreach (is_array($map['links'] ?? null) ? $map['links'] : [] as $link) {
        if (!is_array($link)) continue;
        if (isset(MP_NETWORK_MAP_LINK_CLASSES[$link['class'] ?? ''])) $seen['classes'][$link['class']] = true;
        if (($link['state'] ?? 'present') !== 'present' && isset(MP_NETWORK_MAP_LINK_STATES[$link['state'] ?? ''])) $seen['states'][$link['state']] = true;
        $seen['media'][network_map_display_media($link)] = true;
    }
    $order = ['types' => MP_NETWORK_MAP_NODE_TYPES, 'markers' => MP_NETWORK_MAP_MARKERS, 'classes' => MP_NETWORK_MAP_LINK_CLASSES,
        'states' => MP_NETWORK_MAP_LINK_STATES, 'media' => MP_NETWORK_MAP_MEDIA_KINDS];
    $out = [];
    foreach ($order as $group => $definition) {
        $out[$group] = array_values(array_filter(array_keys($definition), static fn(string $key): bool => isset($seen[$group][$key])));
    }
    return $out;
}

/** Every entry the map can ever draw, for "Show all". */
function network_map_legend_all(): array
{
    return [
        'types' => array_keys(MP_NETWORK_MAP_NODE_TYPES),
        'markers' => array_keys(MP_NETWORK_MAP_MARKERS),
        'classes' => array_keys(MP_NETWORK_MAP_LINK_CLASSES),
        'states' => array_values(array_filter(array_keys(MP_NETWORK_MAP_LINK_STATES), static fn(string $k): bool =>
            MP_NETWORK_MAP_LINK_STATES[$k]['dash'] !== null || isset(MP_NETWORK_MAP_LINK_STATES[$k]['marker']))),
        'media' => array_keys(array_filter(MP_NETWORK_MAP_MEDIA_KINDS, static fn(array $kind): bool => $kind['glyph'] !== null)),
    ];
}

/** The map in the shape snmp_topology_layout() expects: every device a box, every link an edge. */
function network_map_layout_input(array $map): array
{
    $nodes = []; $edges = [];
    foreach (is_array($map['nodes'] ?? null) ? $map['nodes'] : [] as $node) {
        if (!is_array($node) || !is_string($node['key'] ?? null)) continue;
        $nodes[] = ['id' => $node['key'], 'kind' => 'managed', 'name' => (string)($node['name'] ?? ''),
            'ip' => (string)($node['ip'] ?? ''), 'description' => (string)($node['detail'] ?? ''), 'lldp' => ['status' => 'completed']];
    }
    foreach (is_array($map['links'] ?? null) ? $map['links'] : [] as $link) {
        if (!is_array($link) || !is_string($link['key'] ?? null)) continue;
        $edges[] = ['id' => $link['key'], 'from' => (string)$link['from'], 'to' => (string)$link['to'],
            'state' => ($link['state'] ?? '') === 'missing' ? 'missing' : 'present', 'stale' => ($link['state'] ?? '') === 'stale',
            'from_port' => ['label' => (string)($link['from_port'] ?? '')], 'to_port' => ['label' => (string)($link['to_port'] ?? '')]];
    }
    return ['nodes' => $nodes, 'edges' => $edges];
}

/**
 * The drawn layout: the automatic grid layout, then (wide drawing only) the positions people saved.
 * With the layout locked, start new rows below saved positions. If the rows would exceed the canvas,
 * wrap the automatic boxes into more columns. Never move saved positions to make room.
 */
function network_map_view_layout(array $map, array $view, bool $usePositions): array
{
    $layout = snmp_topology_layout(network_map_layout_input($map), $view);
    $positions = [];
    if ($usePositions) {
        foreach ($map['nodes'] as $node) if (is_array($node['pos'] ?? null)) $positions[$node['key']] = $node['pos'];
    }
    $locked = $positions !== [] && ($map['edits']['locked'] ?? false) === true;
    $w = (int)$view['node_w']; $h = (int)$view['node_h']; $pad = (int)$view['pad'];
    $gapX = (int)$view['gap_x']; $gapY = (int)$view['gap_y']; $columns = max(1, (int)$view['columns']);
    $lowest = 0;
    foreach ($positions as [, $y]) $lowest = max($lowest, $y);
    $stepX = $w + $gapX; $stepY = $h + $gapY;
    $unplaced = count($layout['nodes']) - count($positions);
    $start = $locked ? $lowest + $stepY : $pad;
    $overflow = $locked ? $start + (ceil($unplaced / $columns) - 1) * $stepY > MP_NETWORK_MAP_CANVAS_MAX
        : $layout['height'] > MP_NETWORK_MAP_CANVAS_MAX + $h + $pad;
    if (!$overflow && !$positions) return $layout;
    $slots = [];
    if ($overflow) {
        // A long chain can have one layer per device. Pack in the original traversal order,
        // keeping a full gap between grid rows and preferring cells clear of saved boxes.
        $maxColumns = 1 + intdiv(MP_NETWORK_MAP_CANVAS_MAX - $pad, $stepX);
        // Restored maps can exceed the normal device limit. Keep a slot for every row.
        $requiredRows = (int)ceil($unplaced / $maxColumns);
        if ($requiredRows > 1) $stepY = min($stepY, intdiv(MP_NETWORK_MAP_CANVAS_MAX - $pad, $requiredRows - 1));
        $rows = 1 + intdiv(MP_NETWORK_MAP_CANVAS_MAX - $pad, $stepY);
        $columns = min($maxColumns, max($columns, (int)ceil(count($layout['nodes']) / $rows)));
        $obstructed = [];
        for ($c = 0; $c < $maxColumns; $c++) {
            for ($r = 0; $r < $rows; $r++) {
                $x = $pad + $c * $stepX; $y = $pad + $r * $stepY;
                foreach ($positions as [$px, $py]) {
                    if (abs($px - $x) < $w && abs($py - $y) < $h) {
                        $obstructed[] = [$x, $y];
                        continue 2;
                    }
                }
                $slots[$r * $maxColumns + $c] = [$x, $y];
            }
            if ($c + 1 >= $columns && count($slots) >= $unplaced) break;
        }
        ksort($slots);
        $slots = array_merge($slots, $obstructed);
    }
    $slot = 0;
    foreach ($layout['nodes'] as &$box) {
        if (isset($positions[$box['id']])) { [$box['x'], $box['y']] = $positions[$box['id']]; continue; }
        if ($overflow) {
            [$box['x'], $box['y']] = $slots[$slot];
        } elseif ($locked) {
            $box['x'] = $pad + ($slot % $columns) * $stepX;
            $box['y'] = $start + intdiv($slot, $columns) * $stepY;
        }
        $slot++;
    }
    unset($box);
    $width = (int)$layout['width']; $height = $overflow ? 0 : (int)$layout['height'];
    $centre = [];
    foreach ($layout['nodes'] as $box) {
        $width = max($width, $box['x'] + $w + $pad); $height = max($height, $box['y'] + $h + $pad);
        $centre[$box['id']] = [$box['x'] + $w / 2, $box['y'] + $h / 2];
    }
    $exit = static function (array $from, array $toward) use ($w, $h): array {
        $dx = $toward[0] - $from[0]; $dy = $toward[1] - $from[1];
        $length = sqrt($dx * $dx + $dy * $dy) ?: 1.0;
        $ux = $dx / $length; $uy = $dy / $length;
        $t = min(abs($ux) > 1e-9 ? ($w / 2) / abs($ux) : INF, abs($uy) > 1e-9 ? ($h / 2) / abs($uy) : INF);
        return [$from[0] + $ux * $t, $from[1] + $uy * $t, $ux, $uy];
    };
    foreach ($layout['edges'] as &$edge) {
        if (!isset($centre[$edge['from']], $centre[$edge['to']])) continue;
        $a = $exit($centre[$edge['from']], $centre[$edge['to']]); $b = $exit($centre[$edge['to']], $centre[$edge['from']]);
        $edge = array_replace($edge, ['d' => 'M' . round($a[0], 1) . ' ' . round($a[1], 1) . ' L' . round($b[0], 1) . ' ' . round($b[1], 1),
            'x1' => round($a[0], 1), 'y1' => round($a[1], 1), 'x2' => round($b[0], 1), 'y2' => round($b[1], 1), 'cx' => null, 'cy' => null, 'over' => false,
            'from_label_x' => round($a[0] + $a[2] * 22, 1), 'from_label_y' => round($a[1] + $a[3] * 22 + 4, 1),
            'to_label_x' => round($b[0] + $b[2] * 22, 1), 'to_label_y' => round($b[1] + $b[3] * 22 + 4, 1)]);
    }
    unset($edge);
    $layout['width'] = min($width, MP_NETWORK_MAP_CANVAS_MAX + $w + $pad);
    $layout['height'] = min($height, MP_NETWORK_MAP_CANVAS_MAX + $h + $pad);
    return $layout;
}

/** Where each device is drawn in the wide view (top-left, SVG units): what "lock" saves. */
function network_map_layout_positions(array $map, array $view): array
{
    $out = [];
    foreach (network_map_view_layout($map, $view, true)['nodes'] as $box) $out[$box['id']] = [(int)round($box['x']), (int)round($box['y'])];
    return $out;
}

/** What to tell a person after a change. */
function network_map_edit_done(string $action): string
{
    return match ($action) {
        'add_node' => 'Device added to the map.',
        'remove_node' => 'Device removed from the map.',
        'set_link_media' => 'Link media saved.',
        'rename' => 'Name saved. The map keeps it through every refresh.',
        'set_type' => 'Device type saved.',
        'hide' => 'Device hidden from the map.',
        'unhide' => 'Device shown on the map again.',
        'confirm_link' => 'Link confirmed. It now shows as a manual link.',
        'reject_link' => 'Inferred link rejected. It stays hidden through every refresh.',
        'undo_link' => 'Decision undone.',
        'add_link' => 'Manual link added.',
        'remove_link' => 'Manual link removed.',
        'save_positions' => 'Layout saved.',
        'reset_positions' => 'Positions reset to the automatic layout.',
        'lock' => 'Layout locked. New devices appear below the ones already placed.',
        'unlock' => 'Layout unlocked.',
        'mark_reviewed' => 'Map marked reviewed.',
        default => 'Saved.',
    };
}

/** The hidden fields every map edit form carries. */
function render_network_map_edit_fields(string $csrf, int $clientId, int $mapVersion, string $action): void
{
    ?><input type="hidden" name="csrf" value="<?= e($csrf) ?>"><input type="hidden" name="client_id" value="<?= $clientId ?>"><input type="hidden" name="map_version" value="<?= $mapVersion ?>"><input type="hidden" name="action" value="<?= e($action) ?>"><?php
}

/** The icon and glyph symbols, once per page; every drawing and legend sample uses them by reference. */
function render_network_map_symbols(): void
{
    ?>
    <svg class="nm-symbols" width="0" height="0" aria-hidden="true" focusable="false" xmlns="http://www.w3.org/2000/svg">
      <?php foreach (MP_NETWORK_MAP_NODE_TYPES as $type => $definition): ?>
        <symbol id="nm-icon-<?= e($type) ?>" viewBox="0 0 16 16"><path d="<?= e($definition['icon']) ?>"/></symbol>
      <?php endforeach; ?>
      <?php foreach (MP_NETWORK_MAP_MEDIA_KINDS as $medium => $definition): if ($definition['glyph'] === null) continue; ?>
        <symbol id="nm-medium-<?= e($medium) ?>" viewBox="0 0 16 16"><path d="<?= e($definition['glyph']) ?>"/></symbol>
      <?php endforeach; ?>
    </svg>
    <?php
}

/**
 * The line a legend entry of the classes, states or media group is drawn with: a link class and state
 * and their dash pattern. Shared by the page legend and Westy's legend.
 * @return array{class:string,state:string,dash:string}
 */
function network_map_legend_line(string $group, string $key): array
{
    [$class, $state] = $group === 'states' ? ['confirmed', $key] : ($group === 'classes' ? [$key, 'present'] : ['confirmed', 'present']);
    return ['class' => $class, 'state' => $state, 'dash' => network_map_link_dash($class, $state)];
}

/** The heading of each legend group, in the order the legend lists them. */
function network_map_legend_groups(): array
{
    return ['types' => 'Devices', 'markers' => 'Markers', 'classes' => 'Links', 'states' => 'Link state', 'media' => 'Connection'];
}

/** One line sample or icon for the legend, drawn exactly as the map draws it. */
function render_network_map_legend_sample(string $group, string $key): void
{
    if ($group === 'types') {
        ?><svg class="nm-legend-sample is-icon" viewBox="0 0 18 18" width="18" height="18" aria-hidden="true" focusable="false"><use class="nm-icon nm-type-<?= e($key) ?>" href="#nm-icon-<?= e($key) ?>" x="1" y="1" width="16" height="16"/></svg><?php
        return;
    }
    if ($group === 'markers') {
        $badge = (string)MP_NETWORK_MAP_MARKERS[$key]['badge'];
        ?><svg class="nm-legend-sample is-marker" viewBox="0 0 40 18" width="40" height="18" aria-hidden="true" focusable="false"><rect class="nm-node-box nm-marker-<?= e($key) ?>" x="1" y="1" width="38" height="16" rx="4"/><text class="nm-badge-text" x="20" y="12.5" text-anchor="middle"><?= e($badge) ?></text></svg><?php
        return;
    }
    $line = network_map_legend_line($group, $key);
    $media = $group === 'media' ? MP_NETWORK_MAP_MEDIA_KINDS[$key] : null;
    ?><svg class="nm-legend-sample is-line" viewBox="0 0 40 18" width="40" height="18" aria-hidden="true" focusable="false"><line class="nm-link nm-link-<?= e($line['class']) ?> nm-state-<?= e($line['state']) ?><?= $media ? ' ' . e($media['class']) : '' ?>" x1="2" y1="9" x2="38" y2="9" stroke-dasharray="<?= e($line['dash']) ?>"/><?php
    if (isset($media['glyph'])) { ?><circle class="nm-media-bg" cx="20" cy="9" r="9"/><use class="nm-medium" href="#nm-medium-<?= e($key) ?>" x="13" y="2" width="14" height="14"/><?php }
    if ($group === 'states' && isset(MP_NETWORK_MAP_LINK_STATES[$key]['marker'])) { ?><text class="nm-link-state" x="20" y="7" text-anchor="middle"><?= e(MP_NETWORK_MAP_LINK_STATES[$key]['marker']) ?></text><?php }
    ?></svg><?php
}

function network_map_legend_entry(string $group, string $key): array
{
    return match ($group) {
        'types' => ['label' => MP_NETWORK_MAP_NODE_TYPES[$key]['label'], 'meaning' => ''],
        'markers' => MP_NETWORK_MAP_MARKERS[$key],
        'classes' => MP_NETWORK_MAP_LINK_CLASSES[$key],
        'states' => MP_NETWORK_MAP_LINK_STATES[$key],
        default => MP_NETWORK_MAP_MEDIA_KINDS[$key] + ['meaning' => ''],
    };
}

/** A legend list for a set of keys from network_map_legend_keys() or network_map_legend_all(). */
function render_network_map_legend_list(array $keys, string $variant): void
{
    $titles = network_map_legend_groups();
    ?>
    <dl class="nm-legend-list is-<?= e($variant) ?>">
    <?php foreach ($titles as $group => $title): if (($keys[$group] ?? []) === []) continue; ?>
      <div class="nm-legend-group"><dt><?= e($title) ?></dt>
      <?php foreach ($keys[$group] as $key): $entry = network_map_legend_entry($group, $key); ?>
        <dd data-legend="<?= e($group . ':' . $key) ?>"><?php render_network_map_legend_sample($group, $key); ?><span><strong><?= e($entry['label']) ?></strong><?= $entry['meaning'] !== '' ? ' ' . e($entry['meaning']) : '' ?></span></dd>
      <?php endforeach; ?>
      </div>
    <?php endforeach; ?>
    </dl>
    <?php
}

function render_network_map_legend(array $map, ?int $newSince): void
{
    $all = network_map_legend_all();
    $shown = network_map_legend_keys($map, $newSince);
    // On the page a connection has a legend entry only when it draws a midpoint glyph.
    $shown['media'] = array_intersect($shown['media'], $all['media']);
    ?>
    <figcaption class="nm-legend">
      <h4 class="nm-legend-title">Legend</h4>
      <?php render_network_map_legend_list($shown, 'shown'); ?>
      <details class="nm-legend-all"><summary>Show all map symbols</summary><?php render_network_map_legend_list($all, 'all'); ?></details>
    </figcaption>
    <?php
}

/** Midpoint of a routed line: a straight segment, or a quadratic curve through its control point. */
function network_map_route_mid(array $route): array
{
    if ($route['cx'] === null) return [($route['x1'] + $route['x2']) / 2, ($route['y1'] + $route['y2']) / 2];
    return [0.25 * $route['x1'] + 0.5 * $route['cx'] + 0.25 * $route['x2'], 0.25 * $route['y1'] + 0.5 * $route['cy'] + 0.25 * $route['y2']];
}

function render_network_map_svg(array $map, array $view, string $variant, string $label, ?int $newSince, bool $editable = false, array $opts = []): void
{
    $images = $opts['images'] ?? true;
    $designer = $opts['designer'] ?? false;
    // All three lines beside a picture start at x + 68. The glyph layout keeps its full text widths.
    $pictureView = ($variant === 'wide' ? ['name_chars' => 18, 'line_chars' => 20] : ['name_chars' => 13, 'line_chars' => 14]) + $view;
    // People's positions apply to the wide drawing; the narrow one always uses the automatic layout.
    $layout = network_map_view_layout($map, $view, $variant === 'wide');
    if ($layout['nodes'] === []) return;
    $byKey = []; $links = [];
    foreach ($map['nodes'] as $node) $byKey[$node['key']] = $node;
    foreach ($map['links'] as $link) $links[$link['key']] = $link;
    $titleId = 'nm-svg-title-' . $variant;
    $drawLines = static function (bool $over) use ($layout, $links, $designer): void {
        foreach ($layout['edges'] as $route) {
            if (($route['over'] ?? false) !== $over || !isset($links[$route['id']])) continue;
            $link = $links[$route['id']];
            if ($over) { ?><path class="network-topology-halo" d="<?= e($route['d']) ?>"/><?php }
            $media = MP_NETWORK_MAP_MEDIA_KINDS[network_map_display_media($link)];
            ?><path class="nm-link nm-link-<?= e($link['class']) ?> nm-state-<?= e($link['state']) ?> <?= e($media['class']) ?>" d="<?= e($route['d']) ?>" stroke-dasharray="<?= e(network_map_link_dash($link['class'], $link['state'])) ?>" data-link="<?= e($link['key']) ?>"<?php if ($designer): ?> data-nm-from="<?= e($link['from']) ?>" data-nm-to="<?= e($link['to']) ?>"<?php endif; ?>/><?php
        }
    };
    ?>
    <svg class="network-topology-svg nm-svg is-<?= e($variant) ?>" viewBox="0 0 <?= (int)$layout['width'] ?> <?= (int)$layout['height'] ?>" role="group" aria-labelledby="<?= e($titleId) ?>" xmlns="http://www.w3.org/2000/svg" style="--nm-width:<?= (int)$layout['width'] ?>px"<?= $editable ? ' data-nm-editable="1" data-nm-node-w="' . (int)$view['node_w'] . '" data-nm-node-h="' . (int)$view['node_h'] . '"' : '' ?>>
      <title id="<?= e($titleId) ?>"><?= e($label) ?></title>
      <g class="nm-links" aria-hidden="true"><?php $drawLines(false); ?></g>
      <g class="nm-nodes">
      <?php foreach ($layout['nodes'] as $box):
        $node = $byKey[$box['id']] ?? null;
        if ($node === null) continue;
        $markers = network_map_node_markers($node, $newSince);
        $note = network_map_node_note($node, $markers);
        $picture = $images ? network_map_device_image_url($node['type']) : null;
        $text = network_map_box_text($node, $picture === null ? $view : $pictureView, $newSince);
        $typeLabel = MP_NETWORK_MAP_NODE_TYPES[$node['type']]['label'];
        $sub = (string)$node['ip'] !== '' ? (string)$node['ip'] : (string)$node['detail'];
        $classes = 'nm-node nm-type-' . $node['type'] . ($node['state'] === 'stale' ? ' is-stale' : '');
        foreach ($markers as $marker) $classes .= ' is-' . str_replace('_', '-', $marker);
        $aria = $node['name'] . ', ' . $typeLabel . ($sub !== '' ? ', ' . $sub : '') . ($note !== '' ? ', ' . $note : '');
        $x = (int)$box['x']; $y = (int)$box['y']; $w = (int)$box['w']; $h = (int)$box['h'];
        ?>
        <a class="<?= e($classes) ?>" href="#<?= e(network_map_dom_id($node['key'])) ?>" aria-label="<?= e($aria) ?>"<?= $editable ? ' data-nm-key="' . e($node['key']) . '" data-nm-x="' . $x . '" data-nm-y="' . $y . '"' : '' ?><?php if ($designer): ?> data-nm-manual="<?= !empty($node['manual']) ? '1' : '0' ?>" data-nm-type="<?= e($node['type']) ?>"<?php endif; ?>>
          <title><?= e($node['name'] . ' — ' . $typeLabel . ($node['detail'] !== '' ? ' — ' . $node['detail'] : '')) ?></title>
          <rect class="nm-node-box" x="<?= $x ?>" y="<?= $y ?>" width="<?= $w ?>" height="<?= $h ?>" rx="10"/>
          <?php if ($picture !== null): ?>
            <rect class="nm-picture-tile" x="<?= $x + 8 ?>" y="<?= $y + 9 ?>" width="54" height="54" rx="8"/>
            <image href="<?= e($picture) ?>" x="<?= $x + 11 ?>" y="<?= $y + 12 ?>" width="48" height="48"/>
          <?php else: ?>
            <use class="nm-icon nm-type-<?= e($node['type']) ?>" href="#nm-icon-<?= e($node['type']) ?>" x="<?= $x + 10 ?>" y="<?= $y + 9 ?>" width="16" height="16"/>
          <?php endif; ?>
          <text class="network-topology-node-name" x="<?= $x + ($picture ? 68 : 32) ?>" y="<?= $y + 22 ?>"><?= e($text['name']) ?></text>
          <?php if ($text['sub'] !== ''): ?><text class="network-topology-node-sub" x="<?= $x + ($picture ? 68 : 12) ?>" y="<?= $y + 40 ?>"><?= e($text['sub']) ?></text><?php endif; ?>
          <?php if ($text['note'] !== ''): ?><text class="network-topology-node-note" x="<?= $x + ($picture ? 68 : 12) ?>" y="<?= $y + 56 ?>"><?= e($text['note']) ?></text><?php endif; ?>
          <?php foreach ($markers as $marker): $badge = (string)MP_NETWORK_MAP_MARKERS[$marker]['badge']; ?>
            <rect class="nm-badge nm-marker-<?= e($marker) ?>" x="<?= $x + $w - 46 ?>" y="<?= $y - 8 ?>" width="40" height="16" rx="4"/><text class="nm-badge-text" x="<?= $x + $w - 26 ?>" y="<?= $y + 4 ?>" text-anchor="middle"><?= e($badge) ?></text>
          <?php endforeach; ?>
        </a>
      <?php endforeach; ?>
      </g>
      <g class="nm-links is-over" aria-hidden="true"><?php $drawLines(true); ?></g>
      <g class="nm-link-marks" aria-hidden="true">
      <?php foreach ($layout['edges'] as $route):
        $link = $links[$route['id']] ?? null;
        if ($link === null) continue;
        [$mx, $my] = network_map_route_mid($route);
        $media = network_map_display_media($link);
        $hasGlyph = MP_NETWORK_MAP_MEDIA_KINDS[$media]['glyph'] !== null;
        if ($route['from_label'] !== '') { ?><text class="network-topology-port" x="<?= $route['from_label_x'] ?>" y="<?= $route['from_label_y'] ?>" text-anchor="middle"><?= e($route['from_label']) ?></text><?php }
        if ($route['to_label'] !== '') { ?><text class="network-topology-port" x="<?= $route['to_label_x'] ?>" y="<?= $route['to_label_y'] ?>" text-anchor="middle"><?= e($route['to_label']) ?></text><?php }
        if ($link['class'] === 'inferred') { ?><text class="nm-link-label" x="<?= round($mx, 1) ?>" y="<?= round($my - ($hasGlyph ? 14 : 6), 1) ?>" text-anchor="middle">inferred</text><?php }
        $stateMarker = MP_NETWORK_MAP_LINK_STATES[$link['state']]['marker'] ?? null;
        if (is_string($stateMarker)) { ?><text class="nm-link-state" x="<?= round($mx, 1) ?>" y="<?= round($my + ($hasGlyph ? 21 : ($link['class'] === 'inferred' ? 8 : -6)), 1) ?>" text-anchor="middle"><?= e($stateMarker) ?></text><?php }
        if ($hasGlyph) { ?><circle class="nm-media-bg" cx="<?= round($mx, 1) ?>" cy="<?= round($my, 1) ?>" r="10"/><use class="nm-medium" href="#nm-medium-<?= e($media) ?>" x="<?= round($mx - 7, 1) ?>" y="<?= round($my - 7, 1) ?>" width="14" height="14"/><?php }
      endforeach; ?>
      </g>
    </svg>
    <?php
}

/** What the page and Westy say while a client's first map is being built. @return array{title:string,body:string} */
function network_map_building_message(): array
{
    return ['title' => 'Building the first map', 'body' => 'Milepost is building this client’s map. It appears within a few minutes.'];
}

/** Plain words about what the map can and cannot show yet. @return list<array{title:string,body:string}> */
function network_map_messages(array $map): array
{
    $messages = [];
    $state = (string)($map['state'] ?? 'no_nodes');
    if ($state === 'no_nodes') {
        return [['title' => 'Nothing seen yet', 'body' => 'Milepost hasn’t seen any devices on this client’s network yet. Devices appear from UniFi, '
            . 'saved SNMP devices, Milepost agents and network scans.']];
    }
    $sources = is_array($map['sources'] ?? null) ? $map['sources'] : [];
    $unifiUplinks = false;
    foreach (is_array($map['links'] ?? null) ? $map['links'] : [] as $link) if (in_array('unifi_uplink', $link['sources'] ?? [], true)) $unifiUplinks = true;
    if ($state === 'no_links') {
        $messages[] = ['title' => 'No links known yet', 'body' => 'Milepost knows these devices, but no source reports how they connect. Links come from '
            . 'UniFi uplinks, from switches that report their LLDP neighbours over SNMP, and, marked as inferred, from the gateway a network scan finds.'];
    }
    if (($sources['lldp']['state'] ?? '') === 'unsupported') {
        $messages[] = ['title' => 'Saved SNMP devices don’t report LLDP links', 'body' => 'They don’t report their LLDP neighbours over SNMP, so they can’t map links themselves. '
            . ($unifiUplinks ? 'The links shown come from UniFi.' : 'The map can come from UniFi, or from a switch that reports its LLDP neighbours over SNMP.')];
    }
    foreach (is_array($sources['unifi'] ?? null) ? $sources['unifi'] : [] as $unifi) {
        $uplinks = (string)($unifi['uplinks'] ?? '');
        if ($uplinks === 'too_many_devices') {
            $messages[] = ['title' => 'UniFi uplinks not read for this site', 'body' => 'This UniFi site has more than 32 devices, so Milepost doesn’t read each device’s uplink.'];
        } elseif (!in_array($uplinks, ['ok', 'stale', 'none', ''], true)) {
            $messages[] = ['title' => 'UniFi uplinks couldn’t be read', 'body' => 'The latest UniFi refresh couldn’t read device uplinks. A later refresh will try again.'];
        }
    }
    if ((int)($map['counts']['inferred'] ?? 0) > 0) {
        $messages[] = ['title' => 'Some links are inferred', 'body' => 'Dotted links marked “inferred” are worked out from addresses. They are not confirmed, '
            . 'and Milepost never uses them for alerts or actions.'];
    }
    return $messages;
}

/** The map card: honest notes, the drawing with its legend, and the same facts as a list. */
function render_network_map_card(array $current, ?array $snmpModel, int $clientId, array $edits = [], ?string $csrf = null): void
{
    $state = (string)($current['state'] ?? 'unavailable');
    if ($state === 'edits_unavailable') {
        ?>
        <section class="card network-topology-card nm-card" id="network-diagram" aria-labelledby="nm-title" data-network-map-state="edits_unavailable">
          <h3 id="nm-title">Network map</h3>
          <p role="status"><?= e($current['message']) ?></p>
        </section>
        <?php
        return;
    }
    if ($state === 'unavailable') {
        if (is_array($snmpModel) && ($snmpModel['nodes'] ?? []) !== [] && function_exists('render_snmp_client_topology')) render_snmp_client_topology($snmpModel, $clientId);
        return;
    }
    $map = is_array($current['map'] ?? null) ? $current['map'] : ['state' => 'no_nodes', 'nodes' => [], 'links' => []];
    if ($state === 'ready') $map = network_map_apply_edits($map, $edits);
    $editing = $csrf !== null && $csrf !== '' && $state === 'ready' && $clientId > 0;
    $mapVersion = (int)($current['map_version'] ?? 0);
    // A device is new when first seen after the map started or after the last "mark reviewed".
    $newSince = network_map_new_since($current, $map);
    $nodes = array_values(array_filter($map['nodes'], 'is_array'));
    $links = array_values(array_filter($map['links'], 'is_array'));
    $names = array_column($nodes, 'name', 'key');
    $present = array_values(array_filter($nodes, static fn(array $n): bool => ($n['state'] ?? '') !== 'not_seen'));
    $gone = array_values(array_filter($nodes, static fn(array $n): bool => ($n['state'] ?? '') === 'not_seen'));
    $label = 'Network map: ' . count($present) . ' ' . (count($present) === 1 ? 'device' : 'devices') . ', ' . count($links) . ' ' . (count($links) === 1 ? 'link' : 'links');
    $built = isset($current['built_at']) && is_string($current['built_at']) && function_exists('time_ago') ? time_ago($current['built_at']) : '';
    $nodeLink = static fn(string $key): string => '<a href="#' . e(network_map_dom_id($key)) . '">' . e((string)($names[$key] ?? 'Device')) . '</a>';
    ?>
    <section class="card network-topology-card nm-card" id="network-diagram" aria-labelledby="nm-title" data-network-map-state="<?= e($state === 'ready' ? (string)$map['state'] : $state) ?>">
      <div class="card-head"><div><h3 id="nm-title">Network map</h3><p class="muted small">Built automatically from UniFi, saved SNMP devices, Milepost agents and network scans<?= $built !== '' ? ' · updated ' . e($built) : '' ?>. Select a device to see what Milepost knows about it.</p></div>
        <?php if ($clientId > 0 && $state === 'ready'): ?>
          <div class="nm-card-actions">
            <?php if ($editing): ?>
              <a class="btn-sm btn-primary" href="network_map_designer.php?id=<?= $clientId ?>">Design this map</a>
              <a class="btn-sm btn-ghost" href="network_map_view.php?id=<?= $clientId ?>" target="_blank" rel="noopener">View network map</a>
            <?php endif; ?>
            <a class="btn-sm btn-ghost" href="network_topology.php?id=<?= $clientId ?>" download="network-map-<?= $clientId ?>.json">Download map data</a>
          </div>
        <?php endif; ?></div>
      <?php if ($state === 'building'): $building = network_map_building_message(); ?>
        <div class="mp-panel is-info network-topology-empty" role="status"><div class="mp-panel-title"><?= e($building['title']) ?></div><p><?= e($building['body']) ?></p></div>
      <?php else: foreach (network_map_messages($map) as $message): ?>
        <div class="mp-panel is-info network-topology-empty" role="status"><div class="mp-panel-title"><?= e($message['title']) ?></div><p><?= e($message['body']) ?></p></div>
      <?php endforeach; endif; ?>
      <?php if ($state === 'ready' && $nodes !== []): ?>
        <?php render_network_map_symbols(); ?>
        <figure class="network-topology-figure nm-figure">
          <?php // The legend comes first so it stays in view; a large map scrolls inside its own box. ?>
          <?php render_network_map_legend($map, $newSince); ?>
          <div class="nm-scroll" tabindex="0" role="region" aria-label="<?= e($label . ' (scrolls)') ?>">
          <?php render_network_map_svg($map, MP_NETWORK_MAP_VIEW_WIDE, 'wide', $label, $newSince, $editing); ?>
          <?php render_network_map_svg($map, MP_NETWORK_MAP_VIEW_NARROW, 'narrow', $label, $newSince); ?>
          </div>
        </figure>
        <?php if ($editing): render_network_map_toolbar($map, $csrf, $clientId, $mapVersion); ?>
          <script src="assets/js/network_map.js?v=<?= e(defined('MP_ASSET_VER') ? (string)MP_ASSET_VER : '1') ?>" defer></script>
        <?php endif; ?>
        <div class="network-topology-list nm-list">
          <?php if ($links !== []): ?>
            <h4>Links</h4>
            <ul>
            <?php foreach ($links as $link):
              $media = network_map_display_media($link);
              $sources = implode(' · ', array_map(static fn(string $s): string => MP_NETWORK_MAP_LINK_SOURCES[$s] ?? '', $link['sources']));
              $ports = trim((string)$link['from_port'] . ((string)$link['from_port'] !== '' || (string)$link['to_port'] !== '' ? ' ↔ ' : '') . (string)$link['to_port']); ?>
              <li data-link="<?= e($link['key']) ?>"><span class="network-topology-end"><?= $nodeLink($link['from']) ?></span><span aria-hidden="true">↔</span><span class="sr-only">linked to</span><span class="network-topology-end"><?= $nodeLink($link['to']) ?></span>
                <span class="nm-class nm-class-<?= e($link['class']) ?>"><?= e(MP_NETWORK_MAP_LINK_CLASSES[$link['class']]['label']) ?></span>
                <?php if ($link['state'] !== 'present'): ?><span class="network-status-warn"><?= e(MP_NETWORK_MAP_LINK_STATES[$link['state']]['label']) ?></span><?php endif; ?>
                <span class="muted small"><?= e($sources) ?><?= $ports !== '' ? ' · ' . e($ports) : '' ?></span>
                <?php if ($media !== 'unknown'): ?>
                  <span class="small">Media: <?= e(MP_NETWORK_MAP_MEDIA_KINDS[$media]['label']) ?><?= !empty($link['media_by_person']) ? ' (set by a person)' : '' ?></span>
                <?php elseif (empty($link['media_by_person']) && ($link['medium'] ?? '') === 'wired'): ?>
                  <span class="small"><?= e(MP_NETWORK_MAP_MEDIA['wired']['label']) ?></span>
                <?php endif; ?>
                <?php if ((string)$link['basis'] !== ''): ?><span class="network-topology-seen"><?= e((string)$link['basis']) ?></span><?php endif; ?>
                <?php if ($editing && $link['class'] === 'inferred'): ?><span class="nm-edit-actions">
                  <form method="post" action="network_map_edit.php"><?php render_network_map_edit_fields($csrf, $clientId, $mapVersion, 'confirm_link'); ?><input type="hidden" name="link" value="<?= e($link['key']) ?>"><button class="btn-sm btn-ghost">Confirm link</button></form>
                  <form method="post" action="network_map_edit.php"><?php render_network_map_edit_fields($csrf, $clientId, $mapVersion, 'reject_link'); ?><input type="hidden" name="link" value="<?= e($link['key']) ?>"><button class="btn-sm btn-ghost">Reject link</button></form></span>
                <?php elseif ($editing && ($link['confirmed_by_person'] ?? false) === true): ?><span class="nm-edit-actions">
                  <form method="post" action="network_map_edit.php"><?php render_network_map_edit_fields($csrf, $clientId, $mapVersion, 'undo_link'); ?><input type="hidden" name="link" value="<?= e($link['key']) ?>"><button class="btn-sm btn-ghost">Undo confirmation</button></form></span>
                <?php elseif ($editing && ($link['manual'] ?? false) === true): ?><span class="nm-edit-actions">
                  <form method="post" action="network_map_edit.php"><?php render_network_map_edit_fields($csrf, $clientId, $mapVersion, 'remove_link'); ?><input type="hidden" name="link" value="<?= e($link['key']) ?>"><button class="btn-sm btn-ghost">Remove link</button></form></span>
                <?php endif; ?></li>
            <?php endforeach; ?>
            </ul>
          <?php endif; ?>
          <h4>Devices</h4>
          <ul>
          <?php foreach (array_merge($present, $gone) as $node):
            $markers = network_map_node_markers($node, $newSince);
            $note = network_map_node_note($node, $markers);
            $from = implode(', ', array_map(static fn(string $s): string => MP_NETWORK_MAP_NODE_SOURCES[$s] ?? '', $node['sources'])); ?>
            <li id="<?= e(network_map_dom_id($node['key'])) ?>"><strong><?= e((string)$node['name']) ?></strong> <span class="muted"><?= e(MP_NETWORK_MAP_NODE_TYPES[$node['type']]['label']) ?></span>
              <?php if ((string)$node['ip'] !== ''): ?><span class="muted small"><?= e((string)$node['ip']) ?></span><?php endif; ?>
              <?php if ((string)$node['detail'] !== ''): ?><span class="muted small"><?= e((string)$node['detail']) ?></span><?php endif; ?>
              <?php if ($note !== ''): ?><span class="<?= $markers !== [] ? 'network-status-warn' : 'muted small' ?>"><?= e($note) ?></span><?php endif; ?>
              <?php if ($from !== ''): ?><span class="network-topology-seen">From <?= e($from) ?></span><?php endif; ?>
              <?php if ($editing) render_network_map_node_editor($node, $csrf, $clientId, $mapVersion); ?></li>
          <?php endforeach; ?>
          </ul>
          <?php if ($editing) render_network_map_edit_lists($map, $csrf, $clientId, $mapVersion); ?>
          <?php if (is_array($snmpModel)) render_snmp_topology_device_checks($snmpModel); ?>
          <?php if (($map['truncated'] ?? false) === true): ?><p class="muted small">This map shows the first 160 devices, 48 devices that are no longer seen, and 320 links.</p><?php endif; ?>
        </div>
      <?php endif; ?>
    </section>
    <?php
}

/** Map-wide controls: review, layout lock, layout save (with the script) and reset, add a manual link. */
function render_network_map_toolbar(array $map, string $csrf, int $clientId, int $mapVersion): void
{
    $edits = is_array($map['edits'] ?? null) ? $map['edits'] : [];
    $present = array_values(array_filter($map['nodes'], static fn(array $n): bool => $n['state'] !== 'not_seen'));
    ?>
    <div class="nm-toolbar" aria-label="Adjust the map">
      <form method="post" action="network_map_edit.php"><?php render_network_map_edit_fields($csrf, $clientId, $mapVersion, 'mark_reviewed'); ?><button class="btn-sm btn-ghost">Mark map reviewed</button></form>
      <form method="post" action="network_map_edit.php"><?php render_network_map_edit_fields($csrf, $clientId, $mapVersion, ($edits['locked'] ?? false) ? 'unlock' : 'lock'); ?><button class="btn-sm btn-ghost"><?= ($edits['locked'] ?? false) ? 'Unlock layout' : 'Lock layout' ?></button></form>
      <?php if ((int)($edits['positions'] ?? 0) > 0): ?><form method="post" action="network_map_edit.php"><?php render_network_map_edit_fields($csrf, $clientId, $mapVersion, 'reset_positions'); ?><button class="btn-sm btn-ghost">Reset positions</button></form><?php endif; ?>
      <form method="post" action="network_map_edit.php" class="nm-layout-form" data-nm-layout-form hidden><?php render_network_map_edit_fields($csrf, $clientId, $mapVersion, 'save_positions'); ?><input type="hidden" name="positions" value=""><input type="hidden" name="format" value="json"><button class="btn-sm btn-primary" type="submit">Save layout</button><span class="muted small" data-nm-layout-status role="status"></span></form>
      <p class="muted small nm-toolbar-help">Drag a device on the map, or select it and use the arrow keys, then save the layout. <?= ($edits['locked'] ?? false) ? 'The layout is locked: devices you placed stay put, and new devices appear below them.' : 'Lock the layout to keep every device where it is.' ?></p>
    </div>
    <?php if (count($present) >= 2): ?>
    <details class="nm-add-link"><summary>Add a link the map doesn’t know about</summary>
      <form method="post" action="network_map_edit.php" class="nm-edit-form"><?php render_network_map_edit_fields($csrf, $clientId, $mapVersion, 'add_link'); ?>
        <label>From<select name="from" required><?php foreach ($present as $n): ?><option value="<?= e($n['key']) ?>"><?= e((string)$n['name']) ?></option><?php endforeach; ?></select></label>
        <label>To<select name="to" required><?php foreach ($present as $i => $n): ?><option value="<?= e($n['key']) ?>"<?= $i === 1 ? ' selected' : '' ?>><?= e((string)$n['name']) ?></option><?php endforeach; ?></select></label>
        <label>Note<input name="note" maxlength="<?= MP_NETWORK_MAP_NOTE_MAX ?>" placeholder="For example: patch panel port 12"></label>
        <button class="btn-sm btn-primary">Add link</button>
      </form>
      <p class="muted small">A manual link is drawn as added by a person. Milepost never uses it for alerts or actions.</p>
    </details>
    <?php endif;
}

/** One device's adjustments: name, type, hide. */
function render_network_map_node_editor(array $node, string $csrf, int $clientId, int $mapVersion): void
{
    $renamed = (string)($node['auto_name'] ?? $node['name']) !== (string)$node['name'];
    ?>
    <details class="nm-edit"><summary>Adjust</summary>
      <form method="post" action="network_map_edit.php" class="nm-edit-form"><?php render_network_map_edit_fields($csrf, $clientId, $mapVersion, 'rename'); ?><input type="hidden" name="node" value="<?= e($node['key']) ?>">
        <label>Name on the map<input name="label" maxlength="<?= MP_NETWORK_MAP_LABEL_MAX ?>" value="<?= e((string)$node['name']) ?>"></label>
        <button class="btn-sm btn-ghost">Save name</button><?php if ($renamed): ?><span class="muted small">Leave it empty to use “<?= e((string)$node['auto_name']) ?>” again.</span><?php endif; ?></form>
      <form method="post" action="network_map_edit.php" class="nm-edit-form"><?php render_network_map_edit_fields($csrf, $clientId, $mapVersion, 'set_type'); ?><input type="hidden" name="node" value="<?= e($node['key']) ?>">
        <label>Device type<select name="type"><option value="auto">Automatic (<?= e(MP_NETWORK_MAP_NODE_TYPES[$node['auto_type'] ?? $node['type']]['label'] ?? 'Unknown') ?>)</option>
          <?php foreach (MP_NETWORK_MAP_NODE_TYPES as $type => $definition): ?><option value="<?= e($type) ?>"<?= $type === $node['type'] && $node['type'] !== ($node['auto_type'] ?? '') ? ' selected' : '' ?>><?= e($definition['label']) ?></option><?php endforeach; ?></select></label>
        <button class="btn-sm btn-ghost">Save type</button></form>
      <form method="post" action="network_map_edit.php"><?php render_network_map_edit_fields($csrf, $clientId, $mapVersion, 'hide'); ?><input type="hidden" name="node" value="<?= e($node['key']) ?>"><button class="btn-sm btn-ghost">Hide from the map</button></form>
    </details>
    <?php
}

/** Hidden devices, rejected inferred links and manual links whose devices are gone, each with an undo. */
function render_network_map_edit_lists(array $map, string $csrf, int $clientId, int $mapVersion): void
{
    $edits = is_array($map['edits'] ?? null) ? $map['edits'] : [];
    $hidden = is_array($edits['hidden'] ?? null) ? $edits['hidden'] : [];
    $rejected = is_array($edits['rejected'] ?? null) ? $edits['rejected'] : [];
    $orphans = array_values(array_filter(is_array($edits['manual'] ?? null) ? $edits['manual'] : [], static fn(array $m): bool => ($m['shown'] ?? false) !== true));
    if ($hidden === [] && $rejected === [] && $orphans === []) return;
    ?>
          <h4>Hidden and rejected</h4>
          <ul>
          <?php foreach ($hidden as $h): ?>
            <li><strong><?= e((string)$h['name']) ?></strong> <span class="muted small">Hidden from the map</span>
              <form method="post" action="network_map_edit.php"><?php render_network_map_edit_fields($csrf, $clientId, $mapVersion, 'unhide'); ?><input type="hidden" name="node" value="<?= e((string)$h['subject']) ?>"><button class="btn-sm btn-ghost">Show again</button></form></li>
          <?php endforeach; ?>
          <?php foreach ($rejected as $r): ?>
            <li><span class="muted small">Rejected inferred link</span> <?= e((string)$r['basis']) ?>
              <form method="post" action="network_map_edit.php"><?php render_network_map_edit_fields($csrf, $clientId, $mapVersion, 'undo_link'); ?><input type="hidden" name="link" value="<?= e((string)$r['key']) ?>"><button class="btn-sm btn-ghost">Undo rejection</button></form></li>
          <?php endforeach; ?>
          <?php foreach ($orphans as $m): ?>
            <li><span class="muted small">Manual link not shown: one of its devices is hidden or no longer on the map.</span> <?= e((string)$m['note']) ?>
              <form method="post" action="network_map_edit.php"><?php render_network_map_edit_fields($csrf, $clientId, $mapVersion, 'remove_link'); ?><input type="hidden" name="link" value="<?= e((string)$m['key']) ?>"><button class="btn-sm btn-ghost">Remove link</button></form></li>
          <?php endforeach; ?>
          </ul>
    <?php
}
