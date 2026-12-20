<?php
/**
 * The drawn automatic network map, its legend and its words (network_map_presentation.php). Pure:
 * maps come from the real builder or are saved-map JSON written here, rendered and inspected.
 *
 *   php portal/tests/network_map_presentation_test.php
 *
 * Proves: one shared definition drives the drawing and the legend (every icon and line type the map
 * can draw has a legend entry, and each entry matches its drawing); the legend shows only what is on
 * the map plus "Show all"; line types differ by dash pattern; device text is escaped everywhere;
 * the wording never says LLDP is off; and the page falls back to the SNMP diagram before the migration.
 */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }

$fixture = sys_get_temp_dir() . '/mp-network-map-view-' . bin2hex(random_bytes(6));
if (!mkdir($fixture . '/lib', 0700, true)) { fwrite(STDERR, "fixture mkdir failed\n"); exit(2); }
register_shutdown_function(static function () use ($fixture): void {
    foreach (glob($fixture . '/lib/*') ?: [] as $file) @unlink($file);
    @rmdir($fixture . '/lib'); @rmdir($fixture);
});
file_put_contents($fixture . '/lib/bootstrap.php', "<?php\nfunction cfg(string \$key, \$fallback=null){return \$fallback;}\n");
$portal = dirname(__DIR__);
require_once $portal . '/lib/asset_version.php';
foreach (['snmp_foundation.php','tenancy.php','capabilities.php','snmp_collector_contract.php','snmp_polling.php',
    'snmp_network_alerts.php','snmp_health_monitoring.php','snmp_health_pilot_stop.php','snmp_health_pilot.php',
    'snmp_health_assignment.php','snmp_interface_history.php','snmp_network_rules.php','snmp_interfaces.php',
    'snmp_lldp_topology.php','snmp_client_secrets.php','snmp_network_topology.php','snmp_topology_presentation.php',
    'network_map_types.php','network_map_build.php','network_map_edits.php','network_map_presentation.php'] as $file) {
    if (!copy($portal . '/lib/' . $file, $fixture . '/lib/' . $file)) { fwrite(STDERR, "fixture copy failed\n"); exit(2); }
}
function e(mixed $v): string { return htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8'); }
function time_ago(string $at): string { return 'moments ago'; }
require $fixture . '/lib/network_map_presentation.php';

$pass = 0; $fail = 0;
function nmv_t(string $name, bool $ok): void
{
    global $pass, $fail;
    if ($ok) { $pass++; echo "ok $name\n"; } else { $fail++; echo "FAIL $name\n"; }
}
function nmv_render(array $current, ?array $snmp = null, int $client = 30): string
{
    ob_start(); render_network_map_card($current, $snmp, $client); return (string)ob_get_clean();
}
function nmv_xpath(string $html): DOMXPath
{
    $doc = new DOMDocument();
    libxml_use_internal_errors(true);
    $doc->loadHTML('<?xml encoding="UTF-8"><body>' . $html . '</body>');
    libxml_clear_errors();
    return new DOMXPath($doc);
}

$nowTs = (new DateTimeImmutable('2026-11-12T18:00:00Z'))->getTimestamp();
$iso = static fn(int $ago): string => gmdate('Y-m-d\TH:i:s\Z', $nowTs - $ago);
$node = static fn(string $key, string $type, string $name, array $replace = []): array => array_replace(['key' => $key, 'aliases' => [$key], 'type' => $type,
    'name' => $name, 'detail' => '', 'ip' => '', 'mac' => '', 'status' => '', 'sources' => ['unifi'], 'refs' => [], 'state' => 'present',
    'first_seen_at' => $iso(86400 * 30), 'last_seen_at' => $iso(60), 'clients' => null], $replace);
$link = static fn(string $key, string $from, string $to, string $class, string $state = 'present', array $replace = []): array => array_replace(['key' => $key,
    'from' => $from, 'to' => $to, 'class' => $class, 'sources' => [$class === 'inferred' ? 'subnet' : ($class === 'manual' ? 'manual' : 'unifi_uplink')],
    'state' => $state, 'medium' => '', 'from_port' => '', 'to_port' => '', 'parent' => $to, 'basis' => '', 'last_seen_at' => null], $replace);

// A saved map that draws every type, marker, class, state and medium the definition has.
$everyNode = [];
foreach (array_keys(MP_NETWORK_MAP_NODE_TYPES) as $i => $type) $everyNode[] = $node('k:' . $type, $type, 'Device ' . $type, ['ip' => '10.0.0.' . ($i + 1)]);
$everyNode[] = $node('k:new', 'computer', 'Brand new PC', ['first_seen_at' => $iso(600)]);
$everyNode[] = $node('k:gone', 'printer', 'Old printer', ['state' => 'not_seen', 'last_seen_at' => '2026-11-03T09:00:00Z', 'sources' => []]);
$everyLink = [
    $link('l1', 'k:gateway', 'k:switch', 'confirmed'), $link('l2', 'k:switch', 'k:access_point', 'reported', 'present', ['sources' => ['lldp'], 'from_port' => 'Port 7', 'to_port' => 'eth0']),
    $link('l3', 'k:switch', 'k:server', 'manual'), $link('l4', 'k:gateway', 'k:computer', 'inferred', 'present', ['basis' => 'Same subnet (10.0.0.0/24) as the gateway the network scan found.']),
    $link('l5', 'k:switch', 'k:printer', 'confirmed', 'stale'), $link('l6', 'k:switch', 'k:firewall', 'reported', 'missing'),
    $link('l7', 'k:access_point', 'k:phone_tablet', 'reported', 'present', ['sources' => ['unifi_client'], 'medium' => 'wireless']),
    $link('l8', 'k:access_point', 'k:unknown', 'reported', 'present', ['sources' => ['unifi_client'], 'medium' => 'wired']),
];
$everyMap = ['version' => 1, 'state' => 'links', 'nodes' => $everyNode, 'links' => $everyLink, 'counts' => ['nodes' => 11, 'not_seen' => 1, 'links' => 8, 'inferred' => 1],
    'sources' => ['lldp' => ['state' => 'links', 'devices' => []], 'unifi' => []], 'truncated' => false, 'changes' => []];
$ready = static fn(array $map): array => ['state' => 'ready', 'map' => $map, 'map_version' => 3, 'built_at' => '2026-11-12 17:59:00', 'created_at' => '2026-11-01 08:00:00'];
$html = nmv_render($ready($everyMap));
$x = nmv_xpath($html);

// ── one shared definition ──
$dashes = [];
foreach (MP_NETWORK_MAP_LINK_CLASSES as $class => $def) $dashes[] = $def['dash'];
foreach (MP_NETWORK_MAP_LINK_STATES as $state => $def) if ($def['dash'] !== null) $dashes[] = $def['dash'];
nmv_t('every link class and every stale or missing state has its own dash pattern, so none differs by colour alone', count($dashes) === count(array_unique($dashes)));
$ok = true;
foreach (MP_NETWORK_MAP_NODE_TYPES as $type => $def) $ok = $ok && is_string($def['icon']) && preg_match('/^[MmLlHhVvCcSsQqTtAaZz0-9 .,\-]+$/', $def['icon']) === 1;
nmv_t('every device type has an icon drawn from plain path data', $ok);
foreach (MP_NETWORK_MAP_NODE_TYPES as $type => $def) {
    $symbols = $x->query('//symbol[@id="nm-icon-' . $type . '"]/path');
    nmv_t("icon symbol for $type is defined once and is the definition's drawing",
        $symbols->length === 1 && $symbols->item(0)->getAttribute('d') === $def['icon']);
}
$allKeys = network_map_legend_all();
$entryCount = 0;
foreach ($allKeys as $group => $keys) {
    foreach ($keys as $key) {
        $entryCount++;
        $dd = $x->query('//details[contains(@class,"nm-legend-all")]//dd[@data-legend="' . $group . ':' . $key . '"]');
        $entry = network_map_legend_entry($group, $key);
        $good = $dd->length === 1 && str_contains($dd->item(0)->textContent, $entry['label']);
        if ($good && $group === 'types') {
            $good = $x->query('.//use[@href="#nm-icon-' . $key . '"]', $dd->item(0))->length === 1;
        } elseif ($good && in_array($group, ['classes', 'states', 'media'], true)) {
            [$class, $state] = $group === 'states' ? ['confirmed', $key] : ($group === 'classes' ? [$key, 'present'] : ['confirmed', 'present']);
            $line = $x->query('.//line', $dd->item(0))->item(0);
            $good = $line !== null && str_contains(' ' . $line->getAttribute('class') . ' ', ' nm-link-' . $class . ' ')
                && str_contains(' ' . $line->getAttribute('class') . ' ', ' nm-state-' . $state . ' ')
                && $line->getAttribute('stroke-dasharray') === network_map_link_dash($class, $state);
            if ($group === 'media') {
                $good = $good && str_contains($line->getAttribute('class'), MP_NETWORK_MAP_MEDIA_KINDS[$key]['class'])
                    && $x->query('.//use[@href="#nm-medium-' . $key . '"]', $dd->item(0))->length === 1;
            }
        } elseif ($good && $group === 'markers') {
            $good = $x->query('.//rect[contains(@class,"nm-marker-' . $key . '")]', $dd->item(0))->length === 1
                && str_contains($dd->item(0)->textContent, MP_NETWORK_MAP_MARKERS[$key]['badge']);
        }
        nmv_t("\"Show all\" has a matching legend entry for $group:$key", $good);
    }
}
nmv_t('"Show all" covers every type, marker, class, drawn state and drawn medium in the definition',
    $allKeys['media'] === ['fiber', 'copper', 'wireless']
    && $entryCount === count(MP_NETWORK_MAP_NODE_TYPES) + count(MP_NETWORK_MAP_MARKERS) + count(MP_NETWORK_MAP_LINK_CLASSES) + 2 + 3
    && $x->query('//dd[@data-legend="media:unknown"]')->length === 0);
nmv_t('a wired UniFi link still says Wired without a media label and wireless discovery has no personal attribution',
    $x->query('//li[@data-link="l8"]/span[normalize-space(.)="Wired"]')->length === 1
    && !$x->query('//li[@data-link="l8" and contains(.,"Media:")]')->length
    && $x->query('//li[@data-link="l7"]/span[normalize-space(.)="Media: Wireless"]')->length === 1);

// ── every drawn element matches its legend entry ──
$drawn = $x->query('//svg[contains(@class,"nm-svg") and contains(@class,"is-wide")]//path[contains(@class,"nm-link")]');
$matches = $drawn->length === count($everyLink);
foreach ($drawn as $path) {
    $key = $path->getAttribute('data-link');
    $l = array_values(array_filter($everyLink, static fn(array $l): bool => $l['key'] === $key))[0] ?? null;
    if ($l === null) { $matches = false; continue; }
    $sample = $x->query('//dl[contains(@class,"is-shown")]//dd[@data-legend="' . ($l['state'] === 'present' ? 'classes:' . $l['class'] : 'states:' . $l['state']) . '"]//line')->item(0);
    $matches = $matches && $path->getAttribute('stroke-dasharray') === network_map_link_dash($l['class'], $l['state'])
        && str_contains($path->getAttribute('class'), 'nm-link-' . $l['class']) && str_contains($path->getAttribute('class'), 'nm-state-' . $l['state'])
        && $sample !== null && $sample->getAttribute('stroke-dasharray') === $path->getAttribute('stroke-dasharray');
}
nmv_t('every drawn link uses its class or state pattern, and the legend sample beside it draws the same pattern', $matches);
$icons = $x->query('//svg[contains(@class,"is-wide")]//a[contains(@class,"nm-node")]');
$iconsOk = $icons->length === count($everyNode);
$drawnTypes = [];
foreach ($icons as $a) {
    $type = preg_match('/\bnm-type-([a-z_]+)\b/', $a->getAttribute('class'), $m) === 1 ? $m[1] : '';
    $use = $x->query('./use', $a)->item(0);
    $drawnTypes[] = $type;
    $iconsOk = $iconsOk && isset(MP_NETWORK_MAP_NODE_TYPES[$type]) && $use !== null && $use->getAttribute('href') === '#nm-icon-' . $type
        && $x->query('//dl[contains(@class,"is-shown")]//dd[@data-legend="types:' . $type . '"]//use[@href="#nm-icon-' . $type . '"]')->length === 1;
}
$mapTypes = array_column($everyNode, 'type'); sort($mapTypes); sort($drawnTypes);
$iconsOk = $iconsOk && $drawnTypes === $mapTypes;
nmv_t('every drawn device icon has a legend entry using the same icon', $iconsOk);
$badges = $x->query('//svg[contains(@class,"is-wide")]//text[@class="nm-badge-text"]');
$badgeTexts = []; foreach ($badges as $b) $badgeTexts[] = $b->textContent;
sort($badgeTexts);
nmv_t('the new and not-seen markers are drawn with their definition badges, and the words say the same',
    $badgeTexts === ['GONE', 'NEW'] && str_contains($html, 'New since last look') && str_contains($html, 'Not seen since 3 Nov 2026'));
nmv_t('an inferred link is labelled "inferred" on the drawing and explains itself in the list',
    $x->query('//svg[contains(@class,"is-wide")]//text[@class="nm-link-label"]')->length === 1
    && str_contains($html, 'Same subnet (10.0.0.0/24) as the gateway the network scan found.'));
nmv_t('a wireless link carries the wireless glyph; a wired one carries none',
    $x->query('//svg[contains(@class,"is-wide")]//use[@class="nm-medium"]')->length === 1);
nmv_t('the map is drawn wide and narrow, and the symbols are defined once for the page',
    $x->query('//svg[contains(@class,"nm-svg")]')->length === 2 && $x->query('//svg[contains(@class,"nm-symbols")]')->length === 1
    && substr_count($html, 'id="nm-icon-gateway"') === 1);
$anchorsOk = true;
foreach ($x->query('//svg[contains(@class,"is-wide")]//a[contains(@class,"nm-node")]') as $a) {
    $anchorsOk = $anchorsOk && $x->query('//li[@id="' . substr($a->getAttribute('href'), 1) . '"]')->length === 1;
}
nmv_t('every device in the drawing links to its entry in the text list', $anchorsOk);

// ── only what is on screen ──
$g = '0a000000-0000-4000-8000-000000000001'; $ap = '0a000000-0000-4000-8000-000000000002';
$rpm = network_map_build(['now' => $nowTs, 'snmp' => null, 'snmp_identity' => [], 'agents' => [], 'lan' => [], 'lan_fresh_sec' => 64800, 'presence' => [], 'previous' => null,
    'unifi' => [['connection_id' => 1, 'last_success_at' => gmdate('Y-m-d H:i:s', $nowTs - 60), 'snapshot' => ['version' => 2, 'clients' => [],
        'uplinks' => ['status' => 'ok', 'observed_at' => gmdate('Y-m-d H:i:s', $nowTs - 60), 'refresh_failure' => ''],
        'devices' => [['id' => $g, 'name' => 'RPM', 'model' => 'UDM Pro', 'state' => 'ONLINE', 'ip' => '192.168.1.1', 'mac' => 'aa:00:00:00:00:01', 'features' => ['gateway'], 'uplink_id' => ''],
            ['id' => $ap, 'name' => 'Shop AP', 'model' => 'AC Pro', 'state' => 'ONLINE', 'ip' => '192.168.1.3', 'mac' => 'aa:00:00:00:00:02', 'features' => ['accessPoint'], 'uplink_id' => $g]]]]]]);
// A first build: the map and its devices start at the same moment, so nothing is "new".
$rpmHtml = nmv_render(array_replace($ready($rpm), ['created_at' => gmdate('Y-m-d H:i:s', $nowTs)]));
$rx = nmv_xpath($rpmHtml);
$shown = [];
foreach ($rx->query('//dl[contains(@class,"is-shown")]//dd') as $dd) $shown[] = $dd->getAttribute('data-legend');
nmv_t('the legend shows only what this map draws', $shown === ['types:gateway', 'types:access_point', 'classes:confirmed']);
nmv_t('"Show all" still lists every entry', $rx->query('//details[contains(@class,"nm-legend-all")]//dd')->length === $entryCount);
nmv_t('the legend is real text with a heading and an open-able "Show all"',
    str_contains($rpmHtml, '<h4 class="nm-legend-title">Legend</h4>') && str_contains($rpmHtml, '<summary>Show all map symbols</summary>')
    && str_contains($rx->query('//dl[contains(@class,"is-shown")]')->item(0)->textContent, 'Both ends report it, or UniFi reports the uplink.'));

// ── hostile text ──
$evil = '"><img src=x onerror=alert(1)><script>alert(2)</script>';
$dirty = $everyMap;
$dirty['nodes'][0]['name'] = $evil; $dirty['nodes'][0]['detail'] = $evil; $dirty['nodes'][1]['ip'] = '';
$dirty['links'][3]['basis'] = $evil; $dirty['links'][1]['from_port'] = $evil;
$dirtyHtml = nmv_render($ready($dirty));
$dx = nmv_xpath($dirtyHtml);
nmv_t('device names, details, ports and reasons are escaped in the drawing, titles, labels and list',
    $dx->query('//script|//img')->length === 0 && $dx->query('//@*[starts-with(name(), "on")]')->length === 0
    && substr_count($dirtyHtml, '&lt;script&gt;') >= 4 && str_contains($dirtyHtml, 'aria-label="&quot;&gt;&lt;img'));
// One marker per field, so leaving out e() at any single spot shows up as a real <b> element.
$spots = $everyMap;
$spots['nodes'][0]['ip'] = ''; $spots['nodes'][0]['detail'] = '<b>DETAIL</b>';
$spots['nodes'][2]['ip'] = '<b>IPADDR</b>';
$spots['links'][1]['to_port'] = '<b>TOPORT</b>';
$spots['links'][2]['key'] = '"><b>LINKKEY</b>';
$spotsHtml = nmv_render($ready($spots));
$sx = nmv_xpath($spotsHtml);
nmv_t('no field becomes markup: the detail line, the address, the far-end port and the link key are all escaped', $sx->query('//b')->length === 0);
nmv_t('the drawn detail line of a device with no address is that text, escaped',
    $sx->query('//svg[contains(@class,"is-wide")]//text[@class="network-topology-node-sub" and .="<b>DETAIL</b>"]')->length === 1);
nmv_t('the drawn address and the list address are that text, escaped',
    $sx->query('//svg[contains(@class,"is-wide")]//text[@class="network-topology-node-sub" and .="<b>IPADDR</b>"]')->length === 1
    && $sx->query('//li//span[.="<b>IPADDR</b>"]')->length === 1);
nmv_t('the far-end port label is that text, escaped', $sx->query('//svg[contains(@class,"is-wide")]//text[@class="network-topology-port" and .="<b>TOPORT</b>"]')->length === 1);
$withKey = static function (string $tag) use ($sx): int {
    $n = 0;
    foreach ($sx->query('//' . $tag . '[@data-link]') as $el) if ($el->getAttribute('data-link') === '"><b>LINKKEY</b>') $n++;
    return $n;
};
nmv_t('a link key stays inside its data-link attribute', $withKey('path') === 2 && $withKey('li') === 1);

// ── stale keeps its class's pattern, faded and marked in words ──
$staleMap = $everyMap;
$staleMap['links'][] = $link('l9', 'k:access_point', 'k:server', 'reported', 'stale', ['sources' => ['lldp']]);
$stx = nmv_xpath(nmv_render($ready($staleMap)));
$stalePath = $stx->query('//svg[contains(@class,"is-wide")]//path[@data-link="l9"]')->item(0);
$staleConfirmed = $stx->query('//svg[contains(@class,"is-wide")]//path[@data-link="l5"]')->item(0);
nmv_t('a stale reported link keeps the reported pattern and a stale confirmed one keeps the solid line, both faded',
    $stalePath !== null && $stalePath->getAttribute('stroke-dasharray') === MP_NETWORK_MAP_LINK_CLASSES['reported']['dash']
    && $staleConfirmed->getAttribute('stroke-dasharray') === MP_NETWORK_MAP_LINK_CLASSES['confirmed']['dash']
    && str_contains($stalePath->getAttribute('class'), 'nm-state-stale'));
nmv_t('each stale link carries the word "stale" on the drawing, and the legend shows the same',
    $stx->query('//svg[contains(@class,"is-wide")]//text[@class="nm-link-state" and .="stale"]')->length === 2
    && $stx->query('//dl[contains(@class,"is-shown")]//dd[@data-legend="states:stale"]//text[@class="nm-link-state" and .="stale"]')->length === 1);

// ── a large map scrolls in its own box, under a legend that stays in view ──
nmv_t('the legend comes before the drawing, and the drawing sits in a focusable scroll box',
    strpos($html, 'class="nm-legend"') < strpos($html, 'class="nm-scroll"') && strpos($html, 'class="nm-scroll"') < strpos($html, 'nm-svg is-wide')
    && $x->query('//div[@class="nm-scroll" and @tabindex="0" and @role="region"]//svg[contains(@class,"nm-svg")]')->length === 2);
nmv_t('the card itself carries no script and no inline handler', $x->query('//script')->length === 0 && $x->query('//@*[starts-with(name(), "on")]')->length === 0);

// ── words ──
$msgWords = static function (array $map): string { return implode(' ', array_map(static fn(array $m): string => $m['title'] . ' ' . $m['body'], network_map_messages($map))); };
$unsupported = $rpm; $unsupported['sources']['lldp']['state'] = 'unsupported';
nmv_t('when SNMP devices don\'t publish LLDP and UniFi supplies the links, the page says exactly that',
    str_contains($msgWords($unsupported), 'don’t report their LLDP neighbours over SNMP') && str_contains($msgWords($unsupported), 'The links shown come from UniFi.'));
$noLinks = $unsupported; $noLinks['links'] = []; $noLinks['state'] = 'no_links';
nmv_t('with no links at all it names where links come from, UniFi first',
    str_contains($msgWords($noLinks), 'No links known yet') && str_contains($msgWords($noLinks), 'The map can come from UniFi, or from a switch that reports its LLDP neighbours over SNMP.'));
foreach ([$unsupported, $noLinks, $everyMap, ['state' => 'no_nodes', 'nodes' => [], 'links' => []]] as $m) {
    nmv_t('no map message says LLDP is off or tells anyone to turn it on', preg_match('/LLDP is off|not enabled|turn on LLDP|off or not supported/i', $msgWords($m)) === 0);
}
nmv_t('inferred links are called out as not confirmed and never used for alerts or actions',
    str_contains($msgWords($everyMap), 'never uses them for alerts or actions'));
$tooBig = $rpm; $tooBig['sources']['unifi'] = [['stale' => false, 'uplinks' => 'too_many_devices']];
$rateLimited = $rpm; $rateLimited['sources']['unifi'] = [['stale' => false, 'uplinks' => 'rate_limited']];
nmv_t('a UniFi site too large for uplinks, or a failed uplink read, is said plainly',
    str_contains($msgWords($tooBig), 'more than 32 devices') && str_contains($msgWords($rateLimited), 'couldn’t read device uplinks'));
$emptyHtml = nmv_render($ready(['version' => 1, 'state' => 'no_nodes', 'nodes' => [], 'links' => [], 'sources' => [], 'counts' => [], 'truncated' => false, 'changes' => []]));
nmv_t('an empty map says nothing has been seen yet and draws nothing', str_contains($emptyHtml, 'Nothing seen yet') && !str_contains($emptyHtml, '<svg'));

// ── states before and while building ──
$snmpModel = snmp_topology_build([['id' => 1, 'sys_name' => 'core-sw', 'model' => 'X', 'vendor' => 'Y', 'device_status' => 'discovered', 'ip_address' => '10.0.0.2', 'site_name' => '']],
    ['schema_available' => true, 'devices' => [1 => ['run_id' => 1, 'run_status' => 'failed', 'failure_code' => 'unsupported', 'neighbor_count' => 0,
        'observed_at' => null, 'finished_at' => '2026-11-12 17:40:05', 'local_chassis_subtype' => null, 'neighbors' => []]]],
    ['schema_available' => false, 'history_schema_available' => false, 'devices' => []], [1], new DateTimeImmutable('2026-11-12T18:00:00Z'));
$before = nmv_render(['state' => 'unavailable'], $snmpModel);
nmv_t('before the migration the page keeps the SNMP diagram', str_contains($before, 'Network diagram') && !str_contains($before, 'nm-card'));
nmv_t('before the migration, with no SNMP devices, nothing is drawn', nmv_render(['state' => 'unavailable'], null) === '');
$building = nmv_render(['state' => 'building'], $snmpModel);
nmv_t('while the first map is built the card says so and draws nothing', str_contains($building, 'Building the first map') && !str_contains($building, '<svg'));
$withChecks = nmv_render($ready($rpm), $snmpModel);
nmv_t('the map keeps each saved device\'s LLDP check in the new words',
    str_contains($withChecks, 'Link mapping on each device') && str_contains($withChecks, 'Doesn’t report its LLDP neighbours over SNMP'));
nmv_t('the map card keeps the anchor Westy links to, and offers the map data download',
    str_contains($html, 'id="network-diagram"') && str_contains($html, 'href="network_topology.php?id=30"'));

// Simulate a single installed picture in a private copy. No binary files are needed.
$source = file_get_contents($fixture . '/lib/network_map_presentation.php');
$pictureSource = str_replace('declare(strict_types=1);', <<<'PHP'
declare(strict_types=1);
namespace MapPictureFixture;
use RuntimeException;
function is_file(string $path): bool {
    return str_ends_with(str_replace('\\', '/', $path), '/public/assets/img/network-devices/gateway.webp');
}
function file_exists(string $path): bool { return is_file($path); }
PHP, $source);
file_put_contents($fixture . '/lib/picture.php', $pictureSource);
require $fixture . '/lib/picture.php';
$sample = $everyMap;
$sample['nodes'] = [$node('a', 'gateway', 'Gateway'), $node('b', 'switch', 'Switch')];
$sample['links'] = [$link('ab', 'a', 'b', 'confirmed')];
$sample['counts'] = ['nodes' => 2, 'not_seen' => 0, 'links' => 1, 'inferred' => 0];
$picture = 'assets/img/network-devices/gateway.webp';
$pictureUrl = $picture . '?v=' . rawurlencode(MP_ASSET_VER);
foreach (['gateway' => $picture, 'switch' => null] as $type => $path) {
    try { nmv_t("picture lookup for $type", MapPictureFixture\network_map_device_image($type) === $path); }
    catch (RuntimeException $e) { nmv_t("picture lookup for $type: " . $e->getMessage(), false); }
}
ob_start();
MapPictureFixture\render_network_map_svg(network_map_apply_edits($sample, []), MP_NETWORK_MAP_VIEW_WIDE, 'wide', 'Devices', null);
$defaults = nmv_xpath((string)ob_get_clean());
nmv_t('pictures are on by default and designer attributes stay off the read-only map',
    $defaults->query('//image[@href="' . $pictureUrl . '"]')->length === 1
    && !$defaults->query('//*[@data-nm-type or @data-nm-manual or @data-nm-from or @data-nm-to]')->length);
foreach ([true, false] as $images) {
    ob_start();
    MapPictureFixture\render_network_map_svg(network_map_apply_edits($sample, []), MP_NETWORK_MAP_VIEW_WIDE,
        'wide', 'Devices', null, true, ['images' => $images, 'designer' => true]);
    $drawing = nmv_xpath((string)ob_get_clean());
    $a = '//a[@data-nm-key="a"]'; $b = '//a[@data-nm-key="b"]';
    if ($images) {
        nmv_t('a pictured gateway draws one 48px picture in place of its glyph',
            $drawing->query($a . '/image[@href="' . $pictureUrl . '" and @width="48" and @height="48"]')->length === 1
            && $drawing->query($a . '/rect[@class="nm-picture-tile" and @rx > 0]')->length === 1
            && !$drawing->query($a . '/use')->length);
        nmv_t('a missing switch picture falls back to the glyph',
            $drawing->query($b . '/use[@href="#nm-icon-switch"]')->length === 1 && !$drawing->query($b . '/image')->length);
        // data-nm-manual is "0" for discovered devices and "1" for devices added by a person.
        nmv_t('designer mode exposes node types and both link ends',
            $drawing->query($a . '[@data-nm-type="gateway" and @data-nm-manual="0"]')->length === 1
            && $drawing->query('//path[@data-nm-from="a" and @data-nm-to="b"]')->length === 1);
    } else {
        nmv_t('images disabled keeps glyphs even with a picture available',
            !$drawing->query('//image')->length && $drawing->query($a . '/use[@href="#nm-icon-gateway"]')->length === 1);
    }
}

$long = $sample;
$long['nodes'][0] = $node('a', 'gateway', 'Main office equipment room gateway',
    ['detail' => 'Gateway next to the equipment cabinet', 'state' => 'not_seen']);
foreach (['wide' => [MP_NETWORK_MAP_VIEW_WIDE, 16, 20], 'narrow' => [MP_NETWORK_MAP_VIEW_NARROW, 11, 14]] as $variant => [$view, $nameMax, $lineMax]) {
    ob_start();
    MapPictureFixture\render_network_map_svg($long, $view, $variant, 'Devices', null, true);
    $drawing = nmv_xpath((string)ob_get_clean());
    $linkNode = $drawing->query('//a[@data-nm-key="a" and image]')->item(0);
    $full = $long['nodes'][0];
    $note = network_map_node_note($full, ['not_seen']);
    $fits = $linkNode && str_contains($linkNode->getAttribute('aria-label'), $full['name'])
        && str_contains($linkNode->getAttribute('aria-label'), $full['detail']) && str_contains($linkNode->getAttribute('aria-label'), $note);
    foreach (['name' => $full['name'], 'sub' => $full['detail'], 'note' => $note] as $class => $text) {
        $fits = $fits && $drawing->query('./text[@class="network-topology-node-' . $class . '"]', $linkNode)->item(0)?->textContent
            === snmp_topology_clip($text, $class === 'name' ? $nameMax : $lineMax);
    }
    nmv_t("$variant clips all three lines beside a picture and keeps the full accessible label", $fits);
}

$card = static function (array $map, array $rows) use ($ready): string {
    ob_start();
    try { render_network_map_card($ready($map), null, 30, $rows); return (string)ob_get_contents(); }
    finally { ob_end_clean(); }
};
foreach (['fiber' => 'Fiber', 'copper' => 'Copper', 'wireless' => 'Wireless', 'unknown' => 'Unknown'] as $kind => $word) {
    $choices = $kind === 'unknown' ? [] : [['kind' => 'link_media', 'subject' => 'p' . substr(hash('sha256', 'a|b'), 0, 16),
        'value' => ['from' => 'a', 'to' => 'b', 'media' => $kind], 'updated_at' => '2026-11-12 12:00:00']];
    $out = nmv_xpath($card($sample, $choices));
    $marks = $out->query('//svg[contains(@class,"is-wide")]//g[contains(@class,"nm-link-marks")]//use');
    $glyph = MP_NETWORK_MAP_MEDIA_KINDS[$kind]['glyph'];
    $symbol = $marks->length ? $out->query('//symbol[@id="' . substr($marks->item(0)->getAttribute('href'), 1) . '"]/path')->item(0) : null;
    nmv_t("$kind line class and midpoint glyph (none for unknown)",
        $out->query('//path[@data-link="ab" and contains(@class,"nm-media-' . $kind . '")]')->length === 2
        && ($kind === 'unknown' ? $marks->length === 0 : $marks->length === 1 && $symbol?->getAttribute('d') === $glyph));
    $entries = $out->query('//dl[contains(@class,"is-shown")]//dd[starts-with(@data-legend,"media:")]');
    $words = (string)$out->query('//li[@data-link="ab"]')->item(0)?->textContent;
    if ($kind === 'unknown') {
        nmv_t('unknown media adds no legend entry', $entries->length === 0);
        nmv_t('unknown media adds no label or personal attribution to the list',
            $words !== '' && !preg_match('/Media:|Unknown|person/i', $words));
    } else {
        nmv_t("only $word appears in the drawn media legend", $entries->length === 1
            && $entries->item(0)->getAttribute('data-legend') === "media:$kind" && str_contains($entries->item(0)->textContent, $word));
        nmv_t("$word in the list with personal choices identified", str_contains($words, "Media: $word (set by a person)"));
    }
}
$wired = $sample;
$wired['links'][0]['medium'] = 'wired';
$chosen = nmv_xpath($card($wired, [['kind' => 'link_media', 'subject' => network_map_media_subject('a', 'b'),
    'value' => ['from' => 'a', 'to' => 'b', 'media' => 'fiber'], 'updated_at' => '2026-11-12 12:00:00']]));
nmv_t('a personal media choice takes precedence over Wired in the list',
    $chosen->query('//li[@data-link="ab" and contains(.,"Media: Fiber (set by a person)") and not(contains(.,"Wired"))]')->length === 1);
foreach ([null, 'unrecognized'] as $medium) {
    $bad = $sample;
    if ($medium === null) unset($bad['links'][0]['medium']); else $bad['links'][0]['medium'] = $medium;
    set_error_handler(static function (int $level, string $message): never { throw new ErrorException($message); });
    try { nmv_t('unrecognized or absent medium renders without warnings', str_contains($card($bad, []), 'data-link="ab"')); }
    catch (Throwable $e) { nmv_t('safe medium fallback: ' . $e->getMessage(), false); }
    finally { restore_error_handler(); }
}

$big = $sample; $big['nodes'] = []; $big['links'] = []; $big['state'] = 'no_links';
$big['counts'] = ['nodes' => 160, 'not_seen' => 48, 'links' => 0, 'inferred' => 0];
foreach (range(1, 208) as $i) $big['nodes'][] = $node("agent:$i", 'computer', "PC $i", ['state' => $i > 160 ? 'not_seen' : 'present']);
$manual = [];
foreach (range(1, 64) as $i) $manual[] = ['kind' => 'manual_node', 'subject' => sprintf('man:%016x', $i),
    'value' => ['type' => 'switch', 'label' => $i === 1 ? '<script>bad()</script>' : "Rack $i"],
    'created_at' => '2026-11-11 08:00:00', 'updated_at' => '2026-11-11 08:00:00'];
$fullHtml = $card($big, $manual);
ob_start();
render_network_map_svg(network_map_apply_edits($sample, [$manual[0]]), MP_NETWORK_MAP_VIEW_WIDE, 'wide', 'Devices', null, true, ['designer' => true]);
$designer = nmv_xpath((string)ob_get_clean());
nmv_t('only the manually added switch carries the manual flag',
    $designer->query('//a[@data-nm-manual="1" and @data-nm-key="' . $manual[0]['subject'] . '"]')->length === 1
    && $designer->query('//a[@data-nm-manual="0"]')->length === 2);
$full = nmv_xpath($fullHtml);
nmv_t('the list includes all 272 devices', $full->query('//li[starts-with(@id,"nm-node-")]')->length === 272);
nmv_t('a hostile manual label is escaped', str_contains($fullHtml, '&lt;script&gt;bad()&lt;/script&gt;') && !str_contains($fullHtml, '<script>bad()'));
foreach (['wide' => MP_NETWORK_MAP_VIEW_WIDE, 'narrow' => MP_NETWORK_MAP_VIEW_NARROW] as $variant => $view) {
    $svg = $full->query('//svg[contains(@class,"is-' . $variant . '")]')->item(0);
    $bounds = explode(' ', (string)$svg?->getAttribute('viewbox'));
    $boxes = $full->query('//svg[contains(@class,"is-' . $variant . '")]//rect[@class="nm-node-box"]');
    $inside = count($bounds) === 4 && $bounds[2] <= MP_NETWORK_MAP_CANVAS_MAX + $view['node_w'] + $view['pad']
        && $bounds[3] <= MP_NETWORK_MAP_CANVAS_MAX + $view['node_h'] + $view['pad'];
    foreach ($boxes as $box) {
        $x0 = (int)$box->getAttribute('x'); $y0 = (int)$box->getAttribute('y');
        $inside = $inside && min($x0, $y0) >= 0 && $x0 + (int)$box->getAttribute('width') <= $bounds[2]
            && $y0 + (int)$box->getAttribute('height') <= $bounds[3];
    }
    nmv_t("$variant drawing fits all 272 devices inside the bounded canvas", $boxes->length === 272 && $inside);
}
$locked = network_map_apply_edits($big, $manual);
$locked['edits']['locked'] = true;
$locked['nodes'][0]['pos'] = [4000, 4000];
$positions = network_map_layout_positions($locked, MP_NETWORK_MAP_VIEW_WIDE);
nmv_t('a locked device at the bottom stays put and the other 271 get distinct in-bounds positions',
    $positions['agent:1'] === [4000, 4000] && count(array_unique(array_map('json_encode', $positions))) === 272
    && !array_filter($positions, static fn(array $point): bool => min($point) < 0 || max($point) > MP_NETWORK_MAP_CANVAS_MAX));

echo "\nnetwork map presentation: $pass passed, $fail failed\n";
exit($fail === 0 ? 0 : 1);
