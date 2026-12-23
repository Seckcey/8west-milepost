<?php
/**
 * Computer security (public/security.php): a tile that opens a list shows that list's own count.
 *
 * The four tiles at the top of the page are taken from the page as it stands and run with the real
 * mp_security_gateway_filter_endpoints(), which is the function the list under them uses. The gateway caps
 * the list at MP_SECURITY_GATEWAY_MAX_ENDPOINTS computers while its summary counts every computer, so the
 * two can differ.
 *
 * What is proven:
 *   - with a list, each tile is the count of the list it links to, whatever the summary says;
 *   - with a full list, the total reads "500+" and the other tiles say they count the first 500;
 *   - with no list, the summary's figures stand in, are marked as such, and are not links;
 *   - a report that is not complete gives "Not available", never a number;
 *   - the head names the provider whose own account the reports cover, from its record, never fixed text.
 * No network, no database. Every name here is made up.
 */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') exit(2);
require_once __DIR__ . '/../lib/security_gateway.php';
require_once __DIR__ . '/page_head_standin.php';
function e(mixed $v): string { return htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8'); }
$checks = 0;
function tiles_check(bool $ok, string $why): void { global $checks; if (!$ok) throw new RuntimeException($why); ++$checks; }

$page = str_replace("\r\n", "\n", (string)file_get_contents(__DIR__ . '/../public/security.php'));
tiles_check(preg_match('/<\?php if \(is_array\(\$summary\)\):\n    \$inventoryKnown = .*?<\/div>\n<\?php endif; \?>\n/s', $page, $found) === 1, 'The tiles can be read from the page');
tiles_check(substr_count($found[0], '<div class="mp-stat">') === 4 && substr_count($page, '<div class="mp-cards sec-tiles">') === 1, 'They are the page\'s four tiles, once');
$fragment = tempnam(sys_get_temp_dir(), 'mp-sec-tiles-');
file_put_contents($fragment, $found[0]);
register_shutdown_function(static function () use ($fragment): void { @unlink($fragment); });
$tiles = static function (array $summary, ?array $endpoints) use ($fragment): string {
    ob_start();
    include $fragment;
    return (string)ob_get_clean();
};
/** The number a tile shows, and the rest of that tile. */
$tile = static function (string $html, string $label): array {
    if (preg_match('/<span class="mp-stat-label">' . preg_quote($label, '/') . '<\/span>(.*?)<\/div>\n/s', $html, $m) !== 1) throw new RuntimeException("No tile: $label");
    $value = preg_match('/<span class="mp-stat-val[^"]*">(.*?)<\/span>/s', $m[1], $v) === 1 ? trim(html_entity_decode(strip_tags($v[1]))) : '';
    return ['value' => preg_replace('/\s+/', ' ', $value), 'html' => $m[1]];
};
$computer = static fn (int $i, string $state, bool $linked = true, bool $outdated = false): array => ['endpoint_ref' => 'ep_' . str_pad(dechex($i), 32, '0', STR_PAD_LEFT),
    'name' => 'EXAMPLE-' . $i, 'fqdn' => 'example-' . $i . '.test', 'operating_system' => 'Windows 11', 'protection_state' => $state, 'milepost_linked' => $linked, 'product_outdated' => $outdated];
$summary = static fn (array $over = []): array => $over + ['endpoint_status' => ['state' => 'complete'], 'incident_status' => ['state' => 'complete'],
    'endpoint_count' => 742, 'agent_current_count' => 700, 'attention_count' => 31, 'active_incident_count' => 2];
$count = static fn (array $endpoints, string $filter): int => count(mp_security_gateway_filter_endpoints($endpoints, '', $filter));

/* ── A list is held: each tile is the list it opens, not the summary ───────────────────────────── */
$five = [$computer(1, 'agent_current'), $computer(2, 'agent_current'), $computer(3, 'agent_current'), $computer(4, 'attention_required'), $computer(5, 'stale')];
$h = $tiles($summary(), $five);
tiles_check($tile($h, 'Computers reported')['value'] === '5' && $count($five, 'all') === 5, 'Computers reported is the number of computers in the list (5), not the summary\'s 742');
tiles_check($tile($h, 'Security software current')['value'] === '3 of 5' && $count($five, 'current') === 3, 'Security software current is the count of the list it opens (3 of 5), not the summary\'s 700');
tiles_check($tile($h, 'Need attention')['value'] === '1' && $count($five, 'attention') === 1, 'Need attention is the count of the list it opens (1), not the summary\'s 31');
tiles_check(str_contains($tile($h, 'Security software current')['html'], '<a href="security.php?filter=current#security-computers">3</a>')
    && str_contains($tile($h, 'Need attention')['html'], '<a href="security.php?filter=attention#security-computers">1</a>'), 'Each of the two opens its own filtered list');
tiles_check(str_contains($tile($h, 'Security software current')['html'], '<progress class="sec-meter" max="5" value="3"') && !str_contains($h, '742') && !str_contains($h, '700') && !str_contains($h, '>31<'),
    'The bar is drawn from the same two numbers, and no summary figure for the list is on the page');
tiles_check($tile($h, 'Active incidents')['value'] === '2', 'Active incidents has no list and stays the summary\'s figure');
$none = $tiles($summary(), []);
tiles_check($tile($none, 'Computers reported')['value'] === '0' && $tile($none, 'Security software current')['value'] === '0 of 0' && str_contains($none, '<progress class="sec-meter" max="1" value="0"'),
    'An empty list reads 0, and the bar has a valid range');

/* ── The list is full: say so ──────────────────────────────────────────────────────────────────── */
tiles_check(MP_SECURITY_GATEWAY_MAX_ENDPOINTS === 500, 'The gateway caps the list at 500 computers');
$full = [];
for ($i = 1; $i <= 500; $i++) $full[] = $computer($i, $i <= 450 ? 'agent_current' : ($i <= 470 ? 'attention_required' : 'unknown'));
$h = $tiles($summary(), $full);
tiles_check($tile($h, 'Computers reported')['value'] === '500+' && str_contains($tile($h, 'Computers reported')['html'], 'the list below holds the first 500'), 'A full list reads "500+" and says the list holds the first 500');
tiles_check($tile($h, 'Security software current')['value'] === '450 of the first 500' && $tile($h, 'Need attention')['value'] === '20 of the first 500' && $count($full, 'current') === 450 && $count($full, 'attention') === 20,
    'The other two count the listed computers and say so');
tiles_check(str_contains($h, '<progress class="sec-meter" max="500" value="450"') && !str_contains($h, '742'), 'and the bar stays inside the list');
$almost = array_slice($full, 0, 499);
tiles_check($tile($tiles($summary(), $almost), 'Computers reported')['value'] === '499' && !str_contains($tiles($summary(), $almost), 'first 500'), 'One short of the cap is a plain count');

/* ── No list could be read: the summary stands in, marked, with no link ────────────────────────── */
$h = $tiles($summary(), null);
tiles_check($tile($h, 'Computers reported')['value'] === '742' && $tile($h, 'Security software current')['value'] === '700 of 742' && $tile($h, 'Need attention')['value'] === '31', 'With no list, the summary\'s figures are shown');
tiles_check(!str_contains($h, '<a href=') && substr_count($h, 'From the report summary; the list could not be read.') === 3, 'They are marked as the summary\'s, and none is a link to a list that is not there');

/* ── A report that is not complete is never a number ───────────────────────────────────────────── */
$h = $tiles($summary(['endpoint_status' => ['state' => 'stale'], 'incident_status' => ['state' => 'unavailable']]), $five);
tiles_check(substr_count($h, '<span class="mp-stat-val sec-na">Not available</span>') === 4 && preg_match('/<span class="mp-stat-val">/', $h) === 0 && !str_contains($h, '<a href='),
    'An inventory report that is not complete gives "Not available" on all three, and the incident report on the fourth');
tiles_check(str_contains($h, '<script') === false && str_contains($tiles($summary(), [$computer(1, '"><b>x</b>')]), '<b>x</b>') === false, 'Nothing from a computer row is printed in the tiles');

/* ── The head: whose computers these are ───────────────────────────────────────────────────────── */
eval(render_functions_source(['mp_crumbs', 'mp_page_head']));
tiles_check(preg_match('/<\?php \/\* Protection\'s detailed reports.*?\n\]\); \?>\n/s', $page, $headFound) === 1, 'The head can be read from the page');
$headFile = tempnam(sys_get_temp_dir(), 'mp-sec-head-');
file_put_contents($headFile, $headFound[0]);
register_shutdown_function(static function () use ($headFile): void { @unlink($headFile); });
$head = static function (string $providerName) use ($headFile): string {
    ob_start();
    include $headFile;
    return (string)ob_get_clean();
};
$h = $head('Example Lakeside IT');
$link = 'For client computers, open <a href="bitdefender.php">Computers</a>.';
tiles_check(str_contains($h, '<h1>Detailed reports: Example Lakeside IT&#039;s own account</h1>'), 'The heading names the provider\'s own account');
tiles_check(str_contains($h, '</h1><p class="page-sub">These reports cover only the computers in Example Lakeside IT&#039;s own Bitdefender account. ' . $link),
    'The first sentence says which computers the reports cover, and links to the client computers');
$h = $head('Other & <b>Sons</b>');
tiles_check(str_contains($h, 'Detailed reports: Other &amp; &lt;b&gt;Sons&lt;/b&gt;&#039;s own account</h1>') && !str_contains($h, '<b>') && !str_contains($h, 'Lakeside'),
    'Another provider\'s name is shown, and escaped');
$h = $head('');
tiles_check(str_contains($h, '<h1>Detailed reports</h1>') && str_contains($h, 'only the computers in your company&#039;s own Bitdefender account. ' . $link) && !str_contains($h, ' &#039;s'),
    'With no name on record the heading stays Detailed reports, and the sentence still says what is covered');
tiles_check(str_contains($page, "'SELECT slug, name FROM tenants WHERE id = ? AND status = ?'"), 'The name is read from the signed-in provider\'s own record');

echo "Security tiles: $checks checks passed\n";
