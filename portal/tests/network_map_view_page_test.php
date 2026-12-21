<?php
/** The administrator's printable map and the links from the Network tab. */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }
require_once __DIR__ . '/network_map_page_fixture.php';
$passed = 0; $failed = 0;
$page = 'network_map_view.php';
$view = nmp_call($page);
nmp_check('admin gets the read-only map (received ' . $view['status'] . ')', $view['status'] === 200);
nmp_check('a technician gets 403', nmp_call($page, 'tech')['status'] === 403);
$foreign = nmp_call($page, 'admin', 31);
nmp_check('another tenant gets 404 with no name', $foreign['status'] === 404 && !str_contains($foreign['body'], 'Other tenant'));
$body = $view['body'];
nmp_check('the map, legend and device list render together', str_contains($body, 'nm-svg') && str_contains($body, 'nm-legend')
    && str_contains($body, 'nm-list') && str_contains($body, 'Office 1'));
nmp_check('the read-only page contains no form, CSRF token or editor script', $view['status'] === 200
    && !preg_match('/<form\b|csrf|map-test-token|network_map\.js/i', $body));
// Inspect the stylesheet actually linked by the page, including the shared shell's three chrome regions.
$document = nmp_xpath($body);
nmp_check('the admin map guide opens separately in the header actions',
    $document->query('//div[@class="page-head-actions"]/a[@href="help.php#mp-network-map" and @target="_blank" and @rel="noopener"]')->length === 1);
$print = '';
foreach ($document->query('//link[@rel="stylesheet"]') as $sheet) {
    $path = parse_url($sheet->getAttribute('href'), PHP_URL_PATH);
    if (!is_string($path) || !preg_match('~^/?assets/css/[a-z0-9_-]+\.css$~iD', $path)) continue;
    $css = file_get_contents(dirname(__DIR__) . '/public/' . ltrim($path, '/'));
    if ($sheet->getAttribute('media') === 'print') $print .= $css;
    elseif (preg_match_all('/@media\s+print\s*\{((?:[^{}]++|\{[^{}]*\})*)\}/i', $css, $blocks)) {
        $print .= implode("\n", $blocks[1]);
    }
}
foreach (['topbar', 'workspace-bar', 'foot', 'page-head-actions'] as $region) {
    nmp_check("print hides the $region on the map page", $document->query('//*[contains(concat(" ",@class," ")," nm-view ")]')->length === 1
        && preg_match('/[^{}]*\.nm-view\b[^{}]*\.' . $region . '\b[^{}]*\{[^{}]*display\s*:\s*none\b/i', $print) === 1);
}
$card = nmp_xpath(nmp_call('card')['body']);
nmp_check('the Network tab links to Design this map',
    $card->query('//a[@href="network_map_designer.php?id=30" and normalize-space(.)="Design this map"]')->length === 1);
nmp_check('View network map opens this client in a separate tab',
    $card->query('//a[@href="network_map_view.php?id=30" and @target="_blank" and contains(concat(" ",@rel," ")," noopener ") and normalize-space(.)="View network map"]')->length === 1);
$restored = nmp_call('card', overLimit: true);
$tab = nmp_xpath($restored['body']);
nmp_check('a restored map over the edit limit leaves the rest of the Network tab available',
    $restored['status'] === 200 && $tab->query('//*[@id="network-devices-title" and normalize-space(.)="Saved network devices"]')->length === 1
    && $tab->query('//*[@id="network-diagram"]//*[@role="status" and normalize-space(.)="This map cannot be displayed because it has too many saved changes."]')->length === 1
    && !$tab->query('//*[@id="network-diagram"]//svg | //*[@id="network-diagram"]//form')->length
    && !str_contains($restored['body'], 'Remove some before adding more.'));
echo "ALL $passed CHECKS PASSED; FAIL=$failed\n";
exit($failed === 0 ? 0 : 1);
