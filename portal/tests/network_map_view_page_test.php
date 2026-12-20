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
$card = nmp_xpath(nmp_call('card')['body']);
nmp_check('the Network tab links to Design this map',
    $card->query('//a[@href="network_map_designer.php?id=30" and normalize-space(.)="Design this map"]')->length === 1);
nmp_check('View network map opens this client in a separate tab',
    $card->query('//a[@href="network_map_view.php?id=30" and @target="_blank" and contains(concat(" ",@rel," ")," noopener ") and normalize-space(.)="View network map"]')->length === 1);
echo "ALL $passed CHECKS PASSED; FAIL=$failed\n";
exit($failed === 0 ? 0 : 1);
