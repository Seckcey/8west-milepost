<?php
/** Exercise the full designer and its canvas-only refresh through the same access checks. */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }
require_once __DIR__ . '/network_map_page_fixture.php';
require_once __DIR__ . '/../lib/network_map_types.php';
$passed = 0; $failed = 0;
$page = 'network_map_designer.php';
foreach ([false, true] as $fragment) {
    $name = $fragment ? 'canvas' : 'designer';
    $r = nmp_call($page, 'admin', 30, $fragment);
    nmp_check("admin gets the $name (received " . $r['status'] . ')', $r['status'] === 200);
    nmp_check("technician gets 403 for $name", nmp_call($page, 'tech', 30, $fragment)['status'] === 403);
    nmp_check("only the full designer opens help separately", substr_count($r['body'],
        'target="_blank" rel="noopener" href="help.php#mp-network-map-design"') === ($fragment ? 0 : 1));
    $other = nmp_call($page, 'admin', 31, $fragment);
    nmp_check("other tenant gets 404 for $name", $other['status'] === 404 && !str_contains($other['body'], 'Other tenant'));
    $x = nmp_xpath($r['body']);
    $canvas = '//*[@id="nm-designer-canvas" and @data-map-version="4" and @data-client-id="30"]';
    nmp_check("$name has one versioned canvas with the two devices and their link", $x->query($canvas)->length === 1
        && $x->query($canvas . '//svg//*[@data-nm-key and @data-nm-type]')->length === 2
        && $x->query($canvas . '//path[@data-nm-from="agent:1" and @data-nm-to="agent:2"]')->length === 1);
    if ($fragment) {
        nmp_check('part=canvas is one root with no page chrome', $x->query('/html/body/*')->length === 1
            && $x->query('/html/body/*[@id="nm-designer-canvas"]')->length === 1
            && !$x->query('/html/body/text()[normalize-space()]')->length
            && !preg_match('/<!doctype|<(?:html|head|body|main|nav|script)\b|nm-palette|nm-inspector|nm-designer-status/i', $r['body']));
    } else {
        foreach (['Back' => 'network_integrations.php?id=30#network-diagram', 'View map' => 'network_map_view.php?id=30'] as $label => $href) {
            nmp_check("$label links to this client", $x->query('//a[@href="' . $href . '" and normalize-space(.)="' . $label . '"]')->length === 1);
        }
        foreach (['Lock layout', 'Reset layout', 'Mark reviewed', 'Zoom in', 'Zoom out', 'Fit', 'Connect'] as $label) {
            nmp_check("top bar offers $label", $x->query('//button[normalize-space(.)="' . $label . '" and not(@disabled)]')->length === 1);
        }
        $types = [];
        foreach ($x->query('//*[@id="nm-palette"]//button[@data-nm-palette-type]') as $button) {
            $type = $button->getAttribute('data-nm-palette-type');
            $types[] = $type;
            nmp_check("palette shows the name for $type", trim($button->textContent) === (MP_NETWORK_MAP_NODE_TYPES[$type]['label'] ?? null));
        }
        sort($types); sort($r['types']);
        nmp_check('palette has one button per device type', $types === $r['types']);
        nmp_check('inspector and save status are present', $x->query('//*[@id="nm-inspector"]')->length === 1
            && $x->query('//*[@id="nm-designer-status" and @role="status"]')->length === 1);
    }
}
echo "ALL $passed CHECKS PASSED; FAIL=$failed\n";
exit($failed === 0 ? 0 : 1);
