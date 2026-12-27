<?php
/** No DB. --dump-matrix [portal-source-directory] also runs against the unmodified base. */
declare(strict_types=1);
require __DIR__ . '/agent_update_core_fixture.php';
$dump = ($argv[1] ?? '') === '--dump-matrix';
$root = core_test_root();
core_test_boot($root, $root, $dump ? ($argv[2] ?? dirname(__DIR__)) : dirname(__DIR__));
$v1 = core_test_publish_v1($root);
$CONFIG = ['base_url' => 'https://portal.example.test', 'agent_update' => ['enabled' => true, 'target_version' => '1.28.1'],
    'installer_delivery' => core_test_policy() + ['package_catalog_sha256' => $v1]];
$row = core_test_row();
$matrix = ['embedded' => ['agent_version' => '1.26.18'], 'modular' => ['agent_version' => '1.26.19'],
    'older' => ['agent_version' => '1.27.9'], 'no_capability' => ['capabilities_json' => '[]'], 'predecessor' => [],
    'held' => ['update_held' => 1], 'missing_policy' => ['update_held' => null], 'equal' => ['agent_version' => '1.28.1'],
    'newer' => ['agent_version' => '1.29.0'], 'linux' => ['os_name' => 'Linux']];
$before = [];
$matrixRow = $row;
$matrixRow['modules_json'] = '[]'; // Keep the original ten v1 comparison inputs.
foreach ($matrix as $label => $overrides) $before[$label] = resolve_agent_update($overrides + $matrixRow);
$matrixConfig = $CONFIG;
$selectionRows = [
    'selected' => ['target_version' => '1.28.1'],
    'unselected' => [],
    'other_selection' => ['target_version' => '1.28.2'],
    'macos' => ['os_name' => 'macOS', 'target_version' => '1.28.1'],
    'held' => ['update_held' => 1, 'target_version' => '1.28.1'],
];
$readSelections = static function () use ($selectionRows, $matrixRow): array {
    $offers = [];
    foreach ($selectionRows as $label => $overrides) $offers[$label] = resolve_agent_update($overrides + $matrixRow);
    return $offers;
};
$CONFIG['agent_update']['fleet_wide'] = false;
$blocks = ['catalog_canary' => $readSelections()];
$template = 'single-MSI fixture';
core_test_put($root . '/installers/agent-template-lite.msi', $template);
$singlePin = hash('sha256', $template);
unset($CONFIG['installer_delivery']['package_catalog_sha256']);
$CONFIG['agent_update']['expected_sha256'] = ['lite' => $singlePin];
$blocks['single_msi_canary'] = $readSelections();
unset($CONFIG['agent_update']['fleet_wide']);
$blocks['single_msi_automatic'] = $readSelections();
$CONFIG = $matrixConfig;
if ($dump) { echo json_encode($before + $blocks, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR), "\n"; exit; }

function same_core(mixed $expected, mixed $actual, string $label): void
{
    if ($actual !== $expected) throw new RuntimeException($label . ': expected ' . json_encode($expected) . ', observed ' . json_encode($actual));
}
same_core(['embedded', 'modular', 'older', 'no_capability', 'predecessor'], array_keys(array_filter($before)), 'original automatic v1 offers');
$singleOffer = ['target_version' => '1.28.1', 'url' => $CONFIG['base_url'] . '/api/agent_update.php', 'sha256' => $singlePin, 'variant' => 'lite'];
foreach ($blocks as $mode => $offers) {
    foreach ($offers as $label => $offer) {
        $eligible = $label === 'selected' || ($mode === 'single_msi_automatic' && in_array($label, ['unselected', 'other_selection'], true));
        $published = $mode === 'catalog_canary' ? $before['predecessor'] : $singleOffer;
        same_core($eligible ? $published : null, $offer, "$mode $label matrix directive");
    }
}
$catalog = core_test_catalog($root);
$pin = core_test_pin($root, $catalog);
$au = &$CONFIG['agent_update'];
$policy = &$CONFIG['installer_delivery'];
$au['core_target_version'] = '1.30.0';
$loadCore = static function () use ($root, &$policy): ?array { return mp_wp2_load($root, $policy); };
same_core(null, $loadCore(), 'S5 absent core pin');
$policy['core_catalog_sha256'] = $pin;
$loaded = $loadCore();
same_core($catalog + ['catalog_sha256' => $pin], $loaded, 'S5 validated catalog with its pin');
$openCore = static fn() => mp_wp2_open_core($root, $loaded);
$opened = $openCore();
$handle = $opened['handle'] ?? null;
same_core('resource (stream)', get_debug_type($handle), 'S5 verified core handle type');
try {
    unset($opened['handle']);
    same_core(['bytes' => $catalog['packages']['core']['bytes'], 'sha256' => $catalog['packages']['core']['sha256'],
        'filename' => 'agent-template-core.msi'], $opened, 'S5 descriptor metadata');
    same_core(0, ftell($handle), 'S5 verified descriptor position before streaming');
    $body = stream_get_contents($handle);
    same_core(bin2hex("core\0MSI\xff"), is_string($body) ? bin2hex($body) : $body, 'S5 pinned bytes read from the returned handle (hex)');
} finally { fclose($handle); }
foreach (['missing packages', 'wrong filename', 'non-integer bytes'] as $fault) {
    $malformed = $loaded;
    switch ($fault) {
        case 'missing packages': unset($malformed['packages']); break;
        case 'wrong filename': $malformed['packages']['core']['filename'] = 'wrong.msi'; break;
        case 'non-integer bytes': $malformed['packages']['core']['bytes'] = (string)$loaded['packages']['core']['bytes']; break;
    }
    core_test_expect_unavailable("S5 open with $fault", static fn() => mp_wp2_open_core($root, $malformed));
}
$decision = static fn(array $r) => agent_update_core_decision($r, $GLOBALS['CONFIG']['agent_update']);
foreach (['older', 'no_capability', 'embedded', 'modular'] as $label) {
    $r = $matrix[$label] + $row;
    same_core(null, $decision($r), "B4 $label uses v1");
    same_core($before[$label], resolve_agent_update($r), "B1 $label v1 directive unchanged");
    same_core('lite', $before[$label]['variant'], "$label v1 publication genuinely offers");
}
// Both deployed tracks must take the same publication without a per-PC opt-in.
$fleetCatalog = $catalog;
foreach (['1.40.2' => '0.1.45', '1.40.3' => '0.1.46', '1.41.0' => '0.1.45', '1.41.1' => '0.1.46', '1.42.0' => '0.1.47', '1.42.1' => '0.1.48'] as $target => $westy) {
    $fleetCatalog['versions'] = ['agent' => $target, 'msi' => $target . '.0', 'companion' => $westy];
    $policy['core_catalog_sha256'] = core_test_pin($root, $fleetCatalog);
    $au['core_target_version'] = $target;
    foreach (['1.28.0', '1.36.0', '1.40.0', '1.40.2', '1.40.3', '1.41.0', '1.41.1', '1.42.0', '1.42.1'] as $from) {
        $offered = resolve_agent_update(['agent_version' => $from] + $row);
        same_core(version_compare($from, $target, '<') ? [$target, 'core', $westy] : null,
            $offered ? [$offered['target_version'], $offered['variant'], $offered['package']['versions']['companion']] : null,
            "Core upgrade $from to $target");
    }
}
$policy['core_catalog_sha256'] = core_test_pin($root, $catalog);
$au['core_target_version'] = $catalog['versions']['agent'];
// The dump keeps its historical target. Every core-refusal probe has a strictly newer legacy publication.
$v1Target = '1.32.0';
$au['target_version'] = $v1Target;
$policy['package_catalog_sha256'] = core_test_publish_v1($root, $v1Target);
$v1Control = static function (array $r, string $fact) use ($v1Target): array {
    $caps = json_decode($r['capabilities_json'], true, 32, JSON_THROW_ON_ERROR);
    $r['capabilities_json'] = json_encode(array_values(array_diff($caps, ['modules_v1'])), JSON_THROW_ON_ERROR);
    $offer = resolve_agent_update($r);
    same_core([$v1Target, 'lite'], [$offer['target_version'] ?? null, $offer['variant'] ?? null], "$fact v1 control");
    return $offer;
};
$assertGate = static function (string $reason, array $r, string $fact) use ($decision, $v1Control): void {
    $v1Control($r, $fact);
    same_core(['directive' => null, 'reason' => $reason], $decision($r), "$fact decision");
    same_core(null, resolve_agent_update($r), "$fact must not fall back to available v1");
};
foreach ([true, 1290, ['invalid']] as $badTarget) {
    $au['core_target_version'] = $badTarget;
    $assertGate('package_unavailable', $row, 'malformed configured target ' . json_encode($badTarget));
}
$au['core_target_version'] = '1.30.0';
$wire = resolve_agent_update($row);
$expected = ['target_version' => '1.30.0',
    'url' => $CONFIG['base_url'] . '/api/agent_update.php?catalog=' . $pin . '&layout=core&variant=core&module=core',
    'sha256' => $catalog['packages']['core']['sha256'], 'variant' => 'core',
    'package' => ['schema' => $catalog['schema'], 'catalog_sha256' => $pin, 'source_commit' => $catalog['source_commit'],
        'layout' => 'core', 'variant' => 'core', 'versions' => $catalog['versions'], 'features' => $catalog['features'],
        'bytes' => $catalog['packages']['core']['bytes'], 'modules' => $catalog['modules'], 'payloads' => []],
    'authenticode' => ['required' => true, 'expected_publisher' => 'Fixture Publisher', 'allowed_thumbprints' => [str_repeat('A', 40)]]];
same_core($expected, $wire, 'B2 exact directive and PHP field types');
$json = json_encode($wire, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
$decoded = json_decode($json);
same_core(true, is_object($decoded->package->versions) && is_object($decoded->package->features)
    && is_int($decoded->package->bytes) && is_int($decoded->package->modules[0]->bytes)
    && $decoded->package->payloads === [] && str_contains($json, $expected['url']), 'JSON wire types and literal URL');
same_core('offer', $decision($row)['reason'], 'eligible row');
unset($au['target_version']);
same_core($expected, resolve_agent_update($row), 'core publication is independent of the v1 target');
$au['target_version'] = $v1Target;
$legacyOffer = $v1Control($row, 'removing core target');
$au['core_target_version'] = '';
same_core($legacyOffer, resolve_agent_update($row), 'removing core target returns the whole v1 offer with the core pin still present');
$au['core_target_version'] = '1.30.0';
$readCatalog = static function () use ($root, &$policy): array { return mp_wp_core_load($root, $policy); };
same_core($loaded, $readCatalog(), 'unmutated catalog before agent version mutations');
foreach (['1.28.9', '2147483648.0.0'] as $invalidVersion) {
    $candidate = $catalog; $candidate['versions']['agent'] = $invalidVersion; $candidate['versions']['msi'] = $invalidVersion . '.0';
    $policy['core_catalog_sha256'] = core_test_pin($root, $candidate);
    core_test_expect_unavailable('invalid catalog agent version ' . $invalidVersion, $readCatalog);
}
$policy['core_catalog_sha256'] = core_test_pin($root, $catalog);
$au['fleet_wide'] = false;
$assertGate('not_selected', ['target_version' => $v1Target] + $row, 'canary selected for v1');
same_core($expected, resolve_agent_update(['target_version' => '1.30.0'] + $row), 'selected exact core canary');
$au['fleet_wide'] = true;
foreach (['1.30.0','1.31.0'] as $version) $assertGate('no_newer', ['agent_version' => $version] + $row, "reported version $version");
$readyThenMalformed = json_decode($row['modules_json'], false, 32, JSON_THROW_ON_ERROR);
$readyThenMalformed[] = (object)[];
foreach ([null, '', '{', '{}', '{"0":{}}', 'null', 'false', '["bad row"]', '[]', '[{}]', '[{"state":1}]',
    '[{"state":null}]', json_encode($readyThenMalformed, JSON_THROW_ON_ERROR)] as $bad) {
    $assertGate('modules_unreported', ['modules_json' => $bad] + $row, 'stored modules ' . json_encode($bad));
}
$assertGate('modules_blocked', ['modules_json' => '[{"state":"ready"},{"state":"blocked"}]'] + $row, 'blocked second module');
same_core($expected, resolve_agent_update(['modules_json' => '[{"state":"failed"}]'] + $row), 'failed is reported but allowed');
$olderV1 = $v1Control($matrix['older'] + $row, 'older device before bad core pins');
foreach ([null, '', strtoupper($pin), str_repeat('0', 64)] as $bad) {
    $policy['core_catalog_sha256'] = $bad;
    core_test_expect_unavailable('S5 present invalid core pin ' . json_encode($bad), $loadCore);
    $assertGate('package_unavailable', $row, 'invalid core pin ' . json_encode($bad));
    same_core($olderV1, resolve_agent_update($matrix['older'] + $row), 'broken core leaves v1 available');
}
unset($policy['core_catalog_sha256']);
$assertGate('package_unavailable', $row, 'absent core pin');
$policy['core_catalog_sha256'] = $pin;
$catalogPath = $root . '/installers/windows-package-catalog-v2.json';
unlink($catalogPath); $assertGate('package_unavailable', $row, 'missing pinned core catalog');
core_test_expect_unavailable('S5 missing pinned catalog file', $loadCore);
foreach (['{', str_repeat(' ', 131073)] as $bytes) {
    core_test_put($catalogPath, $bytes); $policy['core_catalog_sha256'] = hash('sha256', $bytes);
    core_test_expect_unavailable('S5 invalid pinned catalog of ' . strlen($bytes) . ' bytes', $loadCore);
    $assertGate('package_unavailable', $row, 'invalid pinned catalog of ' . strlen($bytes) . ' bytes');
}
$policy['core_catalog_sha256'] = core_test_pin($root, $catalog);
$au['core_target_version'] = '1.31.0';
$assertGate('package_unavailable', $row, 'configured target differs from catalog');
$au['core_target_version'] = '1.30.0';
// Both catalog tracks share signing and URL validation. The pinned single MSI stays available under these faults.
$v1Pin = $policy['package_catalog_sha256'];
unset($policy['package_catalog_sha256']);
$au['expected_sha256'] = ['lite' => $singlePin];
foreach (['http://portal.test', 'https://user@portal.test','https://portal.test?query=1','https://portal.test/#frag'] as $base) {
    $originalBase = $CONFIG['base_url']; $CONFIG['base_url'] = $base;
    $assertGate('package_unavailable', $row, 'invalid core base URL ' . $base);
    $CONFIG['base_url'] = $originalBase;
}
foreach (['require_authenticode' => false, 'expected_publisher' => '', 'allowed_thumbprints' => []] as $k => $v) {
    $saved = $policy[$k]; $policy[$k] = $v;
    $assertGate('package_unavailable', $row, 'invalid signing policy ' . $k);
    $policy[$k] = $saved;
}
$policy['package_catalog_sha256'] = $v1Pin;
unset($au['expected_sha256']);

// Each mutation changes one catalog rule; re-pin the changed bytes so rejection occurs inside validation.
$mutations = [
    ['schema', 'v1'], ['source_clean', 1], ['source_commit', str_repeat('A', 40)], ['versions.agent', '1.28.9'],
    ['versions.agent', '2147483648.0.0'], ['versions.msi', '1.30.0'], ['versions.companion', 'bad'],
    ['features.included', ['companion','agent','remote']], ['features.included', (object)['agent','companion','remote']],
    ['features.agent_exe_sha256',''], ['features.companion_exe_sha256',str_repeat('F',64)], ['features.source_inventory_sha256',false],
    ['modules', (object)$catalog['modules']], ['modules', array_reverse($catalog['modules'])], ['modules', [$catalog['modules'][0]]],
    ['modules.0.name','remote'], ['modules.1.name','execution'], ['modules.0.version',''], ['modules.0.version',str_repeat('1', 33)],
    ['modules.0.version','opaque'], ['modules.0.version','0.160.1'], ['modules.0.bytes',0], ['modules.0.bytes',2.0],
    ['modules.0.bytes','9'], ['modules.0.bytes',536870913], ['modules.1.sha256','bad'],
    ['packages.core.filename','other.msi'], ['packages.core.bytes',0], ['packages.core.bytes','99'],
    ['packages.core.bytes',60000000], ['packages.core.sha256','bad'], ['packages.core.payloads',(object)[]],
    ['packages.core.payloads',['external.cab']], ['packages.core.signature.status','Unknown'],
    ['packages.core.signature.digestAlgorithm','SHA1'], ['packages.core.signature.timestamp',null], ['packages.core.signature.timestamp',''],
    ['packages.core.signature.signerSubject','unrelated'], ['packages.core.signature.thumbprint',str_repeat('B',40)],
];
foreach (['', 'versions.', 'features.', 'modules.0.', 'packages.', 'packages.core.'] as $prefix) $mutations[] = [$prefix . 'extra', 1];
same_core($loaded, $readCatalog(), 'unmutated catalog before key removals');
// Removing an expected key with no replacement is independently refused at every exact-object boundary.
foreach ([['schema'], ['versions','msi'], ['features','included'], ['modules',1,'bytes'], ['packages','core'],
    ['packages','core','signature']] as $parts) {
    $fact = 'missing catalog key ' . implode('.', $parts);
    $bad = $catalog; $node = &$bad; $last = array_pop($parts);
    foreach ($parts as $key) $node = &$node[$key];
    unset($node[$last], $node);
    $policy['core_catalog_sha256'] = core_test_pin($root, $bad);
    core_test_expect_unavailable($fact, $readCatalog);
    $assertGate('package_unavailable', $row, $fact);
}
$policy['core_catalog_sha256'] = core_test_pin($root, $catalog);
same_core($loaded, $readCatalog(), 'unmutated catalog before value mutations');
foreach ($mutations as [$path, $value]) {
    $bad = $catalog; $node = &$bad;
    foreach (explode('.', $path) as $key) $node = &$node[$key];
    $node = $value; unset($node);
    $policy['core_catalog_sha256'] = core_test_pin($root, $bad);
    core_test_expect_unavailable("catalog $path = " . json_encode($value, JSON_PRESERVE_ZERO_FRACTION), $readCatalog);
}
$policy['core_catalog_sha256'] = core_test_pin($root, $catalog);
$msi = "$root/installers/packages/{$catalog['source_commit']}/core/agent-template-core.msi";
$module = "$root/installers/modules/execution/{$catalog['modules'][0]['sha256']}/codex.exe";
$computerUse = "$root/installers/modules/computer_use/{$catalog['modules'][1]['sha256']}/cua-driver.exe";
$pristine = file_get_contents($msi);
foreach (['core MSI' => $msi, 'execution' => $module, 'computer_use' => $computerUse] as $name => $path) {
    $original = file_get_contents($path);
    unlink($path); $assertGate('package_unavailable', $row, "missing $name");
    if ($path === $msi) core_test_expect_unavailable('S5 missing core MSI', $openCore);
    $wrongSize = $path === $computerUse ? substr($original, 0, -1) : $original . 'x';
    core_test_put($path, $wrongSize);
    $assertGate('package_unavailable', $row, "$name with " . strlen($wrongSize) . ' bytes instead of ' . strlen($original));
    if ($path === $msi) core_test_expect_unavailable('S5 core MSI with an extra byte', $openCore);
    core_test_put($path, $original);
    same_core($expected, resolve_agent_update($row), "restored $name gives the original core offer");
}
core_test_put($msi, str_repeat('x', strlen($pristine))); $assertGate('package_unavailable', $row, 'core MSI with different content of the pinned length');
core_test_expect_unavailable('S5 core MSI of the pinned size with different content', $openCore);
core_test_put($msi, $pristine);
core_test_put($module, str_repeat('x', strlen('execution')));
same_core($expected, resolve_agent_update($row), 'heartbeat checks module length only');
same_core('core_module', mp_wp_core_drift_findings($root, $policy, $au)[0]['kind'], 'drift hashes catalog module');
core_test_put($module, 'execution');
// Boundary probes use real sparse files; no max-size accepted case relies on a mock or a stale hash.
foreach ([29999999, 30000000, 59999999, 60000000] as $size) {
    $h = fopen($msi, 'wb'); ftruncate($h, $size); fclose($h);
    $c = $catalog; $c['packages']['core']['bytes'] = $size; $c['packages']['core']['sha256'] = hash_file('sha256', $msi);
    $policy['core_catalog_sha256'] = core_test_pin($root, $c);
    foreach (['1.28.0' => 30000000, '1.29.0' => 60000000] as $reported => $limit) {
        $r = ['agent_version' => $reported] + $row;
        $want = $size >= 60000000 ? 'package_unavailable' : ($size >= $limit ? 'too_large' : 'offer');
        $fact = "B6 reported $reported, $size bytes";
        if ($want === 'offer') {
            same_core('offer', $decision($r)['reason'], "$fact decision");
            same_core($size, resolve_agent_update($r)['package']['bytes'] ?? null, "$fact resolver");
        } else {
            $assertGate($want, $r, $fact);
        }
    }
    if ($size === 30000000) same_core(['core_size'], array_column(mp_wp_core_drift_findings($root, $policy, $au), 'kind'), 'B9 predecessor cap');
}
echo "Core catalog, resolver, byte limits and v1 matrix passed.\n";
