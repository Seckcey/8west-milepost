<?php
/** Shared Windows package contract. Publication is an operator-pinned catalog, never a directory scan. */
declare(strict_types=1);
require_once __DIR__ . '/installer_delivery.php';

const MP_WP_SCHEMA = 'milepost.windows-packages.v1';
const MP_WP_CLIENT_VERSION = '1.26.19';
const MP_WP_CORE_PREDECESSOR = '1.28.0';
const MP_WP_CORE_CLIENT = '1.29.0';
const MP_WP_CORE_PREDECESSOR_LIMIT = 30000000;
const MP_WP_CORE_LIMIT = 60000000;

function mp_wp_require(bool $ok): void
{
    if (!$ok) throw new RuntimeException('Windows package verification unavailable.');
}

function mp_wp_digest($value): bool
{
    return is_string($value) && preg_match('/^[a-f0-9]{64}$/D', $value) === 1;
}

/** Included Milepost modules are not a new billing entitlement. Full adds the existing remote media. */
function mp_wp_modules(string $variant): array
{
    mp_wp_require(in_array($variant, ['lite', 'full'], true));
    return $variant === 'full' ? ['execution', 'remote'] : ['execution'];
}

function mp_wp_validate(array $catalog, array $policy): void
{
    mp_wp_require(($catalog['schema'] ?? null) === MP_WP_SCHEMA && ($catalog['source_clean'] ?? null) === true
        && is_string($catalog['source_commit'] ?? null)
        && preg_match('/^[a-f0-9]{40}$/D', $catalog['source_commit']) === 1);
    $versions = $catalog['versions'] ?? [];
    foreach (['agent', 'companion', 'executor'] as $name) {
        mp_wp_require(is_string($versions[$name] ?? null) && preg_match('/^\d+\.\d+\.\d+$/D', $versions[$name]) === 1);
    }
    mp_wp_require(($versions['msi'] ?? null) === $versions['agent'] . '.0'
        && version_compare($versions['agent'], MP_WP_CLIENT_VERSION, '>='));
    $features = $catalog['features'] ?? [];
    mp_wp_require(is_array($features) && ($features['included'] ?? null) === ['agent', 'westy', 'execution']
        && mp_wp_digest($features['agent_exe_sha256'] ?? null)
        && mp_wp_digest($features['companion_exe_sha256'] ?? null)
        && mp_wp_digest($features['executor_sha256'] ?? null)
        && mp_wp_digest($features['source_inventory_sha256'] ?? null));
    $cfg = id_delivery_config($policy);
    mp_wp_require($cfg['require_authenticode'] && $cfg['allowed_thumbprints'] !== [] && trim($cfg['expected_publisher']) !== '');
    foreach (['embedded', 'modular'] as $layout) {
        foreach (['lite', 'full'] as $variant) {
            $p = $catalog['packages'][$layout][$variant] ?? null;
            mp_wp_require(is_array($p) && id_keys_exact($p, ['filename', 'bytes', 'sha256', 'payloads', 'signature'])
                && ($p['filename'] ?? null) === id_installer_filename($variant)
                && is_int($p['bytes'] ?? null) && $p['bytes'] > 0 && $p['bytes'] <= 536870912
                && mp_wp_digest($p['sha256'] ?? null) && is_array($p['payloads'] ?? null));
            $s = $p['signature'] ?? [];
            mp_wp_require(($s['status'] ?? null) === 'Valid' && ($s['digestAlgorithm'] ?? null) === 'SHA256'
                && is_string($s['timestamp'] ?? null) && $s['timestamp'] !== ''
                && is_string($s['signerSubject'] ?? null) && stripos($s['signerSubject'], $cfg['expected_publisher']) !== false
                && is_string($s['thumbprint'] ?? null) && in_array(strtoupper($s['thumbprint']), $cfg['allowed_thumbprints'], true));
            $names = $layout === 'modular' ? mp_wp_modules($variant) : [];
            mp_wp_require(array_is_list($p['payloads']) && count($p['payloads']) === count($names));
            if ($layout === 'modular') mp_wp_require($p['bytes'] < 25000000);
            foreach ($names as $i => $name) {
                $f = $p['payloads'][$i];
                mp_wp_require(is_array($f) && id_keys_exact($f, ['module', 'filename', 'bytes', 'sha256'])
                    && $f['module'] === $name && $f['filename'] === 'milepost-' . $name . '.cab'
                    && is_int($f['bytes']) && $f['bytes'] > 0 && $f['bytes'] <= 536870912 && mp_wp_digest($f['sha256']));
            }
        }
    }
}

/** Hash and stream the same descriptor. Never follow artifact or ancestor symlinks. */
function mp_wp_open(string $root, string $relative, array $expected)
{
    mp_wp_require(preg_match('~^(?:[a-f0-9]{40}/(?:embedded|modular)/(?:lite|full)/)?[a-z0-9.-]+$~D', $relative) === 1);
    $base = realpath($root);
    mp_wp_require($base !== false && is_dir($base) && !is_link($root));
    $path = $base;
    foreach (explode('/', $relative) as $part) {
        mp_wp_require($part !== '.' && $part !== '..');
        $path .= DIRECTORY_SEPARATOR . $part;
        mp_wp_require(!is_link($path));
    }
    $h = @fopen($path, 'rb');
    mp_wp_require(is_resource($h));
    try {
        $stat = fstat($h);
        mp_wp_require(is_array($stat) && ($stat['mode'] & 0170000) === 0100000
            && $stat['size'] === $expected['bytes']);
        $hash = hash_init('sha256'); hash_update_stream($hash, $h);
        mp_wp_require(hash_equals($expected['sha256'], hash_final($hash)));
        rewind($h);
        return $h;
    } catch (Throwable $e) { fclose($h); throw $e; }
}

/** Absent publication preserves the established route; a configured but broken publication never falls back. */
function mp_wp_load(string $appRoot, array $raw): ?array
{
    if (!array_key_exists('package_catalog_sha256', $raw)) return null;
    $pin = $raw['package_catalog_sha256'];
    mp_wp_require(mp_wp_digest($pin));
    $path = $appRoot . '/installers/windows-package-catalog.json';
    mp_wp_require(is_file($path) && !is_link($path));
    $bytes = @file_get_contents($path, false, null, 0, 131073);
    mp_wp_require(is_string($bytes) && strlen($bytes) <= 131072 && hash_equals($pin, hash('sha256', $bytes)));
    $catalog = json_decode($bytes, true, 32, JSON_THROW_ON_ERROR);
    mp_wp_require(is_array($catalog));
    mp_wp_validate($catalog, $raw);
    $catalog['catalog_sha256'] = $pin;
    return $catalog;
}

function mp_wp_package(array $catalog, string $layout, string $variant): array
{
    mp_wp_require(in_array($layout, ['embedded', 'modular'], true));
    mp_wp_modules($variant);
    $p = $catalog['packages'][$layout][$variant];
    return array_merge($p, ['source_commit' => $catalog['source_commit'], 'catalog_sha256' => $catalog['catalog_sha256'],
        'versions' => $catalog['versions'], 'features' => $catalog['features'], 'layout' => $layout, 'variant' => $variant]);
}

function mp_wp_artifact(array $package, string $module): array
{
    if ($module === 'core') return ['filename' => $package['filename'], 'bytes' => $package['bytes'], 'sha256' => $package['sha256']];
    foreach ($package['payloads'] as $p) if ($p['module'] === $module) return $p;
    throw new RuntimeException('Windows package verification unavailable.');
}

function mp_wp_relative(array $p, array $artifact): string
{
    return $p['source_commit'] . '/' . $p['layout'] . '/' . $p['variant'] . '/' . $artifact['filename'];
}

/** Preflight every required module before advertising a candidate. */
function mp_wp_verify_files(string $appRoot, array $p): void
{
    foreach (array_merge([mp_wp_artifact($p, 'core')], $p['payloads']) as $a) {
        $h = mp_wp_open($appRoot . '/installers/packages', mp_wp_relative($p, $a), $a); fclose($h);
    }
}

function mp_wp_url(string $base, string $endpoint, array $p, string $module): string
{
    mp_wp_require(id_is_https_url($base));
    return rtrim($base, '/') . $endpoint . '?catalog=' . $p['catalog_sha256'] . '&layout=' . $p['layout']
        . '&variant=' . $p['variant'] . '&module=' . $module;
}

function mp_wp_wire(array $p, string $base, string $endpoint): array
{
    $payloads = [];
    foreach ($p['payloads'] as $a) $payloads[] = $a + ['url' => mp_wp_url($base, $endpoint, $p, $a['module'])];
    return ['schema' => MP_WP_SCHEMA, 'catalog_sha256' => $p['catalog_sha256'], 'source_commit' => $p['source_commit'],
        'layout' => $p['layout'], 'variant' => $p['variant'], 'versions' => $p['versions'], 'features' => $p['features'],
        'bytes' => $p['bytes'], 'payloads' => $payloads];
}

/** Request fields can select only the already-authorized exact package; they cannot provide a path. */
function mp_wp_request_matches(array $query, array $p): bool
{
    return id_keys_exact($query, ['catalog', 'layout', 'variant', 'module'])
        && ($query['catalog'] ?? null) === $p['catalog_sha256'] && ($query['layout'] ?? null) === $p['layout']
        && ($query['variant'] ?? null) === $p['variant'] && is_string($query['module'] ?? null)
        && in_array($query['module'], array_merge(['core'], array_column($p['payloads'], 'module')), true);
}

/** Read-only drift reporting shares the serving validators; it never blesses observed bytes. */
function mp_wp_drift_findings(string $appRoot, array $raw, array $updates): array
{
    try {
        $catalog = mp_wp_load($appRoot, $raw);
        mp_wp_require($catalog !== null);
    } catch (Throwable $e) {
        return [['kind' => 'package_catalog', 'variant' => 'all', 'detail' => 'Pinned package catalog or required signing policy is unavailable.']];
    }
    $findings = [];
    if (!empty($updates['enabled']) && trim((string)($updates['target_version'] ?? '')) !== $catalog['versions']['agent']) {
        $findings[] = ['kind' => 'package_target', 'variant' => 'all', 'detail' => 'Enabled update target differs from the published package version.'];
    }
    foreach (['embedded', 'modular'] as $layout) foreach (['lite', 'full'] as $variant) {
        try { mp_wp_verify_files($appRoot, mp_wp_package($catalog, $layout, $variant)); }
        catch (Throwable $e) {
            $findings[] = ['kind' => 'package_media', 'variant' => $layout . '/' . $variant,
                'detail' => 'Required package media is missing or differs from its pinned size or digest.'];
        }
    }
    return $findings;
}

/** Preserve JSON object/list identity. Decoding to assoc arrays would also accept {} as empty payloads. */
function mp_wp_core_object(mixed $value, array $keys): array
{
    mp_wp_require($value instanceof stdClass && id_keys_exact(get_object_vars($value), $keys));
    return get_object_vars($value);
}

function mp_wp_core_validate(mixed $value, array $raw): array
{
    $c = mp_wp_core_object($value, ['schema','source_commit','source_clean','versions','features','modules','packages']);
    mp_wp_require($c['schema'] === 'milepost.windows-packages.v2' && $c['source_clean'] === true
        && is_string($c['source_commit']) && preg_match('/^[a-f0-9]{40}$/D', $c['source_commit']) === 1);
    $v = mp_wp_core_object($c['versions'], ['agent','msi','companion']);
    foreach (['agent', 'companion'] as $name) {
        mp_wp_require(is_string($v[$name]) && preg_match('/^[0-9]+\.[0-9]+\.[0-9]+$/D', $v[$name]) === 1);
    }
    // The frozen client also calls System.Version.Parse(agent), whose components are signed Int32s.
    foreach (explode('.', $v['agent']) as $part) mp_wp_require((float)$part <= 2147483647);
    mp_wp_require($v['msi'] === $v['agent'] . '.0' && version_compare($v['agent'], MP_WP_CORE_CLIENT, '>='));
    $f = mp_wp_core_object($c['features'], ['included','agent_exe_sha256','companion_exe_sha256','source_inventory_sha256']);
    mp_wp_require($f['included'] === ['agent','companion','remote'] && mp_wp_digest($f['agent_exe_sha256'])
        && mp_wp_digest($f['companion_exe_sha256']) && mp_wp_digest($f['source_inventory_sha256']));

    // FromDirective rejects a changed hash or length for either version compiled into N and N+1.
    // Future numeric module versions use the signed release catalog and the client's prefetch check.
    $predecessorPins = [
        'execution' => ['0.160.1', 326875440, '9e7c59c05cc1ce5677b1f94e835b2ac038ca3be14504e78d558eacdb0ea3f55d'],
        'computer_use' => ['0.34.0', 35312976, '77f5cac754b42b6a8bae126414fc8f7487432ace93466967965188e24e9e53fb'],
    ];
    mp_wp_require(is_array($c['modules']) && count($c['modules']) === 2);
    $modules = [];
    foreach ($predecessorPins as $name => [$version, $bytes, $sha]) {
        $m = mp_wp_core_object($c['modules'][count($modules)], ['name','version','bytes','sha256']);
        mp_wp_require($m['name'] === $name && is_string($m['version']) && strlen($m['version']) <= 32
            && preg_match('/^[0-9]+\.[0-9]+\.[0-9]+$/D', $m['version']) === 1
            && is_int($m['bytes']) && $m['bytes'] > 0 && $m['bytes'] <= 536870912 && mp_wp_digest($m['sha256'])
            && ($m['version'] !== $version || ($m['bytes'] === $bytes && $m['sha256'] === $sha)));
        $modules[] = $m;
    }
    $packages = mp_wp_core_object($c['packages'], ['core']);
    $p = mp_wp_core_object($packages['core'], ['filename','bytes','sha256','payloads','signature']);
    mp_wp_require($p['filename'] === 'agent-template-core.msi' && $p['payloads'] === []
        && is_int($p['bytes']) && $p['bytes'] > 0 && $p['bytes'] < MP_WP_CORE_LIMIT && mp_wp_digest($p['sha256']));
    $cfg = id_delivery_config($raw);
    $s = $p['signature'];
    mp_wp_require($cfg['require_authenticode'] && $cfg['allowed_thumbprints'] !== [] && trim($cfg['expected_publisher']) !== ''
        && $s instanceof stdClass && ($s->status ?? null) === 'Valid' && ($s->digestAlgorithm ?? null) === 'SHA256'
        && is_string($s->timestamp ?? null) && $s->timestamp !== '' && is_string($s->signerSubject ?? null)
        && stripos($s->signerSubject, $cfg['expected_publisher']) !== false && is_string($s->thumbprint ?? null)
        && in_array(strtoupper($s->thumbprint), $cfg['allowed_thumbprints'], true));
    $p['signature'] = get_object_vars($s);
    $c['versions'] = $v; $c['features'] = $f; $c['modules'] = $modules; $c['packages'] = ['core' => $p];
    return $c;
}

/** The operator can link installers to its publication volume. Walk its children from the resolved directory. */
function mp_wp_core_installers_root(string $appRoot): string
{
    clearstatcache(true);
    $root = realpath($appRoot . '/installers');
    mp_wp_require($root !== false && is_dir($root));
    return $root;
}

/** Only called with fixed components or a validated catalog commit. Compare the named and opened regular file. */
function mp_wp_core_file(string $appRoot, array $parts)
{
    $path = mp_wp_core_installers_root($appRoot);
    foreach ($parts as $part) {
        mp_wp_require(preg_match('/^[a-z0-9][a-z0-9.-]*$/D', $part) === 1);
        $path .= DIRECTORY_SEPARATOR . $part;
        mp_wp_require(!is_link($path));
    }
    mp_wp_require(is_file($path) && realpath($path) === $path);
    $handle = @fopen($path, 'rb');
    mp_wp_require(is_resource($handle));
    try {
        $opened = fstat($handle);
        clearstatcache(true);
        $named = @lstat($path);
        mp_wp_require($opened !== false && $named !== false && ($opened['mode'] & 0170000) === 0100000
            && ($named['mode'] & 0170000) === 0100000 && $named['dev'] === $opened['dev']
            && $named['ino'] === $opened['ino'] && realpath($path) === $path);
        return $handle;
    } catch (Throwable $e) { fclose($handle); throw $e; }
}

function mp_wp_core_load(string $appRoot, array $raw): array
{
    $pin = $raw['core_catalog_sha256'] ?? null;
    mp_wp_require(mp_wp_digest($pin));
    $handle = mp_wp_core_file($appRoot, ['windows-package-catalog-v2.json']);
    try { $bytes = stream_get_contents($handle, 131073); }
    finally { fclose($handle); }
    mp_wp_require(is_string($bytes) && strlen($bytes) <= 131072 && hash_equals($pin, hash('sha256', $bytes)));
    return mp_wp_core_validate(json_decode($bytes, false, 32, JSON_THROW_ON_ERROR), $raw) + ['catalog_sha256' => $pin];
}

/** Verify and rewind the very descriptor that will be streamed. */
function mp_wp_core_open(string $appRoot, string $commit, int $bytes, string $sha)
{
    mp_wp_require(preg_match('/^[a-f0-9]{40}$/D', $commit) === 1 && $bytes > 0 && $bytes < MP_WP_CORE_LIMIT && mp_wp_digest($sha));
    $h = mp_wp_core_file($appRoot, ['packages', $commit, 'core', 'agent-template-core.msi']);
    try {
        mp_wp_require(fstat($h)['size'] === $bytes);
        $hash = hash_init('sha256');
        mp_wp_require(hash_update_stream($hash, $h) === $bytes && hash_equals($sha, hash_final($hash)) && rewind($h));
        return $h;
    } catch (Throwable $e) { fclose($h); throw $e; }
}

function mp_wp_core_module_check(string $appRoot, array $module, bool $hashFile): void
{
    require_once __DIR__ . '/agent_modules.php';
    $root = mp_wp_core_installers_root($appRoot);
    $h = mp_agent_module_open($root . DIRECTORY_SEPARATOR . 'modules', $module['name'], $module['sha256']);
    mp_wp_require(is_resource($h));
    try {
        mp_wp_require(fstat($h)['size'] === $module['bytes']);
        if ($hashFile) {
            $hash = hash_init('sha256');
            mp_wp_require(hash_update_stream($hash, $h) === $module['bytes'] && hash_equals($module['sha256'], hash_final($hash)));
        }
    } finally { fclose($h); }
}

/** Setup links supply their verified owner. Deploy and LAN installs use their bound tenant. */
function mp_wp2_load(string $appRoot, array $deliveryCfg, ?int $tenantId = null): ?array
{
    if (!array_key_exists('core_catalog_sha256', $deliveryCfg)) return null;
    try {
        $catalog = mp_wp_core_load($appRoot, $deliveryCfg);
        $raw = function_exists('cfg') ? (cfg('frontera', [])['staff_tunnel_v2'] ?? null) : null;
        if (is_array($raw) && array_key_exists('fleet', $raw)) {
            require_once __DIR__ . '/frontera_tunnel.php';
            $profile = mp_frontera_tunnel_config();
            mp_wp_require(isset($profile['fleet']));
            $version = $catalog['versions']['agent'];
            if (!mp_fleet_before_releases($profile['fleet'], $version)) {
                $digest = $catalog['packages']['core']['sha256'];
                mp_wp_require(mp_fleet_core_release($profile, $tenantId ?? tenant_require(), $version, $digest) !== null);
            }
        }
        return $catalog;
    } catch (Throwable $e) {
        throw new RuntimeException('Windows package verification unavailable.');
    }
}

/** Open the MSI described by the validated catalog. The caller owns the verified, rewound handle. */
function mp_wp2_open_core(string $appRoot, array $catalog): array
{
    try {
        $p = $catalog['packages']['core'] ?? null;
        $commit = $catalog['source_commit'] ?? null;
        mp_wp_require(($catalog['schema'] ?? null) === 'milepost.windows-packages.v2' && is_string($commit)
            && is_array($p) && ($p['filename'] ?? null) === 'agent-template-core.msi'
            && is_int($p['bytes'] ?? null) && mp_wp_digest($p['sha256'] ?? null));
        $handle = mp_wp_core_open($appRoot, $commit, $p['bytes'], $p['sha256']);
        return ['handle' => $handle, 'bytes' => $p['bytes'], 'sha256' => $p['sha256'], 'filename' => $p['filename']];
    } catch (Throwable $e) {
        throw new RuntimeException('Windows package verification unavailable.');
    }
}

function mp_wp_core_directive(array $c, array $raw, string $base): array
{
    $p = $c['packages']['core'];
    $policy = id_delivery_config($raw);
    mp_wp_require(id_is_https_url($base) && strpbrk($base, "?#\\\r\n\t ") === false);
    $wire = ['schema' => $c['schema'], 'catalog_sha256' => $c['catalog_sha256'], 'source_commit' => $c['source_commit'],
        'layout' => 'core', 'variant' => 'core', 'versions' => $c['versions'], 'features' => $c['features'],
        'bytes' => $p['bytes'], 'modules' => $c['modules'], 'payloads' => []];
    return ['target_version' => $c['versions']['agent'], 'url' => mp_wp_url($base, '/api/agent_update.php', $wire, 'core'),
        'sha256' => $p['sha256'], 'variant' => 'core', 'package' => $wire,
        'authenticode' => ['required' => true, 'expected_publisher' => $policy['expected_publisher'],
            'allowed_thumbprints' => $policy['allowed_thumbprints']]];
}

/** Check the raw query. PHP collapses duplicates and interprets array subscripts before populating $_GET. */
function mp_wp_core_request_matches(string $query, string $pin): bool
{
    $expected = ['catalog' => $pin, 'layout' => 'core', 'variant' => 'core', 'module' => 'core'];
    foreach (explode('&', $query, 5) as $part) {
        $pair = explode('=', $part, 2);
        if (count($pair) !== 2) return false;
        [$key, $value] = array_map('urldecode', $pair);
        if (!isset($expected[$key]) || $value !== $expected[$key]) return false;
        unset($expected[$key]);
    }
    return $expected === [];
}

function mp_wp_core_drift_findings(string $appRoot, array $raw, array $au): array
{
    if (!array_key_exists('core_catalog_sha256', $raw)) return [];
    try { $c = mp_wp_core_load($appRoot, $raw); }
    catch (Throwable $e) {
        return [['kind' => 'core_catalog', 'variant' => 'core', 'detail' => 'Pinned core catalog or signing policy is unavailable.']];
    }
    $findings = [];
    $configured = $au['core_target_version'] ?? '';
    $target = is_string($configured) ? trim($configured) : null;
    if (!empty($au['enabled']) && $target !== '' && $target !== $c['versions']['agent']) {
        $findings[] = ['kind' => 'core_target', 'variant' => 'core', 'detail' => 'Enabled core target differs from the catalog version.'];
    }
    $p = $c['packages']['core'];
    if ($p['bytes'] >= MP_WP_CORE_PREDECESSOR_LIMIT) {
        $findings[] = ['kind' => 'core_size', 'variant' => 'core', 'detail' => 'Core MSI is too large for agent 1.28.0.'];
    }
    try { fclose(mp_wp_core_open($appRoot, $c['source_commit'], $p['bytes'], $p['sha256'])); }
    catch (Throwable $e) {
        $findings[] = ['kind' => 'core_media', 'variant' => 'core', 'detail' => 'Core MSI is missing or differs from its pinned size or SHA-256.'];
    }
    require_once __DIR__ . '/agent_modules.php';
    return array_merge($findings, mp_agent_module_catalog_drift($appRoot, $c['modules']));
}
