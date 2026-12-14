<?php
/**
 * Linux native-agent release manifest and config helper.
 *
 * This helper never loads a Debian package or executes a package payload. The shell wrappers use
 * dpkg-deb only for read-only archive metadata inspection.
 */
declare(strict_types=1);
require_once __DIR__ . '/../native-release/config_pins.php';

function fail_release(string $message): never
{
    fwrite(STDERR, "linux-release: {$message}\n");
    exit(1);
}

function exact_keys(array $value, array $expected, string $label): void
{
    $actual = array_keys($value);
    sort($actual);
    sort($expected);
    if ($actual !== $expected) fail_release("{$label} has an unexpected field set");
}

function regular_file(string $path, string $label): void
{
    if (is_link($path) || !is_file($path)) fail_release("{$label} is missing or is not a regular file");
}

function read_json(string $path, string $label): array
{
    regular_file($path, $label);
    $bytes = @file_get_contents($path);
    if (!is_string($bytes) || $bytes === '' || strlen($bytes) > 65536) {
        fail_release("{$label} is empty, unreadable, or too large");
    }
    try {
        $decoded = json_decode($bytes, true, 32, JSON_THROW_ON_ERROR);
    } catch (JsonException $e) {
        fail_release("{$label} is not valid JSON");
    }
    if (!is_array($decoded)) fail_release("{$label} must be a JSON object");
    return $decoded;
}

function valid_version(mixed $value): bool
{
    return is_string($value)
        && preg_match('/^[0-9]+\.[0-9]+\.[0-9]+(?:[+~-][A-Za-z0-9.]+)?$/D', $value) === 1;
}

function load_manifest(string $bundleDir, string $expectedCommit): array
{
    if (preg_match('/^[0-9a-f]{40}$/D', $expectedCommit) !== 1) {
        fail_release('expected source commit must be one lowercase 40-hex SHA');
    }
    $manifest = read_json($bundleDir . '/linux-agent-release.json', 'release manifest');
    exact_keys($manifest, [
        'kind', 'schemaVersion', 'sourceCommit', 'agentVersion', 'packageVersion', 'artifacts',
    ], 'release manifest');
    if (($manifest['kind'] ?? null) !== 'milepost-linux-agent-release'
        || ($manifest['schemaVersion'] ?? null) !== '1.0.0') {
        fail_release('release manifest kind or schema version is unsupported');
    }
    if (($manifest['sourceCommit'] ?? null) !== $expectedCommit) {
        fail_release('release manifest source commit does not match the combined release');
    }
    if (($manifest['agentVersion'] ?? null) !== '0.3.0') {
        fail_release('release manifest agent version must be 0.3.0');
    }
    if (!valid_version($manifest['packageVersion'] ?? null)) {
        fail_release('release manifest package version is invalid');
    }
    if (!is_array($manifest['artifacts'] ?? null) || count($manifest['artifacts']) !== 2) {
        fail_release('release manifest must contain exactly two artifacts');
    }

    $byArch = [];
    foreach ($manifest['artifacts'] as $index => $artifact) {
        if (!is_array($artifact)) fail_release("artifact {$index} must be an object");
        exact_keys($artifact, [
            'architecture', 'file', 'package', 'version', 'sha256', 'bytes',
        ], "artifact {$index}");
        $arch = $artifact['architecture'] ?? null;
        if (!in_array($arch, ['amd64', 'arm64'], true) || isset($byArch[$arch])) {
            fail_release('release manifest architectures must be exactly amd64 and arm64');
        }
        if (($artifact['file'] ?? null) !== "milepost-agent-{$arch}.deb"
            || ($artifact['package'] ?? null) !== 'milepost-agent'
            || ($artifact['version'] ?? null) !== $manifest['packageVersion']) {
            fail_release("artifact {$arch} has inconsistent package metadata");
        }
        if (!is_string($artifact['sha256'] ?? null)
            || preg_match('/^[0-9a-f]{64}$/D', $artifact['sha256']) !== 1) {
            fail_release("artifact {$arch} has an invalid SHA-256");
        }
        if (!is_int($artifact['bytes'] ?? null) || $artifact['bytes'] < 1 || $artifact['bytes'] > 104857600) {
            fail_release("artifact {$arch} has an invalid byte size");
        }
        $byArch[$arch] = $artifact;
    }
    ksort($byArch);
    $manifest['artifacts'] = array_values($byArch);
    return $manifest;
}

function load_config(string $path, string $label): array
{
    regular_file($path, $label);
    $level = ob_get_level();
    ob_start();
    try {
        $value = (static function (string $configPath): mixed {
            return include $configPath;
        })($path);
        $output = (string)ob_get_contents();
    } catch (Throwable $e) {
        while (ob_get_level() > $level) @ob_end_clean();
        fail_release("{$label} could not be loaded safely");
    }
    while (ob_get_level() > $level) @ob_end_clean();
    if ($output !== '' || !is_array($value)) fail_release("{$label} must return one array without output");
    return $value;
}

function enabled_config(array $base, array $manifest): array
{
    $present = array_key_exists('linux_agent', $base);
    if ($present && !is_array($base['linux_agent'])) {
        fail_release('base config linux_agent must be an array when present');
    }
    if ($present && (!array_key_exists('enabled', $base['linux_agent'])
        || !is_bool($base['linux_agent']['enabled']))) {
        fail_release('base config linux_agent.enabled must be a literal boolean when present');
    }
    $artifacts = [];
    foreach ($manifest['artifacts'] as $artifact) $artifacts[$artifact['architecture']] = $artifact;
    $result = $base;
    if (!$present) $result['linux_agent'] = [];
    $result['linux_agent']['enabled'] = true;
    $result['linux_agent']['package_version'] = $manifest['packageVersion'];
    $result['linux_agent']['source_commit'] = $manifest['sourceCommit'];
    $result['linux_agent']['sha256_amd64'] = $artifacts['amd64']['sha256'];
    $result['linux_agent']['sha256_arm64'] = $artifacts['arm64']['sha256'];
    try {
        foreach (mp_config_native_release_updates($base, $manifest, 'linux') as $arch => $pins) {
            foreach ($pins as $key => $value) $result['native_agent_management']['releases']['linux'][$arch][$key] = $value;
        }
    } catch (RuntimeException $e) { fail_release($e->getMessage()); }
    return $result;
}

/** Copy ordinary and existing native Linux rebuild pins together, then prove the complete result. */
function render_config(string $basePath, string $out, array $values, array $base, array $expected): void
{
    try {
        $source = @file_get_contents($basePath);
        if (!is_string($source)) throw new RuntimeException('base config could not be read');
        $source = mp_config_set_values($source, 'linux_agent', $values);
        $native = $expected['native_agent_management']['releases']['linux'] ?? [];
        foreach (['amd64', 'arm64'] as $arch) {
            if (!isset($native[$arch])) continue;
            $fields = ['sha256', 'size_bytes', 'source_commit'];
            if ($native[$arch]['version'] !== $base['native_agent_management']['releases']['linux'][$arch]['version']) {
                $fields[] = 'version';
                $fields[] = 'package_version';
            }
            $pins = array_intersect_key($native[$arch], array_flip($fields));
            $source = mp_config_set_path_values($source, ['native_agent_management', 'releases', 'linux', $arch], $pins);
        }
        mp_config_write_new($out, $source);
    } catch (RuntimeException $e) {
        fail_release($e->getMessage());
    }
    $verified = false;
    register_shutdown_function(static function () use ($out, &$verified): void {
        if (!$verified) @unlink($out);
    });
    if (load_config($out, 'staged config') !== $expected) {
        fail_release('staged config changes values outside the reviewed ordinary/native Linux pins');
    }
    $verified = true;
}

function assert_config_transition(array $base, array $staged, array $manifest): void
{
    $expected = enabled_config($base, $manifest);
    if ($staged !== $expected) fail_release('staged config changes values outside the reviewed ordinary/native Linux pins');
}

function usage(): never
{
    fail_release('usage: release.php inspect-manifest|render-config|check-config ...');
}

$command = $argv[1] ?? '';
if ($command === 'inspect-manifest') {
    if (count($argv) !== 4) usage();
    $manifest = load_manifest(rtrim($argv[2], '/\\'), $argv[3]);
    fwrite(STDOUT, "sourceCommit\t{$manifest['sourceCommit']}\n");
    fwrite(STDOUT, "packageVersion\t{$manifest['packageVersion']}\n");
    foreach ($manifest['artifacts'] as $artifact) {
        fwrite(STDOUT, implode("\t", [
            'artifact', $artifact['architecture'], $artifact['file'], $artifact['sha256'],
            (string)$artifact['bytes'], $artifact['package'], $artifact['version'],
        ]) . "\n");
    }
    exit(0);
}
if ($command === 'render-config') {
    if (count($argv) !== 6) usage();
    $manifest = load_manifest(rtrim($argv[2], '/\\'), $argv[3]);
    $base = load_config($argv[4], 'base config');
    $expected = enabled_config($base, $manifest);
    $values = [];
    foreach (['enabled', 'package_version', 'source_commit', 'sha256_amd64', 'sha256_arm64'] as $key) {
        $values[$key] = $expected['linux_agent'][$key];
    }
    render_config($argv[4], $argv[5], $values, $base, $expected);
    exit(0);
}
if ($command === 'check-config') {
    if (count($argv) !== 7) usage();
    $manifest = load_manifest(rtrim($argv[2], '/\\'), $argv[3]);
    $base = load_config($argv[4], 'base config');
    $staged = load_config($argv[5], 'staged config');
    assert_config_transition($base, $staged, $manifest);
    $baseHash = strtolower((string)hash_file('sha256', $argv[4]));
    $stagedHash = strtolower((string)hash_file('sha256', $argv[5]));
    if ($argv[6] !== '-' && $argv[6] !== $baseHash) fail_release('base config hash changed since staging');
    fwrite(STDOUT, "baseConfigSha256\t{$baseHash}\n");
    fwrite(STDOUT, "stagedConfigSha256\t{$stagedHash}\n");
    exit(0);
}
usage();
