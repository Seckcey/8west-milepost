<?php
/** Synthetic, filesystem-only guard for native release configuration preparation. */
declare(strict_types=1);

$checks = 0;
function nrc_check(bool $ok, string $name): void {
    global $checks;
    $checks++;
    if (!$ok) throw new RuntimeException($name);
    echo "  ok  $name\n";
}
function nrc_run(array $command): array {
    $pipes = [];
    $process = proc_open($command, [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, null, null, ['bypass_shell' => true]);
    if (!is_resource($process)) throw new RuntimeException('Could not start prepare-config fixture.');
    fclose($pipes[0]);
    $stdout = stream_get_contents($pipes[1]); fclose($pipes[1]);
    $stderr = stream_get_contents($pipes[2]); fclose($pipes[2]);
    return [proc_close($process), (string)$stdout, (string)$stderr];
}
function nrc_remove_tree(string $root): void {
    if (!is_dir($root) || is_link($root)) return;
    $items = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
    foreach ($items as $item) {
        $path = $item->getPathname();
        if ($item->isDir() && !$item->isLink()) rmdir($path); else unlink($path);
    }
    rmdir($root);
}
function nrc_manifest(string $platform, string $sha, string $bundle, array $artifacts): void {
    $rows = [];
    foreach ($artifacts as [$arch, $file]) {
        $path = $bundle . '/' . $file;
        $row = ['architecture' => $arch, 'file' => $file, 'sha256' => hash_file('sha256', $path), 'bytes' => filesize($path)];
        if ($platform === 'linux') { $row['package'] = 'milepost-agent'; $row['version'] = '0.3.0-1'; }
        else { $row['format'] = 'mach-o-64'; $row['cpu'] = $arch === 'amd64' ? 'x86_64' : 'arm64'; }
        $rows[] = $row;
    }
    $manifest = ['kind' => 'milepost-' . ($platform === 'linux' ? 'linux' : 'mac') . '-agent-release', 'schemaVersion' => '1.0.0', 'sourceCommit' => $sha,
        'agentVersion' => $platform === 'linux' ? '0.3.0' : '0.5.0', 'artifacts' => $rows];
    if ($platform === 'linux') $manifest['packageVersion'] = '0.3.0-1';
    file_put_contents($bundle . '/' . ($platform === 'linux' ? 'linux-agent-release.json' : 'mac-agent-release.json'), json_encode($manifest, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
}

if (!function_exists('sodium_crypto_sign_keypair') || !function_exists('proc_open')) {
    echo "Native release config: skipped (sodium/proc_open unavailable)\n";
    exit(0);
}

$repo = dirname(__DIR__, 2);
$tool = $repo . '/tools/native-release/prepare-config.php';
$root = sys_get_temp_dir() . '/mp-native-release-config-' . bin2hex(random_bytes(8));
$portal = $root . '/portal';
$linux = $root . '/linux-bundle';
$mac = $root . '/mac-bundle';
$private = $root . '/private';
$key = $private . '/native-signing.key'; // Deliberately outside the temporary portal root.
$sha = str_repeat('a', 40);

try {
    foreach ([$portal . '/config', $portal . '/installers/linux', $portal . '/installers/mac', $linux, $mac, $private] as $dir) {
        if (!mkdir($dir, 0700, true) && !is_dir($dir)) throw new RuntimeException('Fixture directory creation failed.');
    }
    $pair = sodium_crypto_sign_keypair();
    $secret = sodium_crypto_sign_secretkey($pair);
    $public = base64_encode(sodium_crypto_sign_publickey($pair));
    file_put_contents($key, base64_encode($secret) . "\n"); chmod($key, 0600);
    $runtimeOwner = null;
    if (PHP_OS_FAMILY !== 'Windows' && function_exists('posix_geteuid') && posix_geteuid() === 0 && function_exists('posix_getpwnam')) {
        $runtime = posix_getpwnam('www-data');
        if (is_array($runtime) && isset($runtime['uid'], $runtime['gid'])) {
            $runtimeOwner = [(int)$runtime['uid'], (int)$runtime['gid']];
            chown($key, $runtimeOwner[0]); chgrp($key, $runtimeOwner[1]);
        }
    }

    foreach ([['linux', $linux, '.deb'], ['macos', $mac, '']] as [$platform, $bundle, $suffix]) {
        foreach (['amd64', 'arm64'] as $arch) {
            $file = 'milepost-agent-' . $arch . $suffix;
            $bytes = $platform . ':' . $arch . ':' . str_repeat($arch === 'amd64' ? 'A' : 'B', 2048);
            file_put_contents($bundle . '/' . $file, $bytes);
            $published = $portal . '/installers/' . ($platform === 'linux' ? 'linux/' : 'mac/') . $file;
            file_put_contents($published, $bytes);
        }
        nrc_manifest($platform, $sha, $bundle, [
            ['amd64', 'milepost-agent-amd64' . $suffix], ['arm64', 'milepost-agent-arm64' . $suffix],
        ]);
    }

    $fixturePassword = 'fixture-' . bin2hex(random_bytes(12));
    $base = ['db' => ['host' => 'private-db', 'pass' => $fixturePassword], 'unrelated' => ['preserve' => 17],
        'native_agent_management' => ['pilot_customers' => [['tenant_id' => 1, 'client_id' => 2]], 'update_public_key' => $public,
            'keep_policy' => ['enabled' => true], 'releases' => ['stale' => ['value' => 1]]]];
    $configPath = $portal . '/config/config.php';
    file_put_contents($configPath, "<?php\nreturn " . var_export($base, true) . ";\n");
    $baseHash = hash_file('sha256', $configPath);
    $out = $private . '/staged.php';
    [$status, $stdout, $stderr] = nrc_run([PHP_BINARY, $tool, $sha, realpath($portal), $linux, $mac, $key, $out]);
    nrc_check($status === 0 && $stderr === '' && is_file($out),
        'valid published artifacts stage a private configuration (status ' . $status . '; stderr ' . trim($stderr) . ')');
    $receipt = json_decode($stdout, true, 8, JSON_THROW_ON_ERROR);
    nrc_check(($receipt['release_count'] ?? null) === 4 && ($receipt['base_config_sha256'] ?? null) === $baseHash, 'receipt binds four releases and the exact base configuration');
    $staged = require $out;
    nrc_check($staged['db'] === $base['db'] && $staged['unrelated'] === $base['unrelated'], 'all unrelated private configuration is preserved exactly');
    nrc_check($staged['native_agent_management']['pilot_customers'] === [['tenant_id' => 1, 'client_id' => 2]]
        && $staged['native_agent_management']['keep_policy'] === ['enabled' => true], 'pilot scope and unrelated native policy are preserved exactly');
    nrc_check(count($staged['native_agent_management']['releases']['linux']) === 2
        && count($staged['native_agent_management']['releases']['macos']) === 2, 'release map contains exactly both approved architectures');
    nrc_check(!str_contains((string)file_get_contents($out), trim((string)file_get_contents($key))), 'staged configuration never embeds the signing secret');
    nrc_check(hash_file('sha256', $configPath) === $baseHash, 'source configuration remains byte-for-byte unchanged');

    $combinedBase = $base;
    $priorPins = $staged['native_agent_management']['releases'];
    $priorMacBytes = [
        'amd64' => hash_file('sha256', $portal . '/installers/mac/milepost-agent-amd64'),
        'arm64' => hash_file('sha256', $portal . '/installers/mac/milepost-agent-arm64'),
    ];
    $base['native_agent_management'] = $staged['native_agent_management'];
    file_put_contents($configPath, "<?php\nreturn " . var_export($base, true) . ";\n");
    $linuxOnlySha = str_repeat('b', 40);
    nrc_manifest('linux', $linuxOnlySha, $linux, [
        ['amd64', 'milepost-agent-amd64.deb'], ['arm64', 'milepost-agent-arm64.deb'],
    ]);
    $linuxOnlyOut = $private . '/linux-only.php';
    [$status, , $stderr] = nrc_run([PHP_BINARY, $tool, $linuxOnlySha, realpath($portal), $linux, '-', $key, $linuxOnlyOut]);
    nrc_check($status === 0 && $stderr === '' && is_file($linuxOnlyOut), 'Linux-only release stages while preserving the current Mac platform');
    $linuxOnly = require $linuxOnlyOut;
    nrc_check($linuxOnly['native_agent_management']['releases']['macos'] === $priorPins['macos']
        && hash_file('sha256', $portal . '/installers/mac/milepost-agent-amd64') === $priorMacBytes['amd64']
        && hash_file('sha256', $portal . '/installers/mac/milepost-agent-arm64') === $priorMacBytes['arm64'],
        'Linux-only release preserves exact Mac pins and artifact bytes');
    nrc_check(array_keys($linuxOnly['native_agent_management']['releases']) === ['linux', 'macos']
        && count(array_filter($linuxOnly['native_agent_management']['releases']['linux'], static fn(array $pin): bool => ($pin['source_commit'] ?? null) === $linuxOnlySha)) === 2
        && count(array_filter($linuxOnly['native_agent_management']['releases']['macos'], static fn(array $pin): bool => ($pin['source_commit'] ?? null) === $sha)) === 2,
        'fresh release map contains only selected new Linux source and preserved old Mac source');

    $missingPinBase = $base;
    unset($missingPinBase['native_agent_management']['releases']['macos']['arm64']);
    file_put_contents($configPath, "<?php\nreturn " . var_export($missingPinBase, true) . ";\n");
    $missingPinOut = $private . '/missing-preserved-pin.php';
    [$status, , $stderr] = nrc_run([PHP_BINARY, $tool, $linuxOnlySha, realpath($portal), $linux, '-', $key, $missingPinOut]);
    nrc_check($status !== 0 && !file_exists($missingPinOut) && str_contains($stderr, 'exactly amd64 and arm64'), 'preserved platform with a missing architecture pin is refused');

    file_put_contents($configPath, "<?php\nreturn " . var_export($base, true) . ";\n");
    $preservedArtifact = $portal . '/installers/mac/milepost-agent-arm64';
    $preservedBytes = (string)file_get_contents($preservedArtifact);
    file_put_contents($preservedArtifact, 'corrupt', FILE_APPEND);
    $corruptPreservedOut = $private . '/corrupt-preserved.php';
    [$status, , $stderr] = nrc_run([PHP_BINARY, $tool, $linuxOnlySha, realpath($portal), $linux, '-', $key, $corruptPreservedOut]);
    nrc_check($status !== 0 && !file_exists($corruptPreservedOut) && str_contains($stderr, 'artifact'), 'corrupt preserved-platform artifact is refused');
    file_put_contents($preservedArtifact, $preservedBytes);

    $noOpOut = $private . '/no-op.php';
    [$status, , $stderr] = nrc_run([PHP_BINARY, $tool, $linuxOnlySha, realpath($portal), '-', '-', $key, $noOpOut]);
    nrc_check($status !== 0 && !file_exists($noOpOut) && str_contains($stderr, 'At least one'), 'two preserve markers are refused as a no-op');

    $base = $combinedBase;
    file_put_contents($configPath, "<?php\nreturn " . var_export($base, true) . ";\n");
    nrc_manifest('linux', $sha, $linux, [
        ['amd64', 'milepost-agent-amd64.deb'], ['arm64', 'milepost-agent-arm64.deb'],
    ]);

    if (PHP_OS_FAMILY !== 'Windows') {
        $symlink = $private . '/symlinked-signing.key';
        if (!symlink($key, $symlink)) throw new RuntimeException('Could not create symlink fixture.');
        $symlinkOut = $private . '/symlink.php';
        [$status, , $stderr] = nrc_run([PHP_BINARY, $tool, $sha, realpath($portal), $linux, $mac, $symlink, $symlinkOut]);
        nrc_check($status !== 0 && !file_exists($symlinkOut) && str_contains($stderr, 'storage'), 'symlinked signing key path is refused');
        unlink($symlink);

        $hardlink = $private . '/hardlinked-signing.key';
        if (!link($key, $hardlink)) throw new RuntimeException('Could not create hardlink fixture.');
        $hardlinkOut = $private . '/hardlink.php';
        [$status, , $stderr] = nrc_run([PHP_BINARY, $tool, $sha, realpath($portal), $linux, $mac, $hardlink, $hardlinkOut]);
        nrc_check($status !== 0 && !file_exists($hardlinkOut) && str_contains($stderr, 'metadata'), 'hardlinked signing key is refused');
        unlink($hardlink);

        chmod($key, 0640);
        $modeOut = $private . '/wrong-mode.php';
        [$status, , $stderr] = nrc_run([PHP_BINARY, $tool, $sha, realpath($portal), $linux, $mac, $key, $modeOut]);
        nrc_check($status !== 0 && !file_exists($modeOut) && str_contains($stderr, 'mode'), 'group-readable signing key is refused');
        chmod($key, 0600);

        if (is_array($runtimeOwner)) {
            chown($key, 0); chgrp($key, 0);
            $ownerOut = $private . '/wrong-owner.php';
            [$status, , $stderr] = nrc_run([PHP_BINARY, $tool, $sha, realpath($portal), $linux, $mac, $key, $ownerOut]);
            nrc_check($status !== 0 && !file_exists($ownerOut) && str_contains($stderr, 'ownership'), 'root staging refuses a key unreadable by the www-data runtime identity');
            chown($key, $runtimeOwner[0]); chgrp($key, $runtimeOwner[1]);
        }
    }

    $manifestPath = $mac . '/mac-agent-release.json';
    $validManifest = (string)file_get_contents($manifestPath);
    $malformed = json_decode($validManifest, true, 32, JSON_THROW_ON_ERROR);
    $malformed['unreviewed'] = true;
    file_put_contents($manifestPath, json_encode($malformed, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
    $malformedOut = $private . '/malformed-manifest.php';
    [$status, , $stderr] = nrc_run([PHP_BINARY, $tool, $sha, realpath($portal), $linux, $mac, $key, $malformedOut]);
    nrc_check($status !== 0 && !file_exists($malformedOut) && str_contains($stderr, 'field set'), 'manifest with an extra field is refused');
    file_put_contents($manifestPath, $validManifest);

    file_put_contents($portal . '/installers/mac/milepost-agent-arm64', 'tampered', FILE_APPEND);
    $tamperedOut = $private . '/tampered.php';
    [$status, , $stderr] = nrc_run([PHP_BINARY, $tool, $sha, realpath($portal), $linux, $mac, $key, $tamperedOut]);
    nrc_check($status !== 0 && !file_exists($tamperedOut) && str_contains($stderr, 'artifact'), 'tampered published artifact is refused before staging');

    $base['native_agent_management']['update_public_key'] = base64_encode(random_bytes(SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES));
    file_put_contents($configPath, "<?php\nreturn " . var_export($base, true) . ";\n");
    $rotationOut = $private . '/rotation.php';
    [$status, , $stderr] = nrc_run([PHP_BINARY, $tool, $sha, realpath($portal), $linux, $mac, $key, $rotationOut]);
    nrc_check($status !== 0 && !file_exists($rotationOut) && str_contains($stderr, 'trust-key rotation'), 'existing trust-key rotation is refused');

    sodium_memzero($secret); sodium_memzero($pair);
    echo "Native release config: $checks checks passed\n";
} finally {
    if (isset($secret) && is_string($secret)) sodium_memzero($secret);
    if (isset($pair) && is_string($pair)) sodium_memzero($pair);
    nrc_remove_tree($root);
}
