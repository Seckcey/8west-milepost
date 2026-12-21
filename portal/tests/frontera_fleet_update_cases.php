<?php
/** Exercise both tenants through the disposable portal with pinned synthetic media. */
declare(strict_types=1);
if (PHP_SAPI !== 'cli' || !isset($pdo, $root, $upstream, $publishFixture)) exit(1);
require_once __DIR__ . '/agent_update_core_fixture.php';
require_once "$root/lib/windows_package.php";

$stage = 'prepare two-tenant Windows updates';
mp_test_execute_sql_file($pdo, mp_test_migration('2026-12-01_agent_modules.sql'));
foreach (['api/agent_update.php', 'download.php'] as $route) {
    frt_check(copy(__DIR__ . "/../public/$route", "$root/public/$route"), 'Stage installer route');
}
// Use the fixture directory for slot locks. The production mount is Linux-only.
frontera_fixture_write("$root/lib/desktop_transient.php",
    '<?php function desktop_transient_directory(): string { return APP_ROOT . "/sessions"; }');
core_test_put("$root/resources/immutable_installer_bootstrap.ps1", "# Synthetic setup fixture\n");
$CONFIG['app_secret'] = bin2hex(random_bytes(32));
$CONFIG['agent_update'] = ['enabled' => true, 'target_version' => '1.28.0'];
$CONFIG['installer_delivery'] = core_test_policy() + ['mode' => 'immutable',
    'package_catalog_sha256' => core_test_publish_v1($root, '1.28.0')];
$catalog = core_test_catalog($root);
$listed = ['agent_version' => '1.40.2', 'installer_sha256' => hash('sha256', 'core-1.40.2')] + $release;
$active = ['releases' => [$recovery, $listed]] + $fleet;
$future = ['valid_from' => time() + 3600] + $active;
$request = static function (string $path, ?array $post = null, ?string $token = null) use ($upstream): array {
    $curl = curl_init($upstream . $path);
    curl_setopt_array($curl, [CURLOPT_PROXY => '', CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 5,
        CURLOPT_HTTPHEADER => ['X-Forwarded-Proto: https', 'Content-Type: application/json',
            ...($token === null ? [] : ['Authorization: Bearer ' . $token])]]);
    if ($post !== null) curl_setopt($curl, CURLOPT_POSTFIELDS, json_encode($post, JSON_THROW_ON_ERROR));
    $body = curl_exec($curl);
    return [curl_getinfo($curl, CURLINFO_RESPONSE_CODE), $body];
};
$links = $keys = $enrolled = [];
foreach ([1 => 23, 12 => 24] as $tenant => $client) {
    $keys[$tenant] = bin2hex(random_bytes(32));
    $pdo->prepare('INSERT INTO enrollment_keys(client_id,key_value) VALUES (?,?)')->execute([$client, $keys[$tenant]]);
    $links[$tenant] = '/download.php?t=' . id_make_share_token(id_derive_subkey($CONFIG['app_secret']), (int)$pdo->lastInsertId());
}
$publishCore = static function (string $version, string $target) use ($root, $catalog, $publishFixture): string {
    global $CONFIG;
    $bytes = "core-$version";
    $catalog['versions']['agent'] = $version;
    $catalog['versions']['msi'] = "$version.0";
    $catalog['packages']['core']['bytes'] = strlen($bytes);
    $catalog['packages']['core']['sha256'] = hash('sha256', $bytes);
    core_test_put("$root/installers/packages/{$catalog['source_commit']}/core/agent-template-core.msi", $bytes);
    $CONFIG['agent_update']['core_target_version'] = $target;
    $pin = core_test_pin($root, $catalog);
    $CONFIG['installer_delivery']['core_catalog_sha256'] = $pin;
    $publishFixture();
    return $pin;
};
$failures = [];
$sequence = 1000;
$moduleReport = ['capabilities' => ['modules_v1'], 'modules' => json_decode(core_test_row()['modules_json'], true)];
foreach ([
    ['absent', null, true, true], ['valid', $active, true, false], ['invalid', [], false, false],
    ['future', $future, true, false],
] as [$state, $block, $ordinary, $both]) {
    foreach (['1.36.0', '1.40.2'] as $target) {
        $stage = "check $state profile at $target";
        $CONFIG['frontera']['staff_tunnel_v2'] = $chosen;
        if ($block !== null) $CONFIG['frontera']['staff_tunnel_v2']['fleet'] = $block;
        $pin = $publishCore($target, $target);
        foreach ($keys as $tenant => $key) {
            $case = "$state $target tenant $tenant";
            $allowed = $target === '1.36.0' ? $ordinary : ($both || ($state === 'valid' && $tenant === 1));
            [$code, $body] = $request($links[$tenant]);
            if ($code !== ($allowed ? 200 : 404) || ($allowed && $body !== "core-$target")) {
                $failures[] = "$case setup $code";
            }
            if (!$allowed) {
                [$code, $body] = $request($links[$tenant] . '&f=cmd');
                frt_check($code === 200 && str_contains($body, '::MP_TICKET_B64:'), "$case separate setup script");
            }
            [$code, $body] = $request('/api/enroll.php', ['enrollment_key' => $key,
                'agent_uid' => sprintf('00000000-0000-4000-8000-%012d', ++$sequence),
                'hostname' => 'Fixture', 'os_name' => 'Windows 11', 'agent_version' => '1.27.0']);
            $reply = json_decode($body, true);
            frt_check($code === 200 && isset($reply['token']), "$case enrollment HTTP $code");
            $enrolled[$tenant] = $reply['token'];
            if (($reply['update']['target_version'] ?? null) !== ($ordinary ? '1.28.0' : null)) $failures[] = "$case bridge";
            foreach (['1.28.0', '1.36.0', '1.40.2'] as $current) {
                [$code, $beatReply] = frt_heartbeat($upstream, $reply['token'], fields: ['agent_version' => $current] + $moduleReport);
                $offer = $allowed && version_compare($current, $target, '<');
                if ($code !== 200 || ($beatReply['update']['target_version'] ?? null) !== ($offer ? $target : null)) {
                    $failures[] = "$case heartbeat $current";
                }
                [$code, $body] = $request("/api/agent_update.php?catalog=$pin&layout=core&variant=core&module=core",
                    null, $reply['token']);
                if ($code !== ($offer ? 200 : 404) || ($offer && $body !== "core-$target")) {
                    $failures[] = "$case MSI $current HTTP $code";
                }
            }
        }
    }
}
frt_check(!$failures, implode(', ', $failures));
$stage = 'refuse mismatched core publications for both tenants';
foreach ([
    ['unlisted', '1.40.4', '1.40.4', $active],
    ['early catalog', '1.40.2', '1.36.0', $active],
    ['wrong digest', '1.40.2', '1.40.2', ['releases' => [
        ['installer_sha256' => hash('sha256', 'other')] + $listed, $recovery]] + $fleet],
] as [$case, $version, $target, $block]) {
    $CONFIG['frontera']['staff_tunnel_v2']['fleet'] = $block;
    $pin = $publishCore($version, $target);
    foreach ($enrolled as $tenant => $token) {
        [$code, $reply] = frt_heartbeat($upstream, $token, fields: ['agent_version' => '1.36.0'] + $moduleReport);
        frt_check($code === 200 && !isset($reply['update']) && $request($links[$tenant])[0] === 404
            && $request("/api/agent_update.php?catalog=$pin&layout=core&variant=core&module=core", null, $token)[0] === 404,
            "$case must not reach tenant $tenant");
    }
}
$tracked = $pdo->prepare('SELECT tenant_id FROM frontera_offers WHERE installer_sha256 IN (UNHEX(?),UNHEX(?))');
$tracked->execute([$listed['installer_sha256'], hash('sha256', 'core-1.36.0')]);
frt_check(array_map('intval', $tracked->fetchAll(PDO::FETCH_COLUMN)) === [1],
    'Only the eligible profile enrollment records a fleet offer');
echo "PASS two tenants, ordinary and fleet targets, setup, enrollment, heartbeat and MSI\n";
