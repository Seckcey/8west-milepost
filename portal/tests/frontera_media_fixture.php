<?php
/** Own the disposable PHP portal and Go media fixture for the optional browser test. */
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}
require_once __DIR__ . '/frontera_launch_fixture.php';
require_once __DIR__ . '/frontera_launch_managed_cases.php';

$serverDir = realpath($argv[1] ?? '');
$control = realpath($argv[2] ?? '');
$tempParent = realpath(sys_get_temp_dir());
$webDir = $serverDir === false ? false : realpath(dirname($serverDir) . '/web/dist');
if ($serverDir === false || !is_file($serverDir . '/go.mod') || $webDir === false
    || !is_file($webDir . '/managed.js') || !is_file($webDir . '/managed-host.js') || !is_file($webDir . '/managed.css')
    || $control === false || $tempParent === false || dirname($control) !== $tempParent
    || !str_starts_with(basename($control), 'mp-frontera-media-control-')
    || !extension_loaded('pdo_sqlite') || !extension_loaded('curl') || !extension_loaded('mbstring')) {
    fwrite(STDERR, "Requires the Frontera Go module, built web/dist, disposable control directory, and PHP pdo_sqlite, curl and mbstring.\n");
    exit(2);
}

$windowsRelay = getenv('MP_FRONTERA_TEST_RELAY') === '1';
$syntheticRelay = getenv('MP_FRONTERA_TEST_SYNTHETIC_RELAY') === '1';
$renew = getenv('MP_FRONTERA_TEST_RENEW') === '1';
$windowsProof = getenv('MP_FRONTERA_PROOF_HARNESS');
if ($syntheticRelay && (PHP_OS_FAMILY !== 'Linux' || !$renew || $windowsRelay
    || ($windowsProof !== false && $windowsProof !== '')
    || getenv('MP_FRONTERA_TEST_READINESS') === '1' || getenv('MP_FRONTERA_TEST_STARTUP_ONLY') === '1'
    || getenv('MP_FRONTERA_TEST_WFH') === '1')) {
    fwrite(STDERR, "The synthetic relay needs Linux, explicit signed renewals and the standalone staff fixture.\n");
    exit(2);
}
$relayAssets = is_file($webDir . '/managed-relay-host.js') && is_file($webDir . '/managed-relay.js');
if ($windowsRelay && (PHP_OS_FAMILY !== 'Windows' || !$renew || !$windowsProof || !$relayAssets)) {
    fwrite(STDERR, "Relay verification needs the Windows two-renewal fixture and built pilot relay assets.\n");
    exit(2);
}
if ($syntheticRelay && !$relayAssets) {
    fwrite(STDERR, "The synthetic relay needs the built pilot relay assets.\n");
    exit(2);
}

$root = $tempParent . DIRECTORY_SEPARATOR . 'mp-frontera-media-' . bin2hex(random_bytes(9));
if (!mkdir($root, 0700)) {
    throw new RuntimeException('Could not create the media fixture directory');
}
$pdo = $portal = $bridge = $stopAudit = null;
$result = 0;
$stage = 'PHP fixture startup';
try {
    frontera_fixture_install($root);
    $pdo = frontera_fixture_db($root);
    frontera_fixture_seed($pdo);
    [$portal, $portalOrigin] = frontera_fixture_start($root);
    $stage = 'Go media fixture startup';
    $bridge = frontera_fixture_start_bridge($root, $serverDir, [
        'portal_origin' => $portalOrigin,
        'web_dir' => $webDir,
        'synthetic_relay' => $syntheticRelay,
    ]);
    $config = $bridge['config'];
    if (getenv('MP_FRONTERA_TEST_READINESS') === '1') {
        $config['session_pilot'] = ['tenant_id' => 11, 'client_id' => 23, 'agent_id' => 31, 'staff_user_id' => 42];
    }
    frontera_fixture_configure($root, $config);
    if ($renew) {
        // A cold Go build must not age the synthetic heartbeat before the timed test starts.
        $pdo->exec("UPDATE agents SET last_seen_at = datetime('now') WHERE id = 31");
    }
    echo json_encode(['portal' => $portalOrigin, 'browser' => $bridge['config']['origin']], JSON_THROW_ON_ERROR) . "\n";
    fflush(STDOUT);

    $stage = 'media fixture control';
    // Publish only committed Stop outcome names for the browser test, with no audit payload or identifiers.
    $stopAudit = $pdo->prepare("SELECT action FROM audit_log
        WHERE action IN ('frontera_stop_confirmed', 'frontera_stop_unconfirmed', 'frontera_request_cancelled')
        ORDER BY id LIMIT 9");
    $publishedStops = 0;
    $revoked = false;
    $deadline = microtime(true) + 120;
    while (microtime(true) < $deadline) {
        clearstatcache();
        if (is_file($control . '/stop')) {
            break;
        }
        if (!proc_get_status($portal)['running'] || !proc_get_status($bridge['process'])['running']) {
            throw new RuntimeException('A media fixture process exited unexpectedly');
        }
        if (!$revoked && is_file($control . '/revoke-tech')) {
            $pdo->exec('UPDATE users SET is_active = 0 WHERE id = 42');
            $revoked = true;
        }
        $stopAudit->execute();
        $outcomes = $stopAudit->fetchAll(PDO::FETCH_COLUMN);
        $stopAudit->closeCursor();
        if (count($outcomes) > $publishedStops) {
            $record = implode("\n", array_slice($outcomes, $publishedStops)) . "\n";
            if (file_put_contents($control . '/stop-audit', $record, FILE_APPEND) !== strlen($record)) {
                throw new RuntimeException('Could not record the Stop outcome for the browser test');
            }
            $publishedStops = count($outcomes);
        }
        usleep(50_000);
    }
} catch (Throwable $error) {
    fwrite(STDERR, 'Frontera media test failed during ' . $stage . ".\n");
    $result = 1;
    unset($error);
} finally {
    try {
        if ($bridge !== null) {
            frontera_fixture_stop_bridge($root, $bridge['process']);
        }
    } finally {
        if (is_resource($portal)) {
            proc_terminate($portal);
            proc_close($portal);
        }
        $stopAudit = $pdo = null;
        frontera_fixture_cleanup($root, $tempParent);
    }
}
exit($result);
