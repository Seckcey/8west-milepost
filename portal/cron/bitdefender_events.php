<?php
/**
 * Threats and detections, usually within a minute. Every minute it asks the Security Gateway four times, 15 seconds apart, at which
 * clients something changed, and reads those again. It only reads: it starts and changes nothing, and opens no alert.
 * What it misses, the check every five minutes finds (bitdefender_status_refresh.php).
 */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }
$mpHeartbeat = null;
if (is_file(__DIR__ . '/../lib/cron_heartbeat.php')) {
    require_once __DIR__ . '/../lib/cron_heartbeat.php';
    $mpHeartbeat = cron_heartbeat_start('bitdefender_events', 60);
}
require_once __DIR__ . '/../lib/auth.php';
require_once __DIR__ . '/../lib/bitdefender_deploy_store.php';
require_once __DIR__ . '/../lib/bitdefender_saved_refresh.php';

$raw = cfg('security_gateway', []);
$raw = is_array($raw) ? $raw : [];
if (($raw['customer_events_enabled'] ?? null) !== true || mp_bd_customer_config($raw) === null) {
    fwrite(STDOUT, "Bitdefender events disabled.\n"); $mpHeartbeat?->finish(0); exit(0);
}
try {
    $pdo = db();
    // The MySQL connection owns this lock and releases it if the process stops.
    $lock = $pdo->prepare('SELECT GET_LOCK(?, 0)');
    $lock->execute(['milepost:bd-events']);
    if ((int)$lock->fetchColumn() !== 1) {
        fwrite(STDOUT, "Bitdefender events: the previous run is still working.\n"); $mpHeartbeat?->finish(0); exit(0);
    }
    $total = mp_bd_events_run($pdo, $raw, static fn(int $tenant): ?string => bd_deploy_tenant_slug($pdo, $tenant));
    fwrite(STDOUT, 'Bitdefender events:');
    foreach ($total as $key => $value) fwrite(STDOUT, " $key=$value");
    fwrite(STDOUT, PHP_EOL);
    // One client that can't be read shows on its own page. A whole run without any marks is a problem of this job.
    $exitCode = $total['failed_tenants'] > 0 || ($total['unread'] > 0 && $total['marks'] === 0) ? 1 : 0;
    $mpHeartbeat?->finish($exitCode); exit($exitCode);
} catch (Throwable $e) {
    fwrite(STDERR, "Bitdefender events failed.\n"); $mpHeartbeat?->finish(1); exit(1);
}
