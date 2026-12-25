<?php
/**
 * Keep the saved Bitdefender status current, so that a page never has to wait for Bitdefender. Every five
 * minutes it asks what is due, the longest overdue first and a few clients' incidents at a time, slowly enough
 * that people and installations keep most of the provider's request allowance. From what is saved then it opens
 * and closes the alerts for threats, when they are switched on. It also asks what came of the changes people asked for,
 * tells the alert address, and moves on what they began with Bitdefender's agent on a computer: the check after an
 * uninstall, and a collection of logs.
 *
 * It starts, repeats and changes no installation. The one change it can ask Bitdefender for is to collect the logs of a
 * collection an administrator began (bitdefender_agent_follow.php). Everything else at Bitdefender it only reads.
 *
 * Before all that it deletes saved detections that are too old, also when everything else here is switched off.
 */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }
$mpHeartbeat = null;
if (is_file(__DIR__ . '/../lib/cron_heartbeat.php')) {
    require_once __DIR__ . '/../lib/cron_heartbeat.php';
    $mpHeartbeat = cron_heartbeat_start('bitdefender_status_refresh', 300);
}
require_once __DIR__ . '/../lib/auth.php';
require_once __DIR__ . '/../lib/bitdefender_deploy_store.php';
require_once __DIR__ . '/../lib/bitdefender_saved_refresh.php';
require_once __DIR__ . '/../lib/bitdefender_saved_software.php';
require_once __DIR__ . '/../lib/bitdefender_threat_alerts.php';
require_once __DIR__ . '/../lib/bitdefender_actions.php';
require_once __DIR__ . '/../lib/bitdefender_agent_follow.php';

// A minute is left before the next run begins.
$deadline = hrtime(true) + 240 * 1_000_000_000;
$raw = cfg('security_gateway', []);
$raw = is_array($raw) ? $raw : [];
$config = mp_security_gateway_config($raw);
try {
    $pdo = db();
    // First of all: saved detections must not outlive a connection that was switched off.
    $deleted = 0;
    $undeleted = false;
    try {
        $deleted = mp_bd_detections_delete_old($pdo);
    } catch (Throwable $e) {
        // Before the migration there is nothing to delete. Any other failure is told at the end; the checks go on.
        $undeleted = !($e instanceof PDOException && mp_bd_saved_storage_missing($e));
        if ($undeleted) error_log('Bitdefender status: old detections could not be deleted. ' . get_class($e));
    }
    if ($config === null) {
        fwrite(STDOUT, "Bitdefender status checks disabled.\n"); $mpHeartbeat?->finish((int)$undeleted); exit((int)$undeleted);
    }
    // The MySQL connection owns this lock and releases it if the process stops.
    $lock = $pdo->prepare('SELECT GET_LOCK(?, 0)');
    $lock->execute(['milepost:bd-status-refresh']);
    if ((int)$lock->fetchColumn() !== 1) {
        fwrite(STDOUT, "Bitdefender status: the previous run is still working.\n"); $mpHeartbeat?->finish(0); exit(0);
    }
    $total = ['software' => 0, 'saved' => 0, 'failed' => 0, 'skipped' => 0, 'calls' => 0, 'left' => 0, 'incidents' => 0];
    if ($deleted > 0) $total['deleted'] = $deleted;
    $answered = null;   // whether any tenant got an answer lately; null while no tenant was looked at
    $slug = static function (int $tenant) use ($pdo, $config): ?string {
        $slug = bd_deploy_tenant_slug($pdo, $tenant);
        return $slug !== null && mp_security_gateway_tenant_allowed($slug, $config) ? $slug : null;
    };
    $run = mp_run_active_tenants($pdo, static function () use ($pdo, $raw, $slug, $deadline, &$total, &$answered): void {
        // First, and with a limit of its own: someone may be waiting to hear that a computer is cut off.
        foreach (mp_bd_actions_pass($pdo, (string)$slug(tenant_require()), $raw, min($deadline, hrtime(true) + 100 * 1_000_000_000)) as $key => $value) {
            if ($value > 0) $total["changes_$key"] = ($total["changes_$key"] ?? 0) + $value;
        }
        foreach (mp_bd_uninstall_follow($pdo, min($deadline, hrtime(true) + 30 * 1_000_000_000)) as $key => $value) if ($value > 0) $total["checks_$key"] = ($total["checks_$key"] ?? 0) + $value;
        // A minute of its own as well. The last one it begins may still have to ask Bitdefender, and that has to end in time too.
        foreach (mp_bd_agent_work_pass($pdo, mp_bd_agent_logs_collect($pdo, (string)$slug(tenant_require()), $raw),
            min($deadline - MP_BD_AGENT_LOGS_SECONDS * 1_000_000_000, hrtime(true) + 60 * 1_000_000_000)) as $key => $value) {
            if ($value > 0) $total["work_$key"] = ($total["work_$key"] ?? 0) + $value;
        }
        $total['software'] += mp_bd_software_refresh($pdo, 500);
        foreach (mp_bd_saved_pass($pdo, (string)$slug(tenant_require()), $raw, $deadline,
            incidentClients: MP_BD_SAVED_INCIDENT_CLIENTS - $total['incidents']) as $key => $value) $total[$key] += $value;
        $answered = $answered || mp_bd_saved_answered($pdo);
        foreach (mp_bd_threat_alerts_sweep($pdo, (string)$slug(tenant_require()), $raw) as $key => $value) if ($value > 0) $total["alerts_$key"] = ($total["alerts_$key"] ?? 0) + $value;
    }, static fn(array $tenants): array => mp_bd_saved_turns(array_values(array_filter($tenants, static fn(int $id): bool => $slug($id) !== null)), time()));
    fwrite(STDOUT, 'Bitdefender status:');
    foreach ($total as $key => $value) fwrite(STDOUT, " $key=$value");
    fwrite(STDOUT, ' failed_tenants=' . $run['failed'] . PHP_EOL);
    // What fails shows on its own page, also when it fails every time. No answer to anything for a while is a problem of
    // this job, also in a run that asks nothing because every question waits after its failures.
    $exitCode = $run['exit_code'] !== 0 || $answered === false || $undeleted ? 1 : 0;
    $mpHeartbeat?->finish($exitCode); exit($exitCode);
} catch (Throwable $e) {
    fwrite(STDERR, "Bitdefender status refresh failed.\n"); $mpHeartbeat?->finish(1); exit(1);
}
