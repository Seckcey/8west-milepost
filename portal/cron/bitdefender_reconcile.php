<?php
/**
 * Check existing installation receipts. Independently process queued company and package creation
 * for a current tenant administrator, and have the Security Gateway confirm included protection
 * that was installed and settle requests for it whose outcome stayed open. The installed five-minute
 * cron drives all three phases.
 */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }
$mpHeartbeat = null;
if (is_file(__DIR__ . '/../lib/cron_heartbeat.php')) {
    require_once __DIR__ . '/../lib/cron_heartbeat.php';
    $mpHeartbeat = cron_heartbeat_start('bitdefender_reconcile', 300);
}

require_once __DIR__ . '/../lib/bitdefender_reconcile_worker.php';
require_once __DIR__ . '/../lib/bitdefender_auto_provision.php';
$raw = cfg('security_gateway', []);
$raw = is_array($raw) ? $raw : [];
$receiptsEnabled = ($raw['reconcile_enabled'] ?? false) === true;
$auto = mp_bd_auto_config($raw);
$included = (((array)cfg('customer_protection', []))['enabled'] ?? false) === true;
if (!$receiptsEnabled && $auto === null && !$included) {
    fwrite(STDOUT, "Bitdefender receipt checks disabled.\n"); $mpHeartbeat?->finish(0); exit(0);
}
$config = $receiptsEnabled ? mp_security_gateway_config($raw) : null;
if ($receiptsEnabled && $config === null) {
    fwrite(STDERR, "Bitdefender reader configuration unavailable.\n"); $mpHeartbeat?->finish(1); exit(1);
}
try {
    $pdo = db();
    $totals = ['checked' => 0, 'advanced' => 0, 'unavailable' => 0, 'backlog' => 0];
    $exitCode = 0;
    if ($config !== null) {
        $run = mp_run_active_tenants($pdo, static function () use ($pdo, $raw, $config, &$totals): void {
            $tenant = tenant_require();
            $slug = bd_deploy_tenant_slug($pdo, $tenant);
            if ($slug === null || !mp_security_gateway_tenant_allowed($slug, $config)) return;
            // The MySQL connection owns this lock and releases it if the process stops.
            $lockName = 'milepost:bd-reconcile:' . $tenant;
            $lock = $pdo->prepare('SELECT GET_LOCK(?, 0)');
            $lock->execute([$lockName]);
            if ((int)$lock->fetchColumn() !== 1) return;
            try {
                $result = bd_worker_run_tenant($pdo, $slug,
                    static fn(string $scope, string $ref): array => mp_security_gateway_read_endpoint($scope, $ref, $raw));
                foreach ($totals as $key => $value) $totals[$key] += (int)$result[$key];
            } finally {
                $release = $pdo->prepare('SELECT RELEASE_LOCK(?)');
                $release->execute([$lockName]);
            }
        });
        fwrite(STDOUT, 'Bitdefender receipts: checked=' . $totals['checked'] . ' advanced=' . $totals['advanced']
            . ' unavailable=' . $totals['unavailable'] . ' backlog=' . $totals['backlog'] . ' failed_tenants=' . $run['failed'] . PHP_EOL);
        $exitCode = $run['exit_code'] !== 0 || $totals['unavailable'] > 0 || $totals['backlog'] > 0 ? 1 : 0;
    }
    if ($auto !== null) {
        $processed = $done = $needsAdmin = 0;
        $run = mp_run_active_tenants($pdo, static function () use ($pdo, $raw, $auto, &$processed, &$done, &$needsAdmin): void {
            $slug = bd_deploy_tenant_slug($pdo, tenant_require());
            if ($slug === null || !mp_security_gateway_tenant_allowed($slug, $auto)) return;
            $counts = mp_bd_auto_run_tenant($pdo, $slug, $raw);
            $processed += $counts['processed'];
            $done += $counts['done'];
            $needsAdmin += $counts['needs_admin'];
        });
        fwrite(STDOUT, "Bitdefender provisioning: processed=$processed done=$done needs_admin=$needsAdmin failed_tenants=" . $run['failed'] . PHP_EOL);
        $exitCode = max($exitCode, $run['exit_code']);
    }
    if ($included) {
        $asked = $confirmed = 0;
        $run = mp_run_active_tenants($pdo, static function () use ($pdo, &$asked, &$confirmed): void {
            $counts = bd_worker_confirm_included($pdo);
            $asked += $counts['asked'];
            $confirmed += $counts['confirmed'];
        });
        fwrite(STDOUT, "Included protection: asked=$asked confirmed=$confirmed failed_tenants=" . $run['failed'] . PHP_EOL);
        $exitCode = max($exitCode, $run['exit_code']);
    }
    $mpHeartbeat?->finish($exitCode); exit($exitCode);
} catch (Throwable $e) {
    fwrite(STDERR, "Bitdefender worker failed; operator review required.\n"); $mpHeartbeat?->finish(1); exit(1);
}
