<?php
/** Installed run settlement, every minute. Never creates or sends a job. */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') { http_response_code(403); exit("Forbidden: CLI only.\n"); }

$mpHeartbeat = null;
if (is_file(__DIR__ . '/../lib/cron_heartbeat.php')) {
    require_once __DIR__ . '/../lib/cron_heartbeat.php';
    $mpHeartbeat = cron_heartbeat_start('script_run_reconcile', 60);
}

$counts = ['examined' => 0, 'changed' => 0, 'storage_unavailable' => 0, 'internal_error' => 0];
$transferCleanupFailed=false;
try {
    // Missing/invalid config must be a failed tick, never a successful bootstrap exit.
    define('MP_BOOTSTRAP_THROW_ON_MISSING_CONFIG', true);
    require_once __DIR__ . '/../lib/tenancy.php';
    require_once __DIR__ . '/../lib/script_run_lifecycle.php';
    $pdo = db();
    $after = 0;
    do {
        // Deliberately includes suspended/closed tenants with retained delivery evidence.
        $st = $pdo->prepare('SELECT id FROM tenants WHERE id>? ORDER BY id LIMIT 32');
        $st->execute([$after]); $ids = $st->fetchAll(PDO::FETCH_COLUMN);
        foreach ($ids as $id) {
            $after = (int)$id;
            try {
                $result = tenant_scope((int)$id, static fn(): array => script_run_reconcile_tenant($pdo));
                foreach ($counts as $key => $_) $counts[$key] += $result[$key];
            } catch (Throwable) { $counts['internal_error']++; }
            try {
                require_once __DIR__ . '/../lib/file_transfer.php';
                tenant_scope($after, static fn() => ft_sweep($pdo));
            } catch (Throwable) { $transferCleanupFailed=true; }
            try {
                require_once __DIR__ . '/../lib/computer_rename.php';
                tenant_scope($after, static fn() => cr_sweep($pdo, time()));
            } catch (PDOException $e) {
                // Older installations can run the same cron before the credential table ships.
                if (($e->errorInfo[1] ?? 0) !== 1146) $counts['internal_error']++;
            } catch (Throwable) { $counts['internal_error']++; }
        }
    } while (count($ids) === 32);
    try {
        require_once __DIR__ . '/../lib/file_transfer.php';
        ft_sweep_removed_tenants($pdo);
    } catch (Throwable) { $transferCleanupFailed=true; }
    try {
        require_once __DIR__ . '/../lib/lan_install.php';
        li_sweep($pdo, time());
    } catch (Throwable) { /* Account expiry retries on the next tick. */ }
} catch (Throwable) { $counts['internal_error']++; }
if ($transferCleanupFailed) error_log('File transfer cleanup pending.');
// No IDs, credentials, bodies, output, SQL errors or stack traces in scheduler output.
echo 'script_run_reconcile ' . json_encode($counts, JSON_THROW_ON_ERROR) . "\n";
$mpHeartbeat?->finish($counts['internal_error'] > 0 ? 1 : 0); exit($counts['internal_error'] > 0 ? 1 : 0);
