<?php
/** Real mint, claim, alert outbox and customer/repair decisions in disposable MySQL fixtures. */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') exit(2);
$cases = ['none', 'quiet_hours', 'restarts_only', 'explicit', 'service', 'auto', 'customer'];
if ($argc === 1) {
    // Each request cache and disposable database starts fresh.
    foreach ($cases as $case) {
        $proc = proc_open([PHP_BINARY, __FILE__, $case], [STDIN, STDOUT, STDERR], $pipes);
        if (!is_resource($proc) || proc_close($proc) !== 0) exit(1);
    }
    exit(0);
}
$purposeCase = $argv[1];
if ($argc !== 2 || !in_array($purposeCase, $cases, true)) exit(2);
define('MW_PURPOSE_TEST_FIXTURE', true);
function migrate_window_purpose(PDO $pdo): void {
    mp_test_execute_sql_file($pdo, mp_test_migration('2026-11-25_maintenance_window_purpose.sql'));
}

if ($purposeCase === 'service' || $purposeCase === 'auto') {
    require __DIR__ . '/repair_restart_overdue_mysql_test.php';
    migrate_window_purpose($p);
    $level('auto');
    if ($restart) { $cap(true); $patch('if_required'); }
    $setPurpose = $p->prepare('UPDATE maintenance_windows SET purpose=? WHERE id=1 AND tenant_id=1');
    foreach (['none', 'quiet_hours', 'restarts_only'] as $kind) {
        $window($kind !== 'none');
        $setPurpose->execute([$kind === 'none' ? 'quiet_hours' : $kind]);
        $allowed = $restart ? $kind !== 'none' : $kind !== 'quiet_hours';
        check((bool)$dispatch(true)['ok'] === $allowed, "$mode preview in $kind");
    }
    $dispatched = $restart ? westy_repair_step($p, $session()) : $dispatch()['ok'];
    check($dispatched, "$mode dispatch in restarts only");
    $run = (int)$attempt()['automation_run_id'];
    $findJob = $p->prepare('SELECT job_id FROM automation_runs WHERE id=?');
    $findJob->execute([$run]);
    $job = (int)$findJob->fetchColumn();
    check($job > 0, "$mode created a linked job");
    foreach (['none', 'quiet_hours', 'restarts_only'] as $kind) {
        $window($kind !== 'none');
        $setPurpose->execute([$kind === 'none' ? 'quiet_hours' : $kind]);
        $trial(static function () use ($p, $job, $aid, $fix, $restart, $mode, $kind): void {
            $ctx = self_healing_v2_claim_context_lock($p, $job, 1);
            $gates = automation_approval_claim_gates_locked($p, $aid, $ctx['approval_fingerprint']);
            $now = time();
            $gates['master_enabled'] = automation_enabled();
            $gates['maintenance_active'] = self_healing_v2_maintenance_active($p, $aid, 1, $now);
            $v2 = self_healing_v2_claim_decision($ctx, $gates, $now, $fix['body']);
            $blocked = !$restart && $kind === 'quiet_hours';
            check($v2['allow'] === !$blocked && $v2['reason_code'] === ($blocked ? 'claim_maintenance' : 'ok'),
                "$mode v2 claim in $kind");
            $allowed = $restart ? $kind !== 'none' : !$blocked;
            check(repair_execution_claim($p, $job, 1) === $allowed, "$mode execution receipt in $kind");
        });
    }
    return;
}
if ($purposeCase === 'customer') {
    require __DIR__ . '/customer_device_operations_mysql_test.php';
    migrate_window_purpose($p);
    $p->beginTransaction();
    try {
        $baseline = mp_co_start($p, $config, $scope, $input, 'health', time());
        check($baseline['state'] === 'queued', 'no window permits the customer health request');
    } finally { $p->rollBack(); }
    $p->exec("INSERT INTO maintenance_windows(id,tenant_id,scope_type,scope_id,starts_at,ends_at,recurrence,is_enabled)
        VALUES(80,1,'device',3,UTC_TIMESTAMP()-INTERVAL 1 HOUR,UTC_TIMESTAMP()+INTERVAL 1 HOUR,'none',1)");
    try {
        mp_co_start($p, $config, $scope, $input, 'health', time());
        throw new RuntimeException('Customer check was admitted during quiet hours');
    } catch (CustomerPortalRefused $e) {
        check($e->reason === 'maintenance_active', 'quiet hours refuse the customer operation for maintenance');
    }
    $p->exec("UPDATE maintenance_windows SET purpose='restarts_only' WHERE id=80");
    $started = mp_co_start($p, $config, $scope, $input, 'health', time());
    tenant_bind(1);
    $receipt = mp_co_get($p, $s, $started['reference']);
    $delivered = co_poll()['job'] ?? null;
    check($started['state'] === 'queued' && (int)$receipt['job_id'] > 0 && ($delivered['id'] ?? null) === (int)$receipt['job_id'],
        'customer check queues and reaches agent polling in restarts only');
    return;
}

require __DIR__ . '/patch_restart_gate_mysql_test.php';
require_once $root . '/lib/self_healing.php';
$window(90, 1, 'device', 1, $now-120, $now+3600);
$p->beginTransaction();
try {
    check(maintenance_active_for_agent(1, $now, $now+300, 'restart')
        && self_healing_v2_maintenance_active($p, 1, 1, $now), 'legacy columnless row allows restarts and blocks fixes');
} finally { $p->rollBack(); }
migrate_window_purpose($p);
migrate_window_purpose($p);
check($p->query('SELECT purpose FROM maintenance_windows WHERE id=90')->fetchColumn() === 'quiet_hours',
    'two migration passes preserve the old window as quiet hours');
$window(91, 1, 'device', 1, $now-120, $now+3600, 'none', 0);
check($p->query('SELECT purpose FROM maintenance_windows WHERE id=91')->fetchColumn() === 'quiet_hours',
    'a writer that omits the column gets quiet hours after migration');
$quiet = $purposeCase === 'quiet_hours';
$hasWindow = $purposeCase !== 'none';
if (!$hasWindow) $p->exec('DELETE FROM maintenance_windows');
elseif (!$quiet) $p->exec("UPDATE maintenance_windows SET purpose='restarts_only' WHERE id=90");
if ($purposeCase === 'explicit') $p->exec('UPDATE patch_rollouts SET window_id=90 WHERE id=1');
check(maintenance_active_for_agent(1, $now, null, 'restart') === $hasWindow
    && maintenance_active_for_agent(1, $now) === $quiet, "separate cached decisions in $purposeCase");
check($viewWaits($now) === ($hasWindow ? 0 : 1), "Updates waiting count in $purposeCase");
$mint($now);
check($count() === (int)$hasWindow, "mint count in $purposeCase");
if ($hasWindow) {
    $p->prepare(script_runs_legacy_sql($p,"UPDATE jobs SET created_at=UTC_TIMESTAMP()-INTERVAL 1 MINUTE
        WHERE agent_id=1 AND id=? AND job_type='restart'/*script_run_legacy*/"))->execute([$target()['reboot_job_id']]);
    $p->exec('UPDATE agent_patch_status SET last_scan_at=UTC_TIMESTAMP() WHERE agent_id=1');
}
$claimed = $claim();
if ($hasWindow) {
    check(($claimed['job_type'] ?? null) === 'restart' && $claimed['id'] === (int)$target()['reboot_job_id'],
        "poll delivers the exact linked restart in $purposeCase");
} else {
    check($claimed === null && $target()['reboot_job_id'] === null, 'no restart is linked or delivered without a window');
}

// Open a real overdue offline alert. Also exercise delivery of a previously queued alert in quiet hours.
mp_test_execute_sql_file($p, mp_test_migration('2026-07-01_phase2_alerting.sql'));
$p->exec('ALTER TABLE alert_deliveries ADD COLUMN tenant_id INT UNSIGNED NOT NULL');
$p->exec("ALTER TABLE agents ADD hostname VARCHAR(80) DEFAULT 'Fixture', ADD display_name VARCHAR(80) DEFAULT ''");
$p->exec('UPDATE agents SET last_seen_at=UTC_TIMESTAMP()-INTERVAL 4 DAY WHERE id=1');
$GLOBALS['CONFIG']['alerts'] = ['enabled'=>true, 'email_to'=>['fixture@example.invalid']];
$stamp = gmdate('Y-m-d H:i:s', time());
alerts_sweep_offline($p, $stamp);
$alertId = (int)$p->query("SELECT id FROM alerts WHERE agent_id=1 AND rule_key='offline' AND status='open'")->fetchColumn();
check(($alertId > 0) === !$quiet, "offline alert detection in $purposeCase");
if ($quiet) { $alertId = 1; alert_enqueue($p, $alertId, 'open'); }
$query = $p->prepare("SELECT d.id,d.alert_id,d.channel,d.target,d.event,a.agent_id,a.severity,a.message,a.opened_at,
    ag.hostname,ag.display_name FROM alert_deliveries d JOIN alerts a ON a.id=d.alert_id JOIN agents ag ON ag.id=a.agent_id
    WHERE d.tenant_id=1 AND d.alert_id=? AND d.status='pending'");
$query->execute([$alertId]);
$candidate = $query->fetch();
check(is_array($candidate), "real outbox row in $purposeCase");
define('MP_ALERTS_DISPATCH_SEAM_ONLY', true);
require __DIR__ . '/../cron/alerts_dispatch.php';
$sent = 0;
$transport = static function () use (&$sent): bool { ++$sent; return true; };
$now = time();
$outcome = mp_alert_dispatch_candidate($p, 1, $candidate, gmdate('Y-m-d H:i:s', $now), $now, 3, '', $transport, $transport);
$read = $p->prepare('SELECT status FROM alert_deliveries WHERE tenant_id=1 AND id=?');
$read->execute([$candidate['id']]);
check($outcome === ($quiet ? 'held' : 'sent') && $read->fetchColumn() === ($quiet ? 'pending' : 'sent')
    && $sent === ($quiet ? 0 : 1), "dispatcher records the expected outcome and transport count in $purposeCase");
if ($purposeCase === 'explicit') {
    $p->exec("ALTER TABLE maintenance_windows ALTER COLUMN purpose SET DEFAULT 'restarts_only'");
    try { migrate_window_purpose($p); throw new RuntimeException('Unexpected definition accepted'); }
    catch (PDOException $e) { check($e->getCode() === '45000', 'migration signals schema drift'); }
}
