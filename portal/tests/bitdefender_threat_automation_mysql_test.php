<?php
/** The automation job runs an approved script for an ordinary alert, and nothing for a threat Bitdefender found on the same computer. */
declare(strict_types=1);
define('WESTY_PRESTATE_TEST_BOOTSTRAP', true);
require __DIR__ . '/repair_execution_mysql_test.php';
mkdir("$root/cron", 0700);
copy(__DIR__ . '/../cron/automation_run.php', "$root/cron/automation_run.php");

// An automation for every alert, whatever its rule, severity and computer.
$p->exec("DELETE FROM westy_alert_workflows; DELETE FROM alerts; UPDATE automations SET is_enabled=0; UPDATE westy_diag_sessions SET status='done',closed_at=UTC_TIMESTAMP()");
$p->exec("INSERT INTO scripts(id,tenant_id,name,description,language,platform,body,risk_level) VALUES(2,1,'Synthetic','','powershell','powershell','Write-Output ''synthetic''','low')");
$p->exec("INSERT INTO automations(id,tenant_id,name,script_id,is_enabled,scope_type,scope_id,match_rule,match_severity,cooldown_min,max_per_day) VALUES(2,1,'Every alert',2,1,'global',NULL,'','any',0,0)");
approve('script', 2);
approve('automation', 2);
$threat = 'inc_' . str_repeat('a', 32);
$insert = $p->prepare("INSERT INTO alerts(id,agent_id,rule_key,metric_key,instance,severity,status,opened_at) VALUES(?,1,?,?,?,'critical','open',UTC_TIMESTAMP())");
$insert->execute([10, "bitdefender_threat:1:00000001:$threat", 'bitdefender_threat', $threat]);
$run = static function () use ($root): string {
    $process = proc_open([PHP_BINARY, "$root/cron/automation_run.php"], [['file', '/dev/null', 'r'], ['pipe', 'w'], ['redirect', 1]], $pipes);
    $said = stream_get_contents($pipes[1]);
    return proc_close($process) . " $said";
};
$made = static fn(): array => [array_map('intval', $p->query('SELECT alert_id FROM automation_runs ORDER BY id')->fetchAll(PDO::FETCH_COLUMN)), (int)$p->query('SELECT COUNT(*) FROM jobs')->fetchColumn()];
check(preg_match('/^0 .*done\. nothing to do$/sD', trim($said = $run())) === 1 && $made() === [[], 0], "a threat starts nothing: $said");
check(automation_dispatch_candidate(2, ['id' => 10, 'agent_id' => 1])['reason'] === 'skipped' && $made() === [[], 0], 'also when it is handed to the dispatcher');
$insert->execute([11, 'disk_pct:C:', 'disk_pct', 'C:']);
check(str_contains($said = $run(), 'fired=1') && $made() === [[11], 1], "an ordinary alert beside it gets the script: $said");
check($p->query('SELECT status FROM alerts WHERE id=10')->fetchColumn() === 'open', 'the threat stays open for a person');
echo "PASS bitdefender threat automation ($pass checks)\n";
