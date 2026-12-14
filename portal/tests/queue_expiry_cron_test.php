<?php
/** Run the workflow entry point with scheduled scripts off and the queue already occupied. */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') exit(2);

$root = sys_get_temp_dir().'/mp-queue-'.bin2hex(random_bytes(8));
mkdir($root.'/cron',0700,true);
mkdir($root.'/lib',0700);
$entry = $root.'/cron/westy_workflow.php';
try {
    copy(__DIR__.'/../cron/westy_workflow.php',$entry);
    foreach (['westy_automatic_queue','westy_hardware','repair_settlement','repair_execution'] as $lib) {
        file_put_contents($root.'/lib/'.$lib.'.php',"<?php\n");
    }
    file_put_contents($root.'/lib/westy_diag_driver.php', <<<'PHP'
<?php
function db() { return new stdClass(); }
function scheduled_scripts_enabled() { return false; }
function tenant_require() { return 1; }
function mp_run_active_tenants($pdo,$tick) {
    $tick();
    return ['attempted'=>1,'failed'=>0,'exit_code'=>0];
}
function repair_settlement_tick($pdo) { return []; }
function repair_execution_hold_lapse_tick($pdo) { return 0; }
function repair_execution_expire_stale_queue_tick($pdo) {
    echo "expiry\n";
    if ($GLOBALS['argv'][1]==='throw') throw new RuntimeException('Sample tick');
    if ($GLOBALS['argv'][1]==='skipped') return ['expired'=>2,'computers'=>1,'skipped'=>101,'errors'=>0];
    if ($GLOBALS['argv'][1]==='error') return ['expired'=>0,'computers'=>0,'skipped'=>0,'errors'=>1];
    return ['expired'=>0,'computers'=>0,'skipped'=>0,'errors'=>0];
}
function mp_hw_tick($pdo) {}
function diag_lock($pdo,$name) { echo "lock $name\n"; return null; }
function westy_workflow_log($pdo,$mode,$limit) { return 0; }
function westy_takeback_counts() { return array_fill_keys(['sent','granted','final','waiting','held','unbound','expired'],0); }
PHP);
    foreach (['normal','throw','skipped','error'] as $mode) {
        $process = proc_open([PHP_BINARY,$entry,$mode],[1=>['pipe','w'],2=>['pipe','w']],$pipes);
        if (!is_resource($process)) throw new RuntimeException('Workflow fixture could not start');
        $stdout = stream_get_contents($pipes[1]);
        $stderr = stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        if (proc_close($process)!==0 || !str_starts_with(str_replace("\r\n","\n",$stdout),"expiry\nlock queue\n")
            || substr_count($stdout,"expiry\n")!==1 || ($mode==='throw')!==str_contains($stderr,'Queue expiry unavailable')) {
            throw new RuntimeException('Expected one independent expiry pass before the queue lock');
        }
        if ($mode!=='throw') {
            $expected = match ($mode) {
                'error'=>'[milepost] Queue expiry: expired=0 skipped=0 errors=1',
                default=>'',
            };
            if (trim($stderr)!==$expected || ($mode==='skipped')!==str_contains($stdout,' queue_expired=2 queue_skipped=101 ')
                || ($mode!=='skipped' && (str_contains($stdout,' queue_expired=') || str_contains($stdout,' queue_skipped=')))) {
                throw new RuntimeException('Expected fixed queue counts and a summary for completed work');
            }
        }
    }
} finally {
    foreach (glob($root.'/lib/*.php') as $file) unlink($file);
    unlink($entry);
    rmdir($root.'/lib');
    rmdir($root.'/cron');
    rmdir($root);
}
echo "PASS queue expiry runs before the queue lock with scheduled scripts off\n";
