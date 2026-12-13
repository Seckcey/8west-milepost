<?php
/** Run the planner decisions and the failed-target calculation without site configuration or a database. */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') exit(2);
$dir = sys_get_temp_dir().'/mp-patch-planner-'.bin2hex(random_bytes(6));
mkdir($dir, 0700);
register_shutdown_function(static function () use ($dir): void {
    foreach ([$dir.'/cron', $dir.'/lib', $dir] as $path) {
        if (!is_dir($path)) continue;
        foreach (glob($path.'/*.php') as $file) unlink($file);
        rmdir($path);
    }
});
foreach (['bootstrap','tenancy','winget','patch_schedule','patch_health_gate','ai_staff','westy_autonomy'] as $dependency) {
    file_put_contents($dir.'/'.$dependency.'.php', '<?php');
}
foreach (['capabilities','policy','client_autonomy','patch_hold','patch_stop','patch_restart_gate','patch_outcome','patch','patch_planner'] as $name) {
    copy(__DIR__.'/../lib/'.$name.'.php', $dir.'/'.$name.'.php');
    require_once $dir.'/'.$name.'.php';
}
$checks = 0;
function planner_check(bool $ok, string $name): void
{
    if (!$ok) throw new RuntimeException($name);
    ++$GLOBALS['checks'];
}
date_default_timezone_set('America/Los_Angeles');
foreach (['2028-02-29T23:59:59Z'=>['2028-02-01',false], '2028-03-01T00:00:00Z'=>['2028-03-01',true],
          '2028-03-07T23:59:59Z'=>['2028-03-01',true], '2028-03-08T00:00:00Z'=>['2028-03-01',false]] as $utc=>[$month,$due]) {
    planner_check(patch_planner_month(strtotime($utc)) === $month && patch_planner_due(strtotime($utc)) === $due, $utc);
}
foreach ([[['broad','canary','early','canary'],['canary','early','broad']], [['exclude','broad','early'],['early','broad']],
          [['early'],['early']], [['exclude'],[]], [[],[]]] as [$occupied,$expected]) {
    planner_check(patch_planner_ring_order($occupied) === $expected, 'stage order '.json_encode($occupied));
}
$server = ['os_name'=>'Microsoft Windows SERVER 2022'];
planner_check(patch_is_server_os($server), 'Windows Server without a stored platform');
planner_check(patch_is_server_os(['os_name'=>'  wINdows ']) && !patch_is_server_os(['os_name'=>'Microsoft Windows 11 Pro']),
    'the agent fallback gets the server stage without changing a real workstation');
planner_check(mp_platform_from_os_name('Windows') === 'windows', 'the shared platform classifier stays unchanged');
planner_check(!patch_is_server_os(['os_name'=>'Ubuntu Server']) && !patch_is_server_os(['os_name'=>'Windows 11']),
    'server detection requires both the Windows platform and the Server name');
planner_check(!patch_is_server_os($server + ['platform'=>'linux']), 'a conflicting platform does not resolve to Windows');
foreach ([['broad',false,true,'server'], ['broad',true,true,'server'], ['exclude',true,true,'exclude'],
          ['exclude',false,true,'server'], ['early',true,false,'early'], ['server',true,false,'server']] as [$policy,$explicit,$isServer,$expected]) {
    planner_check(patch_ring_for($policy, $explicit, $isServer) === $expected, "resolve $policy with explicit=$explicit and server=$isServer");
}
$occupied = ['server','exclude','broad','early','server','canary'];
planner_check(patch_planner_ring_order($occupied) === ['canary','early','broad','server'], 'servers come last in monthly plans');
planner_check(patch_planner_ring_order($occupied, true) === ['server'], 'monthly plan covers only servers when workstations have a schedule');
planner_check(patch_planner_ring_order(['broad','exclude'], true) === [], 'no monthly draft for covered workstations alone');
$at = strtotime('2026-12-02 18:00:00 UTC');
$clear = ['stopped_at'=>null, 'updates_stopped_at'=>null, 'updates_paused_at'=>null, 'updates_paused_until'=>null];
set_error_handler(static function (int $errno, string $message): never { throw new ErrorException($message, 0, $errno); });
try { planner_check(client_updates_blocked([], $at) === null, 'a policy without any update hold fields is clear'); }
finally { restore_error_handler(); }
foreach ([
    [[], null],
    [['updates_paused_at'=>'2026-12-01'], 'updates_paused'],
    [['updates_paused_until'=>'2026-12-02 18:00:01'], 'updates_paused'],
    [['updates_paused_at'=>'2026-12-01','updates_paused_until'=>'2026-12-02 18:00:00'], null],
    [['updates_stopped_at'=>'2026-12-01','updates_paused_at'=>'2026-12-01'], 'updates_stopped'],
    [['stopped_at'=>'2026-12-01','updates_stopped_at'=>'2026-12-01','updates_paused_at'=>'2026-12-01'], 'client_stopped'],
] as [$changes,$reason]) {
    planner_check(client_updates_blocked($changes + $clear, $at) === $reason, 'client update decision '.json_encode($changes));
}
foreach ([[[],null], [['23'],23], [[23,24],null]] as [$enabled,$expected]) {
    planner_check(patch_planner_window_id($enabled) === $expected, 'enabled client windows '.json_encode($enabled));
}
foreach ([['Drivers'],['FeaturePacks'],['Feature Updates'],['Upgrades']] as $classes) {
    planner_check(patch_planner_review_classes($classes), 'review '.implode(',', $classes));
}
planner_check(!patch_planner_review_classes(['SecurityUpdates','CriticalUpdates','UpdateRollups']), 'ordinary classes');
$mixed = [
    ['kb'=>'KB5001001','classification'=>'.NET 8.0, Security Updates'],
    ['kb'=>'KB5001002','classification'=>'CriticalUpdates,Windows 11','severity'=>'Critical'],
    ['kb'=>'KB5001003','classification'=>'Drivers','severity'=>'Critical'],
    ['kb'=>'KB5001004','classification'=>'Feature Packs'],
    ['kb'=>'KB5001005','classification'=>'Upgrades'],
    ['kb'=>'KB5001006','classification'=>'Definition Updates,Windows Security Updates Platform'],
];
$broad = ['SecurityUpdates','Critical Updates','Drivers','FeaturePacks','Upgrades'];
planner_check(patch_approved_scan_kbs($mixed, $broad, true) === ['KB5001001','KB5001002'],
    'standard runs take only whole security and critical classification tokens, including mixed Windows categories');
planner_check(patch_approved_scan_kbs($mixed, ['SecurityUpdates'], true) === ['KB5001001']
    && patch_approved_scan_kbs($mixed, [], true) === [], 'a narrower rule is honored by the standard schedule');
planner_check(patch_approved_scan_kbs($mixed, $broad, false) === array_column($mixed, 'kb')
    && patch_approved_scan_kbs($mixed, [], false) === ['KB5001002','KB5001003'], 'ordinary plans retain configured classes and critical severity');
$computers = [['id'=>1,'client_id'=>1], ['id'=>2,'client_id'=>1,'site_id'=>8], ['id'=>3,'client_id'=>2]];
$policies = ['client:1'=>[['doc'=>['patch_settings'=>['auto_approve'=>['Drivers']]]]],
    'device:1'=>[['doc'=>['patch_settings'=>['auto_approve'=>['CriticalUpdates']]]]]];
$scopes = patch_planner_review_scopes($computers, $policies);
planner_check(isset($scopes['global:'], $scopes['client:1'], $scopes['site:8'], $scopes['device:2']), 'one inherited driver approval flags its scopes');
planner_check(!isset($scopes['client:2']) && !isset($scopes['device:1']), 'unrelated client and device override do not inherit the warning');
$recent = [['kb_list'=>'KB5001001,kb5001002,KB5001001'], ['kb_list'=>' KB5001002 '], ['kb_list'=>'KB50010020'], ['kb_list'=>'']];
$pending = json_encode([['kb'=>'kb5001001'], ['kb'=>'KB5001002'], ['kb'=>'KB5001002'], ['kb'=>'broken']], JSON_THROW_ON_ERROR);
planner_check(patch_failed_install_count($recent, $pending) === 2, 'count targets once and match whole KB numbers');
planner_check(patch_failed_install_count($recent, '[{"kb":"KB9999999"}]') === 0, 'cleared or superseded KBs');
planner_check(patch_failed_install_count([], $pending) === 0 && patch_failed_install_count($recent, '[]') === 0, 'empty evidence');
planner_check(patch_failed_install_count($recent, null) === 0 && patch_failed_install_count($recent, 'null') === 0, 'no pending list');
$offers = array_map(static fn(int $n): array => ['kb'=>'KB'.(6000000+$n)], range(1, 500));
planner_check(patch_failed_install_count([['kb_list'=>'KB6000500']], json_encode($offers)) === 1, 'last KB on a full scan');

// Run the real daily entry point with a failure in either operation, independent of the date or database.
mkdir($dir.'/cron', 0700);
mkdir($dir.'/lib', 0700);
copy(__DIR__.'/../cron/patch_planner.php', $dir.'/cron/patch_planner.php');
file_put_contents($dir.'/lib/cron_heartbeat.php', '<?php function cron_heartbeat_start(...$args) { return null; }');
file_put_contents($dir.'/lib/westy_diag_lock.php', <<<'PHP'
<?php
function diag_lock(...$args) { echo "LOCK\n"; return 'held'; }
function diag_unlock(...$args) { echo "UNLOCK\n"; }
PHP);
file_put_contents($dir.'/lib/patch_planner.php', <<<'PHP'
<?php
function db() { return null; }
function tenant_require() { return 1; }
function mp_run_active_tenants($pdo, $work) { $work(); return ['exit_code'=>0]; }
function patch_default_schedules_ensure(...$args) {
    echo "ENSURE\n";
    if (in_array($GLOBALS['argv'][1], ['ensure','both'], true)) throw new RuntimeException();
    return 3;
}
function patch_planner_run(...$args) {
    echo "DRAFT\n";
    if (in_array($GLOBALS['argv'][1], ['draft','both'], true)) throw new RuntimeException();
    return 2;
}
PHP);
foreach (['success','ensure','draft','both'] as $scenario) {
    $proc = proc_open([PHP_BINARY, $dir.'/cron/patch_planner.php', $scenario], [STDIN, ['pipe','w'], ['redirect',1]], $pipes);
    if (!is_resource($proc)) throw new RuntimeException('Could not run the daily planner test');
    $output = stream_get_contents($pipes[1]);
    fclose($pipes[1]);
    $code = proc_close($proc);
    preg_match_all('/^(?:LOCK|ENSURE|DRAFT|UNLOCK)$/m', str_replace("\r", '', $output), $calls);
    planner_check($calls[0] === ['LOCK','ENSURE','DRAFT','UNLOCK'] && ($code === 0) === ($scenario === 'success'),
        "daily planner lock, independent attempts and exit status for $scenario");
    planner_check(str_contains($output,'3 standard update schedules created') === in_array($scenario,['success','draft'],true)
        && str_contains($output,'2 update plans drafted') === in_array($scenario,['success','ensure'],true),
        "daily planner reports successful counts for $scenario");
}
echo "$checks patch planner checks passed\n";
