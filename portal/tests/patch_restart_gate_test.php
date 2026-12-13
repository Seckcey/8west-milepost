<?php
declare(strict_types=1);
require_once __DIR__ . '/../lib/patch_restart_gate.php';

$now = strtotime('2026-11-20 01:00:00 UTC');
$cases = [
    // Policy, seconds remaining in one occurrence (null means none), minutes since install, admit.
    ['force',       null, 60, false],
    ['force',        600, 60, false],
    ['force',        900, 60, true],
    ['if_required', null, 60, false],
    ['if_required',  600, 60, false],
    ['never',       null, 60, false],
    ['never',        600, 60, false],
    ['force',         60, 60, false],
    ['if_required',  420, 60, false],
    ['if_required',  900, 60, true],
    ['if_required',  899, 60, false],
    ['never',        900, 60, false],
    ['force',        900, 59, false],
    ['if_required',  900, 59, false],
    ['if_required',  419, 60, false],
    ['force',        600, 59, false],
    ['if_required',  600, 59, false],
];
$failed = 0;
foreach ([
    [[], true], [['os_name'=>null], true], [['os_name'=>'  '], true], [['os_name'=>'unknown'], true],
    [['os_name'=>'Windows Server 2022'], true], [['os_name'=>'WINDOWS SERVER CORE'], true],
    [['os_name'=>'Windows 11 Pro', 'inventory_os'=>'Windows 11 Pro'], false],
    [['os_name'=>'Windows'], true], [['os_name'=>" \twInDoWs "], true],
    [['os_name'=>'Microsoft Windows 11 Pro', 'inventory_os'=>'Windows 10 Education'], false],
    [['os_name'=>'Microsoft Windows 11 Pro'], true],
    [['os_name'=>'Windows 11 Pro', 'inventory_os'=>['Windows 11 Pro']], true],
] as [$row, $manual]) {
    if (patch_restart_requires_person($row) !== $manual) {
        fwrite(STDERR, "Incorrect restart decision for " . json_encode($row) . "\n");
        ++$failed;
    }
}
foreach (['Home','Home N','Home Single Language','Pro','Pro N','Pro for Workstations','Pro Education',
          'Education','Education N','Enterprise','Enterprise N','Enterprise LTSC 2021','Enterprise LTSB 2016',
          'IoT Enterprise','IoT Enterprise LTSC','IoT Enterprise LTSC 2024','Business','SE'] as $edition) {
    foreach (["Windows 10 $edition", " Microsoft®  wInDoWs™\t11  $edition  "] as $caption) {
        if (!patch_restart_workstation_caption($caption)
            || patch_restart_requires_person(['os_name'=>$caption, 'inventory_os'=>$caption])) {
            fwrite(STDERR, "Workstation rejected: $caption\n");
            ++$failed;
        }
    }
}
foreach ([null, '', ' Windows ', 'Windows 11', 'Microsoft Windows 12 Pro', 'Windows Server 2022 Standard',
          'Windows 11 Enterprise multi-session','Windows 11 Professionnel','Windows 11 Pro Server',
          'Windows 11 Enterprise LTSC','Windows 10 Enterprise LTSB 16','Windows 10 New','macOS',
          'Other Windows 11 Home', "Windows 11 Pro\0", "Windows 11 Pro\nother"] as $caption) {
    if (patch_restart_workstation_caption($caption)
        || !patch_restart_requires_person(['os_name'=>$caption, 'inventory_os'=>'Windows 11 Pro'])
        || !patch_restart_requires_person(['os_name'=>'Windows 11 Pro', 'inventory_os'=>$caption])) {
        fwrite(STDERR, "Unsafe caption accepted: " . json_encode($caption) . "\n");
        ++$failed;
    }
}
foreach ($cases as [$policy, $remaining, $elapsed, $expected]) {
    $covers = static fn(int $start, int $through): bool =>
        $remaining !== null && $start === $now && $through <= $now + $remaining;
    $actual = patch_restart_allowed($policy, $now - $elapsed * 60, 60, 300, $now, $covers);
    if ($actual !== $expected) {
        fwrite(STDERR, "$policy, window seconds " . ($remaining ?? 'none') . ", grace elapsed $elapsed min failed\n");
        ++$failed;
    }
}

$queued = $now - 60;
$install = $now - 1800;
if (patch_restart_evidence($now-900,$install,['boot_ts'=>null,'sample_ts'=>null],$now-600,1,$now) !== 'wait') {
    throw new RuntimeException('A positive scan before a long disconnect cannot authorize pickup');
}
foreach ([
    [null,null,$queued-1,1,'wait'], [null,$now,$queued,1,'wait'],
    [$install-600,$queued,$queued,1,'wait'], [$install-600,$now,$queued,1,'ready'],
    [$install-600,$now,$queued,0,'wait'], [$install-600,$now,$now,0,'done'],
    [$now-90,$now,$now,1,'done'], [null,null,$now,1,'ready'],
    [null,null,$now,0,'done'], [null,null,null,null,'wait'],
] as [$bootTs,$sampleTs,$scanTs,$flag,$expected]) {
    $boot = ['boot_ts'=>$bootTs,'sample_ts'=>$sampleTs];
    if (patch_restart_evidence($queued,$install,$boot,$scanTs,$flag,$now) !== $expected) {
        throw new RuntimeException('Wrong post-queue decision for '.json_encode([$boot,$scanTs,$flag]));
    }
}
$after = $now - 1800;
$lastScan = $after + 60;
$metric = static fn(int $at, int|string|null $uptime): array =>
    ['sampled_at' => gmdate('Y-m-d H:i:s', $at), 'uptime_secs' => $uptime];
// Metric, last scan, decision, estimated boot time, and server sample time.
$bootCases = [
    'booted_after_install_and_scan' => [$metric($now, '300'), $lastScan, 'booted', $now - 300, $now],
    'boot_before_install' => [$metric($now, 2400), $lastScan, 'not_booted', $now - 2400, $now],
    'boot_inside_margin' => [$metric($now, 1800 - 119), $lastScan, 'not_booted', $after + 119, $now],
    'boot_at_margin' => [$metric($now, 1800 - 120), $lastScan, 'not_booted', $after + 120, $now],
    'boot_outside_margin' => [$metric($now, 1800 - 121), $lastScan, 'booted', $after + 121, $now],
    'scan_after_boot_still_pending' => [$metric($now, 300), $now - 200, 'not_booted', $now - 300, $now],
    'scan_at_boot' => [$metric($now, 300), $now - 300, 'not_booted', $now - 300, $now],
    'no_scan_since_boot' => [$metric($now, 300), null, 'booted', $now - 300, $now],
    'no_metrics_row' => [null, $lastScan, 'unknown', null, null],
    'null_uptime' => [$metric($now, null), $lastScan, 'unknown', null, $now],
    'invalid_uptime' => [$metric($now, '-1'), $lastScan, 'unknown', null, $now],
    'freshness_limit' => [$metric($now - 180, 2400), $lastScan, 'not_booted', $now - 2580, $now - 180],
    'stale_sample_no_proof' => [$metric($now - 181, 2400), $lastScan, 'unknown', $now - 2581, $now - 181],
    'stale_sample_that_proves_boot' => [$metric($now - 901, 60), $lastScan, 'booted', $now - 961, $now - 901],
    'sample_at_clock_margin' => [$metric($now + 120, 300), $lastScan, 'booted', $now - 180, $now + 120],
    'future_sample' => [$metric($now + 121, 300), $lastScan, 'unknown', null, $now + 121],
];
foreach ($bootCases as $name => [$row, $scan, $state, $bootTs, $sampleTs]) {
    $actual = patch_restart_boot_evidence($row, $scan, $after, $now);
    if ($actual !== ['state' => $state, 'boot_ts' => $bootTs, 'sample_ts' => $sampleTs]) {
        fwrite(STDERR, "$name failed: " . json_encode($actual) . "\n");
        ++$failed;
    }
}

// Keep the install clock fixed while new samples arrive on later 15-minute cron ticks.
$installDone = $now - 60;
$waitCases = [
    'fresh_null_uptime' => [$now, $metric($now, null), false],
    'fresh_null_uptime_next_tick' => [$now + 900, $metric($now + 900, null), false],
    'fresh_invalid_uptime' => [$now, $metric($now, 'bad'), false],
    'no_sample' => [$now, null, false],
    'recent_stale_sample' => [$now, $metric($now - 300, 86400), true],
    'old_sample' => [$now, $metric($now - 901, 86400), false],
    'just_before_install_deadline' => [$installDone + 899, $metric($installDone + 599, 86400), true],
    'renewed_sample_at_install_deadline' => [$installDone + 900, $metric($installDone + 600, 86400), false],
];
foreach ($waitCases as $name => [$tickTs, $row, $wait]) {
    $boot = patch_restart_boot_evidence($row, $installDone, $installDone, $tickTs);
    if (patch_restart_wait_for_sample($boot, $installDone, $tickTs) !== $wait) {
        fwrite(STDERR, "$name failed\n");
        ++$failed;
    }
}
if ($failed) exit(1);
echo count($cases) . " patch restart decisions passed\n";
echo count($bootCases) . " patch restart boot evidence cases passed\n";
echo count($waitCases) . " patch restart sample wait cases passed\n";
