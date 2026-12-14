<?php
declare(strict_types=1);
require_once __DIR__ . '/../lib/patch_restart_gate.php';

$now = strtotime('2026-11-20 01:00:00 UTC');
$failed = 0;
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

if ($failed) exit(1);
echo count($bootCases) . " patch restart boot evidence cases passed\n";
