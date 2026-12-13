<?php
/** Install decisions without a database or portal bootstrap. */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') exit(2);
require_once __DIR__ . '/../lib/patch_outcome.php';

if (PATCH_ROLLOUT_MAX_ATTEMPTS !== 2) throw new RuntimeException('Allow just one retry per target');
$noMatch = 'Install found no matching updates for 1 requested update(s).';
foreach ([
    ['patch_install', 'queued', '', 1, 'wait'],
    ['winget_install', 'running', 'timed out', 2, 'wait'],
    ['patch_install', 'done', 'REBOOT REQUIRED', 1, 'done'],
    ['winget_install', 'done', '', 2, 'done'],
    ['patch_install', 'error', $noMatch, 2, 'scan_decides'],
    ['patch_install', 'error', 'Install succeeded for 1 update(s). Verification failed: timed out', 1, 'scan_decides'],
    ['patch_install', 'error', 'Install succeeded for 1 update(s). REBOOT REQUIRED. Verification failed: unavailable', 2, 'scan_decides'],
    ['patch_install', 'error', 'Install succeeded with errors. Verification failed: timed out', 1, 'failed'],
    ['patch_install', 'error', 'Other error: ' . $noMatch, 1, 'failed'],
    ['winget_install', 'error', $noMatch, 1, 'failed'],
    ['patch_install', 'error', 'WUA scan timed out', 1, 'retry'],
    ['patch_install', 'error', 'Timed out waiting for the installer', 1, 'retry'],
    ['patch_install', 'error', 'WUA scan timed out', 2, 'failed'],
    ['patch_install', 'expired', '', 1, 'retry'],
    ['patch_install', 'expired', '', 2, 'failed'],
    ['winget_install', 'expired', '', 1, 'retry'],
    ['winget_install', 'expired', '', 2, 'failed'],
    ['winget_install', 'error', 'winget timed out', 1, 'failed'],
    ['patch_install', 'error', 'Install failed', 1, 'failed'],
] as [$type, $status, $output, $attempts, $expected]) {
    $actual = patch_install_job_verdict($type, $status, $output, $attempts);
    if ($actual !== $expected) throw new RuntimeException("$type $status ($output) attempt $attempts expected $expected, got $actual");
}

foreach ([
    [[], false, 'clear'],
    [[], true, 'clear'],
    [['KB5000001'], false, 'failed'],
    [['KB5000001'], true, 'await_restart'],
] as [$pending, $reboot, $expected]) {
    $actual = patch_post_install_verdict($pending, $reboot);
    if ($actual !== $expected) throw new RuntimeException("Post-install scan expected $expected, got $actual");
}
foreach ([[$noMatch,true,'failed'], [$noMatch,false,'failed'], ['Install succeeded for 1 update(s). REBOOT REQUIRED.',false,'rescan'],
          ['Install succeeded for 1 update(s). REBOOT REQUIRED.',true,'await_restart']] as [$output,$flag,$expected]) {
    if (patch_post_install_verdict(['KB5000001'], $flag, $output) !== $expected) throw new RuntimeException($output);
}
echo "Patch outcome tests passed\n";
