<?php
declare(strict_types=1);

const PATCH_ROLLOUT_MAX_ATTEMPTS = 2;

function patch_verification_failed(string $output): bool
{
    return str_starts_with($output, 'Install succeeded for') && str_contains($output, 'Verification failed:');
}

function patch_install_job_verdict(string $jobType, string $status, string $output, int $attempts): string
{
    if ($status === 'queued' || $status === 'running') return 'wait';
    if ($status === 'done') return 'done';
    if ($status === 'error' && $jobType === 'patch_install') {
        // Windows may have installed or superseded the requested updates since the last scan.
        if (str_starts_with($output, 'Install found no matching updates') || patch_verification_failed($output)) return 'scan_decides';
        if (str_starts_with($output, 'Install succeeded with errors')) return 'failed';
        if (stripos($output, 'timed out') !== false && $attempts < PATCH_ROLLOUT_MAX_ATTEMPTS) return 'retry';
    }
    if ($status === 'expired' && $attempts < PATCH_ROLLOUT_MAX_ATTEMPTS) return 'retry';
    return 'failed';
}

function patch_post_install_verdict(array $stillPending, bool $rebootPending, string $output = ''): string
{
    if (!$stillPending) return 'clear';
    if (str_starts_with($output, 'Install found no matching updates')) return 'failed';
    if (!$rebootPending && str_contains($output, 'REBOOT REQUIRED')) return 'rescan';
    // Windows can keep an installed update on offer until the next boot.
    return $rebootPending ? 'await_restart' : 'failed';
}
