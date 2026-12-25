<?php
/** Presentation only: explain existing observations without changing alert rules or their status. */
declare(strict_types=1);

/** PURE: friendly copy plus the exact original alert evidence, for staff views. */
function mp_operator_alert_language(array $alert): array
{
    $rule = (string)($alert['rule_key'] ?? '');
    $metric = (string)($alert['metric_key'] ?? '');
    $instance = (string)($alert['instance'] ?? '');
    if ($metric === '') {
        $parts = explode(':', $rule, 2);
        $metric = $parts[0];
        if ($instance === '') $instance = $parts[1] ?? '';
    }
    $message = (string)($alert['message'] ?? '');
    $technical = trim($message . ($rule !== '' ? "\nRule: " . $rule : ''));
    $title = $message !== '' ? $message : 'A monitoring rule needs review';
    $summary = 'Review the latest information before deciding what to do.';

    // Service observations are not proof that a service is broken. Windows Update and BITS may
    // legitimately stop while idle. Keep the configured severity and raw evidence unchanged.
    if ($metric === 'svc_running') {
        $service = ['wuauserv' => 'Windows Update', 'bits' => 'Windows background download service',
            'spooler' => 'Printing', 'audiosrv'=>'Windows Audio', 'wsearch'=>'Windows Search'][strtolower($instance)]
            ?? ($instance !== '' ? $instance : 'A Windows service');
        $title = $service . ' needs a check';
        $summary = 'A watched service matched an alert rule. Some services pause when idle; check its current state before taking action.';
    } elseif ($metric === 'custom_restart_overdue_days') {
        $title = 'Restart overdue';
        $summary = 'The scheduled check reports 0 when Windows has no restart pending. Otherwise it reports whole days since the computer last started, counting less than a day as 1.';
    } elseif ($metric === 'custom_component_cleanup_due') {
        $title = 'System drive cleanup due';
        $summary = 'The scheduled check found drive C: critically low on space (under 5 GB free or over 95% used), and clearing old system temporary files would not be enough.';
    } elseif ($metric === 'custom_print_jobs_stuck') {
        $title = 'Print jobs stuck';
        $summary = 'The scheduled check found print jobs still showing an error or waiting for deletion.';
    } elseif ($metric === 'bitdefender_threat') {
        if ($message === '') $title = 'Bitdefender found a threat';
        $summary = 'Open the threat to see what happened and what Bitdefender did about it.';
    } elseif ($metric === 'offline' && str_starts_with($message, 'Offline — cut off')) {   // mp_bd_cut_off_offline()
        $title = 'This computer was cut off from the network on purpose';
        $summary = 'An administrator did that through Bitdefender. A computer can not check in while it is cut off. Its page in Milepost shows its network state, and is where it is reconnected.';
    } elseif ($metric === 'offline' && str_starts_with($message, 'Offline — someone asked')) {
        $title = 'This computer may be cut off from the network on purpose';
        $summary = 'Someone asked Bitdefender for that, and it was not confirmed. Its page in Milepost shows its network state.';
    } elseif ($metric === 'offline') {
        $title = 'This computer has not checked in';
        $summary = 'It may be turned off or disconnected. Check with the person using it before troubleshooting.';
    } elseif (in_array($metric, ['disk_pct', 'disk_free_pct', 'disk_free_gb'], true)) {
        $title = 'Storage space needs a check' . ($instance !== '' ? ' (' . $instance . ')' : '');
        $summary = 'The latest storage reading matched an alert rule. Review available space before deleting or moving files.';
    } elseif ($metric === 'cpu') {
        $title = 'Computer activity needs a check';
        $summary = 'Processor use matched an alert rule. Check whether an update or a busy app explains the reading.';
    } elseif ($metric === 'mem') {
        $title = 'Memory use needs a check';
        $summary = 'Memory use matched an alert rule. Review the latest reading and running apps.';
    } elseif (in_array($metric, ['av_rtp_enabled', 'av_tamper_protected', 'av_signature_age_days'], true)) {
        $title = 'Security protection needs a review';
        $summary = 'A protection reading matched an alert rule. Review the security details before changing settings.';
    } elseif ($metric === 'agent_update_stalled') {
        $title = 'The monitoring software update needs a review';
        $summary = 'Milepost has not received the expected update progress. Review the latest computer activity.';
    } elseif ($metric === 'win_updates_critical_pending_days') {
        $title = 'Windows security updates are waiting';
        $summary = 'Review the updates in the latest scan and arrange a time to install them.';
    } elseif ($metric === 'win_reboot_pending_days') {
        $title = 'Windows is waiting for a restart';
        $summary = 'Arrange a time with the person using this computer to restart it.';
    } elseif ($metric === 'win_patch_install_failed') {
        $title = 'Updates failed to install on this computer.';
        $summary = 'Compare the KB numbers in the failed plan with the latest update scan. Check the install job for an exit code.';
    }

    return ['title' => $title, 'summary' => $summary, 'technical_detail' => $technical, 'review_label' => 'Review alert'];
}

/**
 * PURE: the page about what an alert found, when it has one beside the computer's. Admins and technicians may open it.
 * A threat stays with the client it was found for (its rule key has the number and the company), also when its computer moved since.
 */
function mp_operator_alert_page(array $alert): ?string
{
    if (($alert['metric_key'] ?? '') !== 'bitdefender_threat' || !preg_match('/^bitdefender_threat:([1-9][0-9]*):[^:]+:(.+)$/D', (string)($alert['rule_key'] ?? ''), $found)) return null;
    return 'bitdefender_threat.php?' . http_build_query(['client_id' => (int)$found[1], 'incident' => $found[2]]);
}

/** PURE: strict UTC age. Unknown or future dates stay unknown rather than appearing freshly checked. */
function mp_operator_age(string $at, int $now): array
{
    $date = preg_match('/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/D', $at)
        ? DateTimeImmutable::createFromFormat('!Y-m-d H:i:s', $at, new DateTimeZone('UTC')) : false;
    if ($date === false || $date->format('Y-m-d H:i:s') !== $at || $date->getTimestamp() > $now) {
        return ['seconds' => null, 'label' => $at === '' ? 'Time unavailable' : 'Time needs checking'];
    }
    $seconds = $now - $date->getTimestamp();
    if ($seconds < 60) return ['seconds' => $seconds, 'label' => 'Less than a minute ago'];
    $units = [[86400, 'day'], [3600, 'hour'], [60, 'minute']];
    foreach ($units as [$size, $unit]) {
        if ($seconds >= $size) {
            $count = (int)floor($seconds / $size);
            return ['seconds' => $seconds, 'label' => $count . ' ' . $unit . ($count === 1 ? '' : 's') . ' ago'];
        }
    }
    return ['seconds' => $seconds, 'label' => 'Less than a minute ago'];
}
