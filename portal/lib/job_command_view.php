<?php
declare(strict_types=1);

const MP_JOB_COMMAND_TEXT_TYPES = ['powershell', 'cmd'];
const MP_JOB_COMMAND_MAX_CHARS = 20000;

// Describe the job and include only the command text available to this viewer.
function mp_job_command_view(array $job, array $viewer, ?array $scriptRun, ?string $toolActionName, ?string $runBodyForViewer): array
{
    $type = (string)$job['job_type'];
    if (!in_array($type, MP_JOB_COMMAND_TEXT_TYPES, true)) {
        return ['kind' => 'other', 'label' => mp_job_type_label($type), 'text' => null,
            'risk' => null, 'truncated' => false];
    }

    $admin = ($viewer['role'] ?? null) === 'admin';
    $risk = null;
    if (isset($job['script_run_id'])) {
        // The job payload duplicates the frozen script. Only the run's own reader may supply it.
        $kind = 'script';
        $label = $scriptRun['script_name'] ?? 'Saved script';
        $risk = $scriptRun['script_risk'] ?? null;
        $text = $admin ? $runBodyForViewer : null;
    } else {
        $action = isset($job['tool_action_id']);
        $kind = $action ? 'action' : 'command';
        $label = $action ? ($toolActionName ?? 'Quick action')
            : ($type === 'cmd' ? 'Command Prompt command' : 'PowerShell command');
        $text = $admin ? ($job['payload'] ?? null) : null;
    }
    $truncated = $text !== null && mb_strlen($text) > MP_JOB_COMMAND_MAX_CHARS;
    if ($truncated) $text = mb_substr($text, 0, MP_JOB_COMMAND_MAX_CHARS);
    return ['kind' => $kind, 'label' => $label, 'text' => $text, 'risk' => $risk, 'truncated' => $truncated];
}
