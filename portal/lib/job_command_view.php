<?php
declare(strict_types=1);

const MP_JOB_COMMAND_TEXT_TYPES = ['powershell', 'cmd'];
const MP_JOB_COMMAND_MAX_CHARS = 20000;

// Describe the job and include only the command text available to this viewer.
function mp_job_command_view(array $job, array $viewer, ?array $scriptRun, ?string $toolActionName, ?string $runBodyForViewer): array
{
    throw new RuntimeException('not implemented: mp_job_command_view');
}
