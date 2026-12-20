<?php
declare(strict_types=1);

require_once __DIR__ . '/../lib/job_command_view.php';

// Supply the display helper without loading the authenticated page layout.
function mp_job_type_label(string $type): string { return 'Fixture label for ' . $type; }

$pass = $fail = 0;
function command_case(string $name, callable $check): void
{
    global $pass, $fail;
    try {
        if ($check() === true) {
            $pass++;
            echo "PASS  $name\n";
            return;
        }
    } catch (Throwable $e) {
        $name .= ' - ' . $e->getMessage();
    }
    $fail++;
    echo "FAIL  $name\n";
}

$admin = ['id' => 1, 'role' => 'admin'];
$tech = ['id' => 2, 'role' => 'tech'];
$raw = ['job_type' => 'powershell', 'payload' => "Write-Output 'sample'\n"];
foreach (['bitdefender_install', 'lan_deploy', 'lan_install', 'linux_operation', 'file_push'] as $type) {
    command_case("$type never exposes the payload, even to an admin", static function () use ($type, $admin) {
        $job = ['job_type' => $type, 'payload' => '{"ticket":"private-marker-672"}'];
        $view = mp_job_command_view($job, $admin, null, null, null);
        return $view['kind'] === 'other' && $view['label'] === mp_job_type_label($type)
            && $view['text'] === null && !str_contains(json_encode($view, JSON_THROW_ON_ERROR), 'private-marker-672');
    });
}

foreach (['powershell' => 'PowerShell command', 'cmd' => 'Command Prompt command'] as $type => $label) {
    command_case("$type shows raw text only to admins", static function () use ($type, $raw, $label, $admin, $tech) {
        $job = ['job_type' => $type] + $raw;
        $full = mp_job_command_view($job, $admin, null, null, null);
        $limited = mp_job_command_view($job, $tech, null, null, null);
        return $full['kind'] === 'command' && $full['text'] === $job['payload'] && !$full['truncated']
            && $limited['text'] === null && $limited['label'] === $label && $full['label'] === $label;
    });
}

$action = ['tool_action_id' => 'disk-space'] + $raw;
command_case('quick action shows name to both roles and body to admin', static function () use ($action, $admin, $tech) {
    $full = mp_job_command_view($action, $admin, null, 'Disk space', null);
    $limited = mp_job_command_view($action, $tech, null, 'Disk space', null);
    return $full['kind'] === 'action' && $full['label'] === 'Disk space' && $full['text'] === $action['payload']
        && $limited['label'] === 'Disk space' && $limited['text'] === null;
});

$run = ['script_name' => 'Drive report', 'script_risk' => 'low'];
foreach (['creator' => $admin, 'other admin' => ['id' => 3, 'role' => 'admin'], 'tech' => $tech] as $who => $viewer) {
    command_case("script run takes precedence over action and payload for $who", static function () use ($viewer, $run, $action) {
        $job = ['script_run_id' => 7] + $action;
        $body = "Write-Output 'frozen script'\n";
        $view = mp_job_command_view($job, $viewer, $run, 'Disk space', $body);
        return $view['kind'] === 'script' && $view['label'] === 'Drive report' && $view['risk'] === 'low'
            && $view['text'] === $body && !$view['truncated'];
    });
}
foreach ([$admin, $tech] as $viewer) {
    command_case("missing frozen body never falls back to payload for {$viewer['role']}", static function () use ($viewer, $run, $raw) {
        $view = mp_job_command_view(['script_run_id' => 7] + $raw, $viewer, $run, null, null);
        return $view['kind'] === 'script' && $view['label'] === $run['script_name'] && $view['risk'] === $run['script_risk']
            && array_key_exists('text', $view) && $view['text'] === null;
    });
}
command_case('technician sees the first 20,000 complete characters of a saved run', static function () use ($tech, $run, $raw) {
    $expected = str_repeat('é', 19999) . '界';
    $view = mp_job_command_view(['script_run_id' => 7] + $raw, $tech, $run, null, $expected . 'x');
    return $view['text'] === $expected && $view['truncated'] === true;
});
command_case('Westy repair text is only available to admins', static function () use ($raw, $admin, $tech) {
    $job = ['created_by' => null] + $raw;
    $full = mp_job_command_view($job, $admin, null, null, null);
    $limited = mp_job_command_view($job, $tech, null, null, null);
    return $full['kind'] === 'command' && $full['text'] === $job['payload']
        && $limited['label'] === 'PowerShell command' && $limited['text'] === null;
});
command_case('automation exposes text to admin and a label only to tech', static function () use ($raw, $admin, $tech) {
    $job = ['automation_id' => 41] + $raw;
    $full = mp_job_command_view($job, $admin, null, null, null);
    $limited = mp_job_command_view($job, $tech, null, null, null);
    return $full['kind'] === 'command' && $full['text'] === $raw['payload']
        && trim($limited['label']) !== '' && $limited['text'] === null;
});
command_case('exactly 20,000 characters stay whole without a shortened flag', static function () use ($admin, $raw) {
    $text = str_repeat('é', 19999) . '界';
    $view = mp_job_command_view(['payload' => $text] + $raw, $admin, null, null, null);
    return $view['text'] === $text && $view['truncated'] === false;
});
command_case('20,001 characters shorten at a complete multibyte character', static function () use ($admin, $raw) {
    $expected = str_repeat('é', 19999) . '界';
    $view = mp_job_command_view(['payload' => $expected . 'x'] + $raw, $admin, null, null, null);
    return $view['text'] === $expected && $view['truncated'] === true;
});

echo "\n$pass passed, $fail failed\n";
exit($fail ? 1 : 0);
