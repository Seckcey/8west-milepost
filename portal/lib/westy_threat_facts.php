<?php
declare(strict_types=1);
/**
 * What Westy is told about a threat: the parts of Bitdefender's details that matter, and what Milepost itself ran on that
 * computer around that time. $details is what mp_bd_incident_read() returned as data.
 *
 * Everything here is written by an attacker as far as we know. Each value stays on one line behind our own label, so no value
 * can look like another entry. A command, a script and what a registry value holds are never quoted, only described
 * (westy_threat_describe.php): they may hold secrets. The person sees them on the page of the threat.
 */
require_once __DIR__ . '/westy_threat_checks.php';

/** A little below WESTY_UNTRUSTED_FIELD_BYTES, so the server never cuts a field and drops its end. */
const WESTY_THREAT_FIELD = 3800;
const WESTY_THREAT_JOBS = 40;
/** The Agent starts a longer script from a file (JobRunner.cs: 24,000 base64 characters), so it is not in any command. */
const WESTY_THREAT_SCRIPT_MAX = 9000;

/** The Agent's way to start a script (JobRunner.cs). Anyone can copy it, so it proves nothing. */
const WESTY_THREAT_OWN_WAY = '/-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand\s/i';

/** As many whole lines as fit, and how many did not. @return array{0:string,1:list<string>} the text and the lines left over */
function westy_threat_fit(array $lines, int $max): array
{
    $text = '';
    if ($lines !== [] && strlen($lines[0]) >= $max) $lines[0] = mb_strcut($lines[0], 0, $max - 20, 'UTF-8') . '...[cut]';
    while ($lines !== [] && strlen($text) + strlen($lines[0]) + 1 <= $max) $text .= array_shift($lines) . "\n";
    return [rtrim($text), $lines];
}

/**
 * @param array<string,string> $ours the entries that run a script of Milepost, and which. Such a script can hold a customer's secrets, so
 *        it is named and not even described.
 * @return array{threat:string,threat_steps:string,threat_steps_more:string,files:array} files stays on the server: no AI gets it
 */
function westy_threat_copy(array $details, array $ours = []): array
{
    $incident = $details['incident'];
    $line = static fn(string $label, string $value, int $max = 200): string => $value === '' ? '' : "$label: " . westy_threat_line($value, $max);
    $lines = [
        "Incident number: {$incident['number']}. Status at Bitdefender: {$incident['status']}. What Bitdefender did: {$incident['action']}. Score: " . ($incident['score'] ?? 'none') . ' of 100.',
        $line('Name', $incident['name']), $line('Attack types', implode(', ', $incident['attack_types'])),
        "Found: {$incident['created_at']}. Last change at Bitdefender: {$incident['changed_at']}.",
        ($incident['computer_count'] ?? 1) > 1 ? "Computers in it: {$incident['computer_count']}. Only one of them can be checked here." : '',
    ];
    foreach (['summary' => 'What happened', 'cause' => 'Why Bitdefender thinks so'] as $key => $label) {
        foreach (array_slice($details[$key], 0, 5) as $text) if (trim($text) !== '') $lines[] = "$label: " . westy_threat_story($text, 350);
    }
    foreach (array_slice($details['detections'], 0, 15) as $found) {
        $lines[] = $line('Detection', $found['name'] . ($found['by'] === '' ? '' : " (by {$found['by']})"), 160) . ($found['nodes'] === [] ? '' : ' on ' . implode(', ', array_slice($found['nodes'], 0, 6)));
    }
    foreach (array_slice($details['techniques'], 0, 15) as $technique) $lines[] = $line('Technique', trim("{$technique['code']} {$technique['name']} ({$technique['tactic']})"), 120);
    if ($details['cut'] !== []) $lines[] = 'Bitdefender had more than this of: ' . implode(', ', $details['cut']) . '. A text that ends with "…" was cut.';
    [$threat] = westy_threat_fit(array_values(array_filter($lines, static fn(string $text): bool => $text !== '')), WESTY_THREAT_FIELD);

    $entries = westy_threat_entries($details, $ours);
    [$first, $left] = westy_threat_fit($entries, WESTY_THREAT_FIELD);
    // Room for the last line, which says how much is missing.
    [$more, $left] = westy_threat_fit($left, WESTY_THREAT_FIELD - 100);
    if ($left !== []) $more = ltrim($more . "\n" . count($left) . ' more entries are not shown here.');
    // Only what the AI was really shown, and whole, can be asked for.
    $shown = [];
    foreach ($entries as $entry) if (str_contains("\n$first\n$more\n", "\n$entry\n")) $shown[strstr($entry, ' ', true)] = true;
    return ['threat' => $threat, 'threat_steps' => $first, 'threat_steps_more' => $more, 'files' => array_intersect_key(westy_threat_files($details), $shown)];
}

/**
 * The files of this threat that can be looked at on the computer, by the id of their entry: only where the whole path can be shown.
 * The name of a user's folder is replaced by its mark (westy_threat_user), so the check finds the folder of that person and no other.
 * @return array<string,array{path:string,user:string}>
 */
function westy_threat_files(array $details): array
{
    $files = [];
    foreach ($details['nodes'] as $node) {
        if (!in_array($node['kind'], ['process', 'file'], true)) continue;
        $path = $node['path'];
        $user = '';
        if (preg_match('~' . WESTY_THREAT_USER_FOLDER . '~iu', $path, $m) === 1) {
            $user = westy_threat_user(substr($m[0], strlen($m[1])));
            $path = $m[1] . '(user)' . substr($path, strlen($m[0]));
        }
        if ($path !== westy_threat_path($node['path'], 260)) continue;
        try { westy_threat_check_script('file', ['entry' => (string)$node['id'], 'path' => $path, 'user' => $user]); } catch (InvalidArgumentException) { continue; }
        $files[$node['id']] = ['path' => $path, 'user' => $user];
    }
    return $files;
}

/** The entries as text: those that raised the alarm, what led to them, what came from them, then the rest. @return list<string> */
function westy_threat_entries(array $details, array $ours = []): array
{
    $nodes = array_column($details['nodes'], null, 'id');
    $files = westy_threat_files($details);
    $parents = $children = [];
    foreach ($details['links'] as ['from' => $from, 'to' => $to]) {
        if (!isset($nodes[$from], $nodes[$to]) || $from === $to) continue;
        $parents[$to][$from] = $children[$from][$to] = true;
    }
    $alarms = array_keys(array_filter($nodes, static fn(array $node): bool => $node['trigger']));
    // Step by step away from the alarm. An id is a string such as n3, so it stays a string as a key.
    $walk = static function (array $links) use ($alarms): array {
        $seen = array_fill_keys($alarms, true);
        for ($next = $alarms; $next !== [];) {
            $id = array_shift($next);
            foreach (array_keys($links[$id] ?? []) as $other) if (!isset($seen[$other])) { $seen[$other] = true; $next[] = $other; }
        }
        return array_keys($seen);
    };
    $out = [];
    foreach (array_unique([...$walk($parents), ...$walk($children), ...array_keys($nodes)]) as $id) {
        $node = $nodes[$id];
        // Only what names a program, a file, a person or a computer is a name. The others can be any text.
        $name = match ($node['kind']) {
            'process', 'file' => westy_threat_path($node['name'], 120), 'user', 'group', 'computer' => westy_threat_line($node['name'], 120),
            'address' => westy_threat_address($node['name']), default => '',
        };
        $facts = ["$id {$node['kind']}" . ($node['trigger'] ? ' RAISED THE ALARM' : '')];
        if (isset($parents[$id])) $facts[] = 'comes from: ' . implode(', ', array_slice(array_keys($parents[$id]), 0, 5));
        if ($node['at'] !== null) $facts[] = 'at: ' . gmdate('Y-m-d H:i:s', (int)strtotime($node['at']));
        foreach (['name' => $name, isset($files[$id]) ? 'path (can be checked)' : 'path' => westy_threat_path($node['path'], 260), 'started by' => westy_threat_path($node['parent'], 260), 'user' => westy_threat_line($node['user'], 80),
            'address' => $node['address'] === '' ? '' : westy_threat_address($node['address']), 'registry key' => $node['registry_path'] === '' ? '' : westy_threat_key($node['registry_path']),
            'registry value' => $node['registry_value'] === '' ? '' : westy_threat_value($node['registry_value']),
            'registry data' => $node['registry_data'] === '' ? '' : westy_threat_describe($node['registry_data']) . '; ' . mb_strlen($node['registry_data']) . ' characters'] as $label => $value) {
            if ($value !== '') $facts[] = "$label: $value";
        }
        if ($node['command'] !== '') {
            $facts[] = 'command: ' . westy_threat_describe($node['command']) . '; ' . mb_strlen($node['command']) . ' characters';
            $encoded = westy_threat_encoded($node['command']);
            if (isset($ours[$id])) $facts[] = "the encoded part {$ours[$id]}";
            elseif ($encoded !== null) {
                $facts[] = 'the encoded part is a script: ' . westy_threat_describe($encoded['text'], true) . '; ' . mb_strlen($encoded['text']) . ' characters' . ($encoded['cut'] ? ', and its end is missing' : '');
                if (preg_match(WESTY_THREAT_OWN_WAY, $node['command']) === 1) $facts[] = "it was started the way Milepost's Agent starts its scripts, but no job is known for it. Anyone can start a script this way, so this proves nothing";
            }
        }
        foreach (['pid', 'port', 'size'] as $key) if ($node[$key] !== null) $facts[] = "$key: {$node[$key]}";
        if ($node['sha256'] !== '') $facts[] = "sha256: {$node['sha256']}";
        if ($node['done'] !== []) $facts[] = 'Bitdefender: ' . implode(', ', $node['done']);
        $out[] = implode("\n  ", $facts);
    }
    return $out;
}

/** The script behind -EncodedCommand in a command, or null. cut: the threat only has the beginning. @return ?array{payload:string,cut:bool,text:string} */
function westy_threat_encoded(string $command): ?array
{
    // PowerShell takes every short form of the name down to -e, and -ec.
    if (preg_match('~(?:^|\s)[-/–—―](?:ec|e(?:n(?:c(?:o(?:d(?:e(?:d(?:c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?)?)?)?)?)?)?)?)[\s:]+["\']?([A-Za-z0-9+/]{16,}={0,2})(…)?~iu', $command, $m) !== 1) return null;
    $bytes = base64_decode(substr($m[1], 0, intdiv(strlen($m[1]), 4) * 4), true);
    if ($bytes === false) return null;
    return ['payload' => $m[1], 'cut' => isset($m[2]), 'text' => mb_convert_encoding(substr($bytes, 0, intdiv(strlen($bytes), 2) * 2), 'UTF-8', 'UTF-16LE')];
}

/**
 * From 15 minutes before the first entry to 15 minutes after the last, at most 24 hours and then around the alarm. Without
 * times: around the moment Bitdefender made the incident, never its last change, which may be days later.
 */
function westy_threat_window(array $details): array
{
    $times = westy_threat_times($details['nodes']) ?: [westy_threat_alarm($details)];
    $from = min($times) - 900;
    $to = max($times) + 900;
    if ($to - $from > 86400) {
        $from = max($from, min(westy_threat_alarm($details) - 43200, $to - 86400));
        $to = $from + 86400;
    }
    return [$from, $to];
}

/** @return list<int> */
function westy_threat_times(array $nodes): array
{
    $times = [];
    foreach ($nodes as $node) if ($node['at'] !== null) $times[] = (int)strtotime($node['at']);
    return $times;
}

function westy_threat_alarm(array $details): int
{
    $alarms = westy_threat_times(array_filter($details['nodes'], static fn(array $node): bool => $node['trigger']));
    return $alarms === [] ? (int)strtotime($details['incident']['created_at']) : min($alarms);
}

/**
 * What Milepost ran on this computer in that window. Most threats found so far were set off by Milepost's own scripts, so
 * this is the first thing to compare.
 *
 * @return array{text:string,matched_job_id:?int,ours:array<string,string>}
 */
function westy_threat_activity(PDO $pdo, int $agentId, array $details): array
{
    return westy_threat_activity_text(westy_threat_jobs($pdo, $agentId, $details), $details);
}

/** The jobs that ran in the window, nearest to the alarm first. A script too long for a command comes without its body. */
function westy_threat_jobs(PDO $pdo, int $agentId, array $details): array
{
    // Here, because these want a configuration and the words do not.
    require_once __DIR__ . '/tenancy.php';
    require_once __DIR__ . '/script_runs.php';
    $ours = script_runs_history_filter($pdo, 'j');   // never a run from before the computer came to this tenant
    [$from, $to] = array_map(static fn(int $time): string => gmdate('Y-m-d H:i:s', $time), westy_threat_window($details));
    $st = tenant_prepare($pdo, "SELECT j.id, j.job_type, j.status, j.exit_code, j.created_by, j.picked_at, j.finished_at,
            CASE WHEN j.job_type = 'powershell' AND CHAR_LENGTH(j.payload) <= " . WESTY_THREAT_SCRIPT_MAX . " THEN j.payload END AS payload,
            j.script_run_id, u.name AS automation_name, c.name AS schedule_name, s.name AS script_name, x.owner_kind, p.id AS probe_id
        FROM jobs j
        JOIN agents a ON a.id = j.agent_id
        LEFT JOIN repair_executions x ON x.job_id = j.id AND x.tenant_id = a.tenant_id
        LEFT JOIN automation_runs h ON h.job_id = j.id AND h.agent_id = j.agent_id
        LEFT JOIN automations u ON u.id = h.automation_id AND u.tenant_id = a.tenant_id
        LEFT JOIN script_schedules c ON x.owner_kind = 'schedule' AND c.id = x.subject_id AND c.tenant_id = a.tenant_id
        LEFT JOIN scripts s ON s.id = COALESCE(u.script_id, c.script_id) AND (s.tenant_id IS NULL OR s.tenant_id = a.tenant_id)
        LEFT JOIN westy_diag_probes p ON p.job_id = j.id
        WHERE a.id = ? AND a.tenant_id = ? AND j.picked_at <= ?
          AND ((j.finished_at IS NULL AND j.status = 'running') OR COALESCE(j.finished_at, j.picked_at) >= ?)
          AND {$ours['sql']}
        ORDER BY ABS(TIMESTAMPDIFF(SECOND, ?, j.picked_at)), j.id
        LIMIT " . WESTY_THREAT_JOBS);
    $st->execute([$agentId, tenant_require(), $to, $from, ...$ours['params'], gmdate('Y-m-d H:i:s', westy_threat_alarm($details))]);
    $jobs = $st->fetchAll(PDO::FETCH_ASSOC);
    foreach ($jobs as &$job) {
        $job['run_name'] = null;
        if ($job['script_run_id'] === null) continue;
        require_once __DIR__ . '/script_run_view.php';
        $job['run_name'] = script_run_job_command($pdo, (int)$job['script_run_id'], 0)['script_name'] ?? 'not known';
    }
    unset($job);
    return $jobs;
}

/**
 * The words for those jobs, and the job whose whole command is in the threat (a beginning is not proof). The Agent runs a script as
 * "powershell.exe ... -EncodedCommand <base64 of UTF-16LE>" (JobRunner.cs), so equal bytes are the same script.
 *
 * matched_job_id only counts when every alarm was raised by that command or by something it started.
 *
 * @return array{text:string,matched_job_id:?int,ours:array<string,string>}
 */
function westy_threat_activity_text(array $jobs, array $details): array
{
    $jobs = array_values(array_column($jobs, null, 'id'));   // one row for each job
    $commands = $agent = [];
    foreach ($details['nodes'] as $node) {
        $encoded = westy_threat_encoded($node['command']);
        if ($encoded !== null) $commands[$node['id']] = $encoded;
        // Anyone can make a folder with this name elsewhere. Only an administrator can write to this one.
        if (preg_match('~^(?:[A-Z]:|\\\\Device\\\\HarddiskVolume\d+)\\\\Program Files(?: \(x86\))?\\\\8 West IT\\\\Agent\\\\(?!.*\\\\\.\.?\\\\)~i', $node['path']) === 1) $agent["is a program in the folder of Milepost's Agent on this computer."][] = $node['id'];
        // Bitdefender gives only the name of the program that started another.
        if (preg_match('~^(?:.*\\\\)?EightWestAgent\.exe$~i', $node['parent']) === 1) $agent["was started by a program with the name of Milepost's Agent. Its folder is not given and anyone can use that name, so this proves nothing."][] = $node['id'];
    }
    $rows = $said = $ours = [];
    $whole = null;
    foreach ($jobs as $job) {
        $same = $start = [];
        if (is_string($job['payload'] ?? null) && $job['payload'] !== '') {
            $script = rtrim(base64_encode(mb_convert_encoding($job['payload'], 'UTF-16LE', 'UTF-8')), '=');
            foreach ($commands as $id => $command) {
                $payload = rtrim($command['payload'], '=');
                if (!$command['cut'] && $payload === $script) $same[] = $id;
                elseif ($command['cut'] && strlen($payload) >= 40 && str_starts_with($script, $payload)) $start[] = $id;
            }
        }
        if ($same !== []) { if ($whole === null && westy_threat_explains($details, $same)) $whole = (int)$job['id']; $said[] = implode(', ', $same) . " ran exactly the script of Milepost's job {$job['id']}."; }
        if ($start !== []) { $said[] = implode(', ', $start) . " begins like the script of Milepost's job {$job['id']}. The end of the command was cut, so it is likely but not certain that they are the same."; }
        foreach ($same as $id) $ours[$id] ??= "is the script of Milepost's job {$job['id']}";
        foreach ($start as $id) $ours[$id] ??= "begins like the script of Milepost's job {$job['id']}, which is likely but not certain to be the same";
        $rows[] = westy_threat_job_line($job) . ($same === [] ? '' : ' SAME COMMAND AS ' . implode(', ', $same)) . ($start === [] ? '' : ' SAME BEGINNING AS ' . implode(', ', $start));
    }
    [$from, $to] = westy_threat_window($details);
    $lines = ['Times are UTC. Milepost looked at what it ran on this computer from ' . gmdate('Y-m-d H:i', $from) . ' to ' . gmdate('Y-m-d H:i', $to) . '.'];
    if ($jobs === []) $lines[] = 'Milepost ran nothing on it in that time.';
    elseif (count($jobs) >= WESTY_THREAT_JOBS) $lines[] = 'There may be more than these ' . WESTY_THREAT_JOBS . ' jobs. They are the ones nearest to the alarm.';
    $lines = [...$lines, ...array_slice($said, 0, 5)];
    if ($said === [] && $jobs !== []) $lines[] = 'No command in the threat was recognised as one of these jobs.';
    foreach ($agent as $how => $ids) $lines[] = implode(', ', array_slice($ids, 0, 20)) . " $how";
    [$text, $left] = westy_threat_fit([...$lines, ...$rows], WESTY_THREAT_FIELD - 100);
    if ($left !== []) $text .= "\n" . count($left) . ' more jobs are not shown here.';
    return ['text' => $text, 'matched_job_id' => $whole, 'ours' => $ours];
}

/** Whether these entries raised every alarm of the threat, themselves or through what they started. Never when an alarm may be missing here. */
function westy_threat_explains(array $details, array $ids): bool
{
    if (array_intersect(['nodes', 'links', 'detections'], $details['cut']) !== []) return false;
    $known = array_fill_keys(array_column($details['nodes'], 'id'), true);
    $seen = array_fill_keys($ids, true);
    while ($ids !== []) {
        $id = array_shift($ids);
        foreach ($details['links'] as ['from' => $from, 'to' => $to]) if ($from === $id && isset($known[$to]) && !isset($seen[$to])) { $seen[$to] = true; $ids[] = $to; }
    }
    $alarms = array_column(array_filter($details['nodes'], static fn(array $node): bool => $node['trigger']), 'id');
    foreach ($details['detections'] as $found) {
        if ($found['nodes'] === []) return false;   // nobody can say what it is about
        $alarms = [...$alarms, ...$found['nodes']];
    }
    return $alarms !== [] && array_diff($alarms, array_keys($seen)) === [];
}

function westy_threat_job_line(array $job): string
{
    $name = static fn(string $key): string => westy_threat_line((string)($job[$key] ?? ''), 80);
    $kind = $job['owner_kind'] ?? '';
    [$what, $who] = match (true) {
        ($job['run_name'] ?? null) !== null => ['script "' . $name('run_name') . '"', 'a person'],
        ($job['automation_name'] ?? null) !== null => ['script "' . $name('script_name') . '" of the automation "' . $name('automation_name') . '"', 'an automation'],
        ($job['schedule_name'] ?? null) !== null => ['script "' . $name('script_name') . '" of the schedule "' . $name('schedule_name') . '"', 'a schedule'],
        ($job['probe_id'] ?? null) !== null => ['Westy check', 'Westy'],
        default => [westy_threat_job_label((string)$job['job_type']), match (true) {
            $kind === 'westy' => 'Westy', $kind === 'automation' => 'an automation', $kind === 'schedule' => 'a schedule',
            ($job['created_by'] ?? null) !== null => 'a person', default => 'Milepost itself',
        }],
    };
    $result = match ($job['status']) {
        'done' => 'finished', 'error' => 'failed' . ($job['exit_code'] === null ? '' : " with exit code {$job['exit_code']}"),
        'running' => 'still running', 'expired' => 'never answered', default => 'not known',
    };
    return "Job {$job['id']}: {$job['picked_at']} to " . ($job['finished_at'] ?? '(no end)') . ", $what, started by $who, $result.";
}

/** The same words as on the pages. The cron has not loaded lib/render.php, which starts a page. */
function westy_threat_job_label(string $type): string
{
    $label = function_exists('mp_job_type_label') ? mp_job_type_label($type) : str_replace('_', ' ', $type);
    return $label === 'powershell' ? 'PowerShell command' : $label;
}
