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
require_once __DIR__ . '/westy_threat_own.php';

/** A little below WESTY_UNTRUSTED_FIELD_BYTES, so the server never cuts a field and drops its end. */
const WESTY_THREAT_FIELD = 3800;
const WESTY_THREAT_JOBS = 40;
/** Times of encoded commands in the threat for which the jobs of that moment are read too, and how many of those jobs. */
const WESTY_THREAT_TIMES = 100;
const WESTY_THREAT_JOBS_THEN = 200;
/** A job that never answered may have started its script this many seconds after it was picked up. */
const WESTY_THREAT_NO_END = 3600;
/** An encoded command of the Agent ends at 24,000 base64 characters (ScriptFile.cs), so a longer script is not in any command. */
const WESTY_THREAT_SCRIPT_MAX = 9000;
/** Jobs of the client's other computers whose scripts are compared, nearest to the alarm first. */
const WESTY_THREAT_JOBS_ELSEWHERE = 5000;
/** Beginnings of scripts that are compared with those jobs. Any command that may be cut has one. */
const WESTY_THREAT_BEGINNINGS = 100;
/** Bitdefender cut a command after this many characters without a mark. One of exactly this length counts as cut, so it is never the whole script. */
const WESTY_THREAT_SILENT_CUT = 511;
const WESTY_THREAT_COMPUTER_NAME = "COALESCE(NULLIF(a.display_name,''),a.hostname)";

/** The way of the Agent to start a script as a command (ScriptFile.cs, and every script before it). Anyone can copy it, so it proves nothing. */
const WESTY_THREAT_OWN_WAY = '/-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand\s/i';
/** A script file of the Agent (ScriptFile.cs): of a job, or for Windows updates. Anyone can write such a name in a command. */
const WESTY_THREAT_SCRIPT_FILE = '~(?<![^\s"\'=:,;(])[A-Z]:\\\\ProgramData\\\\8WestIT\\\\Agent\\\\scripts\\\\(?:job|patch)-[0-9a-f]{32}\.ps1(?![^\s"\',;)])~i';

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
 * @param array<string,string> $likely the entries that are likely a check of Westy, and which (westy_threat_own_fits)
 * @return array{threat:string,threat_steps:string,threat_steps_more:string,files:array} files stays on the server: no AI gets it
 */
function westy_threat_copy(array $details, array $ours = [], array $likely = []): array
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
    if (count($details['detections']) > 15) $lines[] = count($details['detections']) - 15 . ' more detections are not listed here. Each entry says how many it has.';
    foreach (array_slice($details['techniques'], 0, 15) as $technique) $lines[] = $line('Technique', trim("{$technique['code']} {$technique['name']} ({$technique['tactic']})"), 120);
    if ($details['cut'] !== []) $lines[] = 'Bitdefender had more than this of: ' . implode(', ', $details['cut']) . '. A text that ends with "…" was cut.';
    [$threat] = westy_threat_fit(array_values(array_filter($lines, static fn(string $text): bool => $text !== '')), WESTY_THREAT_FIELD);

    $entries = westy_threat_entries($details, $ours, $likely);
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

/**
 * The entries as text: by turns the one with the most detections and one that raised the alarm, so that neither pushes the other out.
 * Then what led to them, what came from them and the rest. Files that Bitdefender found nothing on come last, because the end of a long
 * list is left out. @return list<string>
 */
function westy_threat_entries(array $details, array $ours = [], array $likely = []): array
{
    $nodes = array_column($details['nodes'], null, 'id');
    $files = westy_threat_files($details);
    $parents = $children = [];
    foreach ($details['links'] as ['from' => $from, 'to' => $to]) {
        if (!isset($nodes[$from], $nodes[$to]) || $from === $to) continue;
        $parents[$to][$from] = $children[$from][$to] = true;
    }
    $found = [];
    foreach ($details['detections'] as $one) foreach (array_unique($one['nodes']) as $id) if (isset($nodes[$id])) $found[$id] = ($found[$id] ?? 0) + 1;
    uksort($found, static fn(string $a, string $b): int => [$found[$b], $nodes[$b]['trigger']] <=> [$found[$a], $nodes[$a]['trigger']]);
    $most = array_keys($found);
    $raised = array_keys(array_filter($nodes, static fn(array $node): bool => $node['trigger']));
    $alarms = [];
    foreach (range(0, max(count($most), count($raised))) as $n) array_push($alarms, ...array_slice($most, $n, 1), ...array_slice($raised, $n, 1));
    $alarms = array_values(array_unique($alarms));
    // Step by step away from the alarm. An id is a string such as n3, so it stays a string as a key.
    $walk = static function (array $links) use ($alarms): array {
        $seen = array_fill_keys($alarms, true);
        for ($next = $alarms; $next !== [];) {
            $id = array_shift($next);
            foreach (array_keys($links[$id] ?? []) as $other) if (!isset($seen[$other])) { $seen[$other] = true; $next[] = $other; }
        }
        return array_keys($seen);
    };
    $order = array_unique([...$alarms, ...$walk($parents), ...$walk($children), ...array_keys($nodes)]);
    $plain = static fn(string $id): bool => $nodes[$id]['kind'] === 'file' && !$nodes[$id]['trigger'] && !isset($found[$id]) && $nodes[$id]['done'] === [];
    $out = [];
    foreach ([...array_filter($order, static fn(string $id): bool => !$plain($id)), ...array_filter($order, $plain)] as $id) {
        $node = $nodes[$id];
        // Only what names a program, a file, a person or a computer is a name. The others can be any text.
        $name = match ($node['kind']) {
            'process', 'file' => westy_threat_path($node['name'], 120), 'user', 'group', 'computer' => westy_threat_line($node['name'], 120),
            'address' => westy_threat_address($node['name']), default => '',
        };
        $facts = ["$id {$node['kind']}" . ($node['trigger'] ? ' RAISED THE ALARM' : '')];
        if (isset($found[$id])) $facts[] = "detections: {$found[$id]}";
        if (isset($likely[$id])) $facts[] = $likely[$id];
        if (isset($parents[$id])) $facts[] = 'comes from: ' . implode(', ', array_slice(array_keys($parents[$id]), 0, 5));
        if ($node['at'] !== null) $facts[] = 'at: ' . gmdate('Y-m-d H:i:s', (int)strtotime($node['at']));
        foreach (['name' => $name, isset($files[$id]) ? 'path (can be checked)' : 'path' => westy_threat_path($node['path'], 260), 'started by' => westy_threat_path($node['parent'], 260), 'user' => westy_threat_line($node['user'], 80),
            'address' => $node['address'] === '' ? '' : westy_threat_address($node['address']), 'registry key' => $node['registry_path'] === '' ? '' : westy_threat_key($node['registry_path']),
            'registry value' => $node['registry_value'] === '' ? '' : westy_threat_value($node['registry_value']),
            'it fits' => westy_threat_own_startup($node) ? 'the startup entry that the installer of Milepost\'s Agent writes for Westy' : '',
            'registry data' => $node['registry_data'] === '' ? '' : westy_threat_describe($node['registry_data']) . '; ' . mb_strlen($node['registry_data']) . ' characters'] as $label => $value) {
            if ($value !== '') $facts[] = "$label: $value";
        }
        if ($node['command'] !== '') {
            $facts[] = 'command: ' . westy_threat_describe($node['command']) . '; ' . mb_strlen($node['command']) . ' characters';
            $encoded = westy_threat_encoded($node['command']);
            if (isset($ours[$id])) $facts[] = ($encoded !== null ? 'the encoded part ' : 'the script file ') . $ours[$id];
            elseif ($encoded !== null) {
                $facts[] = 'the encoded part is a script: ' . westy_threat_describe($encoded['text'], true) . '; ' . mb_strlen($encoded['text']) . ' characters' . match ($encoded['cut']) { true => ', and its end is missing', null => ', and its end may be missing', false => '' };
                if (preg_match(WESTY_THREAT_OWN_WAY, $node['command']) === 1) $facts[] = "it was started the way Milepost's Agent starts its scripts, and it was not recognised as a job of that time. Anyone can start a script this way, so this proves nothing";
            }
            elseif (westy_threat_script_file($node) !== null) $facts[] = "it names a script file of Milepost's Agent, and it was not recognised as a job of that time. Anyone can write such a name, so this proves nothing";
        } elseif (isset($ours[$id])) $facts[] = "the script file {$ours[$id]}";
        foreach (['pid', 'port', 'size'] as $key) if ($node[$key] !== null) $facts[] = "$key: {$node[$key]}";
        if ($node['sha256'] !== '') $facts[] = "sha256: {$node['sha256']}";
        if ($node['done'] !== []) $facts[] = 'Bitdefender: ' . implode(', ', $node['done']);
        $out[] = implode("\n  ", $facts);
    }
    return $out;
}

/**
 * The script behind -EncodedCommand in a command, or null. cut: true when the threat only has the beginning, null when that can't be told:
 * Bitdefender can cut a command without a mark, so one that ends with this part and without "=" may go on.
 * @return ?array{payload:string,cut:?bool,text:string}
 */
function westy_threat_encoded(string $command): ?array
{
    // PowerShell takes every short form of the name down to -e, and -ec.
    if (preg_match('~(?:^|\s)[-/–—―](?:ec|e(?:n(?:c(?:o(?:d(?:e(?:d(?:c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?)?)?)?)?)?)?)?)[\s:]+["\']?([A-Za-z0-9+/]{16,}={0,2})(…)?~iu', $command, $m) !== 1) return null;
    $bytes = base64_decode(substr($m[1], 0, intdiv(strlen($m[1]), 4) * 4), true);
    if ($bytes === false) return null;
    $open = !str_ends_with($m[1], '=') && str_ends_with($command, $m[1]);
    $cut = isset($m[2]) || ($open && in_array(WESTY_THREAT_SILENT_CUT, [strlen($command), mb_strlen($command, 'UTF-8')], true)) ? true : ($open ? null : false);
    return ['payload' => $m[1], 'cut' => $cut, 'text' => mb_convert_encoding(substr($bytes, 0, intdiv(strlen($bytes), 2) * 2), 'UTF-8', 'UTF-16LE')];
}

/** The script file of the Agent that this entry is or names, or null. */
function westy_threat_script_file(array $node): ?string
{
    return preg_match(WESTY_THREAT_SCRIPT_FILE, $node['command'], $m) === 1 || preg_match(WESTY_THREAT_SCRIPT_FILE, $node['path'], $m) === 1 ? $m[0] : null;
}

/** The script file that the Agent says it started for this job, or null. Older Agents say nothing. @return ?array{file:string,pid:int,at:int} */
function westy_threat_job_file(array $job): ?array
{
    $launch = json_decode($job['launch'] ?? '', true);
    return is_array($launch) && ($launch['way'] ?? null) === 'file' ? ['file' => (string)$launch['file'], 'pid' => (int)$launch['pid'], 'at' => (int)$launch['at']] : null;
}

/** Whether Windows PowerShell itself ran exactly this command, the way ScriptFile.cs starts it. The text or the name of a script alone can stand in any command. */
function westy_threat_own_launch(array $node): bool
{
    if (preg_match('~\A(?:"([^"]+)"|([^\s"]+))\s+-NoProfile -NonInteractive -ExecutionPolicy Bypass\s+(?:-EncodedCommand\s+[A-Za-z0-9+/]+={0,2}|-File\s+"[^"\s]+")\s*\z~', $node['command'], $m) !== 1) return false;
    $real = westy_threat_powershell(...);
    $named = $m[1] . ($m[2] ?? '');
    // Without a path in the threat only a command that begins with the whole path says which program it was.
    return $node['kind'] === 'process' && ($node['path'] === '' ? $real($named) : $real($node['path']) && ($real($named) || strcasecmp($named, 'powershell.exe') === 0));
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
 * @return array{text:string,matched_job_id:?int,ours:array<string,string>,likely:array<string,string>}
 */
function westy_threat_activity(PDO $pdo, int $agentId, array $details): array
{
    $jobs = westy_threat_jobs($pdo, $agentId, $details);
    $then = westy_threat_jobs_then($pdo, $agentId, $details);
    $others = westy_threat_many($details) ? westy_threat_jobs_elsewhere($pdo, $agentId, $details) : ['jobs' => [], 'all' => true];
    $own = westy_threat_own_work($pdo, $agentId, $details);
    return westy_threat_activity_text([...$jobs, ...$then['jobs'], ...$others['jobs']], $details, $own['lines'], $own['names'], $then['all'] && $others['all'],
        westy_threat_own_checks($pdo, $agentId, $details), westy_threat_relay($details, (string)(cfg('rustdesk', [])['relay_host'] ?? '')));
}

/** A threat with more than one computer. Bitdefender doesn't say on which of them an entry was, so Milepost looks at all of the client. */
function westy_threat_many(array $details): bool
{
    return ($details['incident']['kind'] ?? 'endpoint') !== 'endpoint';
}

/** The Run entry of agent/installer/Product.wxs: the same key, name and program. Only an administrator can write it, and an attacker may be one. */
function westy_threat_own_startup(array $node): bool
{
    return $node['kind'] === 'registry' && strcasecmp(trim($node['registry_value']), '8WestWesty') === 0
        && preg_match('~^(?:HKLM|HKEY_LOCAL_MACHINE|\\\\REGISTRY\\\\MACHINE)\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run(?:\\\\(?:8WestWesty)?)?\z~i', trim($node['registry_path'])) === 1
        && preg_match('~^"?[A-Z]:\\\\Program Files\\\\8 West IT\\\\Agent\\\\Westy\\\\WestyDesktop\.exe"? --background\z~i', trim($node['registry_data'])) === 1;
}

/** The private addresses of this threat that a scan of the Agent can have asked for: its ports are in LanScanner.cs. @return array<string,list<string>> address => entries */
function westy_threat_scanned(array $details): array
{
    $found = [];
    foreach ($details['nodes'] as $node) {
        if ($node['port'] !== null && !in_array($node['port'], [22, 445, 3389, 5900], true)) continue;
        $ip = $node['address'] !== '' ? $node['address'] : ($node['kind'] === 'address' ? $node['name'] : '');
        if (preg_match('/^(?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)/', $ip) === 1 && filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) $found[$ip][] = $node['id'];
    }
    return array_slice($found, 0, 5, true);
}

/**
 * What the Agent does by itself, without a job: its updates, its scan of the network and its startup entry. All of it only "fits":
 * someone else can do the same, and Milepost keeps no list of its scans.
 * @return array{lines:list<string>,names:array<string,string>} names: of the computers and devices, as they report them themselves
 */
function westy_threat_own_work(PDO $pdo, int $agentId, array $details): array
{
    require_once __DIR__ . '/tenancy.php';
    require_once __DIR__ . '/lan.php';
    $tid = tenant_require();
    [$from, $to] = array_map(static fn(int $time): string => gmdate('Y-m-d H:i:s', $time), westy_threat_window($details));
    // The computers this threat can be about: the one that was chosen, or all of its client.
    $where = westy_threat_many($details) ? 'a.client_id=(SELECT o.client_id FROM agents o WHERE o.id=? AND o.tenant_id=a.tenant_id)' : 'a.id=?';
    $lines = $names = $updates = [];
    // tenant_query() guards neither audit_log nor lan_nodes, so both queries carry the tenant themselves.
    $st = $pdo->prepare("SELECT a.id, " . WESTY_THREAT_COMPUTER_NAME . " AS name, l.created_at, l.detail FROM audit_log l JOIN agents a ON a.id=l.agent_id AND a.tenant_id=l.tenant_id
        WHERE l.tenant_id=? AND l.action='agent_update' AND l.created_at BETWEEN ? AND ? AND $where ORDER BY l.created_at, l.id LIMIT 200");
    $st->execute([$tid, $from, $to, $agentId]);
    foreach ($st->fetchAll(PDO::FETCH_ASSOC) as $row) $updates[(int)$row['id']] ??= $row;   // the first of each computer
    foreach (array_slice($updates, 0, 5, true) as $id => $row) {
        $names["computer $id"] = $row['name'];
        $version = preg_match('/\bversion=(\d+(?:\.\d+){1,3})\b/', $row['detail'], $m) === 1 ? " to version $m[1]" : '';
        $lines[] = "Update: computer $id fetched an update of Milepost's Agent$version at {$row['created_at']}. It replaces the programs in the folder of the Agent and writes Westy's startup entry.";
    }
    $entries = array_column(array_filter($details['nodes'], westy_threat_own_startup(...)), 'id');
    if ($entries !== []) $lines[] = 'Startup entry: ' . implode(', ', array_slice($entries, 0, 10)) . ' fits the one that the installer of the Agent writes for Westy: the same key, name and program.';
    $asked = lan_enabled() ? westy_threat_scanned($details) : [];
    foreach ($asked as $ip => $ids) {
        // As in lan.php: a device belongs to the tenant of the Agent that reported it, and to the client it was found at, which the Agent may have left.
        $device = $pdo->prepare("SELECT a.id, " . WESTY_THREAT_COMPUTER_NAME . " AS name, n.hostname, n.open_ports, n.last_seen_at FROM lan_nodes n JOIN agents a ON a.id=n.agent_id AND a.tenant_id=?
            WHERE n.ip=? AND n.client_id=a.client_id AND a.client_id=(SELECT o.client_id FROM agents o WHERE o.id=? AND o.tenant_id=a.tenant_id) ORDER BY n.last_seen_at DESC LIMIT 1");
        $device->execute([$tid, $ip, $agentId]);
        $seen = $device->fetch(PDO::FETCH_ASSOC);
        if (is_array($seen)) { $names["computer {$seen['id']}"] = $seen['name']; $names["device $ip"] = $seen['hostname']; }
        $lines[] = 'Network scan: ' . implode(', ', array_slice($ids, 0, 10)) . " has the address $ip. " . (!is_array($seen) ? 'It knows no device at this address.'
            : 'It knows this device' . ($seen['open_ports'] === '' ? '' : ", open ports: {$seen['open_ports']}") . ", last reported by computer {$seen['id']} at {$seen['last_seen_at']}.");
    }
    if ($asked !== []) $lines[] = 'About every ' . lan_scan_interval_hours() . " hours Milepost's Agent looks for devices in its own network and tries the ports 22, 445, 3389 and 5900 on each. Security software can take that for an attack. Milepost doesn't keep when a scan ran.";
    return ['names' => $names, 'lines' => $lines === [] ? [] : [...$lines, 'An update, the startup entry and a scan only fit. They prove nothing: an attacker can do the same.']];
}

/**
 * The jobs of the client's other computers that ran a script of this threat, whole or by its beginning. Only those: what else ran
 * there says nothing about this threat. all: false when there can be more of them than were looked at.
 * @return array{jobs:list<array>,all:bool}
 */
function westy_threat_jobs_elsewhere(PDO $pdo, int $agentId, array $details): array
{
    // The scripts that raised the alarm first, each once.
    $nodes = $details['nodes'];
    usort($nodes, static fn(array $a, array $b): int => $b['trigger'] <=> $a['trigger']);
    $whole = $begin = $files = [];
    foreach ($nodes as $node) {
        $file = westy_threat_script_file($node);
        if ($file !== null) $files[strtolower($file)] = true;
        $script = westy_threat_encoded($node['command']);
        if ($script === null) continue;
        if ($script['cut'] !== true) $whole[hash('sha256', $script['text'])] = true;
        // The last character may be half there.
        if ($script['cut'] !== false && strlen($script['payload']) >= 40) $begin[mb_substr($script['text'], 0, -1, 'UTF-8')] = true;
    }
    $all = count($begin) <= WESTY_THREAT_BEGINNINGS && array_intersect(['nodes', 'text'], $details['cut']) === [];
    $begin = array_map(strval(...), array_slice(array_keys($begin), 0, WESTY_THREAT_BEGINNINGS));
    require_once __DIR__ . '/script_runs.php';
    if (!script_runs_launch_column($pdo)) $files = [];
    if ($whole === [] && $begin === [] && $files === []) return ['jobs' => [], 'all' => $all];
    [$from, $to] = array_map(static fn(int $time): string => gmdate('Y-m-d H:i:s', $time), westy_threat_window($details));
    require_once __DIR__ . '/tenancy.php';
    // First only the ids and times: reading every script the client ever ran would take long.
    $st = $pdo->prepare("SELECT j.id FROM jobs j JOIN agents a ON a.id=j.agent_id
        WHERE a.id<>? AND a.client_id=(SELECT o.client_id FROM agents o WHERE o.id=? AND o.tenant_id=a.tenant_id) AND a.tenant_id=? AND j.job_type='powershell' AND j.picked_at<=?
          AND ((j.finished_at IS NULL AND j.status='running') OR COALESCE(j.finished_at,j.picked_at + INTERVAL " . WESTY_THREAT_NO_END . " SECOND)>=?)
        ORDER BY ABS(TIMESTAMPDIFF(SECOND,?,j.picked_at)), j.id LIMIT " . (WESTY_THREAT_JOBS_ELSEWHERE + 1));
    $st->execute([$agentId, $agentId, tenant_require(), $to, $from, gmdate('Y-m-d H:i:s', westy_threat_alarm($details))]);
    $ids = $st->fetchAll(PDO::FETCH_COLUMN);
    if (count($ids) > WESTY_THREAT_JOBS_ELSEWHERE) { array_pop($ids); $all = false; }
    $jobs = [];
    $marks = static fn(array $list): string => implode(',', array_fill(0, count($list), '?'));
    $params = [];
    foreach ($begin as $text) array_push($params, mb_strlen($text, 'UTF-8'), $text);
    // Whole scripts first, on all of them: many jobs that only begin alike must not take the place of the one that decides.
    $looks = [];
    if ($whole !== []) $looks[] = ['SHA2(j.payload,256) IN (' . $marks($whole) . ')', array_map(strval(...), array_keys($whole))];
    if ($files !== []) $looks[] = ["LOWER(JSON_UNQUOTE(JSON_EXTRACT(j.launch,'$.file'))) IN (" . $marks($files) . ')', array_keys($files)];
    if ($begin !== []) $looks[] = [implode(' OR ', array_fill(0, count($begin), 'BINARY LEFT(j.payload,?)=?')), $params];
    foreach ($looks as [$same, $values]) foreach (array_chunk($ids, 500) as $some) {
        if (count($jobs) >= WESTY_THREAT_JOBS) { $all = false; break 2; }
        $found = westy_threat_jobs($pdo, $agentId, $details, ['sql' => 'j.id IN (' . $marks($some) . ") AND ($same)", 'params' => [...$some, ...$values]]);
        if (count($found) >= WESTY_THREAT_JOBS) $all = false;
        $jobs += array_column($found, null, 'id');   // a whole one also begins that way
    }
    return ['jobs' => array_values($jobs), 'all' => $all && count($jobs) < WESTY_THREAT_JOBS];
}

/**
 * The PowerShell jobs of this computer that were running when an encoded command or a script file of the threat started, also outside the window. A busy
 * computer has far more jobs than westy_threat_jobs() reads, and a schedule runs the same script again and again.
 * @return array{jobs:list<array>,all:bool} all: false when there can be more of them
 */
function westy_threat_jobs_then(PDO $pdo, int $agentId, array $details): array
{
    // Those that raised the alarm first, each time once.
    $nodes = $details['nodes'];
    usort($nodes, static fn(array $a, array $b): int => $b['trigger'] <=> $a['trigger']);
    $times = [];
    foreach ($nodes as $node) if ($node['at'] !== null && (westy_threat_encoded($node['command']) !== null || westy_threat_script_file($node) !== null)) $times[(int)strtotime($node['at'])] = true;
    if ($times === []) return ['jobs' => [], 'all' => true];
    $some = array_slice(array_keys($times), 0, WESTY_THREAT_TIMES);
    $params = [];
    foreach ($some as $at) array_push($params, gmdate('Y-m-d H:i:s', $at + WESTY_THREAT_CLOCK), gmdate('Y-m-d H:i:s', $at - WESTY_THREAT_CLOCK));
    // The same as westy_threat_ran_then().
    $one = "(j.picked_at <= ? AND (j.status = 'running' AND j.finished_at IS NULL OR COALESCE(j.finished_at, j.picked_at + INTERVAL " . WESTY_THREAT_NO_END . ' SECOND) >= ?))';
    $jobs = westy_threat_jobs($pdo, $agentId, $details, null, ['sql' => implode(' OR ', array_fill(0, count($some), $one)), 'params' => $params]);
    return ['jobs' => $jobs, 'all' => count($some) === count($times) && count($jobs) < WESTY_THREAT_JOBS_THEN];
}

/** Whether a job was running at that time. Null when the time of the entry or the end of the job is not known. */
function westy_threat_ran_then(array $job, ?string $at): ?bool
{
    if ($at === null) return null;
    $at = (int)strtotime($at);
    $from = (int)strtotime("{$job['picked_at']} UTC");
    if ($at < $from - WESTY_THREAT_CLOCK) return false;
    if ($job['finished_at'] !== null) return $at <= (int)strtotime("{$job['finished_at']} UTC") + WESTY_THREAT_CLOCK;
    return $job['status'] === 'running' ? true : ($at <= $from + WESTY_THREAT_NO_END + WESTY_THREAT_CLOCK ? null : false);
}

/**
 * The jobs that ran in the window, nearest to the alarm first. A script too long for a command comes without its body.
 * @param ?array{sql:string,params:list} $elsewhere only these jobs, on the other computers of the client
 * @param ?array{sql:string,params:list} $then the PowerShell jobs of these times instead of the window
 */
function westy_threat_jobs(PDO $pdo, int $agentId, array $details, ?array $elsewhere = null, ?array $then = null): array
{
    // Here, because these want a configuration and the words do not.
    require_once __DIR__ . '/tenancy.php';
    require_once __DIR__ . '/script_runs.php';
    $ours = script_runs_history_filter($pdo, 'j');   // never a run from before the computer came to this tenant
    [$from, $to] = array_map(static fn(int $time): string => gmdate('Y-m-d H:i:s', $time), westy_threat_window($details));
    $st = tenant_prepare($pdo, "SELECT j.id, j.job_type, j.status, j.exit_code, j.created_by, j.picked_at, j.finished_at,
            CASE WHEN j.job_type = 'powershell' AND CHAR_LENGTH(j.payload) <= " . WESTY_THREAT_SCRIPT_MAX . " THEN j.payload END AS payload,
            j.script_run_id, " . (script_runs_launch_column($pdo) ? 'j.launch' : 'NULL') . " AS launch, " . ($elsewhere === null ? 'NULL' : WESTY_THREAT_COMPUTER_NAME) . " AS elsewhere, a.id AS agent_id, u.name AS automation_name, c.name AS schedule_name, s.name AS script_name, x.owner_kind, p.id AS probe_id
        FROM jobs j
        JOIN agents a ON a.id = j.agent_id
        LEFT JOIN repair_executions x ON x.job_id = j.id AND x.tenant_id = a.tenant_id
        LEFT JOIN automation_runs h ON h.job_id = j.id AND h.agent_id = j.agent_id
        LEFT JOIN automations u ON u.id = h.automation_id AND u.tenant_id = a.tenant_id
        LEFT JOIN script_schedules c ON x.owner_kind = 'schedule' AND c.id = x.subject_id AND c.tenant_id = a.tenant_id
        LEFT JOIN scripts s ON s.id = COALESCE(u.script_id, c.script_id) AND (s.tenant_id IS NULL OR s.tenant_id = a.tenant_id)
        LEFT JOIN westy_diag_probes p ON p.job_id = j.id
        WHERE " . ($elsewhere === null ? 'a.id = ?' : 'a.id <> ? AND a.client_id = (SELECT o.client_id FROM agents o WHERE o.id = ? AND o.tenant_id = a.tenant_id)') . " AND a.tenant_id = ?
          AND " . ($then === null ? "j.picked_at <= ? AND ((j.finished_at IS NULL AND j.status = 'running') OR COALESCE(j.finished_at, j.picked_at" . ($elsewhere === null ? '' : ' + INTERVAL ' . WESTY_THREAT_NO_END . ' SECOND') . ") >= ?)" : "j.job_type = 'powershell' AND ({$then['sql']})") . "
          AND {$ours['sql']}" . ($elsewhere === null ? '' : " AND j.job_type = 'powershell' AND {$elsewhere['sql']}") . "
        ORDER BY ABS(TIMESTAMPDIFF(SECOND, ?, j.picked_at)), j.id
        LIMIT " . ($then === null ? WESTY_THREAT_JOBS : WESTY_THREAT_JOBS_THEN));
    $st->execute([$agentId, ...($elsewhere === null ? [] : [$agentId]), tenant_require(), ...($then['params'] ?? [$to, $from]), ...$ours['params'], ...($elsewhere['params'] ?? []), gmdate('Y-m-d H:i:s', westy_threat_alarm($details))]);
    $jobs = $st->fetchAll(PDO::FETCH_ASSOC);
    require_once __DIR__ . '/script_run_view.php';
    $called = script_run_names($pdo, array_column($jobs, 'script_run_id'));
    foreach ($jobs as &$job) $job['run_name'] = $job['script_run_id'] === null ? null : ($called[$job['script_run_id']] ?? 'not known');
    unset($job);
    return $jobs;
}

/**
 * The words for those jobs and for $own, what the Agent did by itself, and the job whose whole command is in the threat (a beginning is not proof). The Agent runs a script as
 * "powershell.exe ... -EncodedCommand <base64 of UTF-16LE>" (ScriptFile.cs), so equal bytes are the same script.
 *
 * A newer Agent starts one as "powershell.exe ... -File <a name used only once>" and says which file and process that was. Only the entry with
 * that file, that process and a time while the job ran is that script.
 *
 * A script can run again and again, so an entry only belongs to a run whose time fits, when both times are known.
 *
 * matched_job_id only counts when every alarm was raised by that command or by something it started, each time in a run of Milepost.
 *
 * @param array<string,string> $names what computers and devices call themselves. They stand apart from what Milepost says
 * @param bool $all whether all jobs of the time of the entries, and of the client's other computers in that time, were compared
 * @param array<int,array> $checks westy_threat_own_checks()
 * @param list<string> $relay westy_threat_relay()
 * @return array{text:string,matched_job_id:?int,ours:array<string,string>,likely:array<string,string>}
 */
function westy_threat_activity_text(array $jobs, array $details, array $own = [], array $names = [], bool $all = true, array $checks = [], array $relay = []): array
{
    $many = westy_threat_many($details);
    $jobs = array_values(array_column($jobs, null, 'id'));   // one row for each job
    $commands = $launched = $agent = $pipes = [];
    foreach ($details['nodes'] as $node) {
        $encoded = westy_threat_encoded($node['command']);
        if ($encoded !== null) $commands[$node['id']] = $encoded;
        if ($encoded !== null) $launched[$node['id']] = westy_threat_own_launch($node);
        // TerminalExecution.cs: the script itself comes through a pipe with this name.
        $starter = $encoded['text'] ?? (preg_split('/(?:^|\s)-Command\s+/i', $node['command'], 2)[1] ?? '');
        if (preg_match('/(?<![\w-])8West-Westy-Terminal-[0-9a-f]{32}(?![\w-])/i', $starter) === 1) $pipes["was started the way Milepost's Agent starts a check of Westy. That fits a job \"Westy check\" at the same time. Its script is not in the command and anyone can start one this way, so this proves nothing."][] = $node['id'];
        // Anyone can make a folder with this name elsewhere. Only an administrator can write to this one.
        if (preg_match('~^(?:[A-Z]:|\\\\Device\\\\HarddiskVolume\d+)\\\\Program Files(?: \(x86\))?\\\\8 West IT\\\\Agent\\\\(?!.*\\\\\.\.?\\\\)~i', $node['path']) === 1) $agent["is a program in the folder of Milepost's Agent on this computer."][] = $node['id'];
        // Bitdefender gives only the name of the program that started another.
        if (preg_match('~^(?:.*\\\\)?EightWestAgent\.exe$~i', $node['parent']) === 1) $agent["was started by a program with the name of Milepost's Agent. Its folder is not given and anyone can use that name, so this proves nothing."][] = $node['id'];
    }
    $byFile = array_filter(array_map(westy_threat_job_file(...), array_column($jobs, null, 'id')));
    $rows = $close = $said = $ours = $checked = [];   // close: the rows of a job that has to do with the threat
    $list = static fn(array $ids): string => implode(', ', array_slice($ids, 0, 20)) . (count($ids) > 20 ? ' and ' . (count($ids) - 20) . ' more' : '');
    $whole = null;
    $scripts = $known = [];   // known: the commands that are the whole script of a job, so never the beginning of another
    foreach ($jobs as $job) if (is_string($job['payload'] ?? null) && $job['payload'] !== '') $scripts[$job['id']] = base64_encode(mb_convert_encoding($job['payload'], 'UTF-16LE', 'UTF-8'));
    foreach ($commands as $id => $command) foreach ($scripts as $sent) if ($command['cut'] !== true && rtrim($command['payload'], '=') === rtrim($sent, '=')) $known[$id] = true;
    // Which commands have which script, and then for each the runs whose time fits. Without a time every run with that script counts.
    $alike = $tied = [];
    foreach ($jobs as $job) if (isset($scripts[$job['id']])) foreach ($commands as $id => $command) {
        $sent = $scripts[$job['id']];
        $payload = rtrim($command['payload'], '=');
        if ($command['cut'] !== true && $payload === rtrim($sent, '=')) $alike[$id][$job['id']] = $launched[$id] && $command['payload'] === $sent && !isset($byFile[$job['id']]) ? 'same' : 'holds';
        elseif ($command['cut'] !== false && !isset($byFile[$job['id']]) && !isset($known[$id]) && strlen($payload) >= 40 && str_starts_with($sent, $payload)) $alike[$id][$job['id']] = 'start';
    }
    $byId = array_column($jobs, null, 'id');
    $times = array_column($details['nodes'], 'at', 'id');
    [$from, $to] = westy_threat_window($details);
    $there = static fn(array $job): string => ($job['elsewhere'] ?? null) === null ? '' : " on computer {$job['agent_id']}";
    $exact = $missing = [];   // exact: script => the entries that a run of it explains, only with a time that is known to fit
    foreach ($alike as $id => $runs) {
        $then = array_map(static fn(int $of): ?bool => westy_threat_ran_then($byId[$of], $times[$id]), array_combine(array_keys($runs), array_keys($runs)));
        $tied[$id] = array_keys($then, true, true) ?: array_keys($then, null, true);
        foreach ($tied[$id] as $of) if ($runs[$of] === 'same' && $then[$of] === true) $exact[$scripts[$of]][$id] = $id;
        if ($tied[$id] !== []) continue;
        // On the other computers only the window was compared, and a run that fits may lie a little outside it.
        $sure = $all && (!$many || (strtotime($times[$id]) >= $from + WESTY_THREAT_CLOCK && strtotime($times[$id]) <= $to - WESTY_THREAT_CLOCK));
        $missing[array_key_first($runs) . ' ' . $runs[array_key_first($runs)] . ($sure ? ' sure' : '')][] = $id;
    }
    // Runs of one script count together. One too long for this list stands alone.
    $script = static fn(array $job): string => $scripts[$job['id']] ?? "job {$job['id']}";
    foreach ($details['nodes'] as $node) if (($file = westy_threat_script_file($node)) !== null) {
        $id = $node['id'];
        foreach ($byFile as $of => $launch) if (strcasecmp($launch['file'], $file) === 0) {
            // Bitdefender may give a later moment of the process, so only one before its start is refused here. Its end is that of the job.
            $sure = westy_threat_own_launch($node) && $launch['pid'] > 0 && $node['pid'] === $launch['pid'] && westy_threat_ran_then($byId[$of], gmdate('Y-m-d\TH:i:s\Z', $launch['at'])) === true
                && westy_threat_ran_then($byId[$of], $node['at']) === true && (int)strtotime($node['at']) >= $launch['at'] - WESTY_THREAT_CLOCK;
            $alike[$id][$of] = $sure ? 'same' : 'names';
            $tied[$id] = [...array_diff($tied[$id] ?? [], [$of]), $of];
            if ($sure) $exact[$script($byId[$of])][$id] = $id;
            continue 2;
        }
        $agent["names a script file in the folder of Milepost's Agent (job-... belongs to a job, patch-... to Windows updates), but no job that was compared reported this file. Anyone can write such a name, so this proves nothing."][] = $id;
    }
    $tells = [];
    foreach ($jobs as $job) {
        $job += $checks[$job['id']] ?? [];
        $fit = ['same' => [], 'start' => [], 'holds' => [], 'names' => []];
        foreach ($tied as $id => $runs) if (in_array($job['id'], $runs, true)) $fit[$alike[$id][$job['id']]][] = $id;
        ['same' => $same, 'start' => $start, 'holds' => $holds, 'names' => $named] = $fit;
        if (($job['elsewhere'] ?? null) !== null) $names["computer {$job['agent_id']}"] = (string)$job['elsewhere'];
        // The first run that has to do with an alarm itself: another run of the same script may only stand beside it.
        $sure = $same === [] ? [] : array_values(array_intersect($same, $exact[$script($job)] ?? []));
        if ($sure !== [] && $whole === null && westy_threat_explains($details, array_values($exact[$script($job)])) && westy_threat_explains($details, $sure, false)) $whole = (int)$job['id'];
        // A person can send the text of a check too, and a browser sends its lines with CRLF.
        $check = $same === [] && $start === [] ? null : westy_threat_check_identity(str_replace("\r\n", "\n", (string)$job['payload']));
        $check = $check === null ? '' : ' The script of that job is Westy\'s check "' . substr($check, 7) . '".';
        // Runs of one script are said together, with the entries of each: the rows of the jobs may not all have room.
        foreach (array_filter($fit) as $how => $ids) {
            $tell = &$tells["$how {$script($job)} {$there($job)}"];
            $tell = ['how' => $how, 'ids' => [...($tell['ids'] ?? []), ...$ids], 'jobs' => ($tell['jobs'] ?? []) + [$job['id'] => "{$job['id']} (" . $list($ids) . ')'], 'there' => $there($job), 'check' => $check,
                'then' => ($tell['then'] ?? true) && array_filter($ids, static fn(string $id): bool => westy_threat_ran_then($job, $times[$id]) !== true) === []];
            unset($tell);
        }
        foreach ($same as $id) $ours[$id] ??= "is the script of Milepost's job {$job['id']}{$there($job)}";
        foreach ($start as $id) $ours[$id] ??= "begins like the script of Milepost's job {$job['id']}{$there($job)}, which is likely but not certain to be the same";
        foreach ($holds as $id) $ours[$id] ??= "has the text of the script of Milepost's job {$job['id']}{$there($job)}, which proves nothing alone";
        foreach ($named as $id) $ours[$id] ??= "has the name of the one of Milepost's job {$job['id']}{$there($job)}, but that it is the process which the Agent started for it is not shown, so this proves nothing alone";
        $row = westy_threat_job_line($job) . ($same === [] ? '' : ' SAME COMMAND AS ' . $list($same)) . ($start === [] ? '' : ' SAME BEGINNING AS ' . $list($start)) . ($holds === [] ? '' : ' SAME TEXT IN ' . $list($holds)) . ($named === [] ? '' : ' SAME FILE NAME IN ' . $list($named));
        if (array_filter($fit) === []) { if (!isset($checks[$job['id']])) $rows[] = $row; continue; }
        // Only a run whose time is known to fit uses up a check of Westy. Otherwise that check may still have an entry of its own.
        if (array_filter([...$same, ...$start, ...$holds, ...$named], static fn(string $id): bool => westy_threat_ran_then($job, $times[$id]) === true) !== []) unset($checks[$job['id']]);
        $close = $whole === (int)$job['id'] ? [$job['id'] => $row] + $close : $close + [$job['id'] => $row];
    }
    foreach ($tells as ['how' => $how, 'ids' => $ids, 'jobs' => $of, 'there' => $on, 'check' => $check, 'then' => $then]) {
        $of = count($of) === 1 ? "Milepost's job " . array_key_first($of) . $on : "Milepost's jobs " . $list($of) . $on . ($then ? ', each while that job ran' : '');
        $said[] = $list(array_values(array_unique($ids))) . match ($how) {
            'same' => " ran exactly the script of $of.$check",
            'start' => " begins like the script of $of. The threat doesn't have the whole script, so it is likely but not certain that they are the same.$check",
            'holds' => " has the text of the script of $of in its command, but the threat doesn't show that Windows PowerShell ran it the way Milepost's Agent does. That only fits and proves nothing.",
            'names' => " names the script file of $of, but the threat doesn't show that it is the process which Milepost's Agent started for it. That only fits and proves nothing.",
        };
    }
    // The same script at another time: a copy of it, or a run that Milepost doesn't know. $ours is only what a run explains, so these come later.
    $asked = $other = [];
    foreach ($missing as $key => $ids) {
        [$of, $how, $sure] = explode(' ', "$key ");
        $job = $byId[(int)$of];
        $like = match ($how) { 'same' => 'is', 'start' => 'begins like', 'holds' => 'has the text of' } . " the script of Milepost's job $of{$there($job)}";
        $one = count($ids) === 1 ? 'this entry' : 'these entries';
        [$none, $so, $short] = $sure !== '' ? ['Milepost has no run of it at that time', "So no job explains $one, and why it ran then is a question for a person.", 'so no job explains it']
            : ['no run of it at that time was found among the jobs that were compared, and there was too much to compare all of it', "So it is not known whether a job explains $one. That is a question for a person.", 'so it is not known whether a job explains it'];
        $asked[] = 'The encoded part of ' . $list($ids) . " $like, which ran at {$job['picked_at']}, but $none. $so";
        foreach ($ids as $id) $other[$id] = "$like, but $none, $short";
    }
    // Westy's own checks, first those that fit an entry. A threat on several computers doesn't say on which of them an entry was.
    $fits = $many ? ['rows' => [], 'likely' => []] : westy_threat_own_fits($checks, $details, $ours);
    $close = array_diff_key($close, $fits['rows']);   // one row for each job
    foreach (array_diff_key($checks, $fits['rows'], $close) as $check) $checked[] = westy_threat_job_line($check);
    foreach ($pipes as $how => $ids) if (array_diff($ids, array_keys($fits['likely'])) !== []) $agent[$how] = array_values(array_diff($ids, array_keys($fits['likely'])));
    $lines = ['Times are UTC. Milepost looked at what it ran on this computer from ' . gmdate('Y-m-d H:i', $from) . ' to ' . gmdate('Y-m-d H:i', $to) . '.'];
    if ($many) $lines[] = "This threat is about more than one computer, so Milepost also looked for its scripts on all other computers of this client. Only this computer can be checked now." . ($all ? '' : ' There was too much to compare all of it, so a script of Milepost can be missing here.');
    elseif (!$all) $lines[] = 'Not all times and jobs of the encoded commands and script files could be compared, so a script of Milepost can be missing here.';
    $here = array_filter($jobs, static fn(array $job): bool => ($job['elsewhere'] ?? null) === null);
    if ($here === [] && $checks === []) $lines[] = 'Milepost ran nothing on it in that time.';
    elseif (count($here) >= WESTY_THREAT_JOBS) $lines[] = 'There may be more jobs. These are the ' . WESTY_THREAT_JOBS . ' nearest to the alarm, and those that ran when an encoded command or a script file of the threat started.';
    // What decides comes first: the end of a long text is left out.
    $decides = $whole === null ? [] : array_splice($close, 0, 1);
    $lines = [...$lines, ...$decides, ...array_slice($asked, 0, 5), ...($fits['rows'] === [] ? [] : [WESTY_THREAT_LIKELY, ...array_values($fits['rows'])]), ...array_slice($said, 0, 5), ...$relay, ...array_slice($close, 0, 5), ...$own];
    if ($said === [] && $asked === [] && $fits['rows'] === [] && $jobs !== []) $lines[] = 'No command in the threat was recognised as one of these jobs.';
    $last = $names === [] ? [] : ['Names that these computers and devices give themselves, never evidence: ' . implode(', ', array_map(static fn(string $of, string $name): string => "$of = \"" . westy_threat_own_name($name) . '"', array_keys(array_slice($names, 0, 12)), array_slice($names, 0, 12))) . '.'];
    foreach ($agent as $how => $ids) $lines[] = implode(', ', array_slice($ids, 0, 20)) . " $how";
    [$text, $left] = westy_threat_fit([...$lines, ...$last, ...array_slice($close, 5), ...$checked, ...$rows], WESTY_THREAT_FIELD - 100);
    $jobless = count(array_filter($left, static fn(string $line): bool => preg_match('/\AJob \d/', $line) === 1));
    if ($jobless > 0) $text .= "\n$jobless more jobs are not shown here.";
    if (count($left) > $jobless) $text .= "\n" . (count($left) - $jobless) . ' more lines about Milepost\'s own work are not shown here.';
    return ['text' => $text, 'matched_job_id' => $whole, 'ours' => $ours + array_diff_key($other, $fits['likely']), 'likely' => $fits['likely']];
}

/** Whether these entries raised every alarm of the threat, or without $every one of them, themselves or through what they started. Never when an alarm may be missing here. */
function westy_threat_explains(array $details, array $ids, bool $every = true): bool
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
    return $alarms !== [] && ($every ? array_diff($alarms, array_keys($seen)) === [] : array_intersect($alarms, array_keys($seen)) !== []);
}

/** A name that a computer chose: letters, numbers and little else, so it can't look like a sentence of Milepost. */
function westy_threat_own_name(string $name): string
{
    return mb_substr(trim((string)preg_replace('/[^\p{L}\p{N}._-]+/u', '-', westy_threat_line($name, 80)), '-'), 0, 40) ?: 'none';
}

function westy_threat_job_line(array $job): string
{
    $name = static fn(string $key): string => westy_threat_line((string)($job[$key] ?? ''), 80);
    $kind = $job['owner_kind'] ?? '';
    [$what, $who] = match (true) {
        ($job['check'] ?? null) !== null => ["Westy's check \"{$job['check']}\"", 'Westy'],
        ($job['run_name'] ?? null) !== null => ['script "' . $name('run_name') . '"', 'a person'],
        ($job['automation_name'] ?? null) !== null => ['script "' . $name('script_name') . '" of the automation "' . $name('automation_name') . '"', 'an automation'],
        ($job['schedule_name'] ?? null) !== null => ['script "' . $name('script_name') . '" of the schedule "' . $name('schedule_name') . '"', 'a schedule'],
        ($job['probe_id'] ?? null) !== null => ['Westy check', 'Westy'],
        default => [westy_threat_job_label((string)$job['job_type']), match (true) {
            $kind === 'westy' => 'Westy', $kind === 'automation' => 'an automation', $kind === 'schedule' => 'a schedule',
            ($job['created_by'] ?? null) !== null => 'a person', default => 'Milepost itself',
        }],
    };
    $result = $job['check_result'] ?? match ($job['status']) {
        'done' => 'finished', 'error' => 'failed' . ($job['exit_code'] === null ? '' : " with exit code {$job['exit_code']}"),
        'running' => 'still running', 'expired' => 'never answered', default => 'not known',
    };
    $there = ($job['elsewhere'] ?? null) === null ? '' : " on computer {$job['agent_id']}";
    return "Job {$job['id']}$there: {$job['picked_at']} to " . ($job['finished_at'] ?? '(no end)') . ", $what, started by $who, $result.";
}

/** The same words as on the pages. The cron has not loaded lib/render.php, which starts a page. */
function westy_threat_job_label(string $type): string
{
    $label = function_exists('mp_job_type_label') ? mp_job_type_label($type) : str_replace('_', ' ', $type);
    return $label === 'powershell' ? 'PowerShell command' : $label;
}
