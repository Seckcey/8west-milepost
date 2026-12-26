<?php
declare(strict_types=1);
/**
 * Westy's own checks on a computer around a threat, and Milepost's own relay. An antivirus can report a check of Westy as part of the
 * threat, and a check in the way of TerminalExecution.cs has none of its script in its command. So the records of Milepost say which
 * check ran when, and the threat says which Windows PowerShell our module started then. What a command says about itself counts for nothing.
 */
require_once __DIR__ . '/westy_threat_checks.php';

/** Seconds that the clock of the computer may differ from Milepost's. */
const WESTY_THREAT_CLOCK = 5;
/** Explains the mark in the rows that follow it. */
const WESTY_THREAT_LIKELY = '"LIKELY OWN CHECK" means: Milepost\'s records have this check of Westy on this computer at that time, and the module of Milepost\'s Agent that runs such checks started Windows PowerShell then. That is likely, not certain, and it explains nothing that another program did.';

function westy_threat_powershell(string $path): bool
{
    return preg_match('~\A(?:[A-Z]:|\\\\Device\\\\HarddiskVolume\d+)\\\\Windows\\\\(?:System32|SysWOW64)\\\\WindowsPowerShell\\\\v1\.0\\\\powershell\.exe\z~i', $path) === 1;
}

/**
 * The checks of Westy's threat investigations on this computer, earlier ones too, from 15 minutes before the first entry to 15 minutes
 * after the last. A threat can go on for days, so this is not the time of westy_threat_window(). Those that were blocked come first.
 * @return array<int,array> job => a row for westy_threat_job_line(), with check and check_result
 */
function westy_threat_own_checks(PDO $pdo, int $agentId, array $details): array
{
    require_once __DIR__ . '/tenancy.php';
    $times = westy_threat_times($details['nodes']) ?: [westy_threat_alarm($details)];
    $utc = static fn(int $time): string => gmdate('Y-m-d H:i:s', $time);
    [$blocked, $maybe] = ['%' . WESTY_THREAT_BLOCKED, '%' . WESTY_THREAT_MAYBE_BLOCKED];
    $st = tenant_query($pdo, "SELECT j.id, j.job_type, j.status, j.exit_code, j.picked_at, j.finished_at, p.script, p.result_excerpt
        FROM westy_threat_diagnoses d
        JOIN agents a ON a.id=d.agent_id AND a.tenant_id=d.tenant_id AND a.client_id=d.client_id
        JOIN westy_diag_probes p ON p.session_id=d.session_id
        JOIN jobs j ON j.id=p.job_id AND j.agent_id=d.agent_id
        WHERE d.tenant_id=? AND d.agent_id=? AND j.picked_at<=? AND COALESCE(j.finished_at,j.picked_at)>=?
        ORDER BY (p.result_excerpt LIKE ? OR p.result_excerpt LIKE ?) DESC, ABS(TIMESTAMPDIFF(SECOND,?,j.picked_at)), j.id LIMIT 100",
        [tenant_require(), $agentId, $utc(max($times) + 900), $utc(min($times) - 900), $blocked, $maybe, $utc(westy_threat_alarm($details))]);
    $checks = [];
    foreach ($st->fetchAll(PDO::FETCH_ASSOC) as $row) {
        // The script is the one Milepost wrote, so this is its name, also of a check that Milepost no longer has.
        if (preg_match("/\[ordered\]@\{check='([a-z_]{2,20})'/", $row['script'], $m) !== 1) continue;
        $text = (string)$row['result_excerpt'];
        $checks[(int)$row['id']] = ['check' => $m[1], 'check_result' => match (true) {
            str_ends_with($text, WESTY_THREAT_BLOCKED) => 'blocked by the antivirus',
            str_ends_with($text, WESTY_THREAT_MAYBE_BLOCKED) => 'maybe blocked by the antivirus',
            default => null,
        }] + array_diff_key($row, ['script' => 1, 'result_excerpt' => 1]);
    }
    return $checks;
}

/**
 * The entries that are Windows PowerShell, started by codex.exe that EightWestAgent.exe started, as TerminalExecution.cs does it.
 * Bitdefender gives only the file name of what started a program, so the entry of codex.exe must be there and say what started it.
 * @return array<string,int> entry => when
 */
function westy_threat_own_shells(array $details): array
{
    $nodes = array_column($details['nodes'], null, 'id');
    $from = [];
    foreach ($details['links'] as $link) if (isset($nodes[$link['from']], $nodes[$link['to']])) $from[$link['to']][] = $link['from'];
    // The bare name, or the program where it is installed: the Agent, and its module in the folder of its version (ModulePin.StorePath).
    // Anyone can make a folder with this name elsewhere.
    $is = static fn(string $program, string $file): bool => strcasecmp($program, $file) === 0 || preg_match('~\A(?:[A-Z]:|\\\\Device\\\\HarddiskVolume\d+)\\\\Program Files\\\\8 West IT\\\\Agent\\\\'
        . ($file === 'codex.exe' ? 'modules\\\\execution\\\\(?=[\d.]{1,32}\\\\)\d+\.\d+\.\d+\\\\' : '') . preg_quote($file, '~') . '\z~i', $program) === 1;
    $shells = [];
    foreach ($nodes as $id => $node) {
        if ($node['kind'] !== 'process' || $node['at'] === null || !$is($node['parent'], 'codex.exe')) continue;
        if ($node['path'] === '' ? strcasecmp($node['name'], 'powershell.exe') !== 0 : !westy_threat_powershell($node['path'])) continue;
        // Other entries can stand between the two, such as files that codex.exe wrote.
        $starters = [];
        $seen = [$id => true];
        for ($next = [$id]; $next !== [];) foreach ($from[array_shift($next)] ?? [] as $up) {
            if (isset($seen[$up])) continue;
            $seen[$up] = true;
            if ($nodes[$up]['kind'] === 'process' && strcasecmp(preg_replace('~^.*\\\\~s', '', $nodes[$up]['path'] ?: $nodes[$up]['name']), 'codex.exe') === 0) $starters[] = $nodes[$up];
            else $next[] = $up;
        }
        $ours = array_filter($starters, static fn(array $starter): bool => $is($starter['path'] ?: $starter['name'], 'codex.exe') && $is($starter['parent'], 'EightWestAgent.exe'));
        if ($starters !== [] && count($ours) === count($starters)) $shells[$id] = (int)strtotime($node['at']);
    }
    return $shells;
}

/**
 * Which entry is likely which check. One check starts one PowerShell: when more of them fit, only one can be it, and that is said.
 * An entry that fits two checks equally well is left unexplained.
 * @param array<int,array> $checks westy_threat_own_checks()
 * @param array<string,string> $ours entries that are already known by their script
 * @return array{rows:array<int,string>,likely:array<string,string>} rows by job, likely by entry
 */
function westy_threat_own_fits(array $checks, array $details, array $ours): array
{
    $nodes = array_column($details['nodes'], null, 'id');
    $pids = array_column($nodes, 'pid', 'id');
    $found = $rows = $likely = [];
    // The check whose time this is, or null.
    $job = static function (int $at) use ($checks): ?int {
        $off = [];
        foreach ($checks as $id => $check) if ($check['finished_at'] !== null) $off[$id] = max(strtotime($check['picked_at'] . ' UTC') - $at, $at - strtotime($check['finished_at'] . ' UTC'), 0);
        $best = array_keys($off, $off === [] ? 0 : min($off), true);
        return count($best) === 1 && $off[$best[0]] <= WESTY_THREAT_CLOCK ? $best[0] : null;
    };
    $shells = westy_threat_own_shells($details);
    foreach (array_diff_key($shells, $ours) as $id => $at) if (($of = $job($at)) !== null) $found[$of][] = $id;
    // What a program did itself can be an entry of its own, with that program as its parent. Windows uses a number again later, so only during the same check.
    foreach ($found as $of => $ids) foreach (array_diff_key($nodes, $shells, $ours) as $same => $node) foreach ($ids as $id) {
        if ($node['kind'] === 'process' && $node['at'] !== null && $node['pid'] !== null && $node['pid'] === $pids[$id] && $node['path'] === $nodes[$id]['path']
            && strcasecmp(preg_replace('~^.*\\\\~s', '', $node['parent']), 'powershell.exe') === 0 && $job((int)strtotime($node['at'])) === $of) { $found[$of][] = $same; break; }
    }
    foreach (array_intersect_key($checks, $found) as $job => $check) {
        $ids = $found[$job];
        $one = count(array_unique(array_map(static fn(string $id): string => $pids[$id] === null ? $id : "pid {$pids[$id]}", $ids))) === 1;
        $rows[$job] = westy_threat_job_line($check) . ($one ? ' LIKELY OWN CHECK: ' : ' LIKELY OWN CHECK, but only one of these, and the others stay unexplained: ') . implode(', ', array_slice($ids, 0, 20));
        foreach ($ids as $id) $likely[$id] = ($one ? 'LIKELY OWN CHECK' : 'It or another entry is a LIKELY OWN CHECK') . ": job $job, Westy's check \"{$check['check']}\"" . ($check['check_result'] === null ? '' : ", {$check['check_result']}") . '. Likely, not certain';
    }
    return ['rows' => $rows, 'likely' => $likely];
}

/**
 * Milepost's own relay for RustDesk, by the name in Milepost's settings and the address it has now. Only the name is taken: its key is
 * a secret. May wait for a name server. $look: the addresses of a name, or false.
 * @return list<string>
 */
function westy_threat_relay(array $details, string $host, ?callable $look = null): array
{
    $host = strtolower(trim($host));
    $number = filter_var($host, FILTER_VALIDATE_IP) !== false;
    if (!$number && preg_match('/\A(?:[a-z0-9-]{1,63}\.)+[a-z]{2,24}\z/', $host) !== 1) return [];
    $addresses = $number ? [$host] : array_slice(array_filter(($look ?? gethostbynamel(...))($host) ?: [], static fn(mixed $ip): bool => filter_var($ip, FILTER_VALIDATE_IP) !== false), 0, 4);
    $ids = [];
    foreach ($details['nodes'] as $node) {
        $at = strtolower(westy_threat_address($node['address'] !== '' ? $node['address'] : ($node['kind'] === 'address' ? $node['name'] : '')));
        if ($at === $host || in_array($at, $addresses, true)) $ids[] = $node['id'];
    }
    return ["Relay: Milepost's remote control uses the program RustDesk and Milepost's own relay $host" . match (true) { $number => '', $addresses === [] => ', whose address could not be looked up now', default => ', now at ' . implode(', ', $addresses) }
        . '.' . ($ids === [] ? '' : ' ' . implode(', ', array_slice($ids, 0, 10)) . ' has this address.')
        . " A connection of RustDesk to it means that Milepost's remote control is running. It doesn't show who used it. It explains no connection of another program and none to another address."];
}
