<?php
declare(strict_types=1);
/**
 * Bitdefender's agent on one computer: switch a module, collect its logs, uninstall it. What the page knows, why a request is
 * not sent, and what it says. What is on is always Bitdefender's answer of just now. Whether the program is gone from the
 * computer is what our own Agent found there: the page never takes one for the other.
 */
require_once __DIR__ . '/bitdefender_isolation.php';
require_once __DIR__ . '/bitdefender_edr_choice.php';
require_once __DIR__ . '/bitdefender_agent_work.php';
require_once __DIR__ . '/bitdefender_uninstall_rules.php';

/** The parts in their order: each has a switch of its own in the configuration. */
const MP_BD_AGENT_PARTS = ['modules', 'logs', 'uninstall'];
const MP_BD_AGENT_MOVED = 'By now Milepost links this computer to another record at Bitdefender. Nothing was sent. Look at it again before you do this.';
const MP_BD_AGENT_OTHER_CLIENT = 'By now this computer belongs to another client. Nothing was sent. Look at it again before you do this.';
const MP_BD_AGENT_OTHER_SUCCESSOR = "What Milepost knows about paid orders and included protection has changed since you opened this page. Read it again before you uninstall Bitdefender.";
/** The Gateway holds back a change of another module this long after one that nobody knows the outcome of. */
const MP_BD_AGENT_MODULE_WAIT = 30 * 86400;
/** A change that was refused because of an earlier one, once Milepost knows of none that can still be carried out. */
const MP_BD_AGENT_MODULE_WAITED = 'Another change was still open at Bitdefender then, or an earlier one could still be carried out.';
const MP_BD_AGENT_MODULE_REPEAT = 'If the list does not show this one and you still want it, ask for it again.';
const MP_BD_AGENT_STATES = ['enabled' => 'On', 'disabled' => 'Off', 'unknown' => 'Not known'];

/** What a step does while nothing holds it up. */
const MP_BD_AGENT_WORK_STEPS = [
    'prepare' => "Milepost's Agent makes an empty folder for the logs on the computer.",
    'collect' => 'Bitdefender collects its logs on the computer. This can take several minutes.',
    'find' => "Milepost's Agent looks for the file with the logs.",
    'fetch' => 'Milepost copies the file from the computer.',
    'clean' => 'Milepost has the file, and now deletes the copy on the computer.',
    'check' => "Milepost's Agent looks whether Bitdefender is still on the computer.",
];
/** Why a step waits, or how the work ended: a sentence that is true for both. */
const MP_BD_AGENT_WORK_REASONS = [
    'offline' => 'The computer is off, or not connected to Milepost.',
    'bitdefender_offline' => 'Bitdefender says that the computer is offline.',
    'busy' => 'Another command is running on the computer.',
    'transfers_off' => 'File transfer is switched off in Milepost.',
    'transfer_busy' => 'Another file transfer is under way, or Milepost has no room for one more file.',
    'transfer_failed' => 'The file did not arrive completely.',
    'bitdefender_unavailable' => 'Bitdefender could not be asked for the logs.',
    'collect_failed' => 'Bitdefender tried to collect the logs, and it did not work.',
    'collect_refused' => 'The request for the logs was not accepted.',
    'collect_unknown' => 'Bitdefender never said whether it collected the logs.',
    'script_failed' => 'The command on the computer ended with an error.',
    'bad_answer' => 'The computer gave an answer that Milepost can\'t read.',
    'no_answer' => 'The computer began the command and never said what came of it.',
    'folder_link' => 'The folder for the logs leads to another place, so Milepost does not use it. Look at it on the computer.',
    'folder_rights' => 'Other people can use the folder for the logs, so Milepost does not use it. Look at it on the computer.',
    'folder_missing' => 'The folder for the logs is not there any more.',
    'folder_in_use' => 'Another program is using the folder for the logs.',
    'no_file' => 'There is no file with logs in the folder.',
    'file_busy' => 'Another program is still using the file.',
    'empty_file' => 'The file with the logs is empty.',
    'name_refused' => 'Milepost may not copy a file with this name.',
    'not_a_file' => 'What is in the folder is not an ordinary file.',
    'file_refused' => 'The computer did not let Milepost read the file.',
    'unreadable' => "Windows did not let Milepost's Agent look.",
    'low_space' => 'The computer has less than 1 GB of free space, and logs could fill it.',
    'cancelled' => 'Someone cancelled the file transfer.',
    'copy_left' => 'The copy on the computer could not be deleted.',
    'still_installed' => 'Bitdefender is still installed on the computer.',
    'not_uninstalled' => 'Bitdefender did not carry out the uninstall.',
    'waited_too_long' => 'It was not done within 7 days.',
    'computer_moved' => 'The computer was archived, or belongs to another client by now.',
    'not_admin' => 'Whoever asked for it is not an administrator any more.',
    'not_supported' => "Milepost's Agent on this computer can't do this.",
    // Only when a collection can't begin.
    'not_found' => 'Milepost does not have this computer any more.',
    'agent_too_old' => "Milepost's Agent on this computer is too old to send files.",
    'agent_not_ready' => "Milepost's Agent has not said yet that it can send files.",
];

function mp_bd_agent_page_url(int $agentId): string
{
    return 'bitdefender_agent.php?id=' . $agentId;
}

/** The parts that are switched on for this tenant. Before the migration ran, only the one that needs nothing of our Agent. */
function mp_bd_agent_parts(PDO $pdo, string $slug, array $raw): array
{
    $parts = array_values(array_filter(MP_BD_AGENT_PARTS, static fn(string $part): bool => mp_bd_actions_config($slug, $raw, $part) !== null));
    return array_diff($parts, ['modules']) === [] || mp_bd_agent_work_storage($pdo) ? $parts : array_values(array_intersect($parts, ['modules']));
}

/* ── What Milepost knows by itself ── */

/** The newest change of one kind for this computer: for this record at Bitdefender, or for any when there is none. $taken: only one that was not refused; $sent: only one that was sent, or may have been. */
function mp_bd_agent_latest_change(PDO $pdo, int $agentId, string $kind, ?string $ref, bool $sent = false, bool $taken = false): ?array
{
    try {
        $id = tenant_query($pdo, 'SELECT id FROM bitdefender_actions WHERE tenant_id = ? AND agent_id = ? AND kind = ?' . ($ref === null ? '' : ' AND target_ref = ?')
            . ($sent ? " AND state NOT IN ('refused','failed')" : '') . ($taken ? " AND state <> 'refused'" : '') . ' ORDER BY id DESC LIMIT 1', [tenant_require(), $agentId, $kind, ...($ref === null ? [] : [$ref])])->fetchColumn();
    } catch (PDOException $e) {
        if (!mp_bd_action_storage_missing($e)) throw $e;
        return null;
    }
    return $id === false ? null : mp_bd_action_row($pdo, (int)$id);
}

/**
 * The last change of each kind and what our Agent did. Nothing of an earlier client of this computer, and nothing about another
 * record at Bitdefender than $record, which is mp_bd_isolation_record(). Without a record an uninstall still counts: it is why there is none. One
 * that is over (mp_bd_agent_uninstall_over()) also counts while there is only another record: that is an earlier one Bitdefender still lists. Once
 * Bitdefender has seen a record since, the same or another, the program is back, and the uninstall says nothing any more.
 *
 * earlier_module: while the last change of a module was refused because of an earlier one, the one that can be: mp_bd_agent_module_waits().
 * earlier: the newest file of a collection before the last one that $userId may still download.
 *
 * @return array{module:?array,earlier_module:?array,uninstall:?array,removal:?array,logs:?array,collect:?array,file:?array,earlier:?array,who:string}
 */
function mp_bd_agent_known(PDO $pdo, array $agent, array $parts, array $record, int $userId = 0): array
{
    $ref = $record['ref'];
    $id = (int)$agent['id'];
    $mine = static fn(?array $row): ?array => $row !== null && (int)$row['client_id'] === (int)$agent['client_id'] ? $row : null;
    $known = ['module' => null, 'earlier_module' => null, 'uninstall' => null, 'removal' => null, 'logs' => null, 'collect' => null, 'file' => null, 'earlier' => null, 'who' => ''];
    if (in_array('modules', $parts, true) && $ref !== null) {
        $known['module'] = $mine(mp_bd_agent_latest_change($pdo, $id, 'set_module', $ref));
        $before = ($known['module']['state'] ?? '') === 'refused' && $known['module']['reason'] === 'in_progress' ? $mine(mp_bd_agent_latest_change($pdo, $id, 'set_module', $ref, false, true)) : null;
        if ($before !== null && mp_bd_agent_module_waits($before)) $known['earlier_module'] = $before;
    }
    if (in_array('uninstall', $parts, true)) {
        // One that was sent counts, also when a second request was refused after it.
        foreach ([[null, true], [$ref, true], [$ref, false]] as [$target, $sent]) {
            $row = $mine(mp_bd_agent_latest_change($pdo, $id, 'uninstall', $target, $sent));
            if ($row === null || mp_bd_agent_installed_since($pdo, $id, $row['created_at'])) continue;
            $work = $mine(mp_bd_agent_work_after($pdo, (int)$row['id']));
            $over = mp_bd_agent_uninstall_over($row, $work);
            // Under way or not known, it is about the record it was sent for. Once the program is gone, it is about the computer.
            if ($over === null ? ($ref !== null && $row['target_ref'] !== $ref) || mp_bd_isolation_old($pdo, $id, (string)$row['target_ref']) : mp_bd_isolation_back($record['records'] ?? [], (string)$row['target_ref'], $over)) continue;
            [$known['uninstall'], $known['removal']] = [$row, $work];
            break;
        }
    }
    if (in_array('logs', $parts, true) && ($row = $mine(mp_bd_agent_work_latest($pdo, $id, 'logs'))) !== null) {
        $known['logs'] = $row;
        $known['collect'] = $row['action_id'] === null ? null : mp_bd_action_row($pdo, (int)$row['action_id']);
        $known['file'] = $row['transfer_id'] === null ? null : (tenant_query($pdo, "SELECT id, state, requester_id, file_name, file_bytes, created_at, expires_at FROM file_transfers
            WHERE tenant_id = ? AND id = ? AND agent_id = ? AND direction = 'pull'", [tenant_require(), $row['transfer_id'], $id])->fetch(PDO::FETCH_ASSOC) ?: null);
        $known['earlier'] = tenant_query($pdo, "SELECT t.id, t.state, t.requester_id, t.file_name, t.file_bytes, t.created_at, t.expires_at FROM bitdefender_agent_work w
            JOIN file_transfers t ON t.tenant_id = w.tenant_id AND t.id = w.transfer_id AND t.agent_id = w.agent_id AND t.direction = 'pull'
            WHERE w.tenant_id = ? AND w.agent_id = ? AND w.client_id = ? AND w.kind = 'logs' AND w.id < ? AND t.requester_id = ? AND t.state IN ('ready','downloaded') ORDER BY w.id DESC LIMIT 1",
            [tenant_require(), $id, (int)$agent['client_id'], (int)$row['id'], $userId])->fetch(PDO::FETCH_ASSOC) ?: null;
        $user = tenant_query($pdo, 'SELECT username, full_name FROM users WHERE tenant_id = ? AND id = ?', [tenant_require(), (int)$row['requested_by']])->fetch(PDO::FETCH_ASSOC);
        $known['who'] = $user ? (string)($user['full_name'] ?: $user['username']) : 'someone who is not in Milepost any more';
    }
    return $known;
}

/** Nobody knows what came of this change of a module, and it may still be carried out: the Gateway refuses another one because of it. */
function mp_bd_agent_module_waits(array $row): bool
{
    return $row['state'] === 'unknown' && ($row['settled_at'] === null || strtotime(mp_bd_action_confirmed($row)[0] . ' UTC') > time() - MP_BD_AGENT_MODULE_WAIT);
}

/** Bitdefender was installed again after this moment, so an uninstall before it is over. */
function mp_bd_agent_installed_since(PDO $pdo, int $agentId, string $at): bool
{
    $latest = bd_deploy_latest_for_agent($pdo, $agentId);
    if ($latest !== null && $latest['state'] === 'succeeded' && $latest['created_at'] > $at) return true;
    // One that was paid for has a table of its own.
    return $pdo->query("SELECT 1 FROM information_schema.tables WHERE table_schema=DATABASE() AND table_name='customer_security_installations'")->fetchColumn() !== false
        && tenant_query($pdo, "SELECT 1 FROM customer_security_installations WHERE tenant_id = ? AND agent_id = ? AND state = 'installed' AND created_at > ? LIMIT 1", [tenant_require(), $agentId, $at])->fetchColumn() !== false;
}

/** An uninstall that was sent, or may have been. A second one is never sent. */
function mp_bd_agent_uninstall_sent(?array $row): bool
{
    return $row !== null && !in_array($row['state'], ['refused', 'failed'], true);
}

/** Our Agent did not find the program on the computer any more. That is what decides: Bitdefender may never confirm it. */
function mp_bd_agent_removed(array $known): bool
{
    return mp_bd_agent_uninstall_sent($known['uninstall']) && ($known['removal']['step'] ?? '') === 'removed';
}

/** Since when the program is gone, by our Agent or else by Bitdefender. Null: neither says so. $work: the check after this uninstall */
function mp_bd_agent_uninstall_over(array $row, ?array $work): ?int
{
    return match (true) {
        mp_bd_agent_removed(['uninstall' => $row, 'removal' => $work]) => strtotime($work['ended_at'] . ' UTC'),
        $row['state'] === 'done' => strtotime(mp_bd_action_confirmed($row)[0] . ' UTC'),
        default => null,
    };
}

/** Bitdefender has it, or is about to, or the program is gone: then nobody asks about the computer itself. */
function mp_bd_agent_gone(array $known): bool
{
    $row = $known['uninstall'];
    return mp_bd_agent_uninstall_sent($row) && (mp_bd_action_open($row) || $row['state'] === 'done' || mp_bd_agent_removed($known));
}

/** The uninstall was sent, or may have been, and our Agent has not found the last word on it yet. */
function mp_bd_agent_checking(array $known): bool
{
    $row = $known['uninstall'];
    if ($row === null || !in_array($row['state'], ['running', 'unknown', 'done'], true)) return false;
    return $known['removal'] === null ? strtotime($row['created_at'] . ' UTC') >= time() - MP_BD_UNINSTALL_FOLLOW_SECONDS : $known['removal']['ended_at'] === null;
}

/** The work goes on within seconds. One that waits for something is for the background job. */
function mp_bd_agent_work_moves(?array $work): bool
{
    return $work !== null && $work['ended_at'] === null && $work['reason'] === '';
}

/** After how many seconds the page asks again, or null when nothing here changes by itself soon. */
function mp_bd_agent_again(array $known, int $userId): ?int
{
    $seconds = [];
    foreach (['module', 'uninstall'] as $part) if ($known[$part] !== null && mp_bd_action_open($known[$part])) $seconds[] = $known[$part]['state'] === 'running' ? 5 : 30;
    // Bitdefender may take a day over an uninstall. After the first minutes nobody watches every second of it.
    if ($known['uninstall'] !== null && mp_bd_action_open($known['uninstall']) && (mp_bd_agent_removed($known) || strtotime($known['uninstall']['created_at'] . ' UTC') < time() - 300)) {
        $seconds[array_key_last($seconds)] = 60;
    }
    // Only the person who asked can move the work on from here. For others the background job does.
    foreach (['logs', 'removal'] as $part) if (mp_bd_agent_work_moves($known[$part])) $seconds[] = (int)$known[$part]['requested_by'] === $userId ? 10 : 30;
    // Someone may be waiting for "Removed". That asks nobody but Milepost itself.
    if (mp_bd_agent_checking($known)) $seconds[] = 60;
    return $seconds === [] ? null : min($seconds);
}

/** Something is under way at Bitdefender or on the computer. Until it is over, only that is asked for. */
function mp_bd_agent_waiting(array $known): bool
{
    return mp_bd_isolation_waiting($known['module']) || (mp_bd_isolation_waiting($known['uninstall']) && !mp_bd_agent_removed($known)) || mp_bd_agent_work_moves($known['logs']) || mp_bd_agent_work_moves($known['removal']);
}

/* ── What may be asked for ── */

/** The client's plan at Bitdefender, asked only when switching EDR on depends on it. Null when it is not known. */
function mp_bd_agent_plan(string $slug, string $customer, array $raw, array $modules): ?string
{
    if ((array_column($modules, 'state', 'name')['edr_sensor'] ?? '') !== 'disabled') return null;
    $config = mp_bd_provision_config($raw);
    if ($config === null || !mp_security_gateway_tenant_allowed($slug, $config)) return null;
    $read = mp_bd_subscription_read($slug, $customer, $config);
    return $read['ok'] ? $read['data']['subscription']['protection_model'] : null;
}

/** The modules on this computer and what may be done with each. $live is Bitdefender's answer of just now. */
function mp_bd_agent_offer(array $live, array $agent, ?string $plan): array
{
    return mp_bd_modules_offer($live['modules'], $plan, mp_bd_isolation_server($live, $agent), $live['can']['set_module']);
}

/** One value for how all modules are, for the form: a change is sent only for what the person saw. */
function mp_bd_agent_seen(array $modules): string
{
    return hash('sha256', json_encode(array_column($modules, 'state', 'name'), JSON_THROW_ON_ERROR));
}

/** Why this computer can't be uninstalled now, or ''. $check: mp_bd_uninstall_check() of just now. */
function mp_bd_agent_uninstall_refusal(array $live, array $agent, array $check, ?array $row): string
{
    return match (true) {
        mp_bd_agent_uninstall_sent($row) => 'Milepost already asked Bitdefender to uninstall it, and never asks twice. Look in GravityZone.',
        !$check['ok'] => mp_bd_uninstall_reason_text($check['reason'], $check['replacement']['name'] ?? null),
        mp_bd_isolation_server($live, $agent) => mp_bd_uninstall_reason_text('server'),
        $live['can']['uninstall'] !== '' => mp_bd_action_reason_text($live['can']['uninstall'], 'uninstall'),
        default => '',
    };
}

/** For the form: whether the computer has an included place, who is to take it over, and which computers it warned about. An uninstall is sent only for what the person saw. */
function mp_bd_agent_successor(array $check): string
{
    return ($check['place'] ? 'place:' . ($check['replacement']['agent_id'] ?? '') : 'none')
        . (($check['doubts'] ?? []) === [] ? '' : ':' . hash('sha256', json_encode($check['doubts'], JSON_THROW_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE)));
}

/** The exact form, from this session, for a part that is switched on: which request it is, or null. */
function mp_bd_agent_form(array $post, array $session, array $parts): ?string
{
    [$part, $fields] = match ($post['action'] ?? null) {
        'module_change' => ['modules', ['form', 'client', 'record', 'computer_name', 'module', 'enabled', 'seen']],
        'logs' => ['logs', ['client', 'record', 'last']],
        'uninstall' => ['uninstall', ['form', 'client', 'record', 'computer_name', 'typed_name', 'successor']],
        default => ['', []],
    };
    if (!in_array($part, $parts, true) || !mp_security_gateway_keys_exact($post, ['csrf', 'action', ...$fields])) return null;
    foreach ($post as $value) if (!is_string($value)) return null;
    if (!is_string($session['csrf'] ?? null) || !hash_equals($session['csrf'], $post['csrf'])
        || (isset($post['form']) && !mp_bd_action_form_valid($post['form']))
        || ($part === 'modules' && (!in_array($post['module'], MP_BD_CONTROL_MODULES, true) || !in_array($post['enabled'], ['0', '1'], true)))) return null;
    return $post['action'];
}

/** Why a submitted change is not sent, or null. $live and $plan are Bitdefender's answers of just now. */
function mp_bd_agent_refusal(array $live, array $agent, ?string $plan, array $post): ?string
{
    $computer = $live['computer'];
    if ($post['record'] !== $computer['endpoint_ref']) return MP_BD_AGENT_MOVED;
    if (strcasecmp($computer['name'], $post['computer_name']) !== 0) return MP_BD_ACTION_REASONS['computer_changed'] . ' Nothing was sent.';
    if ($post['action'] === 'uninstall') {
        return strcasecmp(trim($post['typed_name']), $computer['name']) === 0 ? null : "The name you typed is not {$computer['name']}. Nothing was sent.";
    }
    if (!hash_equals(mp_bd_agent_seen($live['modules']), $post['seen'])) return 'By now the modules at Bitdefender are not as you saw them. Nothing was sent. Look at them again before you change one.';
    $row = mp_bd_agent_offer($live, $agent, $plan)[$post['module']];
    return $row['offer'] === ($post['enabled'] === '1' ? 'on' : 'off') ? null : ($row['why'] ?: 'This change is not possible now.') . ' Nothing was sent.';
}

/** Begin a collection of logs. $last: the newest one of this client that the person saw, so the same form never begins a second. A sentence when it did not begin, or null. */
function mp_bd_agent_logs_begin(PDO $pdo, array $user, array $agent, string $last): ?string
{
    $latest = mp_bd_agent_work_latest($pdo, (int)$agent['id'], 'logs');
    if ($latest !== null && (int)$latest['client_id'] !== (int)$agent['client_id']) $latest = null;   // the page does not show that one
    if ($last !== (string)(int)($latest['id'] ?? 0)) return 'Someone already began to collect the logs. Nothing was started twice.';
    $begun = mp_bd_agent_work_start($pdo, $user, $agent, 'logs');
    return match (true) {
        $begun['ok'] => null,
        $begun['reason'] === 'busy' => 'The logs are being collected already. Nothing was started twice.',
        default => 'The logs were not collected. ' . MP_BD_AGENT_WORK_REASONS[$begun['reason']],
    };
}

/* ── What the page says ── */

function mp_bd_agent_time(string $at): string
{
    return mp_bd_workspace_time(gmdate('Y-m-d\TH:i:s\Z', (int)strtotime($at . ' UTC')));
}

function mp_bd_agent_size(int $bytes): string
{
    return $bytes < 1048576 ? max(1, (int)ceil($bytes / 1024)) . ' KB' : number_format($bytes / 1048576, $bytes < 104857600 ? 1 : 0) . ' MB';
}

/** Where a collection stands, or how it ended. $collect: the change at Bitdefender it belongs to. */
function mp_bd_agent_logs_text(array $work, ?array $collect): string
{
    $why = $work['reason'] === '' ? '' : MP_BD_AGENT_WORK_REASONS[$work['reason']];
    if (in_array($work['reason'], ['collect_failed', 'collect_refused', 'collect_unknown'], true) && isset(MP_BD_ACTION_REASONS[$collect['reason'] ?? ''])) $why .= ' ' . MP_BD_ACTION_REASONS[$collect['reason']];
    return match (true) {
        $work['step'] === 'ready' => 'Milepost has the logs.',
        $work['step'] === 'too_big' => 'The file with the logs is too big for Milepost to copy. The limit is 100 MB.',
        $work['step'] === 'failed' => "Milepost did not get the logs. $why",
        $why !== '' => "$why Milepost goes on by itself; you can leave this page.",
        $work['step'] !== 'collect' => MP_BD_AGENT_WORK_STEPS[$work['step']],
        // Bitdefender does it only once it has the request, and the computer only once it has picked it up.
        $collect === null => 'Milepost asks Bitdefender to collect its logs.',
        in_array($collect['state'], ['sending', 'unknown'], true) => 'Milepost asked Bitdefender to collect its logs, and is finding out whether it accepted that.',
        $collect['state'] === 'done' => 'Bitdefender has collected its logs. Milepost gets the file next.',
        // It doesn't always say how far it is.
        default => ($collect['reason'] === 'no_lookup' ? "Milepost can't get news about this from Bitdefender right now, and goes on trying. The last it heard: " : '')
            . match (json_decode((string)$collect['result_json'], true)['progress'] ?? '') {
            'queued' => 'Bitdefender has the request. It begins when the computer picks it up.',
            'working' => MP_BD_AGENT_WORK_STEPS['collect'],
            default => 'Bitdefender has the request. It has not said yet whether the computer began.',
        },
    };
}

/** What our own Agent found on the computer after an uninstall. */
function mp_bd_agent_removal_text(array $row, ?array $work): string
{
    if ($work === null) {
        return match (true) {
            $row['state'] === 'sending' => "Milepost's Agent checks once the uninstall was sent.",
            mp_bd_agent_checking(['uninstall' => $row, 'removal' => null]) => "Milepost's Agent has not checked yet. It checks within the next few minutes; you can leave this page.",
            default => 'Not checked. Look on the computer itself.',
        };
    }
    return match (true) {
        $work['step'] === 'removed' => "Removed. Milepost's Agent looked on " . mp_bd_agent_time($work['ended_at']) . ' and did not find Bitdefender there any more.',
        $work['step'] === 'not_confirmed' => 'Not confirmed. ' . MP_BD_AGENT_WORK_REASONS[$work['reason']] . ' Look on the computer itself.',
        $work['reason'] === 'offline' => 'Waiting for this computer: it is off, or not connected to Milepost. Milepost checks by itself when it is back; you can leave this page.',
        $work['reason'] !== '' => MP_BD_AGENT_WORK_REASONS[$work['reason']] . ' Milepost looks again by itself; you can leave this page.',
        default => MP_BD_AGENT_WORK_STEPS['check'],
    };
}

/** The last thing that is not over yet, for the page of the computer, or ''. */
function mp_bd_agent_open_text(array $known): string
{
    $open = [];
    foreach (['module', 'uninstall'] as $part) if ($known[$part] !== null && mp_bd_action_open($known[$part]) && ($part === 'module' || !mp_bd_agent_removed($known))) $open[$known[$part]['created_at'] . $part] = mp_bd_action_text($known[$part]);
    if ($known['logs'] !== null && $known['logs']['ended_at'] === null) $open[$known['logs']['created_at'] . 'logs'] = "Bitdefender's logs: " . mp_bd_agent_logs_text($known['logs'], $known['collect']);
    if (mp_bd_agent_checking($known)) {
        $open[($known['removal']['created_at'] ?? $known['uninstall']['settled_at'] ?? $known['uninstall']['created_at']) . 'removal'] = 'Uninstall Bitdefender: ' . mp_bd_agent_removal_text($known['uninstall'], $known['removal']);
    }
    ksort($open);
    return $open === [] ? '' : end($open);
}

/** The card on the page of a computer, for administrators. It asks nobody. */
function mp_bd_agent_card(array $agent, array $known, array $parts): void
{
    $can = array_intersect_key(['modules' => 'see its modules', 'logs' => 'collect logs', 'uninstall' => 'uninstall'], array_flip($parts));
    $line = mp_bd_agent_open_text($known);
    ?>
  <section class="card" id="bitdefender-agent">
    <h3>Bitdefender on this computer</h3>
    <p<?= $line === '' ? ' class="muted small"' : '' ?>><?= e($line !== '' ? $line : ucfirst(implode(', ', $can)) . '.') ?></p>
    <p><a class="btn-ghost" href="<?= e(mp_bd_agent_page_url((int)$agent['id'])) ?>">Open Bitdefender on this computer</a></p>
  </section>
<?php
}

/**
 * The section of the page. It comes at once without Bitdefender's answer, and the page's script asks for it again with it.
 *
 * @param array{agent:array,parts:list<string>,record:array{ref:?string,why:string},known:array,live:?array,refusal:?string,plan:?string,check:?array,logs_refusal:string,asking:bool,user:int,csrf:string,now:int} $m
 *   live: what Bitdefender says now, empty while something is under way, null when it was not asked; refusal: why it could not be asked
 */
function mp_bd_agent_render(array $m): void
{
    ['agent' => $agent, 'known' => $known, 'parts' => $parts] = $m;
    $url = mp_bd_agent_page_url((int)$agent['id']);
    $again = mp_bd_agent_again($known, $m['user']);
    $gone = mp_bd_agent_gone($known);
    ?>
  <section id="bd-agent"<?php if ($m['asking'] || $again !== null): ?> data-bd-action-src="<?= e($url . '&client=' . (int)$agent['client_id'] . '&fragment=1') ?>"<?php endif; ?><?php if ($again !== null): ?> data-bd-again="<?= $again ?>"<?php endif; ?>>
    <?php if ($m['asking'] && $m['record']['ref'] !== null): ?>
    <div class="bd-package"><p data-bd-status>Asking Bitdefender about this computer. This can take a minute…</p>
    <noscript><a class="btn-primary" href="<?= e($url . '&live=1') ?>">Show it</a></noscript></div>
    <?php else: ?>
    <?php if ($m['refusal'] !== null): ?><p class="bd-notice" role="alert"><?= e($m['refusal']) ?></p><p><a class="btn-ghost" href="<?= e($url) ?>">Try again</a></p>
    <?php elseif ($m['record']['ref'] === null && !$gone): ?><p class="bd-notice"><?= e($m['record']['why']) ?></p><?php endif; ?>
    <?php
        // Without the program there is nothing to switch, and no logs to collect. Logs that are here already stay.
        $shown = ['modules' => !$gone && $m['record']['ref'] !== null, 'logs' => $known['logs'] !== null || (!$gone && $m['record']['ref'] !== null),
            'uninstall' => $known['uninstall'] !== null || $m['record']['ref'] !== null];
        foreach ($parts as $part) {
            if (!$shown[$part]) continue;
            echo '    <div class="bd-package">', "\n";
            match ($part) {
                'modules' => mp_bd_agent_modules_render($m),
                'logs' => mp_bd_agent_logs_render($m),
                'uninstall' => mp_bd_agent_uninstall_render($m),
            };
            echo "    </div>\n";
        }
    ?>
    <?php endif; ?>
  </section>
<?php
}

/** Instead of the section, when the computer belongs to another client than the page says that is open. */
function mp_bd_agent_moved_render(int $agentId): void
{
    ?>
  <section id="bd-agent"><p class="bd-notice" role="alert">By now this computer belongs to another client.</p>
    <p><a class="btn-ghost" href="<?= e(mp_bd_agent_page_url($agentId)) ?>">Open the page again</a></p></section>
<?php
}

/** Under a heading that has nothing else, while Bitdefender can't be asked. */
function mp_bd_agent_unread_render(array $m): void
{
    if ($m['refusal'] !== null) echo '    <p class="bd-help">Milepost shows this when Bitdefender answers. Press Try again above.</p>', "\n";
}

/** The beginning of a form: the request, and the record and name of the computer the person sees. */
function mp_bd_agent_form_start(array $m, string $action): void
{
    ?>
      <form method="post" action="<?= e(mp_bd_agent_page_url((int)$m['agent']['id'])) ?>" data-bd-action-form>
        <input type="hidden" name="csrf" value="<?= e($m['csrf']) ?>">
        <input type="hidden" name="form" value="<?= e(mp_bd_action_form()) ?>">
        <input type="hidden" name="action" value="<?= e($action) ?>">
        <input type="hidden" name="client" value="<?= (int)$m['agent']['client_id'] ?>">
        <input type="hidden" name="record" value="<?= e($m['live']['computer']['endpoint_ref']) ?>">
        <input type="hidden" name="computer_name" value="<?= e($m['live']['computer']['name']) ?>">
<?php
}

function mp_bd_agent_modules_render(array $m): void
{
    ['known' => ['module' => $row, 'earlier_module' => $earlier], 'live' => $live] = $m;
    echo "    <h2>Modules</h2>\n";
    $modules = ($live ?? []) === [] ? [] : mp_bd_agent_offer($live, $m['agent'], $m['plan']);
    if ($earlier !== null) mp_bd_agent_module_result($earlier, $modules);
    if ($row !== null) mp_bd_agent_module_result($row, $modules, $earlier !== null);
    if ($live === null) {
        if ($row === null) mp_bd_agent_unread_render($m);
        return;
    }
    if ($live === []) {
        echo '    <p class="bd-help">The list of modules comes back when the work on this page is over. The page updates by itself; you can leave it and come back.</p>', "\n";
        return;
    }
    $seen = mp_bd_agent_seen($live['modules']);
    // Milepost takes no second change of a module while it doesn't know what came of the first.
    $held = $row !== null && mp_bd_action_open($row);
    // One reason for the whole list is said once, above it. When it is the reason for every module that could be changed, there is no column for changes.
    $unsafe = MP_BD_ACTION_REASONS['modules_unreadable'];
    $reasons = array_column(array_intersect_key($modules, MP_BD_MODULES_EFFECT), 'why');
    $column = array_diff($reasons, [$unsafe]) !== [];
    $offered = array_filter($modules, static fn(array $module): bool => $module['offer'] !== null);
    if (in_array($unsafe, $reasons, true)) {
        // While one module is off, that one can be switched on: the change removes nothing else.
        echo '    <p class="bd-notice">', $offered === [] || $held ? e($unsafe) : 'Here you can only switch <a href="#bd-module-' . e(array_key_first($offered)) . '">' . e(reset($offered)['label'])
            . '</a> on. It is off, and changing any other module from here could remove it. To change another module, use Reconfigure agent in GravityZone: it can add or remove single modules.', "</p>\n";
    }
    if ($held && $offered !== []) echo '    <p class="bd-help">Milepost does not know yet whether the change above was done. You can change a module again when it does.</p>', "\n";
    ?>
    <p class="bd-help">What Bitdefender reported at <?= gmdate('H:i', $m['now']) ?> UTC for <?= e($live['computer']['name']) ?>.<?= in_array('disabled', array_column($modules, 'state'), true) ? ' Off can also mean that a module is not installed.' : '' ?></p>
    <div class="bd-table-scroll bd-computer-directory"><table id="bd-modules"<?= $column ? '' : ' class="bd-modules-short"' ?>>
      <thead><tr><th scope="col">Module</th><th scope="col">State</th><?php if ($column): ?><th scope="col">Change</th><?php endif; ?></tr></thead>
      <tbody>
      <?php foreach ($modules as $name => $module): ?>
      <tr><td data-label="Module"><strong><?= e($module['label']) ?></strong></td>
        <td data-label="State"><span class="tag<?= $module['state'] === 'enabled' ? ' tag-st-resolved' : '' ?>"><?= MP_BD_AGENT_STATES[$module['state']] ?></span></td><?php if ($column): ?>
        <td><?php if ($module['offer'] === null || $held): ?><p class="bd-help"><?= e(match (true) {
            $module['offer'] !== null => 'Waiting for the change above.',
            $module['why'] === $unsafe => "Can't be changed here now. Change it in GravityZone.",
            default => $module['why'],
        }) ?></p>
        <?php else: $on = $module['offer'] === 'on'; ['sentences' => $sentences] = mp_bd_module_review($live['modules'], $name, $on); ?>
        <details id="bd-module-<?= e($name) ?>"><summary id="bd-why-<?= e($name) ?>">Switch <span class="sr-only"><?= e($module['label']) ?></span> <?= $on ? 'on' : 'off' ?>…</summary>
          <p><strong><?= e($module['label']) ?>: <?= MP_BD_AGENT_STATES[$module['state']] ?> → <?= $on ? 'On' : 'Off' ?>.</strong> Milepost asks Bitdefender to change only this module. Afterwards this page shows what Bitdefender reports.</p>
          <ul><?php foreach ($sentences as $sentence): ?><li><?= e($sentence) ?></li><?php endforeach; ?></ul>
<?php mp_bd_agent_form_start($m, 'module_change'); ?>
        <input type="hidden" name="module" value="<?= e($name) ?>">
        <input type="hidden" name="enabled" value="<?= $on ? '1' : '0' ?>">
        <input type="hidden" name="seen" value="<?= e($seen) ?>">
        <div class="bd-mapping-actions"><button class="<?= $on ? 'btn-primary' : 'btn-danger' ?>" type="submit" id="bd-switch-<?= e($name) ?>">Switch <?= e($module['label']) ?> <?= $on ? 'on' : 'off' ?></button></div>
      </form></details>
        <?php endif; ?></td><?php endif; ?></tr>
      <?php endforeach; ?>
      </tbody></table></div>
<?php
}

/** The last change of a module, and what Bitdefender reported before and after it. $modules: what is offered now, empty when that is not known. $waits: an earlier one can still hold others back. */
function mp_bd_agent_module_result(array $row, array $modules, bool $waits = false): void
{
    // Nobody is told to ask again for what this page would refuse.
    $unsafe = ($modules[json_decode($row['request_json'], true)['module']]['why'] ?? '') === MP_BD_ACTION_REASONS['modules_unreadable'];
    $text = $row['state'] === 'refused' && $row['reason'] === 'in_progress' && ($unsafe || !$waits)
        ? mp_bd_action_words($row)['label'] . ': not done. ' . MP_BD_AGENT_MODULE_WAITED . ($unsafe ? '' : ' ' . MP_BD_AGENT_MODULE_REPEAT) : mp_bd_action_text($row);
    if (mp_bd_action_open($row)) {
        echo '    <p class="bd-notice" role="status">', e(mp_bd_action_text($row)), "</p>\n";
        return;
    }
    echo '    <p', $row['state'] === 'done' ? '' : ' class="bd-notice"', ' role="status">', e($text), ' Asked for by ', e($row['requested_name']), ', ', e(mp_bd_agent_time($row['created_at'])), ".</p>\n";
    if (!$unsafe && mp_bd_agent_module_waits($row)) echo "    <p class=\"bd-help\">If the list doesn't show this change, ask for the same one again: ", e(mp_bd_action_words($row)['label']), ". Until Bitdefender shows it, for up to 30 days, another module can be refused here, because this change may still be carried out.</p>\n";
    $result = json_decode((string)$row['result_json'], true);
    [$before, $after] = [$result['before']['modules'] ?? [], $result['after']['modules'] ?? []];
    if ($before === [] || $after === []) return;
    $asked = json_decode($row['request_json'], true)['module'];
    $labels = mp_bd_module_labels();
    $line = static fn(string $name): string => $labels[$name] . ': ' . MP_BD_AGENT_STATES[$before[$name]] . ' → ' . MP_BD_AGENT_STATES[$after[$name]];
    $changed = array_keys(array_diff_assoc($after, $before));
    $others = array_values(array_diff($changed, [$asked]));
    echo '    <p class="bd-help">Bitdefender reported before and after: ', e(in_array($asked, $changed, true) ? $line($asked) : $labels[$asked] . ': ' . MP_BD_AGENT_STATES[$after[$asked]] . ', not changed'), ".</p>\n";
    if ($others !== []) echo '    <p class="bd-notice"><strong>Changed too, although nobody asked for it:</strong> ', e(implode('; ', array_map($line, $others))), ". If that is not wanted, change it back in GravityZone.</p>\n";
}

/** The button for a file that this person may download. */
function mp_bd_agent_download_render(array $file, string $csrf, string $id): void
{
    ?>
    <form method="post" action="file_transfer_api.php" id="<?= e($id) ?>">
      <input type="hidden" name="action" value="download">
      <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
      <input type="hidden" name="transfer" value="<?= (int)$file['id'] ?>">
      <div class="bd-mapping-actions"><button class="btn-primary" type="submit">Download <?= e($file['file_name']) ?> (<?= e(mp_bd_agent_size((int)$file['file_bytes'])) ?>)</button></div>
    </form>
    <p class="bd-help">You can download it until <?= e(mp_bd_workspace_time(gmdate('Y-m-d\TH:i:s\Z', ft_deadline($file)))) ?>. Then Milepost deletes it.</p>
<?php
}

function mp_bd_agent_logs_render(array $m): void
{
    ['known' => ['logs' => $work, 'collect' => $collect, 'file' => $file, 'who' => $who], 'live' => $live] = $m;
    $path = $work === null || $work['file_name'] === null ? '' : MP_BD_LOG_FOLDER . '\\' . $work['file_name'];
    $size = $work === null || $work['file_bytes'] === null ? '' : mp_bd_agent_size((int)$work['file_bytes']);
    $until = $file === null ? 0 : ft_deadline($file);
    $here = $file !== null && in_array($file['state'], ['ready', 'downloaded'], true) && $until > $m['now'];
    // The only copy is the one on the computer, and another collection deletes it.
    $left = $path !== '' && in_array($work['step'], ['too_big', 'failed'], true) && !in_array($work['reason'], ['no_file', 'empty_file'], true);
    echo "    <h2>Bitdefender's logs</h2>\n";
    if ($work !== null) {
        $over = $work['step'] === 'ready' && !$here;
        echo '    <p class="bd-notice" role="status">', e($over ? 'Milepost had the logs and deleted them after 24 hours. Collect them again if you still need them.' : mp_bd_agent_logs_text($work, $collect)), "</p>\n";
        echo '    <p class="bd-help">Asked for by ', e($who), ', ', e(mp_bd_agent_time($work['created_at'])), ".</p>\n";
        if ($here && !ft_enabled()) { ?>
    <p><?= e(MP_BD_AGENT_WORK_REASONS['transfers_off']) ?> The file can't be downloaded until it is on again.</p>
        <?php } elseif ($here && (int)$file['requester_id'] === $m['user']) { ?>
<?php mp_bd_agent_download_render($file, $m['csrf'], 'bd-logs-download'); ?>
        <?php } elseif ($here) { ?>
    <p>Only <?= e($who) ?> can download it, until <?= e(mp_bd_workspace_time(gmdate('Y-m-d\TH:i:s\Z', $until))) ?>. Ask <?= e($who) ?> for the file, or collect the logs again yourself.</p>
        <?php }
        if ($left) { ?>
    <p>Milepost's Agent found this file on the computer: <code><?= e($path) ?></code> (<?= e($size) ?>).</p>
    <p>You can copy it yourself in a remote session. Copy it first: collecting the logs again deletes this file from the computer.</p>
        <?php }
        if ($work['step'] === 'ready' && $work['reason'] === 'copy_left') { ?>
    <p>A copy is still on the computer, because it could not be deleted: <code><?= e($path) ?></code>. Delete it there, or collect the logs again: that empties the folder.</p>
        <?php }
        $earlier = $m['known']['earlier'];
        if ($earlier !== null && ft_deadline($earlier) > $m['now'] && ft_enabled()) { ?>
    <p>The logs you collected before are still here too:</p>
<?php mp_bd_agent_download_render($earlier, $m['csrf'], 'bd-logs-earlier'); ?>
        <?php }
        if ($work['ended_at'] === null) return;
    }
    if ($live === null && $work === null) mp_bd_agent_unread_render($m);
    if ($live === null || mp_bd_agent_gone($m['known'])) return;
    // A computer that is off is no obstacle: the collection waits for it.
    $why = match (true) {
        $m['logs_refusal'] !== '' => MP_BD_AGENT_WORK_REASONS[$m['logs_refusal']] . ' Without that Milepost can\'t get the logs.',
        $live === [] => 'You can collect them when Bitdefender is done with the change above.',
        !in_array($live['can']['collect_logs'], ['', 'computer_offline'], true) => mp_bd_action_reason_text($live['can']['collect_logs']),
        default => '',
    };
    if ($why !== '') {
        echo '    <p class="bd-help">', e($why), "</p>\n";
        return;
    }
    ?>
    <?php if ($work === null): ?><p>Bitdefender's support asks for these logs. Bitdefender collects them on the computer, and Milepost brings you the file. The person at the computer can go on working.</p><?php endif; ?>
    <?php if ($live['can']['collect_logs'] === 'computer_offline'): ?><p>Bitdefender says that the computer is offline now, so it begins when it is back.</p><?php endif; ?>
    <form method="post" action="<?= e(mp_bd_agent_page_url((int)$m['agent']['id'])) ?>" id="bd-logs-start" data-bd-action-form>
      <input type="hidden" name="csrf" value="<?= e($m['csrf']) ?>">
      <input type="hidden" name="action" value="logs">
      <input type="hidden" name="client" value="<?= (int)$m['agent']['client_id'] ?>">
      <input type="hidden" name="record" value="<?= e($live['computer']['endpoint_ref']) ?>">
      <input type="hidden" name="last" value="<?= (int)($work['id'] ?? 0) ?>">
      <div class="bd-mapping-actions"><button class="<?= $here || $left ? 'btn-ghost' : 'btn-primary' ?>" type="submit" id="bd-collect-logs">Collect the logs<?= $work === null ? '' : ' again' ?></button></div>
    </form>
<?php
}

function mp_bd_agent_uninstall_render(array $m): void
{
    ['agent' => $agent, 'known' => ['uninstall' => $row, 'removal' => $removal], 'live' => $live, 'check' => $check] = $m;
    $client = (int)$agent['client_id'];
    echo "    <h2>Uninstall Bitdefender</h2>\n";
    if (mp_bd_agent_uninstall_sent($row)) {
        $done = $row['state'] === 'done';
        $removed = mp_bd_agent_removed($m['known']);
        $other = $check['replacement'] ?? null;
        // Without the client's list a later installation by hand would not show. In it, it shows by its name until someone links it.
        $over = mp_bd_agent_uninstall_over($row, $removal);
        $back = $over !== null && mp_bd_isolation_back($m['record']['named'] ?? [], (string)$row['target_ref'], $over);
        $sure = ($m['record']['current'] ?? false) && !$back;
        // Nobody looks any more: Bitdefender gave no last word, or our Agent never found the program gone.
        $settled = !$removed && !mp_bd_action_open($row) && !mp_bd_agent_checking($m['known']);
        $when = $removed ? '' : (mp_bd_agent_checking($m['known']) ? 'Once this page says Removed, ' : 'Once you have seen on the computer that it is gone, ');
        // The heading says what this is about already.
        $label = mp_bd_action_words($row)['label'] . ': ';
        $said = mp_bd_action_text($row);
        if (str_starts_with($said, $label)) $said = ucfirst(substr($said, strlen($label)));
        ?>
    <div role="status">
    <h3><?= match (true) {
        $removed => $sure ? '<span class="tag tag-st-resolved">Removed</span>' : '<span class="tag">Was removed</span>',
        in_array($row['state'], ['sending', 'running'], true) => '<span class="tag tag-running">Being uninstalled</span>',
        $settled => '<span class="tag">Removal not confirmed</span>',
        default => '<span class="tag">Removal not confirmed yet</span>',
    } ?></h3>
    <p><strong>At Bitdefender:</strong> <?= e($said) ?></p>
    <p><strong>On the computer:</strong> <?= e(mp_bd_agent_removal_text($row, $removal)) ?></p>
    </div>
    <p class="bd-help">Asked for by <?= e($row['requested_name']) ?>, <?= e(mp_bd_agent_time($row['created_at'])) ?>.</p>
        <?php if ($done || $removed || $settled): ?>
    <p class="bd-notice" role="status"><strong><?= match (true) {
        $back => 'Bitdefender has seen a computer with this name since. If Bitdefender was installed here again, link that record on the page of this computer.',
        !$done && !$removed => "Neither Bitdefender nor Milepost's Agent could confirm that Bitdefender is gone.",
        !$sure => "Milepost has no current list of this client's computers at Bitdefender, so it can't tell whether Bitdefender was installed again since.",
        $removed => 'Bitdefender does not protect this computer any more.',
        default => 'Treat this computer as unprotected from now on.',
    } ?></strong>
      <?php if ($back): ?>
      <?php elseif (($other['state'] ?? '') === 'protected'): ?><?= e(mp_bd_uninstall_reason_text('replacement_protected', $other['name'])) ?>
      <?php elseif ($other !== null): ?><?= $when ?><?= $when === '' ? 'Go' : 'go' ?> on with <a href="<?= e(bd_customer_install_url($client, $other['agent_id'])) ?>">the replacement on <?= e($other['name'] ?: 'the new computer') ?></a>. <?= e(match ($other['state']) {
          'job_created' => 'When that computer shows Protected, press Finish replacement there.',
          'failed' => 'Its installation failed, so the replacement has to be recorded there again first.',
          default => 'Whoever recorded it has to press Install replacement there. If the record has run out, it has to be recorded there again first.',
      }) ?><?php if (!$done && $other['state'] !== 'job_created'): ?> Bitdefender may still list this computer for a while. As long as it does, that can be refused; try again later.<?php endif; ?>
      <?php elseif ($check['place'] ?? false): ?>It can't get the client's included protection back.<?php if ($check['reason'] === 'replacement_first'): ?> Record which computer takes its place: open the installation page of the new computer and press Record replacement.<?php endif; ?>
      <?php else: ?><?= $when ?><a href="<?= e(bd_customer_install_url($client, (int)$agent['id'])) ?>"><?= $when === '' ? 'Install' : 'install' ?> Bitdefender again</a> if it needs protection.<?php endif; ?></p>
        <?php endif;
        return;
    }
    if ($row !== null) echo '    <p class="bd-notice" role="status">', e(mp_bd_action_text($row)), ' (', e(mp_bd_agent_time($row['created_at'])), ', ', e($row['requested_name']), ")</p>\n";
    if ($live === null && $row === null) mp_bd_agent_unread_render($m);
    if ($live === null || $check === null) return;
    if ($live === []) {
        echo '    <p class="bd-help">You can uninstall Bitdefender when the work above is over.</p>', "\n";
        return;
    }
    $why = mp_bd_agent_uninstall_refusal($live, $agent, $check, $row);
    if ($why !== '') { ?>
    <p><?= e($why) ?></p>
        <?php if ($check['reason'] === 'replacement_first'): ?><p><a href="<?= e(mp_bd_workspace_url('computers', $client)) ?>">Computers of this client</a></p><?php endif;
        return;
    }
    $name = $live['computer']['name'];
    $other = $check['replacement'];
    ?>
    <ul>
      <li>Afterwards Bitdefender does not protect <?= e($name) ?> any more. Nothing takes its place by itself.</li>
      <li>The client's bill in Coastmark does not change. It counts computers in Milepost, not Bitdefender.</li>
      <li>You can't take it back here. You can only install Bitdefender again.</li>
      <?php foreach ($check['doubts'] ?? [] as $doubt): $its = $doubt['name'] ?: 'another computer'; ?><li><strong>Staff called a record of <?= e($its) ?> at Bitdefender an old one of this computer. <?= $doubt['paid'] ? 'It has a paid Secure Plus order.' : "It has, or may have, the client's included protection." ?></strong> If both are the same computer, don't uninstall Bitdefender here. Ask 8 West first.</li>
      <?php endforeach; ?>
    </ul>
    <?php if ($check['place'] && $other !== null): ?>
    <p><strong>This computer has the client's included protection.</strong> It can't get it back after this. What comes next:</p>
    <ol>
      <li>Uninstall Bitdefender here, and wait until this page says Removed.</li>
      <li>Whoever recorded the replacement opens <a href="<?= e(bd_customer_install_url($client, $other['agent_id'])) ?>">the installation page of <?= e($other['name'] ?: 'the new computer') ?></a> and presses Install replacement. If the record has run out by then, or the installation failed, the replacement has to be recorded there again first. Anyone who may install can do that.</li>
      <li>When that computer is protected, press Finish replacement there. Only then does the included protection move.</li>
    </ol>
    <?php endif; ?>
<?php mp_bd_agent_form_start($m, 'uninstall'); ?>
        <input type="hidden" name="successor" value="<?= e(mp_bd_agent_successor($check)) ?>">
        <label for="bd-typed-name">Type the computer's name to confirm: <strong><?= e($name) ?></strong></label>
        <input class="bd-typed" id="bd-typed-name" name="typed_name" required autocomplete="off" spellcheck="false">
        <div class="bd-mapping-actions"><button class="btn-danger" type="submit" id="bd-do-uninstall">Uninstall Bitdefender</button></div>
      </form>
<?php
}
