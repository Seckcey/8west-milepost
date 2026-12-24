<?php
declare(strict_types=1);
/**
 * Changes at Bitdefender that a person asks for: the one way to ask, to follow and to tell about them.
 *
 *   mp_bd_action_ask()    writes the row, sends the change once, saves the answer
 *   mp_bd_action_check()  asks what came of an open one; never sends it again
 *   mp_bd_actions_pass()  does the same from the background job, and sends the emails
 *
 * The row exists before anything is sent. When the answer is lost the change is "unknown" until the Gateway, or
 * Bitdefender's own list, says what came of it. A new kind of change of a computer needs an entry in MP_BD_ACTION_KINDS and
 * its switch in the configuration; everything else is the same for all of them.
 */
require_once __DIR__ . '/tenancy.php';
require_once __DIR__ . '/bitdefender_deploy_store.php';
require_once __DIR__ . '/bitdefender_customers.php';
require_once __DIR__ . '/bitdefender_actions_wire.php';
require_once __DIR__ . '/bitdefender_modules.php';
require_once __DIR__ . '/mailer.php';

/** Kind => feature: its switch in the configuration. label: what was asked. done: what came of it; %s is the subject's name. */
const MP_BD_ACTION_KINDS = [
    'isolate' => ['feature' => 'isolation', 'label' => 'Cut off from the network', 'done' => '%s was cut off from the network'],
    'reconnect' => ['feature' => 'isolation', 'label' => 'Reconnect to the network', 'done' => '%s was connected to the network again'],
    'exclusion_add' => ['feature' => 'exclusions', 'label' => 'Exclude an alert', 'done' => '%s was excluded'],
    'exclusion_remove' => ['feature' => 'exclusions', 'label' => 'Remove an exclusion', 'done' => 'This exclusion of %s was removed'],
    // Which module, and on or off, comes from mp_bd_module_words().
    'set_module' => ['feature' => 'modules', 'label' => 'Switch a module', 'done' => '%s: a module was switched'],
    // Neither proves more: whether the program is gone, or which file it is, only our own Agent can tell.
    'uninstall' => ['feature' => 'uninstall', 'label' => 'Uninstall Bitdefender', 'done' => "%s was taken off the client's list at Bitdefender, and Bitdefender made the uninstall task. A computer that is off gets the task later"],
    'collect_logs' => ['feature' => 'logs', 'label' => "Collect Bitdefender's logs", 'done' => "Bitdefender finished collecting its logs on %s. Whether Milepost got the file is on the page of this computer"],
];
/** Without a known outcome after this long, the email says so. */
const MP_BD_ACTION_MAIL_AFTER_SECONDS = 900;
/** After this long nobody asks any more. The Gateway looks for 24 hours; a rule shows in the list soon or not at all. */
const MP_BD_ACTION_GIVE_UP_SECONDS = 90000;
const MP_BD_ACTION_RULE_GIVE_UP_SECONDS = 900;
/** Bitdefender is asked this often whether a computer that was cut off still is. */
const MP_BD_ACTION_HELD_SECONDS = 600;
const MP_BD_ACTION_MAIL_TRIES = 3;
/** The reason of an exclusion that was there already. Nothing was changed, so there is no email. */
const MP_BD_ACTION_ALREADY = 'already_covered';
const MP_BD_ACTION_COLUMNS = 'id, tenant_id, client_id, agent_id, customer_id, kind, subject, target_ref, request_json, idempotency_key, action_ref, open_key,
    state, reason, result_json, requested_by, requested_name, created_at, checked_at, settled_at, held_at, ended_at, mailed_at, mail_claimed_at, mail_tries';

/** The configuration for one kind of change, or null while it is switched off for this tenant. The key is one of its own. */
function mp_bd_actions_config(string $slug, array $raw, string $feature): ?array
{
    $config = ($raw["customer_{$feature}_enabled"] ?? null) === true ? mp_bd_customer_config($raw) : null;
    if ($config === null || !mp_security_gateway_tenant_allowed($slug, $config)) return null;
    $key = $raw['customer_actions_key_id'] ?? null;
    $secret = $raw['customer_actions_hmac_secret'] ?? null;
    if (!is_string($key) || preg_match('/^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$/D', $key) !== 1
        || !is_string($secret) || strlen($secret) < 32 || strlen($secret) > 256 || preg_match('/[\x00-\x1F\x7F]/', $secret) === 1) return null;
    foreach (['', 'action_', 'deploy_', 'customer_mapping_', 'customer_provisioning_'] as $prefix) {
        if ($key === ($raw[$prefix . 'key_id'] ?? '') || hash_equals((string)($raw[$prefix . 'hmac_secret'] ?? ''), $secret)) return null;
    }
    return ['key_id' => $key, 'hmac_secret' => $secret, 'can_mutate' => false] + $config;
}

/** Before the migration ran there is nothing. Any other database error is not "nothing". */
function mp_bd_action_storage_missing(PDOException $e): bool
{
    return (int)($e->errorInfo[1] ?? 0) === 1146;
}

function mp_bd_action_row(PDO $pdo, int $id): ?array
{
    $st = tenant_prepare($pdo, 'SELECT ' . MP_BD_ACTION_COLUMNS . ' FROM bitdefender_actions WHERE tenant_id = :tenant AND id = :id');
    $st->execute(['tenant' => tenant_require(), 'id' => $id]);
    return $st->fetch(PDO::FETCH_ASSOC) ?: null;
}

/** The last change of these kinds that was asked for one computer. */
function mp_bd_action_latest(PDO $pdo, int $agentId, array $kinds, ?string $target = null): ?array
{
    $marks = implode(',', array_map(static fn(int $n): string => ":kind$n", array_keys(array_values($kinds))));
    $bind = ['tenant' => tenant_require(), 'agent' => $agentId];
    foreach (array_values($kinds) as $n => $kind) $bind["kind$n"] = $kind;
    if ($target !== null) $bind['target'] = $target;
    try {
        $st = tenant_prepare($pdo, 'SELECT ' . MP_BD_ACTION_COLUMNS . " FROM bitdefender_actions
            WHERE tenant_id = :tenant AND agent_id = :agent AND kind IN ($marks)" . ($target === null ? '' : ' AND target_ref = :target') . ' ORDER BY id DESC LIMIT 1');
        $st->execute($bind);
        return $st->fetch(PDO::FETCH_ASSOC) ?: null;
    } catch (PDOException $e) {
        if (mp_bd_action_storage_missing($e)) return null;
        throw $e;
    }
}

/** Changes of these kinds that are not settled, the newest first. */
function mp_bd_actions_unsettled(PDO $pdo, array $kinds): array
{
    try {
        $st = tenant_prepare($pdo, 'SELECT ' . MP_BD_ACTION_COLUMNS . ' FROM bitdefender_actions WHERE tenant_id = :tenant AND settled_at IS NULL ORDER BY id DESC LIMIT 50');
        $st->execute(['tenant' => tenant_require()]);
        return array_values(array_filter($st->fetchAll(PDO::FETCH_ASSOC), static fn(array $row): bool => in_array($row['kind'], $kinds, true)));
    } catch (PDOException $e) {
        if (mp_bd_action_storage_missing($e)) return [];
        throw $e;
    }
}

function mp_bd_action_open(array $row): bool
{
    return $row['settled_at'] === null;
}

/** A name for one drawn form, for its hidden field "form". */
function mp_bd_action_form(): string
{
    return bin2hex(random_bytes(16));
}

function mp_bd_action_form_valid(mixed $form): bool
{
    return is_string($form) && preg_match('/^[a-f0-9]{32}$/D', $form) === 1;
}

/**
 * Ask for one change. $spec: kind, client (id, suite_customer_id; null for a rule that names none of ours), agent_id or null, subject (what a person calls it),
 * target_ref (Bitdefender's record or rule, from our own lookup and never from a form), request (what the wire needs beside it), form (mp_bd_action_form(): the
 * form it came with). The same form sent again, from another tab or by reloading, never does it twice: it gets what came of the first.
 *
 * @return array{ok:bool,text:string,row:?array,again?:bool} text is a sentence for the person who asked; again: the form was sent before, so this is an answer of then
 */
function mp_bd_action_ask(PDO $pdo, string $slug, array $raw, array $user, array $spec, ?callable $transport = null): array
{
    $kind = MP_BD_ACTION_KINDS[$spec['kind']] ?? null;
    $config = $kind === null ? null : mp_bd_actions_config($slug, $raw, $kind['feature']);
    $client = $spec['client'];
    if ($config === null || ($client === null ? $spec['kind'] !== 'exclusion_remove' : !mp_bd_customer_uuid_valid($client['suite_customer_id']))) {
        return ['ok' => false, 'text' => 'This is not available for this client. Nothing was changed.', 'row' => null];
    }
    // Reading Bitdefender before this can take a minute. Whoever signed out meanwhile, or is no administrator any more, changes nothing.
    if (!bd_request_still_allowed($pdo, $user, ['admin'])) return ['ok' => false, 'text' => 'You are no longer signed in as an administrator. Nothing was changed.', 'row' => null];
    $key = 'mpa_' . ($spec['form'] ?? mp_bd_action_form());
    $customers = $spec['request']['customers'] ?? [];
    sort($customers);
    $request = json_encode($spec['request'] ?? [], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
    $target = $spec['target_ref'] !== '' ? $spec['target_ref'] : hash('sha256', json_encode([$spec['subject'], $customers], JSON_THROW_ON_ERROR));
    try {
        // Whoever asks must be an active administrator now, not only when they signed in.
        $id = mp_active_tenant_write($pdo, tenant_require(), static function (PDO $tx) use ($spec, $client, $user, $key, $target, $request): int {
            $actor = bd_deploy_current_actor($tx, (int)$user['id'], true);
            if (($actor['role'] ?? '') !== 'admin') return 0;
            tenant_prepare($tx, 'INSERT INTO bitdefender_actions (tenant_id, client_id, agent_id, customer_id, kind, subject, target_ref, request_json,
                    idempotency_key, open_key, state, requested_by, requested_name, created_at)
                VALUES (:tenant, :client, :agent, :customer, :kind, :subject, :target, :request, :key, :open, \'sending\', :user, :name, :now)')
                ->execute(['tenant' => tenant_require(), 'client' => $client === null ? null : (int)$client['id'], 'agent' => $spec['agent_id'], 'customer' => $client['suite_customer_id'] ?? '',
                    'kind' => $spec['kind'], 'subject' => mb_strcut($spec['subject'], 0, 255), 'target' => $spec['target_ref'],
                    'request' => $request, 'key' => $key,
                    'open' => $spec['kind'] . ':' . $target, 'user' => (int)$user['id'],
                    'name' => mb_strcut(trim((string)($user['full_name'] ?? '')) ?: (string)($user['username'] ?? 'An administrator'), 0, 190), 'now' => gmdate('Y-m-d H:i:s')]);
            return (int)$tx->lastInsertId();
        });
    } catch (PDOException $e) {
        if ((int)($e->errorInfo[1] ?? 0) !== 1062) throw $e;
        $st = tenant_prepare($pdo, 'SELECT ' . MP_BD_ACTION_COLUMNS . ' FROM bitdefender_actions WHERE tenant_id = :tenant AND idempotency_key = :key');
        $st->execute(['tenant' => tenant_require(), 'key' => $key]);
        $row = $st->fetch(PDO::FETCH_ASSOC) ?: null;
        if ($row === null) return ['ok' => false, 'text' => 'This was already asked for, and it is not finished yet. Nothing was sent twice.', 'row' => null];
        if ([$row['kind'], $row['target_ref'], (int)$row['agent_id'], $row['request_json']] !== [$spec['kind'], $spec['target_ref'], (int)$spec['agent_id'], $request]) {
            return ['ok' => false, 'text' => 'This form was already used for something else. Nothing was sent. Open the page again.', 'row' => null];
        }
        return ['ok' => !in_array($row['state'], ['refused', 'failed'], true), 'row' => $row, 'again' => true,
            'text' => 'This form was already sent at ' . substr($row['created_at'], 0, 16) . ' UTC, and nothing was sent again. What came of it then: ' . mp_bd_action_text($row)];
    }
    if ($id === 0) return ['ok' => false, 'text' => 'Only an administrator can do this. Nothing was changed.', 'row' => null];
    $row = mp_bd_action_row($pdo, $id);
    audit((int)$user['id'], $spec['agent_id'], 'bitdefender_change_asked', mp_bd_action_audit($row));
    $row = mp_bd_action_apply($pdo, $row, mp_bd_action_send($slug, $config, $row, $transport));
    return ['ok' => !in_array($row['state'], ['refused', 'failed'], true), 'text' => mp_bd_action_text($row), 'row' => $row];
}

/** What came of an open one. A question only, so it also works while the change itself is switched off. */
function mp_bd_action_check(PDO $pdo, string $slug, array $raw, array $row, ?callable $transport = null, ?int $now = null, ?int $seconds = null, ?array $rules = null): array
{
    if (!mp_bd_action_open($row)) return $row;
    // Somebody is sending it at this moment.
    if ($row['state'] === 'sending' && strtotime($row['created_at'] . ' UTC') > ($now ?? time()) - MP_BD_ACTION_SENDING_SECONDS) return $row;
    return mp_bd_action_apply($pdo, $row, mp_bd_action_ask_again($slug, $raw, $row, $transport, $now, $seconds, $rules), $now);
}

/**
 * Save what came of one row (mp_bd_action_send() says what $answer holds). Whoever settles a row writes its audit entry, in the
 * same transaction: the update succeeds once. No answer never replaces what someone else learned meanwhile.
 */
function mp_bd_action_apply(PDO $pdo, array $row, array $answer, ?int $now = null): array
{
    $now ??= time();
    $limit = in_array($row['kind'], MP_BD_COMPUTER_ACTIONS, true) ? MP_BD_ACTION_GIVE_UP_SECONDS : MP_BD_ACTION_RULE_GIVE_UP_SECONDS;
    [$state, $reason, $settled] = match ($answer['outcome']) {
        'answered' => [['requested' => 'running', 'running' => 'running', 'succeeded' => 'done', 'failed' => 'failed', 'unknown' => 'unknown'][$answer['state']], $answer['reason'], $answer['final']],
        'refused' => ['refused', $answer['reason'], true],
        // It is as far as it was, and the page says that this may be old.
        default => $row['state'] === 'running' ? ['running', 'no_lookup', false] : ['unknown', $row['reason'], false],
    };
    if (!$settled && strtotime($row['created_at'] . ' UTC') <= $now - $limit) [$state, $settled] = ['unknown', true];
    $at = gmdate('Y-m-d H:i:s', $now);
    $lost = $answer['outcome'] === 'lost';
    return mp_active_tenant_write($pdo, tenant_require(), static function (PDO $pdo) use ($row, $answer, $state, $reason, $settled, $lost, $at, $now): array {
        $st = tenant_prepare($pdo, 'UPDATE bitdefender_actions SET state = :state, reason = :reason, action_ref = :ref, result_json = :result,
                checked_at = :checked, settled_at = :settled, open_key = CASE WHEN :holds = 1 THEN open_key ELSE NULL END,
                held_at = CASE WHEN :held = 1 THEN :held_at ELSE held_at END
            WHERE tenant_id = :tenant AND id = :id AND settled_at IS NULL' . ($lost ? ' AND state = :was AND action_ref = :was_ref' : ''));
        $st->execute(($lost ? ['was' => $row['state'], 'was_ref' => $row['action_ref']] : []) + ['state' => $state, 'reason' => $reason, 'ref' => ($answer['action_ref'] ?? '') ?: $row['action_ref'],
            'result' => isset($answer['result']) ? json_encode($answer['result'], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR) : $row['result_json'],
            'checked' => $at, 'settled' => $settled ? $at : null, 'holds' => $settled ? 0 : 1,
            'held' => $row['kind'] === 'isolate' && $state === 'done' ? 1 : 0, 'held_at' => $at, 'tenant' => tenant_require(), 'id' => $row['id']]);
        $mine = $st->rowCount() === 1;
        $row = mp_bd_action_row($pdo, (int)$row['id']) ?? $row;
        if ($mine && $settled) {
            // Nobody did this now: it may be noticed by the background job, or while someone else looks. The entry of the request has who asked, and from where.
            mp_audit_write($pdo, tenant_require(), null, $row['agent_id'] === null ? null : (int)$row['agent_id'], 'bitdefender_change_result', mp_bd_action_audit($row), '');
            if ($row['kind'] === 'reconnect' && $row['state'] === 'done') mp_bd_action_isolation_seen($pdo, $row['target_ref'], false, $now, (int)$row['id']);
        }
        return $row;
    });
}

/**
 * Bitdefender's own answer about a computer: it is cut off (or it does not say), or it is not. The rows that say it was cut off follow it. $before:
 * a later request to cut it off is not over because an earlier reconnect worked. An earlier one is, so it holds up no new one, also before its receipt says so.
 */
function mp_bd_action_isolation_seen(PDO $pdo, string $endpoint, bool $isolated, ?int $now = null, ?int $before = null): void
{
    tenant_prepare($pdo, 'UPDATE bitdefender_actions SET ' . ($isolated ? 'held_at' : 'ended_at') . ' = :now' . ($before === null ? '' : ', open_key = NULL') . "
        WHERE tenant_id = :tenant AND target_ref = :target AND kind = 'isolate' AND ended_at IS NULL AND " . ($before === null ? "state IN ('done','unknown') AND settled_at IS NOT NULL" : "state <> 'refused' AND id < :before"))
        ->execute(['now' => gmdate('Y-m-d H:i:s', $now ?? time()), 'tenant' => tenant_require(), 'target' => $endpoint] + ($before === null ? [] : ['before' => $before]));
}

/** The entry has the computer itself. For an exclusion it says which alert and which clients: that is what no longer shows. A long list is cut; the row has all of it. */
function mp_bd_action_audit(array $row): string
{
    $request = json_decode($row['request_json'], true, 16, JSON_THROW_ON_ERROR);
    $others = mp_bd_action_others($request);
    return ($row['client_id'] === null ? '' : 'client=' . (int)$row['client_id'] . ' ') . 'change=' . $row['kind'] . ' state=' . $row['state']
        . (isset($request['module']) ? ' module=' . $request['module'] . ' to=' . ($request['enabled'] ? 'on' : 'off') : '')
        . ($row['reason'] === '' ? '' : ' reason=' . $row['reason']) . ($row['action_ref'] === '' ? '' : ' ref=' . $row['action_ref'])
        . (isset($request['alert']) ? ' alert=' . mp_bd_action_line($request['alert']) . ' for ' . count($request['client_ids']) . (count($request['client_ids']) === 1 ? ' client' : ' clients') . ($others === '' ? '' : " and $others") . ': ' . implode(',', $request['client_ids']) : '');
}

/** Companies in a removed rule that are no client in Milepost: "1 other company", or ''. */
function mp_bd_action_others(array $request): string
{
    $n = $request['other_companies'] ?? 0;
    return $n === 0 ? '' : ($n === 1 ? '1 other company' : "$n other companies");
}

/** The label and the words for one change, as in MP_BD_ACTION_KINDS. For a module they say which one, and on or off. */
function mp_bd_action_words(array $row): array
{
    return $row['kind'] === 'set_module' ? mp_bd_module_words($row) : MP_BD_ACTION_KINDS[$row['kind']];
}

/** What came of a change that worked, as something of then: an email may be late, and by then somebody may have done the opposite. */
function mp_bd_action_done(array $row, string $subject): string
{
    [$at, $theirs] = mp_bd_action_confirmed($row);
    $at = substr($at, 0, 16) . ' UTC';
    return sprintf(mp_bd_action_words($row)['done'], $subject) . '. ' . ($theirs ? "Bitdefender confirmed it at $at." : "Milepost saw it at $at. When Bitdefender confirmed it is not known.");
}

/**
 * When a change was confirmed, in UTC: the receipt's own time, which can be long before Milepost read it. Without that, as for an
 * exclusion, it is when Milepost saw it, and whoever shows it has to say so.
 *
 * @return array{0:string,1:bool} the time, and whether it is the receipt's
 */
function mp_bd_action_confirmed(array $row): array
{
    $at = mp_security_gateway_timestamp(json_decode((string)($row['result_json'] ?? ''), true)['completed_at'] ?? null);
    return $at === null ? [(string)$row['settled_at'], false] : [gmdate('Y-m-d H:i:s', (int)strtotime($at)), true];
}

/** Where one change stands, in one or two sentences. Escape it: the subject comes from a computer or from Bitdefender. */
function mp_bd_action_text(array $row): string
{
    $kind = mp_bd_action_words($row);
    return match ($row['state']) {
        'done' => $row['reason'] === MP_BD_ACTION_ALREADY ? $row['subject'] . ' was already excluded for these clients. Nothing was changed.' : mp_bd_action_done($row, $row['subject']),
        // It takes a name only once, so a rule it did not list yet makes it refuse the next one.
        'refused', 'failed' => $kind['label'] . ($row['reason'] === 'other_modules_changed' ? ': done, but not only that. ' : ': not done. ') . ($row['kind'] === 'exclusion_add' && $row['reason'] === 'refused_by_bitdefender'
            ? 'Bitdefender refused it. The exclusion may already be there: look at the list again in a few minutes.' : mp_bd_action_reason_text($row['reason'], $row['kind'])),
        'unknown' => $kind['label'] . (mp_bd_action_open($row) ? ": it is not known yet whether this was done. Milepost keeps asking, and doesn't send it again."
            : ': Milepost could not find out whether this was done. ' . (isset(MP_BD_ACTION_REASONS[$row['reason']]) ? mp_bd_action_reason_text($row['reason']) : 'Look in GravityZone.')),
        default => $kind['label'] . ': on its way. Bitdefender has not confirmed it yet.' . ($row['reason'] === 'no_lookup' ? " Milepost can't get news about it right now." : ''),
    };
}

/** One sentence for each reason. One that Milepost does not know is never shown. */
function mp_bd_action_reason_text(string $reason, string $kind = ''): string
{
    // A second uninstall would make Bitdefender delete its record for good, so the Gateway sends none.
    if ($kind === 'uninstall' && $reason === 'already_so') return 'An uninstall was already sent, and what came of it is not known. A computer that was off may still do it. Look in GravityZone.';
    // One that nobody knows the outcome of may still come, and another module would undo it. The Gateway takes only the same one again.
    if ($kind === 'set_module' && $reason === 'in_progress') return MP_BD_ACTION_MODULE_WAITS;
    return MP_BD_ACTION_REASONS[$reason] ?? 'It was not accepted, and nothing was changed.';
}

/** One line of plain text for an email: no control or direction-changing characters. */
function mp_bd_action_line(string $text): string
{
    return trim(preg_replace('/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]+/u', ' ', $text) ?? '');
}

/** @param list<string> $clients their names. @return array{0:string,1:string} subject and body */
function mp_bd_action_message(array $row, array $clients, string $baseUrl): array
{
    $kind = mp_bd_action_words($row);
    // Without news it may be done by now.
    [$first, $mark] = match ($row['state'] === 'running' && $row['reason'] === 'no_lookup' ? 'unknown' : $row['state']) {
        'done' => [mp_bd_action_done($row, mp_bd_action_line($row['subject'])), ''],
        // The module itself did change.
        'failed' => $row['reason'] === 'other_modules_changed' ? ['This was done, but not only that. ' . mp_bd_action_reason_text($row['reason']), ' (other modules changed too)']
            : ['This was not done. ' . mp_bd_action_reason_text($row['reason']), ' (not done)'],
        'running' => ['Bitdefender has taken this, but it is not done yet. The computer may be off. Milepost shows what comes of it.', ' (not done yet)'],
        default => ['Milepost could not confirm whether this was done. Look in Milepost or in GravityZone.', ' (not confirmed)'],
    };
    $lines = [$first, '',
        'What: ' . $kind['label'] . ' - ' . mp_bd_action_line($row['subject']),
        (count($clients) > 1 ? 'Clients: ' : 'Client: ') . (implode(', ', array_map('mp_bd_action_line', $clients)) ?: 'not known in Milepost'),
        'Asked for by: ' . mp_bd_action_line($row['requested_name']),
        'Asked for at: ' . $row['created_at'] . ' UTC',
    ];
    $lines[] = '';
    $lines[] = "If nobody on your team did this, check who can sign in to Milepost as an administrator.";
    if ($baseUrl !== '') $lines[] = rtrim($baseUrl, '/') . '/' . ($row['agent_id'] === null ? 'bitdefender_exclusions.php' : (in_array($row['kind'], ['set_module', 'uninstall', 'collect_logs'], true) ? 'bitdefender_agent.php?id=' : 'agent.php?id=') . (int)$row['agent_id']);
    return ['Bitdefender: ' . $kind['label'] . $mark, implode("\n", $lines) . "\n"];
}

/** One email for one change. It is claimed first, so two runs never send it twice; a failed one is tried again later. */
function mp_bd_action_mail(PDO $pdo, array $row, ?callable $send = null, ?int $now = null): string
{
    $now ??= time();
    $tenant = tenant_require();
    $claim = tenant_prepare($pdo, 'UPDATE bitdefender_actions SET mail_claimed_at = :now, mail_tries = mail_tries + 1
        WHERE tenant_id = :tenant AND id = :id AND mailed_at IS NULL AND mail_tries < :tries AND (mail_claimed_at IS NULL OR mail_claimed_at < :stale)');
    $claim->execute(['now' => gmdate('Y-m-d H:i:s', $now), 'tenant' => $tenant, 'id' => $row['id'], 'tries' => MP_BD_ACTION_MAIL_TRIES, 'stale' => gmdate('Y-m-d H:i:s', $now - 240)]);
    if ($claim->rowCount() !== 1) return 'claimed';
    $to = mp_alert_recipients($pdo, $tenant)['email_to'];
    if ($to === []) return 'no_recipients';
    $request = json_decode($row['request_json'], true, 16, JSON_THROW_ON_ERROR);
    $about = $request['client_ids'] ?? array_filter([$row['client_id']]);
    $st = tenant_prepare($pdo, 'SELECT id, name FROM clients WHERE tenant_id = :tenant ORDER BY name, id');
    $st->execute(['tenant' => $tenant]);
    $names = array_intersect_key(array_column($st->fetchAll(PDO::FETCH_ASSOC), 'name', 'id'), array_flip($about));
    [$subject, $body] = mp_bd_action_message($row, array_values(array_filter([...$names, mp_bd_action_others($request)])), (string)cfg('base_url', ''));
    if (!($send ?? 'mailer_send')($to, $subject, $body)) return 'failed';
    tenant_prepare($pdo, 'UPDATE bitdefender_actions SET mailed_at = :now WHERE tenant_id = :tenant AND id = :id')
        ->execute(['now' => gmdate('Y-m-d H:i:s', $now), 'tenant' => $tenant, 'id' => $row['id']]);
    return 'sent';
}

/**
 * The background job's turn for one tenant: send the emails about what is settled, ask about what is open, and tell about that,
 * also when it is late. What was asked about longest ago comes first, so that one that never answers does not keep the others waiting.
 * $now is for tests: every answer is compared with the time it arrives.
 *
 * @return array{checked:int,settled:int,mailed:int}
 */
function mp_bd_actions_pass(PDO $pdo, string $slug, array $raw, int $deadline, ?callable $transport = null, ?callable $send = null, ?int $now = null): array
{
    $count = ['checked' => 0, 'settled' => 0, 'mailed' => 0];
    $left = static fn(): int => intdiv($deadline - hrtime(true), 1_000_000_000);
    $before = static fn(int $seconds): string => gmdate('Y-m-d H:i:s', ($now ?? time()) - $seconds);
    $list = static function (string $where, array $bind, string $order) use ($pdo): array {
        $st = tenant_prepare($pdo, 'SELECT ' . MP_BD_ACTION_COLUMNS . " FROM bitdefender_actions WHERE tenant_id = :tenant AND $where ORDER BY $order LIMIT 50");
        $st->execute(['tenant' => tenant_require()] + $bind);
        return $st->fetchAll(PDO::FETCH_ASSOC);
    };
    $broken = false;   // the mail service, in this run
    $mail = static function (bool $late) use ($pdo, $list, $before, $left, $send, $now, &$count, &$broken): void {
        if ($broken) return;
        $due = $list("mailed_at IS NULL AND mail_tries < " . MP_BD_ACTION_MAIL_TRIES . " AND state <> 'refused' AND reason <> :already AND (settled_at IS NOT NULL" . ($late ? ' OR created_at <= :late' : '') . ')',
            ['already' => MP_BD_ACTION_ALREADY] + ($late ? ['late' => $before(MP_BD_ACTION_MAIL_AFTER_SECONDS)] : []), 'id');
        foreach ($due as $row) {
            if ($left() < 1) break;
            $came = mp_bd_action_mail($pdo, $row, $send, $now);
            if ($came === 'sent') $count['mailed']++;
            if ($came === 'failed') {   // the others would wait for the same mail service
                $broken = true;
                break;
            }
        }
    };
    try {
        $mail(false);
        // Computers first: their receipts come at once. The exclusions are one long read from Bitdefender, for all of them together.
        $rules = null;
        foreach ($list('settled_at IS NULL', [], "kind IN ('exclusion_add','exclusion_remove'), checked_at, id") as $row) {
            if ($rules === null && $left() < 15) break;   // time for the emails about these; a list that is there costs none
            $count['checked']++;
            if (in_array($row['kind'], ['exclusion_add', 'exclusion_remove'], true)) $rules ??= mp_bd_exclusions_read($slug, $raw, $transport, $now, $left() - 10);
            if (!mp_bd_action_open(mp_bd_action_check($pdo, $slug, $raw, $row, $transport, $now, $left() - 10, $rules))) $count['settled']++;
        }
        $mail(true);
        // Someone may have reconnected it in GravityZone, or it was never known whether it is cut off.
        $held = $list("kind = 'isolate' AND state IN ('done','unknown') AND settled_at IS NOT NULL AND ended_at IS NULL AND (held_at IS NULL OR held_at <= :due)",
            ['due' => $before(MP_BD_ACTION_HELD_SECONDS)], 'held_at, id');
        foreach ($held as $row) {
            if ($left() < 5) break;
            $read = mp_bd_control_read($slug, $row['customer_id'], $row['target_ref'], $raw, $transport, $now, $left());
            // No answer changes nothing, and is asked for again after the same time.
            mp_bd_action_isolation_seen($pdo, $row['target_ref'], !$read['ok'] || $read['data']['computer']['isolated'] !== false, $now);
        }
    } catch (PDOException $e) {
        if (!mp_bd_action_storage_missing($e)) throw $e;
    }
    return $count;
}
