<?php
/**
 * What follows an approved memory test (table westy_memory_tests; the scripts and words are in westy_memory_test.php).
 *
 *   sending -> checking                             the computer gave no usable answer, so it is asked whether the test is set
 *   sending -> waiting -> reading -> ended          a person restarted the computer and Windows wrote a result, or none within the time
 *              waiting -> canceling -> ended        nobody restarted it in 7 days, or a technician canceled it
 *
 * The row begins in the transaction that queues the approved script (westy_memory_begin, from mp_job_insert), so it does not
 * depend on the case: that may end or be stopped long before somebody restarts the computer. westy_memory_tick() moves the rows on
 * once a minute. Nothing here restarts a computer, and a computer that is off is no failure: the row waits.
 *
 * While Westy is stopped nothing is sent. The row stays, because ending it would leave a test that nobody cancels. A person can cancel it at any time.
 */
declare(strict_types=1);
require_once __DIR__ . '/tenancy.php';
require_once __DIR__ . '/westy_memory_test.php';
require_once __DIR__ . '/westy_stop.php';

const WESTY_MEMORY_WAIT_SECONDS = 604800;
/** A result can only be missing once somebody signed in, because Windows writes it then. Longer than this nobody waits in any case. */
const WESTY_MEMORY_SIGNED_IN_SECONDS = 86400;
const WESTY_MEMORY_READ_SECONDS = 604800;
const WESTY_MEMORY_GIVE_UP_SECONDS = 7776000;
/** Replies in a row that could not be used, one an hour. While Westy is stopped or the computer is off there are none. */
const WESTY_MEMORY_FAILED_REPLIES = 2160;
const WESTY_MEMORY_MAIL_TRIES = 3;

/** This computer has a test already, or the approval is not a person's. Nothing was sent. */
final class WestyMemoryRefused extends RuntimeException {}
/** Another command has the computer. Everything done in this transaction is undone. */
final class WestyMemoryBusy extends RuntimeException {}

function westy_memory_time(int $at): string { return gmdate('Y-m-d H:i:s', $at); }

function westy_memory_row(PDO $pdo, int $id, bool $lock = false): ?array
{
    return tenant_query($pdo, 'SELECT * FROM westy_memory_tests WHERE tenant_id=? AND id=?' . ($lock ? westy_stop_lock($pdo) : ''), [tenant_require(), $id])->fetch(PDO::FETCH_ASSOC) ?: null;
}

/** The job of a row, as it is now. */
function westy_memory_job(PDO $pdo, array $row): ?array
{
    if ($row['job_id'] === null) return null;
    $q = $pdo->prepare('SELECT j.status, j.picked_at, j.finished_at, j.output, j.payload FROM jobs j JOIN agents a ON a.id=j.agent_id WHERE a.tenant_id=? AND j.agent_id=? AND j.id=?');
    $q->execute([tenant_require(), $row['agent_id'], $row['job_id']]);
    return $q->fetch(PDO::FETCH_ASSOC) ?: null;
}

/** Its script was never picked up, so nothing ran. */
function westy_memory_never_sent(PDO $pdo, array $row): bool
{
    if ($row['step'] !== 'sending') return false;
    $job = westy_memory_job($pdo, $row);
    return $job !== null && !in_array($job['status'], ['queued', 'running', 'done', 'error'], true) && $job['picked_at'] === null;
}

/** The test this computer has now, or null. Also null before the migration ran. */
function westy_memory_open(PDO $pdo, int $agentId): ?array
{
    try {
        $row = tenant_query($pdo, 'SELECT * FROM westy_memory_tests WHERE tenant_id=? AND open_key=?', [tenant_require(), (string)$agentId])->fetch(PDO::FETCH_ASSOC) ?: null;
    } catch (PDOException $e) {
        if (!westy_stop_missing_table($pdo, $e)) throw $e;
        return null;
    }
    return $row !== null && westy_memory_never_sent($pdo, $row) ? null : $row;
}

/** What the planner is told about the memory test on this computer, or null when Milepost can't offer it. */
function westy_memory_state(PDO $pdo, int $agentId): ?string
{
    try {
        $row = tenant_query($pdo, 'SELECT * FROM westy_memory_tests WHERE tenant_id=? AND agent_id=? ORDER BY id DESC LIMIT 1', [tenant_require(), $agentId])->fetch(PDO::FETCH_ASSOC);
    } catch (PDOException $e) {
        if (!westy_stop_missing_table($pdo, $e)) throw $e;
        return null;
    }
    if (!$row) return '';
    if ($row['step'] !== 'ended') return westy_memory_never_sent($pdo, $row) ? '' : 'This computer already has a memory test that has not ended (' . $row['step'] . ', approved ' . $row['created_at'] . ' UTC), so do not ask for another one.';
    if ($row['outcome'] === 'not_scheduled') return '';
    return 'The last memory test on this computer ended ' . $row['ended_at'] . ' UTC: ' . implode('. ', westy_memory_outcomes()[$row['outcome']]);
}

/**
 * Begin the follow-up, in the transaction that queued the approved script. It throws, and so undoes the job, unless a person approved
 * exactly this script for this session, or when the computer has a test already.
 */
function westy_memory_begin(PDO $pdo, int $agentId, int $jobId, ?int $userId, array $execution): void
{
    if (!$pdo->inTransaction()) throw new LogicException('A memory test begins with its job.');
    $tid = tenant_require();
    $sid = (int)($execution['session_id'] ?? 0);
    $probeId = (int)($execution['subject_id'] ?? 0);
    $lock = westy_stop_lock($pdo);
    $session = tenant_query($pdo, 'SELECT id, agent_id FROM westy_diag_sessions WHERE tenant_id=? AND id=?', [$tid, $sid])->fetch(PDO::FETCH_ASSOC);
    $probe = tenant_query($pdo, 'SELECT p.decision, p.script FROM westy_diag_probes p JOIN westy_diag_sessions s ON s.id=p.session_id WHERE s.tenant_id=? AND p.id=? AND p.session_id=?' . $lock, [$tid, $probeId, $sid])->fetch(PDO::FETCH_ASSOC);
    if (($execution['kind'] ?? null) !== 'westy' || !$session || (int)$session['agent_id'] !== $agentId || !$probe || $probe['decision'] !== 'approved' || westy_memory_identity($probe['script']) !== 'schedule') {
        throw new WestyMemoryRefused('A person must approve the memory test.');
    }
    $row = tenant_query($pdo, 'SELECT * FROM westy_memory_tests WHERE tenant_id=? AND open_key=?' . $lock, [$tid, (string)$agentId])->fetch(PDO::FETCH_ASSOC);
    if ($row) {
        if (!westy_memory_never_sent($pdo, $row)) throw new WestyMemoryRefused('This computer already has a memory test.');
        westy_memory_save($pdo, $row, westy_memory_end(time(), 'not_scheduled', 'not_sent'));
    }
    // On the alert queue the person who clicked is not the one whose session it is.
    $by = westy_queue_item_for_session($pdo, $sid) === null ? null : tenant_query($pdo, "SELECT decided_by FROM westy_queue_approvals WHERE tenant_id=? AND session_id=? AND kind='probe' AND subject_id=?
        AND status IN ('approved','consumed') ORDER BY id DESC LIMIT 1", [$tid, $sid, $probeId])->fetchColumn();
    $case = null;
    try { $case = tenant_query($pdo, 'SELECT id FROM westy_alert_workflows WHERE tenant_id=? AND session_id=?', [$tid, $sid])->fetchColumn() ?: null; }
    catch (PDOException $e) { if (!westy_stop_missing_table($pdo, $e)) throw $e; }
    $client = $pdo->prepare('SELECT client_id FROM agents WHERE tenant_id=? AND id=?');
    $client->execute([$tid, $agentId]);
    $now = westy_memory_time(time());
    tenant_query($pdo, "INSERT INTO westy_memory_tests (tenant_id, client_id, agent_id, session_id, case_id, approved_by, step, job_id, open_key, created_at, next_at) VALUES (?,?,?,?,?,?,'sending',?,?,?,?)",
        [$tid, $client->fetchColumn() ?: null, $agentId, $sid, $case, $by ?: $userId, $jobId, (string)$agentId, $now, $now]);
}

function westy_memory_save(PDO $pdo, array $row, array $changes): array
{
    $sets = implode(', ', array_map(static fn(string $name): string => "$name=?", array_keys($changes)));
    tenant_query($pdo, "UPDATE westy_memory_tests SET $sets WHERE tenant_id=? AND id=?", [...array_values($changes), tenant_require(), $row['id']]);
    return $changes + $row;
}

/* What can become of a row: it waits, goes to another step, or ends. */

function westy_memory_wait(int $now, int $seconds, string $reason = ''): array
{
    return ['reason' => $reason, 'next_at' => westy_memory_time($now + $seconds)];
}

function westy_memory_go(int $now, string $step, array $more = []): array
{
    return $more + ['step' => $step, 'reason' => '', 'job_id' => null, 'looks' => 0, 'next_at' => westy_memory_time($now)];
}

/** The reply could not be used. $row['looks'] counts them until one can; a row that reads the result has a limit of its own. */
function westy_memory_failed(array $row, int $now): array
{
    $failed = (int)$row['looks'] + 1;
    return $failed >= WESTY_MEMORY_FAILED_REPLIES ? westy_memory_end($now, 'unreachable') : ['looks' => $failed] + westy_memory_wait($now, 3600, 'no_answer');
}

/** An ended row stays due until the case has the result (westy_memory_tell). A refusal is in the answer that the case already has. */
function westy_memory_end(int $now, string $outcome, string $reason = '', array $more = []): array
{
    $told = $outcome === 'not_scheduled' && $reason !== 'no_answer';
    return $more + ['step' => 'ended', 'outcome' => $outcome, 'reason' => $reason, 'open_key' => null, 'ended_at' => westy_memory_time($now), 'told_at' => $told ? westy_memory_time($now) : null,
        'next_at' => $told ? null : westy_memory_time($now), 'mail_state' => $outcome === 'errors' ? 'pending' : ''];
}

/** Whether Westy is stopped here: everywhere, or for this client. What can't be read counts as stopped. */
function westy_memory_stopped(PDO $pdo, ?int $client): bool
{
    if (westy_stop_config()) return true;
    try { return (westy_client_policy_row($pdo, $client)['row']['stopped_at'] ?? null) !== null; }
    catch (Throwable $e) { if (westy_stop_retryable_database_error($e)) throw $e; return true; }
}

/** When this computer last started, by our clock, as its newest report says, or null. */
function westy_memory_started(PDO $pdo, int $agentId): ?int
{
    $q = $pdo->prepare('SELECT m.uptime_secs, m.sampled_at FROM agent_metrics_latest m JOIN agents a ON a.id=m.agent_id WHERE a.tenant_id=? AND m.agent_id=?');
    $q->execute([tenant_require(), $agentId]);
    $row = $q->fetch(PDO::FETCH_ASSOC);
    return $row && $row['uptime_secs'] !== null && $row['sampled_at'] !== null ? strtotime($row['sampled_at'] . ' UTC') - (int)$row['uptime_secs'] : null;
}

/** Queue one of our fixed scripts and write it down. What was stored is compared with the constant, so no other text can run. */
function westy_memory_send(PDO $pdo, array $row, string $which): int
{
    require_once __DIR__ . '/jobs.php';
    $script = westy_memory_script($which);
    $userId = $which === 'cancel' && $row['canceled_by'] !== null ? $row['canceled_by'] : $row['approved_by'];
    $userId = $userId === null ? null : (int)$userId;
    try {
        $id = mp_job_insert($pdo, (int)$row['agent_id'], $userId, 'powershell', $script, ['status' => 'queued', 'delivered_via' => 'poll', 'execution' => []]);
    } catch (PDOException | TenantScopeMissing | TenantNotScoped $e) {
        throw $e;
    } catch (RuntimeException) {
        throw new WestyMemoryBusy('The computer takes no command at the moment.');
    }
    $stored = $pdo->prepare('SELECT j.payload FROM jobs j JOIN agents a ON a.id=j.agent_id WHERE a.tenant_id=? AND j.id=?');
    $stored->execute([tenant_require(), $id]);
    if (!hash_equals($script, (string)$stored->fetchColumn())) throw new LogicException('A memory test script was not stored as it is.');
    mp_audit_write($pdo, tenant_require(), $userId, (int)$row['agent_id'], 'queue_job', "type=powershell via=poll job=$id memory_test=" . (int)$row['id'] . " script=$which", null, true);
    return $id;
}

/** What happens to one open row now. */
function westy_memory_decide(PDO $pdo, array $row, int $now): array
{
    require_once __DIR__ . '/remote_readiness.php';
    $q = $pdo->prepare('SELECT id, client_id, last_seen_at, heartbeat_secs FROM agents WHERE tenant_id=? AND id=? AND is_archived=0' . westy_stop_lock($pdo));
    $q->execute([tenant_require(), $row['agent_id']]);
    $agent = $q->fetch(PDO::FETCH_ASSOC);
    // Another MSP or client has it now, or it was removed. What it answers is not this client's to see.
    if (!$agent || (int)$agent['client_id'] !== (int)$row['client_id']) return westy_memory_end($now, 'left');
    $job = westy_memory_job($pdo, $row);
    if ($row['job_id'] !== null) {
        if ($job !== null && in_array($job['status'], ['queued', 'running'], true)) return westy_memory_wait($now, 30);
        if ($job !== null && !in_array($job['status'], ['done', 'error'], true) && $job['picked_at'] === null) {
            // Never picked up, so nothing ran.
            return $row['step'] === 'sending' ? westy_memory_end($now, 'not_scheduled', 'not_sent') : ['job_id' => null] + westy_memory_wait($now, 300, 'offline');
        }
        // Read by what ran, not by the step: only the scheduling may have been sent in the words of an earlier release.
        $which = $row['step'] === 'sending' ? 'schedule' : (westy_memory_identity((string)($job['payload'] ?? '')) ?? 'none');
        $got = $which === 'none' ? null : westy_memory_read($which, (string)($job['output'] ?? ''));
        $at = min($now, strtotime(($job['finished_at'] ?? null ?: westy_memory_time($now)) . ' UTC'));
        return ['job_id' => null] + westy_memory_answered($row, $got, $now, $at);
    }
    // Only for a computer that was not seen for that long. A long Stop is no reason to forget a test.
    $old = westy_memory_time($now - WESTY_MEMORY_GIVE_UP_SECONDS);
    if ($row['created_at'] <= $old && ($agent['last_seen_at'] ?? $old) <= $old) return westy_memory_end($now, 'unreachable');
    if ($row['step'] === 'waiting') {
        if ($row['cancel_at'] <= westy_memory_time($now)) return westy_memory_go($now, 'canceling', ['cancel_for' => 'expired']);
        $looked = strtotime($row['looked_at'] . ' UTC');
        // Fast startup can keep the uptime going over a shutdown, so it is asked once a day as well.
        $started = westy_memory_started($pdo, (int)$row['agent_id']);
        if (($started === null || $started <= $looked) && $now < $looked + 86400) return westy_memory_wait($now, 120);
    }
    if (!($row['step'] === 'canceling' && $row['cancel_for'] === 'canceled') && westy_memory_stopped($pdo, $agent['client_id'] === null ? null : (int)$agent['client_id'])) return westy_memory_wait($now, 300, 'stopped');
    if (!mp_remote_agent_online($agent, $now)) return westy_memory_wait($now, 60, 'offline');
    return ['job_id' => westy_memory_send($pdo, $row, $row['step'] === 'canceling' ? 'cancel' : 'read')] + westy_memory_wait($now, 30);
}

/** What the answer to the script of this step means. $got is null when there was none that can be read; $at is when it was given. */
function westy_memory_answered(array $row, ?array $got, int $now, int $at): array
{
    if ($row['step'] === 'sending') {
        $result = $got['result'] ?? null;
        // Asked, not taken away: the test may be set, may have run already, or may be somebody else's.
        if ($result === null || $result === 'not_set') return westy_memory_go($now, 'checking');
        if ($result === 'scheduled') return westy_memory_go($now, 'waiting', ['set_at' => $got['now_utc'], 'looked_at' => westy_memory_time($at), 'cancel_at' => westy_memory_time($at + WESTY_MEMORY_WAIT_SECONDS)]);
        return westy_memory_end($now, 'not_scheduled', $result);
    }
    // Without a confirmed time, only what came after the approval counts. It is put on the computer's own clock.
    $since = $row['set_at'] ?? ($got === null ? null : westy_memory_time(strtotime($row['created_at'] . ' UTC') + strtotime($got['now_utc'] . ' UTC') - $at));
    $never = $row['set_at'] === null && $got !== null && isset($got['booted']) && $got['booted'] <= $since;
    if ($row['step'] === 'checking') {
        if ($got === null) return westy_memory_failed($row, $now);
        // A person approved this test here, so it is followed like one that was confirmed.
        if ($got['start'] === 'test') return westy_memory_go($now, 'waiting', ['set_at' => $since, 'looked_at' => westy_memory_time($at),
            'cancel_at' => westy_memory_time(strtotime($row['created_at'] . ' UTC') + WESTY_MEMORY_WAIT_SECONDS)]);
        if ($never && westy_memory_found($got['results'], $since) === null) {
            // Fast startup keeps the boot time, and Windows writes a result only when somebody signs in. So it is not over before that.
            $in = $row['signed_in_at'] ?? ($got['signed_in'] ? westy_memory_time($now) : null);
            // Counted from the first look: the computer may have been off for longer than that.
            $first = $row['looked_at'] ?? westy_memory_time($now);
            if ($in === null ? strtotime($first . ' UTC') + WESTY_MEMORY_READ_SECONDS <= $now : strtotime($in . ' UTC') + 900 <= $now) return westy_memory_end($now, 'not_scheduled', 'no_answer');
            return ['signed_in_at' => $in, 'looked_at' => $first, 'looks' => 0] + westy_memory_wait($now, $in === null ? 3600 : 900, $in === null ? 'nobody_signed_in' : '');
        }
        $row = ['step' => 'reading', 'signed_in_at' => null, 'restarted_at' => westy_memory_time($now), 'looks' => 0, 'set_at' => $since] + $row;
    }
    if ($row['step'] === 'canceling') {
        $result = $got['result'] ?? null;
        if (!in_array($result, ['canceled', 'gone', 'other_start'], true)) return westy_memory_failed($row, $now);
        if ($result === 'canceled') return westy_memory_end($now, $row['cancel_for']);
        // It was canceled before Milepost knew whether it was set. It may have run, so the results are looked at before it ends.
        if ($row['set_at'] === null) return westy_memory_go($now, 'checking');
        // It is gone already, so the test has probably run.
        return westy_memory_go($now, 'reading', ['restarted_at' => westy_memory_time($now)]);
    }
    if ($got !== null && $row['step'] === 'waiting') {
        if ($got['start'] === 'test') return ['looked_at' => westy_memory_time($at), 'looks' => 0] + westy_memory_wait($now, 120);
        $row = ['step' => 'reading', 'restarted_at' => westy_memory_time($now), 'looks' => 0] + $row;
    }
    // Without an answer the restart is still to be seen, so it is asked again.
    if ($row['step'] === 'waiting') return westy_memory_failed($row, $now);
    $found = $got === null ? null : westy_memory_found($got['results'], (string)$row['set_at']);
    $kept = ['restarted_at' => $row['restarted_at'], 'set_at' => $row['set_at'], 'looks' => (int)$row['looks'] + 1,
        'signed_in_at' => $row['signed_in_at'] ?? (($got['signed_in'] ?? false) ? westy_memory_time($now) : null)];
    if ($found !== null) return westy_memory_end($now, $found['outcome'], '', ['event_id' => $found['event_id'], 'event_at' => $found['event_at']] + $kept);
    if (($kept['signed_in_at'] !== null && strtotime($kept['signed_in_at'] . ' UTC') + WESTY_MEMORY_SIGNED_IN_SECONDS <= $now)
        || strtotime($kept['restarted_at'] . ' UTC') + WESTY_MEMORY_READ_SECONDS <= $now) return westy_memory_end($now, 'not_found', '', $kept);
    return $kept + ['step' => 'reading'] + westy_memory_wait($now, [300, 900, 3600][(int)$row['looks']] ?? 14400, $kept['signed_in_at'] === null ? 'nobody_signed_in' : '');
}

/** One look at one row. The row as it is then, or null when it is not this tenant's. */
function westy_memory_turn(PDO $pdo, int $id, int $now): ?array
{
    $turn = static function (?array $changes) use ($pdo, $id, $now): ?array {
        return mp_active_tenant_write($pdo, tenant_require(), static function () use ($pdo, $id, $now, $changes): ?array {
            $row = westy_memory_row($pdo, $id, true);
            if ($row === null || $row['step'] === 'ended' || $row['next_at'] > westy_memory_time($now)) return $row;
            return westy_memory_save($pdo, $row, $changes ?? westy_memory_decide($pdo, $row, $now));
        });
    };
    try { return $turn(null); }
    catch (WestyMemoryBusy) { return $turn(westy_memory_wait($now, 120, 'busy')); }
}

/** The case and its ticket get the result once. A case that is full or gone loses nothing: the session shows it as well. */
function westy_memory_tell(PDO $pdo, array $row, int $now): void
{
    if ($row['case_id'] !== null) {
        require_once __DIR__ . '/westy_case_log.php';
        westy_case_log_step($pdo, $row['case_id'], 'memory_test:' . (int)$row['id'], 'finding', rtrim(implode('. ', westy_memory_words($row))), ['system' => true]);
        // The ticket gets steps of cases that changed in the last days only.
        tenant_query($pdo, 'UPDATE westy_alert_workflows SET updated_at=? WHERE tenant_id=? AND id=?', [westy_memory_time($now), tenant_require(), $row['case_id']]);
    }
    mp_audit_write($pdo, tenant_require(), null, (int)$row['agent_id'], 'westy_memory_test', 'memory_test=' . (int)$row['id'] . ' session=' . (int)$row['session_id'] . ' outcome=' . $row['outcome']
        . ($row['event_id'] === null ? '' : ' event=' . (int)$row['event_id']), '', true);
    tenant_query($pdo, 'UPDATE westy_memory_tests SET told_at=?, next_at=? WHERE tenant_id=? AND id=?', [westy_memory_time($now), $row['mail_state'] === 'pending' ? westy_memory_time($now) : null, tenant_require(), $row['id']]);
}

/** Who gets the email about memory errors: the technician who approved the test while they work here, else the MSP's alert addresses. */
function westy_memory_mail_to(PDO $pdo, array $row): array
{
    $email = $row['approved_by'] === null ? false
        : tenant_query($pdo, "SELECT email FROM users WHERE tenant_id=? AND id=? AND is_active=1 AND role IN ('admin','tech')", [tenant_require(), $row['approved_by']])->fetchColumn();
    return is_string($email) && filter_var($email, FILTER_VALIDATE_EMAIL) !== false ? [$email] : mp_alert_recipients($pdo, tenant_require())['email_to'];
}

/** @return array{0:string,1:string} subject and body */
function westy_memory_mail(array $row, string $client, string $computer, string $baseUrl): array
{
    // A computer reports its own name, so it may not become a link or another line.
    $name = static fn(string $value): string => mb_substr(trim(preg_replace('/[^\p{L}\p{M}\p{N} _&\'(),-]+/u', ' ', mb_scrub($value, 'UTF-8')) ?? ''), 0, 80);
    $computer = $name(explode('.', $computer)[0]) ?: 'a computer';
    [$title, $text] = westy_memory_words($row);
    return ["$title: $computer", "$title.\n\nClient: " . ($name($client) ?: 'Not known') . "\nComputer: $computer\nTest finished: " . $row['event_at'] . " UTC\n\n$text\n"
        . ($row['session_id'] === null ? '' : "\nThe case:\n" . rtrim($baseUrl, '/') . '/westy_diag.php?session=' . (int)$row['session_id'] . "\n")];
}

/** One email about memory errors. It is saved as being sent before it is handed over, so it is never sent twice. */
function westy_memory_mail_step(PDO $pdo, array $row, int $now, ?callable $mail = null): void
{
    $tid = tenant_require();
    $move = static fn(string $from, string $to, ?int $next = null): bool => tenant_query($pdo, 'UPDATE westy_memory_tests SET mail_state=?, mail_tries=mail_tries+?, mail_at=?, next_at=? WHERE tenant_id=? AND id=? AND mail_state=?',
        [$to, (int)($to === 'sending'), westy_memory_time($now), $next === null ? null : westy_memory_time($next), $tid, $row['id'], $from])->rowCount() === 1;
    // The job ended while it was handed over, so nobody knows whether it went out.
    if ($row['mail_state'] === 'sending') { $move('sending', 'unknown'); return; }
    if ($row['mail_state'] !== 'pending') return;
    $to = westy_memory_mail_to($pdo, $row);
    if ($to === []) { $move('pending', 'no_address'); return; }
    $names = tenant_query($pdo, "SELECT c.name, COALESCE(NULLIF(a.display_name,''),a.hostname) FROM agents a LEFT JOIN clients c ON c.id=a.client_id AND c.tenant_id=a.tenant_id WHERE a.tenant_id=? AND a.id=? AND a.client_id<=>?",
        [$tid, $row['agent_id'], $row['client_id']]);
    [$client, $computer] = $names->fetch(PDO::FETCH_NUM) ?: ['', ''];
    if (!$move('pending', 'sending', $now + 900)) return;
    require_once __DIR__ . '/mailer.php';
    require_once __DIR__ . '/westy_threat.php';
    [$subject, $body] = westy_memory_mail($row, (string)$client, (string)$computer, (string)cfg('base_url', ''));
    $error = null;
    try { $sent = $mail === null ? mailer_send($to, $subject, $body, $error) : $mail($to, $subject, $body, $error); $unknown = $sent !== true && westy_threat_mail_uncertain($error); }
    catch (Throwable $e) { error_log('[milepost] Memory test email failed (' . get_class($e) . ')'); $sent = false; $unknown = true; }
    $again = !$unknown && (int)$row['mail_tries'] + 1 < WESTY_MEMORY_MAIL_TRIES;
    $move('sending', $sent === true ? 'sent' : ($unknown ? 'unknown' : ($again ? 'pending' : 'failed')), $sent !== true && $again ? $now + 300 : null);
}

/** Once a minute for one tenant: every row that is due. One that fails is counted and tried again in some minutes; the others go on. */
function westy_memory_tick(PDO $pdo, ?int $now = null, ?callable $mail = null): array
{
    if ($pdo->inTransaction()) throw new LogicException('Memory tests are followed outside a transaction.');
    $now ??= time();
    $count = ['moved' => 0, 'errors' => 0];
    try {
        $due = tenant_query($pdo, 'SELECT id FROM westy_memory_tests WHERE tenant_id=? AND next_at<=? ORDER BY next_at, id LIMIT 50', [tenant_require(), westy_memory_time($now)])->fetchAll(PDO::FETCH_COLUMN);
    } catch (PDOException $e) {
        if (!westy_stop_missing_table($pdo, $e)) throw $e;
        return $count;
    }
    foreach ($due as $id) {
        try {
            // A step can lead to the next one at once.
            for ($round = 0; $round < 5; $round++) {
                $row = westy_memory_turn($pdo, (int)$id, $now);
                if ($row === null || $row['step'] === 'ended' || $row['next_at'] > westy_memory_time($now)) break;
            }
            if (($row['step'] ?? null) === 'ended') {
                if ($row['told_at'] === null) { westy_memory_tell($pdo, $row, $now); $row = westy_memory_row($pdo, (int)$id) ?? $row; }
                if ($row['next_at'] !== null && $row['next_at'] <= westy_memory_time($now)) westy_memory_mail_step($pdo, $row, $now, $mail);
            }
            $count['moved']++;
        } catch (TenantScopeMissing | TenantNotScoped $e) {
            throw $e;
        } catch (Throwable $e) {
            if ($pdo->inTransaction()) $pdo->rollBack();
            $count['errors']++;
            error_log('[milepost] Memory test ' . (int)$id . ' could not be followed (' . get_class($e) . ')');
            tenant_query($pdo, 'UPDATE westy_memory_tests SET next_at=? WHERE tenant_id=? AND id=? AND next_at IS NOT NULL', [westy_memory_time($now + 300), tenant_require(), $id]);
        }
    }
    return $count;
}

/** A technician cancels a test that waits for the restart. Returns why not, or null when it is being done. */
function westy_memory_cancel(PDO $pdo, int $id, int $sessionId, int $userId): ?string
{
    return mp_active_tenant_write($pdo, tenant_require(), static function () use ($pdo, $id, $sessionId, $userId): ?string {
        $row = westy_memory_row($pdo, $id, true);
        if ($row === null || (int)$row['session_id'] !== $sessionId) return 'There is no such memory test.';
        if ($row['step'] === 'sending') return 'The memory test is still being scheduled. Try again in a minute.';
        if ($row['step'] === 'reading' || $row['step'] === 'ended') return 'It is too late to cancel this memory test. Reload the page to see how it stands.';
        if ($row['step'] === 'canceling' && $row['cancel_for'] === 'canceled') return null;
        $by = ['cancel_for' => 'canceled', 'canceled_by' => $userId];
        // A cancellation that is on its way stays the one to wait for. The answer to a look no longer matters.
        westy_memory_save($pdo, $row, $row['step'] === 'canceling' && $row['job_id'] !== null ? $by : westy_memory_go(time(), 'canceling', $by));
        mp_audit_write($pdo, tenant_require(), $userId, (int)$row['agent_id'], 'westy_memory_test_cancel', 'memory_test=' . (int)$row['id'] . ' session=' . $sessionId, null, true);
        return null;
    });
}

/** Where a test stands: the heading and what it means. */
function westy_memory_words(array $row): array
{
    if ($row['step'] === 'ended') {
        if ($row['reason'] === 'no_answer') return ['Memory test not confirmed', 'The computer did not confirm that the test was set. It is not set for the next restart, and Windows recorded no result. This is not a pass.'];
        if ($row['outcome'] === 'not_scheduled') return ['The memory test was not scheduled', match ($row['reason']) {
            'not_sent' => 'The computer did not pick up the command, so nothing was changed.',
            default => str_replace('The memory test was not scheduled because', 'Because', westy_memory_refusals()[$row['reason']] ?? ''),
        }];
        return westy_memory_outcomes()[$row['outcome']];
    }
    $wait = ['stopped' => ' Westy is stopped here, so Milepost sends nothing until he may go on.', 'offline' => ' The computer is offline.', 'busy' => ' Another command is running on the computer first.',
        'no_answer' => ' The computer gave no usable answer. Milepost tries again within the hour.'][$row['reason']] ?? '';
    return match ($row['step']) {
        'sending' => ['Scheduling the memory test', 'The computer has not confirmed it yet.'],
        'checking' => ['Checking the memory test', 'The computer did not confirm that the test is set, so Milepost looks.' . ($row['reason'] === 'nobody_signed_in' ? ' It may have run already. Windows records the result when someone signs in.' : '') . $wait],
        'waiting' => ['Memory test scheduled', "It runs the next time someone restarts this computer. Milepost won't restart it. The computer can't be used until the test finishes, which can take from several minutes to over an hour." . $wait],
        'canceling' => ['Canceling the memory test', 'If the computer restarts first, the test still runs.' . $wait],
        'reading' => ['Reading the memory test result', ($row['reason'] === 'nobody_signed_in' ? 'The computer has restarted. Windows records the result when someone signs in.' : 'The computer has restarted. Milepost is looking for the result.') . $wait],
    };
}

/** The newest test of a session, for its page, or null. */
function westy_memory_public(PDO $pdo, int $sessionId): ?array
{
    try {
        $row = tenant_query($pdo, 'SELECT * FROM westy_memory_tests WHERE tenant_id=? AND session_id=? ORDER BY id DESC LIMIT 1', [tenant_require(), $sessionId])->fetch(PDO::FETCH_ASSOC);
    } catch (PDOException $e) {
        if (!westy_stop_missing_table($pdo, $e)) throw $e;
        return null;
    }
    if (!$row) return null;
    [$title, $text] = westy_memory_words($row);
    $utc = static fn(?string $at): ?string => $at === null ? null : str_replace(' ', 'T', $at) . 'Z';
    return ['id' => (int)$row['id'], 'step' => $row['step'], 'outcome' => $row['outcome'], 'title' => $title, 'text' => $text,
        'can_cancel' => in_array($row['step'], ['checking', 'waiting'], true) || ($row['step'] === 'canceling' && $row['cancel_for'] !== 'canceled'),
        'scheduled_at' => in_array($row['step'], ['sending', 'checking'], true) ? null : $utc($row['created_at']), 'cancels_at' => $row['step'] === 'waiting' ? $utc($row['cancel_at']) : null, 'ended_at' => $utc($row['event_at'] ?? $row['ended_at'])];
}
