<?php
/**
 * Westy investigates one Bitdefender threat on one computer, because a person asked. The page only saves a row; the
 * minute job (cron/westy_workflow.php) reads the threat, drives the session and sends the email.
 *
 * The copy of the threat, which an attacker may have written, lives in one column and only while the row is open. The rest of
 * the row, the session's task, the audits, the log and the email are written by Milepost: ids, codes, counts and its own words.
 * What stays is the diagnosis: Westy's report, the checks he asked for and what the computer answered, like in every session.
 *
 * Such a session may only look. westy_autonomy_effective() switches off whatever Milepost did not write itself, so this
 * file must never lose the link between a session and its row: westy_threat_for_session() throws when it can't tell.
 */
declare(strict_types=1);
// Like westy_autonomy.php, which loads this file, it uses the tenant functions its callers have already loaded.
require_once __DIR__ . '/westy_stop.php';

/** From the click to the end, waiting for people, computers and other work included. */
const WESTY_THREAT_LIMIT_S = 7200;
const WESTY_THREAT_READS = 3;
const WESTY_THREAT_READ_HOLD_S = 90;
const WESTY_THREAT_STEPS = 5;
/** No second step starts after this many seconds of one pass, or this close to the end of the minute: a step can wait for the AI. */
const WESTY_THREAT_STEP_BUDGET_S = 15;
const WESTY_THREAT_MAIL_TRIES = 3;
const WESTY_THREAT_MAIL_LOST_S = 600;

/** The investigation is not what this pass thought it was. Nothing was written. */
final class WestyThreatMoved extends RuntimeException {}

function westy_threat_enabled(string $slug, array $raw): bool
{
    if (($raw['threat_diagnosis_enabled'] ?? null) !== true) return false;
    require_once __DIR__ . '/bitdefender_incidents.php';
    return mp_bd_incidents_config($slug, $raw) !== null;
}

/** Code goes live before its migration. Only a missing table means that; every other error is an error. */
function westy_threat_installed(PDO $pdo): bool
{
    try {
        tenant_query($pdo, 'SELECT id FROM westy_threat_diagnoses WHERE tenant_id=? LIMIT 0', [tenant_require()]);
        return true;
    } catch (PDOException $e) {
        if (!westy_stop_missing_table($pdo, $e)) throw $e;
        return false;
    }
}

/**
 * The investigation a session belongs to, or null for every other session and while the table is missing. Any other error
 * throws. In a transaction the row is locked.
 */
function westy_threat_for_session(PDO $pdo, int $sid): ?array
{
    if ($sid < 1) return null;
    $tid = tenant_require();
    $lock = $pdo->inTransaction() ? westy_stop_lock($pdo) : '';
    try {
        if ($lock !== '') {
            // A locked read that finds nothing keeps a gap closed, and other sessions' deliveries would wait for each other
            // there. The link is saved together with its session, so who sees the session sees the link: an ordinary session
            // needs no lock. Only a transaction older than the session (or than this table, 1412) has to look at the present.
            try {
                $seen = tenant_query($pdo, 'SELECT t.id FROM westy_diag_sessions s LEFT JOIN westy_threat_diagnoses t
                    ON t.session_id=s.id AND t.tenant_id=? WHERE s.tenant_id=? AND s.id=?', [$tid, $tid, $sid])->fetch(PDO::FETCH_ASSOC);
            } catch (PDOException $e) {
                if ((int)($e->errorInfo[1] ?? 0) !== 1412) throw $e;
                $seen = false;
            }
            if ($seen !== false && $seen['id'] === null) return null;
        }
        return tenant_query($pdo, 'SELECT * FROM westy_threat_diagnoses WHERE tenant_id=? AND session_id=?' . $lock, [$tid, $sid])->fetch(PDO::FETCH_ASSOC) ?: null;
    } catch (PDOException $e) {
        if (westy_stop_missing_table($pdo, $e)) return null;
        throw $e;
    }
}

/** Whether checks may still run for it: open, in time, switched on, and its computer still belongs to the client. No cron is needed for this. */
function westy_threat_running(PDO $pdo, array $row): bool
{
    if ($row['state'] !== 'working' || time() - (int)strtotime($row['created_at'] . ' UTC') >= WESTY_THREAT_LIMIT_S) return false;
    require_once __DIR__ . '/bitdefender_deploy_store.php';
    $raw = cfg('security_gateway', []);
    if (!westy_threat_enabled((string)bd_deploy_tenant_slug($pdo, tenant_require()), is_array($raw) ? $raw : [])) return false;
    // Whoever delivers a command has locked the computer first, so this lock is already theirs.
    $st = $pdo->prepare('SELECT client_id FROM agents WHERE id=? AND tenant_id=? AND is_archived=0' . ($pdo->inTransaction() ? westy_stop_lock($pdo) : ''));
    $st->execute([$row['agent_id'], tenant_require()]);
    return (int)$row['client_id'] > 0 && (int)$st->fetchColumn() === (int)$row['client_id'];
}

/** The person who asked still works here and may use Westy's checks. */
function westy_threat_person(PDO $pdo, int $uid): bool
{
    return $uid > 0 && tenant_query($pdo, "SELECT id FROM users WHERE id=? AND tenant_id=? AND is_active=1 AND role IN ('admin','tech')",
        [$uid, tenant_require()])->fetchColumn() !== false;
}

/** The computer with its client's Bitdefender id, or null when it left the client or was archived. */
function westy_threat_computer(PDO $pdo, int $agentId, int $clientId): ?array
{
    $tid = tenant_require();
    return tenant_query($pdo, 'SELECT a.id, a.client_id, a.os_name, a.agent_version, a.capabilities_json, c.suite_customer_id
        FROM agents a JOIN clients c ON c.id=a.client_id AND c.tenant_id=a.tenant_id
        WHERE a.id=? AND a.tenant_id=? AND c.tenant_id=? AND a.client_id=? AND a.is_archived=0', [$agentId, $tid, $tid, $clientId])->fetch(PDO::FETCH_ASSOC) ?: null;
}

/** Whether Westy may look at all for this person and client: settings, the assistant's approval and the client's own Stop. */
function westy_threat_allowed(PDO $pdo, int $clientId, int $uid): bool
{
    require_once __DIR__ . '/westy_diag_driver.php';
    return !westy_stop_config() && westy_policy_allows($pdo, 'diagnostics') && diag_workflow_actor_allowed($pdo, tenant_require(), $uid)
        && westy_autonomy_min(westy_autonomy_client_limits(westy_client_policy_row($pdo, $clientId, false)['row'], 'C0')) !== 'off';
}

/** Whose setting makes Westy wait for an OK before each check: person, settings, or '' when none does. $session once there is one. */
function westy_threat_asks(PDO $pdo, int $clientId, int $uid, ?array $session = null): string
{
    require_once __DIR__ . '/westy_diag_driver.php';
    if (westy_permission_level($pdo, $uid) === 'ask') return 'person';
    $level = $session !== null ? westy_autonomy_effective($pdo, $session, 'C0')['level']
        : westy_autonomy_min(westy_autonomy_client_limits(westy_client_policy_row($pdo, $clientId, false)['row'], 'C0') + westy_autonomy_tenant_limits($pdo, 'C0'));
    return $level === 'propose' ? 'settings' : '';
}

/** Asked right before the threat, or what a check found, goes to an AI: the answer before it can have taken a minute. */
function westy_threat_may_ask(PDO $pdo, int $sid, int $uid): bool
{
    $row = westy_threat_for_session($pdo, $sid);
    return $row !== null && westy_threat_running($pdo, $row) && westy_threat_allowed($pdo, (int)$row['client_id'], $uid);
}

/**
 * The one place that books a call of the planner: it counts for the budget, and its answer is kept with it, both or none. $turn:
 * attempt, corrected, note and the usable answer or null. A pass that ends early loses nothing, and the next one goes on from here.
 * What is kept may hold what an attacker wrote, so it goes away with the copy of the threat.
 */
function westy_threat_book(PDO $pdo, int $sid, int $uid, int $agentId, string $what, ?array $turn): void
{
    $tid = tenant_require();
    $probes = westy_diag_probe_count($pdo, $sid);
    $pdo->beginTransaction();
    try {
        mp_audit_write($pdo, $tid, $uid, $agentId, 'assistant_diag', "session=$sid planner: $what", '', true);
        tenant_query($pdo, "UPDATE westy_threat_diagnoses SET late=? WHERE tenant_id=? AND session_id=? AND state='working'",
            [$turn === null ? null : json_encode(['probes' => $probes] + $turn, JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR), $tid, $sid]);
        $pdo->commit();
    } catch (Throwable $e) {
        if ($pdo->inTransaction()) $pdo->rollBack();
        throw $e;
    }
}

/** What is booked and not used yet. Every use of an answer ends the case or adds a check, so with another number of checks it is over. */
function westy_threat_booked(PDO $pdo, int $sid): ?array
{
    $text = tenant_query($pdo, "SELECT late FROM westy_threat_diagnoses WHERE tenant_id=? AND session_id=? AND state='working'", [tenant_require(), $sid])->fetchColumn();
    $booked = is_string($text) ? json_decode($text, true, 16, JSON_THROW_ON_ERROR) : null;
    return $booked !== null && $booked['probes'] === westy_diag_probe_count($pdo, $sid) ? $booked : null;
}

/** Why it can't go on at this moment: offline, busy, westy_off or rate. '' when it can. $live: who is online, when that was asked already. */
function westy_threat_waits(PDO $pdo, array $row, ?array $live = null): string
{
    require_once __DIR__ . '/westy_diag_driver.php';
    $live ??= rt_presence([(int)$row['agent_id']], tenant_require());
    return match (true) {
        empty($live[(int)$row['agent_id']]['online']) => 'offline',
        westy_queue_active($pdo) !== null => 'busy',
        !westy_threat_allowed($pdo, (int)$row['client_id'], (int)$row['user_id']) => 'westy_off',
        !diag_rate_ok((int)$row['user_id']) => 'rate',
        default => '',
    };
}

/** '' or why not: already_open, computer, offline, westy_off, rate. */
function westy_threat_start(PDO $pdo, int $clientId, string $ref, ?int $number, int $agentId, int $uid): string
{
    require_once __DIR__ . '/westy_diag_driver.php';
    require_once __DIR__ . '/security_gateway.php';
    if (!mp_security_gateway_reference_valid($ref, 'incident')) throw new InvalidArgumentException('Invalid incident');
    $tid = tenant_require();
    $key = $clientId . ':' . $ref;
    if (tenant_query($pdo, 'SELECT id FROM westy_threat_diagnoses WHERE tenant_id=? AND open_key=?', [$tid, $key])->fetchColumn() !== false) return 'already_open';
    $agent = westy_threat_computer($pdo, $agentId, $clientId);
    if ($agent === null || empty(mp_agent_job_decision($agent, 'powershell')['ok'])) return 'computer';
    if (!rt_agent_online($agentId, $tid)) return 'offline';
    if (!westy_threat_allowed($pdo, $clientId, $uid)) return 'westy_off';
    if (!diag_rate_ok($uid)) return 'rate';
    try {
        mp_active_tenant_write($pdo, $tid, static function (PDO $pdo) use ($tid, $clientId, $ref, $number, $agentId, $uid, $key): void {
            tenant_query($pdo, 'INSERT INTO westy_threat_diagnoses (tenant_id,client_id,agent_id,user_id,incident_ref,incident_number,open_key,created_at)
                VALUES (?,?,?,?,?,?,?,?)', [$tid, $clientId, $agentId, $uid, $ref, $number, $key, gmdate('Y-m-d H:i:s')]);
            mp_audit_write($pdo, $tid, $uid, $agentId, 'westy_threat_started',
                'diagnosis=' . (int)$pdo->lastInsertId() . ' client=' . $clientId . ' incident=' . ($number ?? 'unknown'), null, true);
        });
    } catch (PDOException $e) {
        // Two clicks at once: the unique key let one in.
        if ((int)($e->errorInfo[1] ?? 0) === 1062) return 'already_open';
        throw $e;
    }
    return '';
}

/** The person who asked, or an administrator. Needs no queue lock, so it works while the job waits for an answer. */
function westy_threat_stop(PDO $pdo, int $id, array $user): bool
{
    $tid = tenant_require();
    $uid = (int)($user['id'] ?? 0);
    $role = $user['role'] ?? '';
    if ($uid < 1 || (int)($user['tenant_id'] ?? 0) !== $tid || !in_array($role, ['admin', 'tech'], true)) return false;
    $owner = tenant_query($pdo, 'SELECT user_id FROM westy_threat_diagnoses WHERE tenant_id=? AND id=?', [$tid, $id])->fetchColumn();
    if ($owner === false || ($role !== 'admin' && (int)$owner !== $uid)) return false;
    return westy_threat_close($pdo, $id, 'stopped', 'stopped', gmdate('Y-m-d H:i:s'), $uid);
}

/** Newest first, at most six, without what the threat says. */
function westy_threat_rows(PDO $pdo, int $clientId, string $ref): array
{
    $tid = tenant_require();
    require_once __DIR__ . '/westy_diag.php';
    require_once __DIR__ . '/westy_threat_report.php';
    $counts = westy_threat_checks_counts();
    $rows = tenant_query($pdo, "SELECT t.id, t.client_id, t.agent_id, t.user_id, t.incident_number, t.severity, t.state, t.reason, t.session_id, t.matched_job_id,
            t.mail_state, t.mail_tries, t.mail_at, t.created_at, t.started_at, t.finished_at, s.status AS session_status, s.report,
            (SELECT COUNT(*) FROM westy_diag_probes p WHERE p.session_id=s.id) AS probe_count,
            {$counts['sql']},
            EXISTS(SELECT 1 FROM westy_diag_probes p WHERE p.session_id=s.id AND p.decision='pending') AS pending,
            COALESCE(NULLIF(a.display_name,''),a.hostname) AS agent_name, COALESCE(NULLIF(u.full_name,''),u.username) AS user_name
        FROM westy_threat_diagnoses t LEFT JOIN westy_diag_sessions s ON s.id=t.session_id AND s.tenant_id=?
        LEFT JOIN agents a ON a.id=t.agent_id AND a.tenant_id=t.tenant_id LEFT JOIN users u ON u.id=t.user_id AND u.tenant_id=?
        WHERE t.tenant_id=? AND t.client_id=? AND t.incident_ref=? ORDER BY t.id DESC LIMIT 6", [...$counts['params'], $tid, $tid, $tid, $clientId, $ref])->fetchAll(PDO::FETCH_ASSOC);
    if ($rows !== [] && in_array($rows[0]['state'], ['waiting', 'working'], true)) {
        require_once __DIR__ . '/westy_alert_queue.php';
        $rows[0]['waiting_for'] = westy_queue_active($pdo) === null ? '' : 'busy';
    }
    return $rows;
}

/** The client's Windows computers that Westy can look at. One question to the real-time server for all of them. reviewed: false where a person has to allow every check. */
function westy_threat_computers(PDO $pdo, int $clientId): array
{
    require_once __DIR__ . '/capabilities.php';
    require_once __DIR__ . '/realtime.php';
    require_once __DIR__ . '/endpoint_terminal_alert.php';
    $tid = tenant_require();
    $st = $pdo->prepare('SELECT id, hostname, display_name, os_name, agent_version, capabilities_json FROM agents
        WHERE tenant_id=? AND client_id=? AND is_archived=0 ORDER BY COALESCE(NULLIF(display_name,\'\'),hostname), id');
    $st->execute([$tid, $clientId]);
    $agents = array_filter($st->fetchAll(PDO::FETCH_ASSOC), static fn(array $a): bool => !empty(mp_agent_job_decision($a, 'powershell')['ok']));
    $live = $agents === [] ? [] : rt_presence(array_column($agents, 'id'), $tid);
    // One answer for all of them. An upgrade that is half done is no reason to hide the page.
    try { $installed = $agents !== [] && endpoint_terminal_installed($pdo); }
    catch (DesktopRefused) { $installed = false; }
    return array_values(array_map(static fn(array $a): array => ['id' => (int)$a['id'], 'name' => (string)($a['display_name'] ?: $a['hostname']),
        'online' => !empty($live[(int)$a['id']]['online']), 'reviewed' => $installed && endpoint_terminal_alert_version($a)], $agents));
}

/** Server words only: this task is kept for good and shown on other pages. */
function westy_threat_problem(?int $number): string
{
    return $number === null ? 'Investigate a Bitdefender threat on this computer.' : "Investigate Bitdefender incident $number on this computer.";
}

/**
 * The one way an investigation ends. What the attacker may have written goes away in the statement that closes it, and its
 * session can't go on. True when this call ended it.
 */
function westy_threat_close(PDO $pdo, int $id, string $state, string $reason, string $at, ?int $actor = null): bool
{
    require_once __DIR__ . '/westy_diag.php';
    $tid = tenant_require();
    return mp_active_tenant_write($pdo, $tid, static function (PDO $pdo) use ($tid, $id, $state, $reason, $at, $actor): bool {
        // Session before investigation, like the delivery of a check. The tenant's lock keeps the link as it is.
        $sid = (int)tenant_query($pdo, 'SELECT session_id FROM westy_threat_diagnoses WHERE tenant_id=? AND id=?', [$tid, $id])->fetchColumn();
        $session = $sid > 0 ? tenant_query($pdo, 'SELECT status FROM westy_diag_sessions WHERE tenant_id=? AND id=?' . westy_stop_lock($pdo), [$tid, $sid])->fetchColumn() : null;
        $row = tenant_query($pdo, 'SELECT id, agent_id, user_id, session_id, state FROM westy_threat_diagnoses WHERE tenant_id=? AND id=?' . westy_stop_lock($pdo), [$tid, $id])->fetch(PDO::FETCH_ASSOC);
        if (!$row || !in_array($row['state'], ['waiting', 'working'], true)) return false;
        if ((int)$row['session_id'] !== $sid) throw new WestyThreatMoved('Investigation changed');
        // It was over before the click, with a report or a failure. The job says which and sends the email about it.
        if ($actor !== null && in_array($session, ['done', 'error'], true)) return false;
        $checks = 0;
        if ($sid > 0) {
            westy_diag_probe_cancel_pending($pdo, $sid);
            westy_diag_session_close($pdo, $tid, $sid, $state === 'stopped' ? 'aborted' : 'error', null);
            $checks = westy_diag_probe_count($pdo, $sid);
        }
        tenant_query($pdo, 'UPDATE westy_threat_diagnoses SET state=?, reason=?, open_key=NULL, threat=NULL, late=NULL, next_at=NULL, finished_at=?, mail_state=? WHERE tenant_id=? AND id=?',
            [$state, $reason, $at, $state === 'stopped' ? '' : 'pending', $tid, $id]);
        mp_audit_write($pdo, $tid, $actor, (int)$row['agent_id'], $actor === null ? 'westy_threat_finished' : 'westy_threat_stopped',
            'diagnosis=' . $id . ($sid > 0 ? ' session=' . $sid : '') . ' state=' . $state . ($reason === '' ? '' : ' reason=' . $reason) . ' checks=' . $checks, $actor === null ? '' : null, true);
        return true;
    });
}

/** One small covered read. Nothing else happens for a tenant without open investigations and without mail to send. */
function westy_threat_has_work(PDO $pdo): bool
{
    try {
        return tenant_query($pdo, "SELECT 1 FROM westy_threat_diagnoses WHERE tenant_id=? AND (state IN ('waiting','working') OR mail_state IN ('pending','sending')) LIMIT 1",
            [tenant_require()])->fetchColumn() !== false;
    } catch (PDOException $e) {
        if (westy_stop_missing_table($pdo, $e)) return false;
        throw $e;
    }
}

/**
 * Ends an investigation whose time, session, person, computer or switch is gone. True when it ended. Without $ask it only looks
 * into the database, and the reason can be a plain "timeout".
 */
function westy_threat_settle(PDO $pdo, array $row, bool $enabled, int $now, ?array $live = null, bool $ask = true): bool
{
    $at = gmdate('Y-m-d H:i:s', $now);
    $id = (int)$row['id'];
    $session = (int)$row['session_id'] > 0 ? westy_diag_session_get($pdo, tenant_require(), (int)$row['session_id']) : null;
    $end = static fn(string $state, string $reason): bool => westy_threat_close($pdo, $id, $state, $reason, $at);
    if ($row['state'] === 'working') {
        if ($session === null) return $end('failed', 'error');
        if ($session['status'] === 'done') return $end('done', '');
        if ($session['status'] === 'aborted') return $end('stopped', 'stopped');
        if ($session['status'] === 'error') {
            return $end('failed', !$ask || westy_threat_allowed($pdo, (int)$row['client_id'], (int)$row['user_id']) ? 'westy_failed' : 'westy_off');
        }
    }
    if ($now - (int)strtotime($row['created_at'] . ' UTC') >= WESTY_THREAT_LIMIT_S) {
        $waits = ($session['status'] ?? '') === 'awaiting_approval' ? 'approval'
            : ($ask ? westy_threat_waits($pdo, $row, $live) : (empty($live[(int)$row['agent_id']]['online']) ? 'offline' : ''));
        return $end('failed', ['approval' => 'approval_timeout', 'offline' => 'offline_timeout', 'busy' => 'busy_timeout', 'westy_off' => 'westy_off'][$waits] ?? 'timeout');
    }
    if (!$enabled) return $end('stopped', 'switched_off');
    if (!westy_threat_person($pdo, (int)$row['user_id'])) return $end('failed', 'person_gone');
    if (westy_threat_computer($pdo, (int)$row['agent_id'], (int)$row['client_id']) === null) return $end('failed', 'computer_moved');
    return false;
}

/** The open rows, those that waited longest for their turn first. asks: a person has to answer first. */
function westy_threat_open(PDO $pdo): array
{
    return tenant_query($pdo, "SELECT t.id,t.client_id,t.agent_id,t.user_id,t.incident_ref,t.incident_number,t.state,t.session_id,t.tries,t.next_at,t.created_at,
            COALESCE(s.status='awaiting_approval',0) AS asks
        FROM westy_threat_diagnoses t LEFT JOIN westy_diag_sessions s ON s.id=t.session_id AND s.tenant_id=?
        WHERE t.tenant_id=? AND t.state IN ('waiting','working') ORDER BY t.next_at, t.id", [tenant_require(), tenant_require()])->fetchAll(PDO::FETCH_ASSOC);
}

/**
 * Ends everything that is over, then picks the first waiting investigation that can start. This asks other servers, so nothing is
 * held, and when they are slow the rest waits for the next pass. A row whose answer was slow goes to the end of the line.
 * $live gets who is online: one question for the whole pass.
 */
function westy_threat_next(PDO $pdo, array $rows, bool $enabled, callable $clock, ?float $until, bool &$again, array &$live): ?array
{
    if ($rows === []) return null;
    $began = microtime(true);
    $over = static fn(): bool => ($spent = microtime(true) - $began) >= WESTY_THREAT_STEP_BUDGET_S || ($until !== null && $spent >= 1 && microtime(true) >= $until);
    $live = rt_presence(array_map('intval', array_column($rows, 'agent_id')), tenant_require());
    $waiting = [];
    foreach ($rows as $n => $row) {
        // However slow the others were: what is over ends in this pass, so its copy of the threat goes and its email leaves.
        if (!westy_threat_settle($pdo, $row, $enabled, $clock(), $live, $n === 0 || !$over()) && $row['state'] === 'waiting') $waiting[] = $row;
    }
    if ($waiting !== [] && count($rows) > 1 && $over()) { $again = true; return null; }
    foreach ($waiting as $n => $row) {
        if ($n > 0 && $over()) { $again = true; return null; }
        if ($row['next_at'] !== null && strtotime($row['next_at'] . ' UTC') > $clock()) { $again = true; continue; }
        $start = microtime(true);
        if (westy_threat_waits($pdo, $row, $live) === '') return $row;
        if (microtime(true) - $start >= 1) westy_threat_later($pdo, (int)$row['id'], $clock() + 20, (int)$row['tries']);
    }
    return null;
}

/** Takes it for this job alone, long enough to read its threat. The caller holds the queue lock, so no alert work starts meanwhile. */
function westy_threat_claim(PDO $pdo, array $row, int $now): ?array
{
    if (westy_queue_active($pdo) !== null || !westy_threat_person($pdo, (int)$row['user_id'])) return null;
    $computer = westy_threat_computer($pdo, (int)$row['agent_id'], (int)$row['client_id']);
    if ($computer === null) return null;
    $claimed = tenant_query($pdo, "UPDATE westy_threat_diagnoses SET tries=tries+1, next_at=? WHERE tenant_id=? AND id=? AND state='waiting' AND tries=? AND (next_at IS NULL OR next_at<=?)",
        [gmdate('Y-m-d H:i:s', $now + WESTY_THREAT_READ_HOLD_S), tenant_require(), $row['id'], $row['tries'], gmdate('Y-m-d H:i:s', $now)]);
    if ($claimed->rowCount() !== 1) return null;
    return ['tries' => (int)$row['tries'] + 1, 'customer' => (string)$computer['suite_customer_id']] + $row;
}

/**
 * Asks Bitdefender and puts Milepost's own work beside the answer. Can take 50 seconds, so no lock and no transaction may be
 * open. ['data' => what to save] or ['error' => reason, 'final' => whether asking again can help].
 */
function westy_threat_read(PDO $pdo, array $row, string $slug, array $raw, callable $read): array
{
    if ($pdo->inTransaction()) throw new LogicException('A threat is never read inside a transaction');
    require_once __DIR__ . '/bitdefender_customers.php';
    if (!mp_bd_customer_uuid_valid($row['customer'])) return ['error' => 'not_connected', 'final' => true];
    try {
        $answer = $read($slug, $row['customer'], $row['incident_ref'], $raw);
        if (($answer['ok'] ?? false) !== true) {
            // Bitdefender's own no is final. Anything else may be over in a moment.
            $final = ['incident_not_listed' => 'threat_gone', 'incidents_refused' => 'threat_refused', 'not_mapped' => 'not_connected'][$answer['reason'] ?? ''] ?? null;
            return ['error' => $final ?? 'threat_unread', 'final' => $final !== null];
        }
        require_once __DIR__ . '/westy_threat_facts.php';
        $incident = $answer['data']['incident'];
        $named = westy_threat_named($pdo, $slug, $raw, (int)$row['client_id'], $incident);
        if ($named !== null && $named !== (int)$row['agent_id']) return ['error' => 'other_computer', 'final' => true];
        $activity = westy_threat_activity($pdo, (int)$row['agent_id'], $answer['data']);
        return ['data' => [
            'threat' => json_encode(westy_threat_copy($answer['data'], $activity['ours'], $activity['likely']) + ['milepost_activity' => $activity['text']],
                JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE),
            'number' => is_int($incident['number'] ?? null) && $incident['number'] > 0 ? $incident['number'] : null,
            'severity' => mp_bd_incident_severity(is_int($incident['score'] ?? null) ? $incident['score'] : null),
            'matched_job_id' => $activity['matched_job_id'],
        ]];
    } catch (TenantScopeMissing | TenantNotScoped $e) {
        throw $e;
    } catch (Throwable $e) {
        error_log('[milepost] Westy threat ' . (int)$row['id'] . ': reading failed (' . get_class($e) . ')');
        return ['error' => 'threat_unread', 'final' => false];
    }
}

/**
 * The one computer this threat is on, as far as Milepost knows it. It can only refuse the computer a person chose.
 * The job loads bitdefender_threats.php: every page includes this file, and that one leads to code that shows secrets.
 */
function westy_threat_named(PDO $pdo, string $slug, array $raw, int $clientId, array $incident): ?int
{
    $ref = $incident['computer']['endpoint_ref'] ?? null;
    if (($incident['kind'] ?? 'endpoint') !== 'endpoint' || !is_string($ref)) return null;
    $answers = mp_bd_saved_read($pdo, mp_bd_saved_source($slug, $raw), [$clientId], ['computers'], time());
    $agent = mp_bd_threat_computers($pdo, $answers, $clientId)[$clientId][$ref] ?? null;
    return $agent === null ? null : (int)$agent['id'];
}

/**
 * Starts the session with what was read. Everything can have changed meanwhile, so the person, the computer, the client and
 * the row are looked at again, and the session and its link are saved together or not at all.
 */
function westy_threat_begin(PDO $pdo, array $row, array $data, int $now): bool
{
    $tid = tenant_require();
    $aid = (int)$row['agent_id'];
    $uid = (int)$row['user_id'];
    $lock = diag_lock($pdo, 'start-agent:' . $aid);
    if ($lock === null) return false;
    try {
        $level = westy_autonomy_level($pdo, ['user_id' => $uid, 'workflow_key' => null]);
        mp_active_tenant_write($pdo, $tid, static function (PDO $pdo) use ($tid, $aid, $uid, $row, $data, $level, $now): void {
            $agent = $pdo->prepare('SELECT client_id FROM agents WHERE id=? AND tenant_id=? AND is_archived=0' . westy_stop_lock($pdo));
            $agent->execute([$aid, $tid]);
            if ((int)$agent->fetchColumn() !== (int)$row['client_id'] || !westy_threat_person($pdo, $uid)
                || (westy_threat_computer($pdo, $aid, (int)$row['client_id'])['suite_customer_id'] ?? null) !== $row['customer']) throw new WestyThreatMoved('Computer or person changed');
            $number = $data['number'] ?? ($row['incident_number'] === null ? null : (int)$row['incident_number']);
            $sid = westy_diag_session_create($pdo, $tid, $uid, $aid, westy_threat_problem($number), $level);
            $saved = tenant_query($pdo, "UPDATE westy_threat_diagnoses SET state='working', session_id=?, threat=?, incident_number=?, severity=?, matched_job_id=?, tries=0, next_at=NULL, started_at=?
                WHERE tenant_id=? AND id=? AND state='waiting' AND tries=?", [$sid, $data['threat'], $number, $data['severity'], $data['matched_job_id'],
                gmdate('Y-m-d H:i:s', $now), $tid, $row['id'], $row['tries']]);
            if ($saved->rowCount() !== 1) throw new WestyThreatMoved('Investigation ended meanwhile');
            mp_audit_write($pdo, $tid, $uid, $aid, 'assistant_diag_start', 'session=' . $sid . ' level=' . $level . ' diagnosis=' . (int)$row['id'], '', true);
        });
        return true;
    } finally {
        diag_unlock($pdo, $lock);
    }
}

/** Seconds until the row's next turn. */
function westy_threat_later(PDO $pdo, int $id, int $at, int $tries): void
{
    tenant_query($pdo, "UPDATE westy_threat_diagnoses SET next_at=?, tries=? WHERE tenant_id=? AND id=? AND state IN ('waiting','working')",
        [gmdate('Y-m-d H:i:s', $at), $tries, tenant_require(), $id]);
}

/**
 * One turn of the ordinary driver for one session. True when looking again soon can help. A turn can ask an AI three times.
 * After $until, and at least a step's own time, it asks no further one and goes on from there in the next minute. $live: who was
 * online when this pass began.
 */
function westy_threat_step(PDO $pdo, array $row, int $now, ?float $until, array $live): bool
{
    $tid = tenant_require();
    $sid = (int)$row['session_id'];
    $lock = diag_lock($pdo, 'session:' . $sid);
    if ($lock === null) return true;
    try {
        $session = westy_diag_session_get($pdo, $tid, $sid);
        if ($session === null || $session['status'] === 'awaiting_approval') return false;
        if ($until !== null) $session['ai_until'] = max($until, microtime(true) + WESTY_THREAT_STEP_BUDGET_S);
        $said = diag_poll_step($pdo, $tid, (int)$row['user_id'], $session);
        // It said why it can't go on. Ask again in a moment, so five waiting sessions don't keep the sixth from its turn.
        westy_threat_later($pdo, (int)$row['id'], $now + ($said === null ? 0 : 20), 0);
        return (westy_diag_session_get($pdo, $tid, $sid)['status'] ?? '') === 'active' && !empty($live[(int)$row['agent_id']]['online']);
    } catch (Throwable $e) {
        if ($pdo->inTransaction()) $pdo->rollBack();
        if ($e instanceof TenantScopeMissing || $e instanceof TenantNotScoped) throw $e;
        // Another transaction was first: nothing was written and the same step can run again.
        if (westy_stop_retryable_database_error($e)) return true;
        error_log('[milepost] Westy threat ' . (int)$row['id'] . ': step failed (' . get_class($e) . ')');
        $tries = (int)$row['tries'] + 1;
        if ($tries < WESTY_THREAT_READS) { westy_threat_later($pdo, (int)$row['id'], $now + 20, $tries); return true; }
        westy_threat_close($pdo, (int)$row['id'], 'failed', 'error', gmdate('Y-m-d H:i:s', $now));
        return false;
    } finally {
        diag_unlock($pdo, $lock);
    }
}

/**
 * One pass for the bound tenant. True: look again in a few seconds. The queue lock is held only to decide what starts, never
 * while Bitdefender, the AI or the mail server is asked: a step holds its own session, and an open session keeps the alert
 * queue from starting. $read and $mail stand in for the two outside services in the tests. $until: when this minute is
 * over. After it nothing slow begins but the first thing, and one email.
 */
function westy_threat_tick(PDO $pdo, array $raw, ?callable $read = null, ?callable $mail = null, ?int $now = null, ?float $until = null): bool
{
    if ($pdo->inTransaction()) throw new LogicException('A pass owns its transactions');
    if (!westy_threat_has_work($pdo)) return false;
    foreach (['westy_diag_driver', 'bitdefender_incidents', 'bitdefender_deploy_store'] as $lib) require_once __DIR__ . '/' . $lib . '.php';
    $clock = static fn(): int => ($now ?? time());
    $slug = (string)bd_deploy_tenant_slug($pdo, tenant_require());
    $enabled = westy_threat_enabled($slug, $raw);
    $again = false;
    $claimed = null;

    $began = microtime(true);
    $live = [];
    $ready = westy_threat_next($pdo, westy_threat_open($pdo), $enabled, $clock, $until, $again, $live);
    $late = $until !== null && microtime(true) >= $until && microtime(true) - $began >= 1;
    if ($ready !== null && $late) { $again = true; $ready = null; }
    if ($ready !== null) {
        $lock = diag_lock($pdo, 'queue');
        if ($lock === null) return true;
        try { $claimed = westy_threat_claim($pdo, $ready, $clock()); }
        finally { diag_unlock($pdo, $lock); }
    }

    $found = $claimed === null ? null : westy_threat_read($pdo, $claimed, $slug, $raw, $read ?? static function (string $slug, string $customer, string $ref, array $raw): array {
        return mp_bd_incident_read($slug, $customer, $ref, $raw);
    });

    if ($claimed !== null) {
        $again = true;
        // Reading can take a while. What needs other servers is asked again before the lock, the rest under it.
        westy_threat_settle($pdo, $claimed, $enabled, $clock());
        $waits = isset($found['error']) ? '' : westy_threat_waits($pdo, $claimed);
        $lock = westy_threat_relock($pdo);
        // Without the lock nothing is decided. Give the turn back, so a busy moment is not a failed read.
        if ($lock === null) westy_threat_later($pdo, (int)$claimed['id'], $clock(), $claimed['tries'] - 1);
        else try { westy_threat_took($pdo, $claimed, $found, $enabled, $clock(), $waits); }
        finally { diag_unlock($pdo, $lock); }
    }

    // After a read or a question that took the rest of the minute no step begins: the other tenants and the alert work are waiting.
    $steps = 0;
    $first = $claimed === null && !$late;
    $started = microtime(true);
    foreach (westy_threat_open($pdo) as $row) {
        // The person's answer sets its session going again. Until then it takes nobody's turn.
        if ($row['state'] !== 'working' || (int)$row['asks'] === 1) continue;
        if ($row['next_at'] !== null && strtotime($row['next_at'] . ' UTC') > $clock()) { $again = true; continue; }
        // The first thing always gets its turn, so a job that always starts late still gets on.
        if ($steps >= WESTY_THREAT_STEPS || (!$first && (microtime(true) - $started >= WESTY_THREAT_STEP_BUDGET_S
            || ($until !== null && microtime(true) >= $until - WESTY_THREAT_STEP_BUDGET_S)))) { $again = true; break; }
        ++$steps;
        $first = false;
        if (westy_threat_step($pdo, $row, $clock(), $until, $live)) $again = true;
        // A step can end the case, and then its email goes out in this same pass.
        westy_threat_settle($pdo, $row, $enabled, $clock(), $live);
    }
    return westy_threat_mail_tick($pdo, $mail, $now, $until) || $again;
}

/** The page and the alert work use the same lock for moments. Waiting for it holds nothing. */
function westy_threat_relock(PDO $pdo): ?string
{
    for ($try = 0; ; ++$try) {
        $lock = diag_lock($pdo, 'queue');
        if ($lock !== null || $try === 10) return $lock;
        usleep(200000);
    }
}

/** What the read brought: a session, another try, or the end. */
function westy_threat_took(PDO $pdo, array $claimed, array $found, bool $enabled, int $now, string $waits = ''): void
{
    $id = (int)$claimed['id'];
    $row = tenant_query($pdo, 'SELECT id,client_id,agent_id,user_id,state,session_id,tries,created_at FROM westy_threat_diagnoses WHERE tenant_id=? AND id=?', [tenant_require(), $id])->fetch(PDO::FETCH_ASSOC);
    if (!$row || $row['state'] !== 'waiting' || (int)$row['tries'] !== $claimed['tries']) return;
    if (isset($found['error'])) {
        if ($found['final'] || $claimed['tries'] >= WESTY_THREAT_READS) westy_threat_close($pdo, $id, 'failed', $found['error'], gmdate('Y-m-d H:i:s', $now));
        else westy_threat_later($pdo, $id, $now + 20, $claimed['tries']);
        return;
    }
    // Westy was switched off, reserved for alerts or lost the computer meanwhile. The read is thrown away and not counted.
    if ($waits !== '' || westy_queue_active($pdo) !== null) { westy_threat_later($pdo, $id, $now + 20, $claimed['tries'] - 1); return; }
    try {
        if (!westy_threat_begin($pdo, $claimed, $found['data'], $now)) westy_threat_later($pdo, $id, $now, $claimed['tries'] - 1);
    } catch (WestyThreatMoved) {
        // Stopped, or the computer, client or person changed in the last moment. The next pass says which.
        westy_threat_later($pdo, $id, $now, $claimed['tries'] - 1);
    } catch (TenantScopeMissing | TenantNotScoped $e) {
        throw $e;
    } catch (Throwable $e) {
        error_log('[milepost] Westy threat ' . $id . ': start failed (' . get_class($e) . ')');
        if ($claimed['tries'] >= WESTY_THREAT_READS && !westy_stop_retryable_database_error($e)) westy_threat_close($pdo, $id, 'failed', 'error', gmdate('Y-m-d H:i:s', $now));
        else westy_threat_later($pdo, $id, $now + 20, westy_stop_retryable_database_error($e) ? $claimed['tries'] - 1 : $claimed['tries']);
    }
}

/** Whether a failed send may have reached someone after all. Then it is never sent again. */
function westy_threat_mail_uncertain(?string $error): bool
{
    require_once __DIR__ . '/ai_assistant_notice.php';
    $code = ai_assistant_notice_mail_error($error);
    return in_array($code, ['message rejected', 'unspecified mailer failure', 'Graph sendMail failed'], true) || str_starts_with($code, 'Graph sendMail rejected (HTTP 5');
}

/** Moves one email from one state to another and records it. False when another job was first. */
function westy_threat_mail_move(PDO $pdo, array $row, string $from, string $to, ?string $at, ?string $next = null): bool
{
    $tid = tenant_require();
    $moved = tenant_query($pdo, 'UPDATE westy_threat_diagnoses SET mail_state=?, mail_tries=mail_tries+?, mail_at=?, next_at=? WHERE tenant_id=? AND id=? AND mail_state=? AND mail_tries=?',
        [$to, $to === 'sending' ? 1 : 0, $at, $next, $tid, $row['id'], $from, $row['mail_tries']])->rowCount() === 1;
    if ($moved && !in_array($to, ['sending', 'pending'], true)) {
        mp_audit_write($pdo, $tid, null, (int)$row['agent_id'], 'westy_threat_mail', 'diagnosis=' . (int)$row['id'] . ' mail=' . $to . ' tries=' . (int)$row['mail_tries'], '', true);
    }
    return $moved;
}

/**
 * The emails of ended investigations, once each. An email is reserved and saved before it is handed over. If the job dies in
 * between, nobody knows whether it went out, so it becomes unknown and is never sent again. True: one is still to be sent.
 */
function westy_threat_mail_tick(PDO $pdo, ?callable $mail = null, ?int $now = null, ?float $until = null): bool
{
    if ($pdo->inTransaction()) throw new LogicException('An email is never sent inside a transaction');
    $now ??= time();
    $tid = tenant_require();
    $at = static fn(int $seconds = 0): string => gmdate('Y-m-d H:i:s', $now + $seconds);
    require_once __DIR__ . '/westy_diag.php';
    require_once __DIR__ . '/westy_threat_report.php';
    $counts = westy_threat_checks_counts();
    $rows = tenant_query($pdo, "SELECT t.*, s.report, {$counts['sql']}, c.name AS client_name, COALESCE(NULLIF(a.display_name,''),a.hostname) AS agent_name
        FROM westy_threat_diagnoses t LEFT JOIN westy_diag_sessions s ON s.id=t.session_id AND s.tenant_id=?
        LEFT JOIN clients c ON c.id=t.client_id AND c.tenant_id=? LEFT JOIN agents a ON a.id=t.agent_id AND a.tenant_id=t.tenant_id
        WHERE t.tenant_id=? AND t.mail_state IN ('pending','sending') ORDER BY t.id LIMIT 5", [...$counts['params'], $tid, $tid, $tid])->fetchAll(PDO::FETCH_ASSOC);
    $again = $slow = false;
    foreach ($rows as $row) {
        if ($row['mail_state'] === 'sending') {
            if ($row['mail_at'] === null || strtotime($row['mail_at'] . ' UTC') <= $now - WESTY_THREAT_MAIL_LOST_S) westy_threat_mail_move($pdo, $row, 'sending', 'unknown', $row['mail_at']);
            continue;
        }
        if ($row['next_at'] !== null && strtotime($row['next_at'] . ' UTC') > $now) { $again = true; continue; }
        // A mail server can take half a minute to say no.
        if ($slow && $until !== null && microtime(true) >= $until) { $again = true; break; }
        $to = mp_alert_recipients($pdo, $tid)['email_to'];
        if ($to === []) { westy_threat_mail_move($pdo, $row, 'pending', 'no_address', null); continue; }
        if (!westy_threat_mail_move($pdo, $row, 'pending', 'sending', $at())) continue;
        $row['mail_tries'] = (int)$row['mail_tries'] + 1;
        $sent = false;
        $error = null;
        $handed = false;
        try {
            require_once __DIR__ . '/mailer.php';
            [$subject, $body] = westy_threat_mail(array_diff_key($row, ['threat' => 0, 'report' => 0]),
                westy_threat_report_parse($row['state'] === 'done' ? $row['report'] : null), (string)$row['client_name'], (string)$row['agent_name'], (string)cfg('base_url', ''));
            if ($pdo->inTransaction()) throw new LogicException('An email is never sent inside a transaction');
            $handed = $slow = true;
            $sent = $mail === null ? mailer_send($to, $subject, $body, $error) : $mail($to, $subject, $body, $error);
            $unknown = $sent !== true && westy_threat_mail_uncertain($error);
        } catch (Throwable $e) {
            error_log('[milepost] Westy threat ' . (int)$row['id'] . ': email failed (' . get_class($e) . ')');
            $unknown = $handed;
        }
        $state = match (true) {
            $sent === true => 'sent',
            $unknown => 'unknown',
            $row['mail_tries'] >= WESTY_THREAT_MAIL_TRIES => 'failed',
            default => 'pending',
        };
        westy_threat_mail_move($pdo, $row, 'sending', $state, $at(), $state === 'pending' ? $at(60 * $row['mail_tries']) : null);
        if ($state === 'pending') $again = true;
    }
    return $again;
}

/**
 * The minute job's part after its normal pass: every tenant once, then again those with something open, until $until. After
 * that no other tenant begins, so at most one slow answer runs into the next minute's alert work. The order is a new one each
 * minute, so nobody is always the last. Nothing is held while it sleeps. A pass that would run into the next minute's alert work does not begin. One tenant's error is counted, and the
 * others go on. Returns counts only.
 */
function westy_threat_run(PDO $pdo, array $raw, float $until, ?callable $tick = null, ?callable $sleep = null, ?callable $clock = null, ?callable $order = null): array
{
    $tick ??= static fn(): bool => westy_threat_tick($pdo, $raw, until: $until);
    $sleep ??= static function (): void { sleep(3); };
    $clock ??= static fn(): float => microtime(true);
    $order ??= static function (array $tenants): array { shuffle($tenants); return $tenants; };
    // A job that starts late still gives a second to those with nothing to do and a turn to one that has something.
    $latest = max($until, $clock() + 1);
    $result = ['passes' => 0, 'errors' => 0];
    $busy = null;
    $longest = 0.0;
    do {
        $began = $clock();
        $next = [];
        ++$result['passes'];
        mp_run_active_tenants($pdo, static function () use ($pdo, $tick, $clock, $until, $latest, $busy, &$next, &$result): void {
            $tid = tenant_require();
            if ($clock() >= ($busy === null ? $latest : $until) || ($busy !== null && !isset($busy[$tid]))) return;
            try {
                if ($tick()) $next[$tid] = true;
            } catch (Throwable $e) {
                if ($pdo->inTransaction()) $pdo->rollBack();
                ++$result['errors'];
                error_log('[milepost] Westy threat work unavailable for tenant ' . $tid . ' (' . get_class($e) . ')');
            }
        }, $order);
        $longest = max($longest, $clock() - $began);
        $busy = $next;
        if ($busy === [] || $clock() + 3 >= $until || $clock() + 3 + $longest >= $until + 5) break;
        $sleep();
    } while ($clock() < $until);
    return $result;
}
