<?php
declare(strict_types=1);
/**
 * What our own Agent does around a change at Bitdefender, one small step at a time (table bitdefender_agent_work).
 *
 *   logs     prepare -> collect -> find -> fetch -> clean -> ready     or ends as too_big or failed
 *   removal  check -> removed                                          or ends as not_confirmed after 7 days, or when nothing was uninstalled
 *
 * mp_bd_agent_work_step() moves one row on. The page and the background job may both call it at any time: every step
 * is decided from the row as it is in the database, under the tenant's lock, so one job and one transfer are made.
 * An open row's reason says what it waits for ('' = it is being done, offline, busy, ...), an ended row's how it ended.
 *
 * A computer that is off is never a failure. Nothing is queued for it, because a job may only wait a few minutes to be
 * picked up; the row waits instead.
 */
require_once __DIR__ . '/tenancy.php';
require_once __DIR__ . '/jobs.php';
require_once __DIR__ . '/file_transfer.php';
require_once __DIR__ . '/remote_readiness.php';
require_once __DIR__ . '/bitdefender_deploy_store.php';
require_once __DIR__ . '/bitdefender_agent_scripts.php';

/** Which script a step runs. */
const MP_BD_AGENT_WORK_SCRIPTS = ['prepare' => 'prepare', 'find' => 'find', 'clean' => 'delete', 'check' => 'removal'];
/** One attempt and two more, for what may work the next time. */
const MP_BD_AGENT_WORK_TRIES = 3;
const MP_BD_AGENT_WORK_GIVE_UP_SECONDS = 604800;
/** The check after an uninstall begins at most this long after it was asked for. */
const MP_BD_UNINSTALL_FOLLOW_SECONDS = 2592000;
/** Milepost keeps a fetched file this long. After that there is no point in waiting to delete the copy. */
const MP_BD_AGENT_WORK_CLEAN_SECONDS = FT_RETENTION_SECONDS;
/** Another transfer, or a full store: asked again for this long. */
const MP_BD_AGENT_WORK_TRANSFER_SECONDS = 1800;
/** Bitdefender could not be asked: this often, so also for half an hour. */
const MP_BD_AGENT_WORK_ASK_TRIES = 15;
const MP_BD_AGENT_WORK_ASK_PAUSE = 120;
/** While Bitdefender is asked, nobody else asks. Longer than one question to the Gateway may take. */
const MP_BD_AGENT_WORK_CLAIM_SECONDS = 180;
/** Less free space than this and collecting logs could fill the disk. */
const MP_BD_AGENT_WORK_FREE_BYTES = 1073741824;
const MP_BD_AGENT_WORK_COLUMNS = 'id, tenant_id, client_id, agent_id, kind, step, step_at, reason, action_id, job_id, transfer_id, file_name, file_bytes,
    open_key, requested_by, tries, created_at, updated_at, next_at, ended_at';

/** Something was refused halfway, so everything done in this transaction is undone. These changes are saved instead. */
final class MpBdAgentWorkLater extends RuntimeException
{
    public function __construct(public readonly array $changes) { parent::__construct('Bitdefender work waits.'); }
}

function mp_bd_agent_work_time(int $at): string
{
    return gmdate('Y-m-d H:i:s', $at);
}

function mp_bd_agent_work_row(PDO $pdo, int $id, bool $lock = false): ?array
{
    $st = tenant_prepare($pdo, 'SELECT ' . MP_BD_AGENT_WORK_COLUMNS . ' FROM bitdefender_agent_work WHERE tenant_id = ? AND id = ?' . ($lock ? ' FOR UPDATE' : ''));
    $st->execute([tenant_require(), $id]);
    return $st->fetch(PDO::FETCH_ASSOC) ?: null;
}

/** The newest collection or check of one computer. Before the migration ran there is none. */
function mp_bd_agent_work_latest(PDO $pdo, int $agentId, string $kind): ?array
{
    try {
        $st = tenant_prepare($pdo, 'SELECT ' . MP_BD_AGENT_WORK_COLUMNS . ' FROM bitdefender_agent_work WHERE tenant_id = ? AND agent_id = ? AND kind = ? ORDER BY id DESC LIMIT 1');
        $st->execute([tenant_require(), $agentId, $kind]);
        return $st->fetch(PDO::FETCH_ASSOC) ?: null;
    } catch (PDOException $e) {
        if ((int)($e->errorInfo[1] ?? 0) !== 1146) throw $e;
        return null;
    }
}

/** Before the migration ran nothing here can work, and an uninstall would never be checked. */
function mp_bd_agent_work_storage(PDO $pdo): bool
{
    // Static metadata read, inline so the tenancy guards can see it.
    return $pdo->query("SELECT 1 FROM information_schema.tables WHERE table_schema=DATABASE() AND table_name='bitdefender_agent_work'")->fetchColumn() !== false;
}

/** The check after one uninstall. */
function mp_bd_agent_work_after(PDO $pdo, int $actionId): ?array
{
    $id = tenant_query($pdo, "SELECT id FROM bitdefender_agent_work WHERE tenant_id = ? AND kind = 'removal' AND action_id = ? ORDER BY id DESC LIMIT 1", [tenant_require(), $actionId])->fetchColumn();
    return $id === false ? null : mp_bd_agent_work_row($pdo, (int)$id);
}

function mp_bd_agent_work_agent(PDO $pdo, int $agentId, bool $lock = true): ?array
{
    $st = $pdo->prepare('SELECT id, client_id, os_name, agent_version, capabilities_json, last_seen_at, heartbeat_secs FROM agents
        WHERE tenant_id = ? AND id = ? AND is_archived = 0' . ($lock ? ' FOR UPDATE' : ''));
    $st->execute([tenant_require(), $agentId]);
    return $st->fetch(PDO::FETCH_ASSOC) ?: null;
}

function mp_bd_agent_work_admin(PDO $pdo, int $userId): bool
{
    return $userId > 0 && (bd_deploy_current_actor($pdo, $userId, true)['role'] ?? '') === 'admin';
}

/** Why our Agent on this computer can't do this, as far as Milepost knows by itself, or ''. $agent: mp_bd_agent_work_agent() */
function mp_bd_agent_work_refusal(?array $agent, string $kind): string
{
    if ($agent === null || (int)$agent['client_id'] < 1) return 'not_found';
    if (!mp_agent_job_decision($agent, 'powershell')['ok']) return 'not_supported';
    if ($kind !== 'logs') return '';
    if (!ft_enabled()) return 'transfers_off';
    return match (ft_agent_state($agent)) { 'ready' => '', 'too_old' => 'agent_too_old', default => 'agent_not_ready' };
}

/**
 * Begin one collection of logs, or one check that Bitdefender is gone. Nothing is sent to the computer yet.
 * With a client_id in $agent it begins only while the computer is still that client's.
 * reason: '' or not_admin, computer_moved, not_found, not_supported, transfers_off, agent_too_old, agent_not_ready, busy (row is the open one).
 *
 * @return array{ok:bool,reason:string,row:?array}
 */
function mp_bd_agent_work_start(PDO $pdo, array $user, array $agent, string $kind, ?int $actionId = null): array
{
    if (!in_array($kind, ['logs', 'removal'], true)) throw new InvalidArgumentException('Unknown Bitdefender work.');
    return mp_active_tenant_write($pdo, tenant_require(), static function (PDO $pdo) use ($user, $agent, $kind, $actionId): array {
        $no = static fn(string $reason, ?array $row = null): array => ['ok' => false, 'reason' => $reason, 'row' => $row];
        $userId = (int)$user['id'];
        if (!mp_bd_agent_work_admin($pdo, $userId)) return $no('not_admin');
        $client = $agent['client_id'] ?? null;
        $agent = mp_bd_agent_work_agent($pdo, (int)$agent['id']);
        if ($agent !== null && $client !== null && (int)$client !== (int)$agent['client_id']) return $no('computer_moved');
        if (($why = mp_bd_agent_work_refusal($agent, $kind)) !== '') return $no($why);
        $key = $kind . ':' . (int)$agent['id'];
        // The tenant is locked, so nobody can begin a second one between this and the INSERT. The unique key says so too.
        $open = tenant_query($pdo, 'SELECT id FROM bitdefender_agent_work WHERE tenant_id = ? AND open_key = ? FOR UPDATE', [tenant_require(), $key])->fetchColumn();
        if ($open !== false) return $no('busy', mp_bd_agent_work_row($pdo, (int)$open));
        $at = mp_bd_agent_work_time(time());
        tenant_query($pdo, 'INSERT INTO bitdefender_agent_work (tenant_id, client_id, agent_id, kind, step, step_at, action_id, open_key, requested_by, created_at, updated_at, next_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)', [tenant_require(), (int)$agent['client_id'], (int)$agent['id'], $kind, $kind === 'logs' ? 'prepare' : 'check', $at,
            $actionId, $key, $userId, $at, $at, $at]);
        $id = (int)$pdo->lastInsertId();
        // It may wait for days. Who asked for it, and from where, is written down now. The check is part of an uninstall that has an entry.
        if ($kind === 'logs') mp_audit_write($pdo, tenant_require(), $userId, (int)$agent['id'], 'bitdefender_logs_asked', 'client=' . (int)$agent['client_id'] . " work=$id", null, true);
        return ['ok' => true, 'reason' => '', 'row' => mp_bd_agent_work_row($pdo, $id)];
    });
}

/**
 * Remember the change at Bitdefender that a collection waits for. False when it waits for another one already, or is
 * not at that step: then that change is not part of it.
 */
function mp_bd_agent_work_attach(PDO $pdo, int $workId, int $actionId): bool
{
    if ($actionId < 1) return false;
    return mp_active_tenant_write($pdo, tenant_require(), static function (PDO $pdo) use ($workId, $actionId): bool {
        $row = mp_bd_agent_work_row($pdo, $workId, true);
        if ($row === null || $row['step'] !== 'collect' || $row['ended_at'] !== null) return false;
        if ($row['action_id'] !== null) return (int)$row['action_id'] === $actionId;
        tenant_query($pdo, 'UPDATE bitdefender_agent_work SET action_id = ? WHERE tenant_id = ? AND id = ?', [$actionId, tenant_require(), $workId]);
        return true;
    });
}

function mp_bd_agent_work_save(PDO $pdo, array $row, array $changes, int $now): array
{
    $row = ['updated_at' => mp_bd_agent_work_time($now)] + $changes + $row;
    tenant_query($pdo, 'UPDATE bitdefender_agent_work SET step = ?, step_at = ?, reason = ?, action_id = ?, job_id = ?, transfer_id = ?, file_name = ?, file_bytes = ?,
            open_key = ?, tries = ?, updated_at = ?, next_at = ?, ended_at = ? WHERE tenant_id = ? AND id = ?',
        [$row['step'], $row['step_at'], $row['reason'], $row['action_id'], $row['job_id'], $row['transfer_id'], $row['file_name'], $row['file_bytes'],
            $row['open_key'], $row['tries'], $row['updated_at'], $row['next_at'], $row['ended_at'], tenant_require(), $row['id']]);
    return mp_bd_agent_work_row($pdo, (int)$row['id']) ?? $row;
}

/* What can become of a row: it waits, goes on, tries the same again, or ends. */

function mp_bd_agent_work_wait(int $now, string $reason, int $seconds): array
{
    return ['reason' => $reason, 'next_at' => mp_bd_agent_work_time($now + $seconds)];
}

function mp_bd_agent_work_next(int $now, string $step): array
{
    return ['step' => $step, 'step_at' => mp_bd_agent_work_time($now), 'reason' => '', 'job_id' => null, 'tries' => 0, 'next_at' => mp_bd_agent_work_time($now)];
}

function mp_bd_agent_work_end(int $now, string $step, string $reason = ''): array
{
    return ['step' => $step, 'step_at' => mp_bd_agent_work_time($now), 'reason' => $reason, 'open_key' => null, 'ended_at' => mp_bd_agent_work_time($now)];
}

function mp_bd_agent_work_again(array $row, int $now, string $reason, string $last = 'failed'): array
{
    $tries = (int)$row['tries'] + 1;
    if ($tries >= MP_BD_AGENT_WORK_TRIES) return ['tries' => $tries] + mp_bd_agent_work_end($now, $last, $last === 'ready' ? 'copy_left' : $reason);
    return ['tries' => $tries, 'job_id' => null] + ($row['step'] === 'fetch' ? ['transfer_id' => null] : []) + mp_bd_agent_work_wait($now, $reason, 120);
}

/** Every 5 minutes in the first hour, then every hour. */
function mp_bd_agent_work_check_pause(array $row, int $now): int
{
    return $now - strtotime($row['created_at'] . ' UTC') < 3600 ? 300 : 3600;
}

/**
 * Queue one fixed script in the name of the admin who asked, and write it down like any command an admin sends. What
 * was stored is compared with the constant before anything is committed, so no other text can ever run.
 */
function mp_bd_agent_work_queue(PDO $pdo, array $row, string $script, int $now): int
{
    $userId = (int)$row['requested_by'];
    try {
        $id = mp_job_insert($pdo, (int)$row['agent_id'], $userId, 'powershell', $script, ['status' => 'queued', 'delivered_via' => 'poll',
            'execution' => ['kind' => 'operator', 'subject_id' => $userId]]);
    } catch (PDOException | TenantScopeMissing | TenantNotScoped $e) {
        throw $e;
    } catch (RuntimeException) {
        // Another command is queued or running there, or the computer takes none at the moment.
        throw new MpBdAgentWorkLater(mp_bd_agent_work_wait($now, 'busy', 60));
    }
    $stored = $pdo->prepare('SELECT j.payload FROM jobs j JOIN agents a ON a.id = j.agent_id WHERE a.tenant_id = ? AND j.id = ?');
    $stored->execute([tenant_require(), $id]);
    if (!hash_equals(hash('sha256', $script), hash('sha256', (string)$stored->fetchColumn()))) throw new LogicException('Bitdefender script was not stored as it is.');
    mp_audit_write($pdo, tenant_require(), $userId, (int)$row['agent_id'], 'queue_job', "type=powershell via=poll job=$id bitdefender_step={$row['step']}", null, true);
    return $id;
}

/**
 * The script of the present step: queue it, wait for it, or read its answer. Either changes for the row or the answer.
 *
 * @return array{0:?array,1:?array} changes, or null and mp_bd_agent_script_result()
 */
function mp_bd_agent_work_script(PDO $pdo, array $row, bool $online, int $now): array
{
    $name = MP_BD_AGENT_WORK_SCRIPTS[$row['step']];
    $script = mp_bd_agent_script($name, $name === 'delete' ? ['file' => $row['file_name']] : []);
    if ($row['job_id'] === null) {
        if (!$online) return [mp_bd_agent_work_wait($now, 'offline', 60), null];
        return [['job_id' => mp_bd_agent_work_queue($pdo, $row, $script, $now)] + mp_bd_agent_work_wait($now, '', 10), null];
    }
    $st = $pdo->prepare('SELECT j.created_by, j.job_type, j.payload, j.status, j.picked_at, j.finished_at, j.exit_code, j.output FROM jobs j JOIN agents a ON a.id = j.agent_id
        WHERE a.tenant_id = ? AND j.agent_id = ? AND j.id = ?');
    $st->execute([tenant_require(), $row['agent_id'], $row['job_id']]);
    $job = $st->fetch(PDO::FETCH_ASSOC);
    // Not the job this row queued, or not the script as it is now: whatever it says is not our answer.
    if (!$job || $job['job_type'] !== 'powershell' || (int)$job['created_by'] !== (int)$row['requested_by']
        || !hash_equals(hash('sha256', $script), hash('sha256', $job['payload']))) return [null, ['ok' => false, 'reason' => 'no_answer']];
    return match ($job['status']) {
        'queued', 'running' => [mp_bd_agent_work_wait($now, $online ? '' : 'offline', 10), null],
        'done', 'error' => [null, mp_bd_agent_script_result($name, $job['exit_code'] === null ? null : (int)$job['exit_code'], $job['output']) + ['finished_at' => $job['finished_at']]],
        // Never picked up, so nothing ran and it does not count as an attempt.
        default => $job['picked_at'] === null ? [['job_id' => null] + mp_bd_agent_work_wait($now, $online ? 'busy' : 'offline', 300), null]
            : [null, ['ok' => false, 'reason' => 'no_answer']],
    };
}

/** The transfer of the file that was found. It carries the admin's name, and file_transfer.php checks them again each time. */
function mp_bd_agent_work_fetch(PDO $pdo, array $row, array $agent, bool $online, int $now): array
{
    $path = MP_BD_LOG_FOLDER . '\\' . $row['file_name'];
    if ($row['transfer_id'] === null) {
        // Being off does not use up the half hour.
        if (!$online) return ['step_at' => mp_bd_agent_work_time($now)] + mp_bd_agent_work_wait($now, 'offline', 60);
        try {
            return ['transfer_id' => ft_request_pull($pdo, (int)$row['agent_id'], (int)$row['requested_by'], $path)] + mp_bd_agent_work_wait($now, '', 10);
        } catch (FtRefused $e) {
            $reason = $e->getCode() === 503 ? 'transfers_off' : 'transfer_busy';
            throw new MpBdAgentWorkLater(match (true) {
                // Milepost may not fetch a file of this name. It is kept, so the page can say where the file is.
                $e->getCode() === 400 => mp_bd_agent_work_end($now, 'failed', 'name_refused'),
                strtotime($row['step_at'] . ' UTC') + MP_BD_AGENT_WORK_TRANSFER_SECONDS <= $now => mp_bd_agent_work_end($now, 'failed', $reason),
                default => mp_bd_agent_work_wait($now, $reason, 60),
            });
        }
    }
    $transfer = tenant_query($pdo, "SELECT state, reason_code, file_bytes FROM file_transfers
        WHERE tenant_id = ? AND id = ? AND agent_id = ? AND requester_id = ? AND direction = 'pull' AND remote_path = ?",
        [tenant_require(), $row['transfer_id'], $row['agent_id'], $row['requested_by'], $path])->fetch(PDO::FETCH_ASSOC);
    if (!$transfer) return mp_bd_agent_work_again($row, $now, 'transfer_failed');
    if (in_array($transfer['state'], ['ready', 'downloaded'], true)) return ['file_bytes' => $transfer['file_bytes']] + mp_bd_agent_work_next($now, 'clean');
    if (!in_array($transfer['state'], ['failed', 'expired'], true)) return mp_bd_agent_work_wait($now, $online ? '' : 'offline', 10);
    return match ($transfer['reason_code']) {
        'too_large' => mp_bd_agent_work_end($now, 'too_big'),
        'not_found' => mp_bd_agent_work_end($now, 'failed', 'no_file'),
        'not_a_file', 'is_a_link', 'protected_path', 'access_denied' => mp_bd_agent_work_end($now, 'failed', 'file_refused'),
        'requester_inactive' => mp_bd_agent_work_end($now, 'failed', 'not_admin'),
        'cancelled' => mp_bd_agent_work_end($now, 'failed', 'cancelled'),
        // It went off halfway: that is not an attempt that failed.
        default => $online ? mp_bd_agent_work_again($row, $now, 'transfer_failed')
            : ['transfer_id' => null, 'step_at' => mp_bd_agent_work_time($now)] + mp_bd_agent_work_wait($now, 'offline', 60),
    };
}

/** What Bitdefender said about the collection, or null when it could not be asked. */
function mp_bd_agent_work_collected(array $row, ?array $action, bool $online, int $now): array
{
    $id = (int)($action['id'] ?? 0);
    if ($id < 1 || ($row['action_id'] !== null && (int)$row['action_id'] !== $id)) {
        $tries = (int)$row['tries'] + 1;
        // One that was sent is followed for as long as it takes.
        if ($row['action_id'] !== null) return mp_bd_agent_work_wait($now, 'bitdefender_unavailable', MP_BD_AGENT_WORK_ASK_PAUSE);
        return ['tries' => $tries] + ($tries >= MP_BD_AGENT_WORK_ASK_TRIES ? mp_bd_agent_work_end($now, 'failed', 'bitdefender_unavailable')
            : mp_bd_agent_work_wait($now, 'bitdefender_unavailable', MP_BD_AGENT_WORK_ASK_PAUSE));
    }
    $settled = ($action['settled_at'] ?? null) !== null;
    return match (true) {
        $action['state'] === 'done' => mp_bd_agent_work_next($now, 'find'),
        $action['state'] === 'failed' => mp_bd_agent_work_end($now, 'failed', str_starts_with((string)($action['reason'] ?? ''), 'refused_') ? 'collect_refused' : 'collect_failed'),
        $action['state'] === 'unknown' && $settled => mp_bd_agent_work_end($now, 'failed', 'collect_unknown'),
        // Nothing was sent, only because the computer is off for Bitdefender: ask again when it may be back.
        $action['state'] === 'refused' && ($action['reason'] ?? '') === 'computer_offline' => ['action_id' => null] + mp_bd_agent_work_wait($now, 'bitdefender_offline', 900),
        $action['state'] === 'refused' => mp_bd_agent_work_end($now, 'failed', 'collect_refused'),
        default => mp_bd_agent_work_wait($now, $online ? '' : 'offline', 20),
    } + ['action_id' => $id];
}

/** What happens to one open row now. $ask: Bitdefender is to be asked first, outside the transaction; $answer: it was. */
function mp_bd_agent_work_decide(PDO $pdo, array $row, int $now, ?array $answer, bool &$ask): array
{
    $removal = $row['kind'] === 'removal';
    $failed = $removal ? 'not_confirmed' : 'failed';
    // Another tenant or client has it now, or it was archived. Neither its state nor a file from it is theirs to see.
    $agent = mp_bd_agent_work_agent($pdo, (int)$row['agent_id']);
    if ($agent === null || (int)$agent['client_id'] !== (int)$row['client_id']) return mp_bd_agent_work_end($now, $failed, 'computer_moved');
    if (!mp_bd_agent_work_admin($pdo, (int)$row['requested_by'])) return mp_bd_agent_work_end($now, $failed, 'not_admin');
    $age = $now - strtotime($row[$row['step'] === 'clean' ? 'step_at' : 'created_at'] . ' UTC');
    if ($row['step'] === 'clean' && $age >= MP_BD_AGENT_WORK_CLEAN_SECONDS) return mp_bd_agent_work_end($now, 'ready', 'copy_left');
    if ($row['step'] !== 'clean' && $age >= MP_BD_AGENT_WORK_GIVE_UP_SECONDS) return mp_bd_agent_work_end($now, $failed, 'waited_too_long');
    // It began before Bitdefender confirmed the uninstall. Nothing was uninstalled after all, so there is nothing to look for.
    if ($removal && $row['action_id'] !== null && in_array(tenant_query($pdo, 'SELECT state FROM bitdefender_actions WHERE tenant_id = ? AND id = ?', [tenant_require(), $row['action_id']])->fetchColumn(), ['refused', 'failed'], true)) {
        return mp_bd_agent_work_end($now, $failed, 'not_uninstalled');
    }
    $online = mp_remote_agent_online($agent, $now);

    if ($row['step'] === 'fetch') return mp_bd_agent_work_fetch($pdo, $row, $agent, $online, $now);
    if ($row['step'] === 'collect') {
        if ($answer !== null) return mp_bd_agent_work_collected($row, $answer['action'], $online, $now);
        if ($row['action_id'] === null && !$online) return mp_bd_agent_work_wait($now, 'offline', 60);
        $ask = true;
        return ['next_at' => mp_bd_agent_work_time($now + MP_BD_AGENT_WORK_CLAIM_SECONDS)];
    }
    [$changes, $result] = mp_bd_agent_work_script($pdo, $row, $online, $now);
    if ($changes !== null) return $changes;
    if ($removal) {
        // When the computer said so, and not when Milepost got round to reading it: Bitdefender may have been installed again in between.
        if ($result['ok'] && !$result['installed']) return ['ended_at' => min(mp_bd_agent_work_time($now), $result['finished_at'] ?? '9')] + mp_bd_agent_work_end($now, 'removed');
        return ['job_id' => null] + mp_bd_agent_work_wait($now, $result['ok'] ? 'still_installed' : $result['reason'], mp_bd_agent_work_check_pause($row, $now));
    }
    if (!$result['ok']) {
        // Somebody has to look at that folder. Trying again would not change it.
        if (in_array($result['reason'], ['folder_link', 'folder_rights'], true) && $row['step'] !== 'clean') return mp_bd_agent_work_end($now, 'failed', $result['reason']);
        return mp_bd_agent_work_again($row, $now, $result['reason'], $row['step'] === 'clean' ? 'ready' : 'failed');
    }
    if ($row['step'] === 'prepare') {
        return $result['free'] < MP_BD_AGENT_WORK_FREE_BYTES ? mp_bd_agent_work_end($now, 'failed', 'low_space') : mp_bd_agent_work_next($now, 'collect');
    }
    if ($row['step'] === 'clean') return mp_bd_agent_work_end($now, 'ready');
    $file = ['file_name' => $result['file'], 'file_bytes' => $result['bytes']];
    return $file + match (true) {
        $result['bytes'] === 0 => mp_bd_agent_work_again($row, $now, 'empty_file'),
        $result['bytes'] > FT_MAX_BYTES => mp_bd_agent_work_end($now, 'too_big'),
        default => mp_bd_agent_work_next($now, 'fetch'),
    };
}

/**
 * Move one row on as far as it goes now, and return it as it is then. Only its id is taken from $row, so a page may
 * pass one that is out of date. A row that is not due, is over or belongs to another tenant is left alone.
 *
 * $collect(array $row): ?array asks Bitdefender for the logs and returns the bitdefender_actions row, or, once
 * $row['action_id'] is set, how that one stands now. Null: it could not be asked. It is never called twice at once for a
 * row. While action_id is null it must first look for a change it asked for since $row['step_at'] that was not refused,
 * and return that one: an earlier call may have ended between asking and mp_bd_agent_work_attach().
 */
function mp_bd_agent_work_step(PDO $pdo, array $row, callable $collect, ?int $now = null): array
{
    $id = (int)$row['id'];
    // More rounds than a collection has steps.
    for ($round = 0; $round < 10; $round++) {
        $at = $now ?? time();
        $before = $row = mp_bd_agent_work_turn($pdo, $id, $at, null, $ask) ?? $row;
        if ($ask) {
            try {
                $action = $collect($row);
            } catch (TenantScopeMissing | TenantNotScoped $e) {
                throw $e;
            } catch (Throwable $e) {
                if ($pdo->inTransaction()) $pdo->rollBack();
                error_log('Bitdefender could not be asked for logs. ' . get_class($e));
                $action = null;
            }
            $at = $now ?? time();
            $row = mp_bd_agent_work_turn($pdo, $id, $at, ['action' => $action, 'claim' => $before['next_at']], $ask) ?? $row;
        }
        // Another step began: go on with it at once. Everything else waits for its time.
        if ($row['ended_at'] !== null || $row['step_at'] !== mp_bd_agent_work_time($at) || $row['next_at'] > mp_bd_agent_work_time($at)) break;
    }
    return $row;
}

/** One look at one row in one transaction. Null: it is not this tenant's. */
function mp_bd_agent_work_turn(PDO $pdo, int $id, int $now, ?array $answer, ?bool &$ask): ?array
{
    $ask = false;
    $seen = null;
    $turn = static function (PDO $pdo) use ($id, $now, $answer, &$ask, &$seen): ?array {
        $row = $seen = mp_bd_agent_work_row($pdo, $id, true);
        if ($row === null || $row['ended_at'] !== null) return $row;
        // Still ours to answer? Otherwise: is it due?
        if ($answer !== null ? $row['step'] !== 'collect' || $row['next_at'] !== $answer['claim'] : $row['next_at'] > mp_bd_agent_work_time($now)) return $row;
        return mp_bd_agent_work_save($pdo, $row, mp_bd_agent_work_decide($pdo, $row, $now, $answer, $ask), $now);
    };
    try {
        return mp_active_tenant_write($pdo, tenant_require(), $turn);
    } catch (MpBdAgentWorkLater $later) {
        return mp_active_tenant_write($pdo, tenant_require(), static function (PDO $pdo) use ($id, $now, $later, $seen): ?array {
            $row = mp_bd_agent_work_row($pdo, $id, true);
            return $row === $seen && $row !== null ? mp_bd_agent_work_save($pdo, $row, $later->changes, $now) : $row;
        });
    }
}

/**
 * The background job's turn for one tenant: every row that is due, the longest waiting first, until $deadline (hrtime).
 *
 * @return array{moved:int,ended:int,failed:int,left:int}
 */
function mp_bd_agent_work_pass(PDO $pdo, callable $collect, int $deadline, ?int $now = null): array
{
    $count = ['moved' => 0, 'ended' => 0, 'failed' => 0, 'left' => 0];
    try {
        $due = tenant_query($pdo, 'SELECT id, step, ended_at FROM bitdefender_agent_work WHERE tenant_id = ? AND ended_at IS NULL AND next_at <= ? ORDER BY next_at, id LIMIT 100',
            [tenant_require(), mp_bd_agent_work_time($now ?? time())])->fetchAll(PDO::FETCH_ASSOC);
    } catch (PDOException $e) {
        if ((int)($e->errorInfo[1] ?? 0) !== 1146) throw $e;
        return $count;
    }
    foreach ($due as $n => $row) {
        if (hrtime(true) >= $deadline) {
            $count['left'] = count($due) - $n;
            break;
        }
        try {
            $after = mp_bd_agent_work_step($pdo, $row, $collect, $now);
            if ($after['ended_at'] !== null) $count['ended']++;
            elseif ($after['step'] !== $row['step']) $count['moved']++;
        } catch (TenantScopeMissing | TenantNotScoped $e) {
            throw $e;
        } catch (Throwable $e) {
            // One damaged or contended row must not keep the others waiting.
            if ($pdo->inTransaction()) $pdo->rollBack();
            error_log('Bitdefender work could not go on. ' . get_class($e));
            $count['failed']++;
        }
    }
    return $count;
}
