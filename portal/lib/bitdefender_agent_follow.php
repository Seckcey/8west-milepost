<?php
declare(strict_types=1);
/**
 * What moves the work around Bitdefender's agent on by itself, from the page and from the background job:
 *
 *   mp_bd_agent_logs_collect()  asks Bitdefender for the logs of one collection an administrator began, once
 *   mp_bd_uninstall_follow()    begins the check whether the program is gone, for each uninstall that was sent
 *
 * Collecting logs is the only change at Bitdefender this file can ask for.
 */
require_once __DIR__ . '/bitdefender_isolation.php';
require_once __DIR__ . '/bitdefender_agent_work.php';

/** Bitdefender may be able to do it in a few minutes. Asked now, it would refuse, and the collection would be over. */
const MP_BD_AGENT_LOGS_LATER = ['in_progress', 'evidence_stale'];
/** Asking for one collection takes this long at most: the computer is read, then the change is sent. */
const MP_BD_AGENT_LOGS_SECONDS = MP_BD_CONTROL_SECONDS + MP_BD_CHANGE_SECONDS;
const MP_BD_UNINSTALL_FOLLOW_ROWS = 20;

/**
 * The $collect of mp_bd_agent_work_step() and _pass(). Null: Bitdefender could not be asked. A change that was asked for is
 * returned as it is saved, also when nobody could say anything new about it.
 */
function mp_bd_agent_logs_collect(PDO $pdo, string $slug, array $raw, ?callable $transport = null): callable
{
    return static function (array $work) use ($pdo, $slug, $raw, $transport): ?array {
        ['row' => $row, 'refused' => $refused] = mp_bd_agent_logs_asked($pdo, $work);   // also a refusal nobody read yet
        if ($row !== null) {
            if ($work['action_id'] === null && !mp_bd_agent_work_attach($pdo, (int)$work['id'], (int)$row['id'])) return null;
            return mp_bd_action_check($pdo, $slug, $raw, $row, $transport);
        }
        if ($work['action_id'] !== null) return null;
        $agent = mp_bd_isolation_computer($pdo, (string)$work['agent_id']);
        $user = mp_bd_agent_logs_requester($pdo, (int)$work['requested_by']);
        if ($agent === null || $user === null || (int)$agent['client_id'] !== (int)$work['client_id']) return null;
        $record = mp_bd_isolation_record($pdo, $slug, $raw, $agent);
        if ($record['ref'] === null) return null;
        $read = mp_bd_control_read($slug, (string)$agent['suite_customer_id'], $record['ref'], $raw, $transport);
        if (!$read['ok'] || in_array($read['data']['can']['collect_logs'], MP_BD_AGENT_LOGS_LATER, true) || !mp_bd_agent_record_same($pdo, $slug, $raw, $agent, $record['ref'])) return null;
        $row = mp_bd_action_ask($pdo, $slug, $raw, $user, ['kind' => 'collect_logs', 'client' => ['id' => (int)$agent['client_id'], 'suite_customer_id' => $agent['suite_customer_id']],
            'agent_id' => (int)$agent['id'], 'subject' => mp_bd_isolation_name($agent), 'target_ref' => $record['ref'], 'form' => mp_bd_agent_logs_form($work, $refused),
            'request' => ['computer_name' => $read['data']['computer']['name']]], $transport)['row']
            // The page and the background job began at the same moment: one of them has asked.
            ?? mp_bd_agent_logs_asked($pdo, $work)['row'];
        if ($row !== null) mp_bd_agent_work_attach($pdo, (int)$work['id'], (int)$row['id']);
        return $row;
    };
}

/**
 * This computer still belongs to this client and is still this record at Bitdefender. Asked right before something is sent:
 * the list of computers may have been refreshed while Bitdefender was asked.
 */
function mp_bd_agent_record_same(PDO $pdo, string $slug, array $raw, array $agent, string $ref): bool
{
    $now = mp_bd_isolation_computer($pdo, (string)$agent['id']);
    return $now !== null && (int)$now['client_id'] === (int)$agent['client_id'] && mp_bd_isolation_record($pdo, $slug, $raw, $now)['ref'] === $ref;
}

/**
 * The change this collection waits for, also one that was asked for and never written down in its row because the process
 * ended in between. A refusal is an answer too: the collection ends with it. Only when the computer was off for Bitdefender it is
 * asked again. refused: how many of those there were since the step began. Nothing was sent for them.
 *
 * @return array{row:?array,refused:int}
 */
function mp_bd_agent_logs_asked(PDO $pdo, array $work): array
{
    if ($work['action_id'] !== null) {
        $row = mp_bd_action_row($pdo, (int)$work['action_id']);
        return ['row' => $row !== null && $row['kind'] === 'collect_logs' && (int)$row['agent_id'] === (int)$work['agent_id'] ? $row : null, 'refused' => 0];
    }
    $found = tenant_query($pdo, "SELECT id, state, reason FROM bitdefender_actions WHERE tenant_id = ? AND agent_id = ? AND kind = 'collect_logs' AND created_at >= ? ORDER BY id DESC",
        [tenant_require(), (int)$work['agent_id'], $work['step_at']])->fetchAll(PDO::FETCH_ASSOC);
    $sent = array_values(array_filter($found, static fn(array $row): bool => $row['state'] !== 'refused' || $row['reason'] !== 'computer_offline'));
    return ['row' => $sent === [] ? null : mp_bd_action_row($pdo, (int)$sent[0]['id']), 'refused' => count($found) - count($sent)];
}

/**
 * The name of the one form a collection stands for. It stays the same however often this is repeated, so the change is
 * never sent twice. Only a refusal, after which nothing was sent, makes a new one: a computer that was off for Bitdefender
 * is asked again later.
 */
function mp_bd_agent_logs_form(array $work, int $refused): string
{
    return substr(hash('sha256', 'bitdefender-logs|' . (int)$work['id'] . '|' . $work['step_at'] . '|' . $refused), 0, 32);
}

/** Who asked for the logs, as they are now. mp_bd_action_ask() checks once more in the same write as the request. */
function mp_bd_agent_logs_requester(PDO $pdo, int $userId): ?array
{
    $user = tenant_query($pdo, "SELECT id, username, full_name, role FROM users WHERE tenant_id = ? AND id = ? AND is_active = 1 AND role = 'admin'",
        [tenant_require(), $userId])->fetch(PDO::FETCH_ASSOC);
    return $user ?: null;
}

/**
 * For each uninstall that was sent, or may have been: begin the check on the computer, in the name of who asked for the uninstall.
 * It does not wait for Bitdefender, which may never confirm it: whether the program is gone, only the computer can tell.
 * Only the last one of a computer: an earlier one is over. One that can't begin is written down as not confirmed with its reason, so it is never tried again without end. Only while an
 * earlier check of the same computer is open, it waits for that one.
 *
 * @param ?int $deadline in hrtime(): what is left then is for the next run
 * @return array{begun:int,refused:int,failed:int}
 */
function mp_bd_uninstall_follow(PDO $pdo, ?int $deadline = null): array
{
    $count = ['begun' => 0, 'refused' => 0, 'failed' => 0];
    try {
        $due = tenant_query($pdo, "SELECT u.id, u.client_id, u.agent_id, u.requested_by, a.client_id AS client_now
            FROM bitdefender_actions u LEFT JOIN agents a ON a.id = u.agent_id AND a.tenant_id = u.tenant_id AND a.is_archived = 0
            WHERE u.tenant_id = ? AND u.kind = 'uninstall' AND u.state IN ('running','unknown','done') AND u.agent_id IS NOT NULL AND u.client_id IS NOT NULL AND u.created_at >= ?
              AND NOT EXISTS (SELECT 1 FROM bitdefender_actions n WHERE n.tenant_id = u.tenant_id AND n.agent_id = u.agent_id AND n.kind = 'uninstall' AND n.state IN ('running','unknown','done') AND n.id > u.id)
              AND NOT EXISTS (SELECT 1 FROM bitdefender_agent_work w WHERE w.tenant_id = u.tenant_id AND w.kind = 'removal' AND w.action_id = u.id)
              AND NOT EXISTS (SELECT 1 FROM bitdefender_agent_work o WHERE o.tenant_id = u.tenant_id AND o.agent_id = u.agent_id AND o.kind = 'removal' AND o.ended_at IS NULL)
            ORDER BY u.id DESC LIMIT " . MP_BD_UNINSTALL_FOLLOW_ROWS,
            [tenant_require(), mp_bd_agent_work_time(time() - MP_BD_UNINSTALL_FOLLOW_SECONDS)])->fetchAll(PDO::FETCH_ASSOC);
    } catch (PDOException $e) {
        if (!mp_bd_action_storage_missing($e)) throw $e;
        return $count;
    }
    foreach ($due as $action) {
        if ($deadline !== null && hrtime(true) >= $deadline) break;
        // Another client may have the computer by now, or in a moment: what is installed on it is not this client's to see.
        $computer = ['id' => (int)$action['agent_id'], 'client_id' => (int)$action['client_id']];
        try {
            $reason = (int)$action['client_now'] !== (int)$action['client_id'] ? 'computer_moved'
                : bd_with_lock_wait($pdo, static fn(): array => mp_bd_agent_work_start($pdo, ['id' => (int)$action['requested_by']], $computer, 'removal', (int)$action['id']))['reason'];
            if ($reason === '') {
                $count['begun']++;
            } elseif ($reason !== 'busy') {
                bd_with_lock_wait($pdo, static fn() => mp_bd_uninstall_unchecked($pdo, $action, $reason === 'not_found' ? 'computer_moved' : $reason));
                $count['refused']++;
            }
        } catch (TenantScopeMissing | TenantNotScoped $e) {
            throw $e;
        } catch (Throwable $e) {
            // One damaged row must not keep the others waiting.
            if ($pdo->inTransaction()) $pdo->rollBack();
            error_log('The check after a Bitdefender uninstall could not begin. ' . get_class($e));
            $count['failed']++;
        }
    }
    return $count;
}

/** A check that never began, and why. */
function mp_bd_uninstall_unchecked(PDO $pdo, array $action, string $reason): void
{
    mp_active_tenant_write($pdo, tenant_require(), static function (PDO $pdo) use ($action, $reason): void {
        $at = mp_bd_agent_work_time(time());
        tenant_query($pdo, "INSERT INTO bitdefender_agent_work (tenant_id, client_id, agent_id, kind, step, step_at, reason, action_id, requested_by, created_at, updated_at, next_at, ended_at)
            VALUES (?, ?, ?, 'removal', 'not_confirmed', ?, ?, ?, ?, ?, ?, ?, ?)",
            [tenant_require(), (int)$action['client_id'], (int)$action['agent_id'], $at, $reason, (int)$action['id'], $action['requested_by'], $at, $at, $at, $at]);
    });
}
