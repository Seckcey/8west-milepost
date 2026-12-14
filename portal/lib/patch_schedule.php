<?php
declare(strict_types=1);

function patch_default_schedule_spec(): array
{
    return [
        'name'=>'Standard weekly updates', 'scope_type'=>'client', 'window_id'=>null, 'ring_order'=>['canary','early','broad'],
        'recurrence'=>'weekly', 'dow'=>3, 'dom'=>null, 'at_time'=>'18:00:00', 'advance_after_min'=>1440, 'max_failure_pct'=>20,
        'is_enabled'=>1, 'is_default'=>1, 'created_by'=>null,
    ];
}

function patch_schedule_zone_valid(?string $zone): bool
{
    static $identifiers;
    $identifiers ??= array_fill_keys(DateTimeZone::listIdentifiers(), true);
    return $zone === null || $zone === '' || isset($identifiers[$zone]);
}

/** Resolve the configured wall time on one local calendar date to a UTC instant. */
function patch_schedule_slot_on(array $schedule, ?string $zone, string $localDate): ?int
{
    if (!patch_schedule_zone_valid($zone) || !preg_match('/^\d{4}-\d{2}-\d{2}$/D', $localDate)) return null;
    $at = (string)($schedule['at_time'] ?? '03:00:00');
    if (!preg_match('/^([01]\d|2[0-3]):[0-5]\d(?::[0-5]\d)?$/D', $at)) return null;
    if (strlen($at) === 5) $at .= ':00';

    // A UTC calendar lets us validate the wall fields before applying any local clock change.
    $wall = DateTimeImmutable::createFromFormat('!Y-m-d H:i:s', "$localDate $at", new DateTimeZone('UTC'));
    if (!$wall || $wall->format('Y-m-d') !== $localDate) return null;
    $matches = match ($schedule['recurrence'] ?? null) {
        'daily' => true,
        'weekly' => (string)($schedule['dow'] ?? '') === $wall->format('w'),
        // New plans use days 1..28. Retained rows still match any day their month contains.
        'monthly' => (string)($schedule['dom'] ?? '') === $wall->format('j'),
        default => false,
    };
    if (!$matches) return null;
    $wallTs = $wall->getTimestamp();
    if ($zone === null || $zone === '' || $zone === 'UTC') return $wallTs;

    $timezone = new DateTimeZone($zone);
    $changes = $timezone->getTransitions($wallTs - 2 * 86400, $wallTs + 2 * 86400);
    $offset = $changes[0]['offset'];
    foreach (array_slice($changes, 1) as $change) {
        // Keep the earlier offset throughout a gap or overlap. This advances a missing time
        // by the size of the gap and selects the first instant for a repeated wall time.
        if ($wallTs < $change['ts'] + max($offset, $change['offset'])) break;
        $offset = $change['offset'];
    }
    return $wallTs - $offset;
}

function patch_schedule_slot_allowed(array $schedule, int $slot, string $localDate, DateTimeZone $timezone): bool
{
    $enabled = empty($schedule['enabled_at']) ? false : strtotime($schedule['enabled_at'].' UTC');
    if ($enabled !== false && $enabled > $slot) return false;
    $last = empty($schedule['last_run_at']) ? false : strtotime($schedule['last_run_at'].' UTC');
    // UTC matches the original slot comparison while at_time is fixed and last_run_at stores a claimed slot.
    // In America/Nuuk and America/Scoresbysund a spring gap carries daily 23:00–23:59 slots into the next date, so claiming one skips that evening.
    return $last === false || ($last < $slot && (new DateTimeImmutable('@'.$last))->setTimezone($timezone)->format('Y-m-d') !== $localDate);
}

/** A late cron can catch up today's occurrence once. All stored timestamps are UTC. */
function patch_schedule_due_slot(array $schedule, int $nowTs, ?string $zone = null): ?string
{
    if (!patch_schedule_zone_valid($zone)) return null;
    $timezone = new DateTimeZone($zone ?: 'UTC');
    $local = (new DateTimeImmutable('@'.$nowTs))->setTimezone($timezone);
    $date = $local->format('Y-m-d');
    $slot = patch_schedule_slot_on($schedule, $zone, $date);
    if (($slot === null || $slot > $nowTs) && $timezone->getName() !== 'UTC') {
        // Some gaps cross midnight (e.g. Nuuk). Only catch yesterday's wall time if the
        // clock change actually moved its occurrence into today's local calendar date.
        $previous = (new DateTimeImmutable($date, new DateTimeZone('UTC')))->modify('-1 day');
        $slot = patch_schedule_slot_on($schedule, $zone, $previous->format('Y-m-d'));
        if ($slot !== null && $local->setTimestamp($slot)->format('Y-m-d') !== $date) return null;
    }
    if ($slot === null || $slot > $nowTs || !patch_schedule_slot_allowed($schedule, $slot, $date, $timezone)) return null;
    return gmdate('Y-m-d H:i:s', $slot);
}

function patch_schedule_next_slot(array $schedule, int $nowTs, ?string $zone = null): ?int
{
    if (!patch_schedule_zone_valid($zone)) return null;
    $timezone = new DateTimeZone($zone ?: 'UTC');
    $local = (new DateTimeImmutable('@'.$nowTs))->setTimezone($timezone);
    $today = new DateTimeImmutable($local->format('Y-m-d'), new DateTimeZone('UTC'));
    // Include a possible occurrence carried across midnight, then walk calendar dates.
    $day = $today->modify('-1 day');
    for ($i = -1; $i <= 62; ++$i) {
        $slot = patch_schedule_slot_on($schedule, $zone, $day->format('Y-m-d'));
        if ($slot !== null && $slot > $nowTs) {
            $occurrenceDate = $local->setTimestamp($slot)->format('Y-m-d');
            if (patch_schedule_slot_allowed($schedule, $slot, $occurrenceDate, $timezone)) return $slot;
        }
        $day = $day->modify('+1 day');
    }
    return null;
}

/** Publish a prediction only if the scheduler would claim that same UTC instant. */
function patch_schedule_preview(array $schedule, int $nowTs, ?string $zone, bool $logUnavailable = true): array
{
    $name = $zone === null || $zone === '' ? 'UTC' : $zone;
    $preview = ['time_zone'=>$name, 'next_run_at'=>null, 'next_run_local'=>null, 'next_run_status'=>null];
    if (!patch_schedule_zone_valid($zone)) {
        $preview['next_run_status'] = 'Time zone not recognised';
        return $preview;
    }
    $next = patch_schedule_next_slot($schedule, $nowTs, $zone);
    if ($next === null || patch_schedule_due_slot($schedule, $next, $zone) !== gmdate('Y-m-d H:i:s', $next)) {
        $preview['next_run_status'] = 'Next run unavailable';
        if ($logUnavailable) {
            error_log(sprintf('[milepost] Update schedule preview unavailable for tenant %d schedule %d',
                $schedule['tenant_id'] ?? 0, $schedule['id'] ?? 0));
        }
        return $preview;
    }
    $preview['next_run_at'] = gmdate('Y-m-d H:i:s', $next);
    $preview['next_run_local'] = (new DateTimeImmutable('@'.$next))->setTimezone(new DateTimeZone($name))->format('Y-m-d H:i:s e');
    return $preview;
}

/** A baked recurring ring may leave offline and restart-waiting computers for later ticks. */
function patch_ring_may_advance(bool $recurring, int $advanceAfterMin, bool $baked, array $byState, int $restartWaits = 0): bool
{
    $total = array_sum($byState);
    if ($total === 0) return true;
    if (!$baked) return false;
    if ($recurring && $advanceAfterMin > 0) return (int)($byState['installing'] ?? 0) === 0;
    $settled = ($byState['verified'] ?? 0) + ($byState['failed'] ?? 0);
    return $settled + ($recurring ? $restartWaits : 0) === $total;
}

/** Check each ring first, then the whole run. Every enrolled target counts toward its denominator. */
function patch_rollout_halt_verdict(array $byRing, float $maxPct): ?array
{
    $minFailed = $maxPct === 0.0 ? 1 : 2;
    $check = static function (string $scope, int $failed, int $total) use ($minFailed, $maxPct): ?array {
        if ($total === 0 || $failed < $minFailed) return null;
        $pct = 100.0 * $failed / $total;
        return $pct >= $maxPct ? ['scope' => $scope, 'failed' => $failed, 'total' => $total, 'pct' => $pct] : null;
    };

    $runFailed = 0;
    $runTotal = 0;
    foreach ($byRing as $ring => $states) {
        $failed = $states['failed'] ?? 0;
        $total = array_sum($states);
        $halt = $check($ring, $failed, $total);
        if ($halt !== null) return $halt;
        $runFailed += $failed;
        $runTotal += $total;
    }
    return $check('run', $runFailed, $runTotal);
}

/**
 * Sites and groups belong to the bound tenant through their owning client.
 * Global schedules and scopes without an owning client in this tenant use UTC.
 */
function patch_schedule_zone(PDO $pdo, array $schedule): ?string
{
    $tenant = tenant_require();
    if (isset($schedule['tenant_id']) && (int)$schedule['tenant_id'] !== $tenant) {
        throw new TenantLifecycleInvalid('patch schedule belongs to another tenant');
    }
    $id = $schedule['scope_id'] ?? null;
    try {
        $query = match ($schedule['scope_type']) {
            'global' => null,
            'client' => tenant_query($pdo, 'SELECT update_time_zone FROM clients WHERE tenant_id=? AND id=?', [$tenant, $id]),
            'site' => tenant_query($pdo, 'SELECT c.update_time_zone FROM sites s JOIN clients c ON c.id=s.client_id
                WHERE c.tenant_id=? AND s.id=?', [$tenant, $id]),
            'group' => tenant_query($pdo, 'SELECT c.update_time_zone FROM device_groups g JOIN clients c ON c.id=g.client_id
                WHERE c.tenant_id=? AND g.id=?', [$tenant, $id]),
            'device' => tenant_query($pdo, 'SELECT c.update_time_zone FROM agents a JOIN clients c ON c.id=a.client_id AND c.tenant_id=a.tenant_id
                WHERE a.tenant_id=? AND a.id=?', [$tenant, $id]),
        };
        $zone = $query?->fetchColumn();
        return $zone === false ? null : $zone;
    } catch (PDOException $e) {
        if ($e->getCode() === '42S22' && str_contains($e->getMessage(), 'update_time_zone')) return null;
        throw $e;
    }
}

/** Expand one locked, enabled schedule. Its slot and resulting history commit together. */
function patch_schedule_expand(PDO $pdo, array $schedule, int $nowTs): ?int
{
    $tenant = tenant_require();
    if (!$pdo->inTransaction() || (int)$schedule['tenant_id'] !== $tenant) {
        throw new TenantLifecycleInvalid('patch schedule expansion requires its active tenant transaction');
    }
    if (!(int)$schedule['is_enabled']) return null;
    $slot = patch_schedule_due_slot($schedule, $nowTs, patch_schedule_zone($pdo, $schedule));
    if ($slot === null) return null;
    $id = (int)$schedule['id'];
    $claim = tenant_query($pdo, 'UPDATE patch_rollout_schedules SET last_run_at=? WHERE id=? AND tenant_id=?',
        [$slot, $id, $tenant]);
    if ($claim->rowCount() !== 1) throw new RuntimeException('schedule claim failed');

    // A stop consumes the slot. A pause leaves a run for the tick to resume.
    $scope = $schedule['scope_id'];
    $client = match ($schedule['scope_type']) {
        'global' => 0,
        'client' => (int)$scope,
        'site' => (int)tenant_query($pdo, 'SELECT c.id FROM sites s JOIN clients c ON c.id=s.client_id
            WHERE c.tenant_id=? AND s.id=?', [$tenant,$scope])->fetchColumn(),
        'group' => (int)tenant_query($pdo, 'SELECT c.id FROM device_groups g JOIN clients c ON c.id=g.client_id
            WHERE c.tenant_id=? AND g.id=?', [$tenant,$scope])->fetchColumn(),
        'device' => (int)tenant_query($pdo, 'SELECT c.id FROM agents a JOIN clients c ON c.id=a.client_id AND c.tenant_id=a.tenant_id
            WHERE a.tenant_id=? AND a.id=?', [$tenant,$scope])->fetchColumn(),
    };
    $reason = patch_client_block_reason($pdo, $client, $nowTs);
    if ($reason === 'updates_paused') $reason = null;
    // Only workstation rings may enter a recurring run, including runs copied from older templates.
    $saved = json_decode((string)$schedule['ring_order'], true);
    $rings = [];
    if (is_array($saved) && array_is_list($saved)) {
        foreach ($saved as $ring) {
            if (in_array($ring, ['canary', 'early', 'broad'], true) && !in_array($ring, $rings, true)) $rings[] = $ring;
        }
    }
    if (!$rings) $reason ??= 'no_ring';
    if ($reason !== null) {
        mp_audit_write($pdo, $tenant, null, null, 'patch_schedule_skip', "schedule#$id reason=$reason", '', true);
        return null;
    }
    // Only running predecessors are superseded, in the same transaction as their replacement.
    $old = tenant_query($pdo, "SELECT id FROM patch_rollouts WHERE tenant_id=? AND schedule_id=? AND status='running' ORDER BY id FOR UPDATE",
        [$tenant, $id])->fetchAll(PDO::FETCH_COLUMN);
    foreach ($old as $rolloutId) {
        tenant_query($pdo, "UPDATE patch_rollouts SET status='completed' WHERE tenant_id=? AND schedule_id=? AND id=? AND status='running'",
            [$tenant, $id, $rolloutId]);
        mp_audit_write($pdo, $tenant, null, null, 'patch_rollout_superseded', "rollout#$rolloutId schedule#$id", '', true);
    }
    $name = mb_substr((string)$schedule['name'] . ' — ' . substr($slot, 0, 10), 0, 128);
    tenant_query($pdo, "INSERT INTO patch_rollouts
        (tenant_id,schedule_id,scheduled_for,name,scope_type,scope_id,window_id,ring_order,current_ring,status,advance_after_min,max_failure_pct,created_by)
        VALUES (?,?,?,?,?,?,?,?,'','running',?,?,?)",
        [$tenant, $id, $slot, $name, $schedule['scope_type'], $schedule['scope_id'], $schedule['window_id'],
         json_encode($rings, JSON_THROW_ON_ERROR), $schedule['advance_after_min'], $schedule['max_failure_pct'], $schedule['created_by']]);
    $rolloutId = (int)$pdo->lastInsertId();
    mp_audit_write($pdo, $tenant, null, null, 'patch_schedule_run', "schedule#$id rollout#$rolloutId", '', true);
    return $rolloutId;
}
