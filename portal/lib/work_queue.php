<?php
/**
 * Milepost — Phase 5.1: Technician Work Queue.
 *
 * A cross-fleet, read-only "what needs attention now" queue for daily MSP work. It AGGREGATES existing
 * Milepost data — open alerts, offline devices, pending/critical updates, and recently-failed jobs — into
 * one prioritized, filterable list with deep links to the existing device / alert / update / remote pages.
 *
 * DESIGN:
 *   - work_queue_snapshot() is PURE: no database, network, filesystem, or logging I/O and it mutates
 *     nothing. Every input is INJECTED, so the page (which gathers via the existing read helpers) and the
 *     tests (fixtures) share one code path. It is NOT a new source of truth and NOT an execution engine — it
 *     only reshapes rows the existing helpers already return, and links to the existing routes.
 *   - work_queue_recent_failed_jobs() is the one small READER (like alerts_list()/patch_fleet()): a bounded,
 *     fail-closed SELECT of recent error/expired jobs for non-archived agents. It runs no command and writes
 *     nothing.
 *   - Output is a whitelisted, presentation-safe schema — labels, counts, safe device/client names, a UTC
 *     timestamp for age, and deep-link hrefs. No script body, command payload, job output, token, RustDesk
 *     id, IP, or raw config ever leaves through it.
 *   - Single-tenant: it reads the whole non-archived fleet exactly like the Dashboard; it adds no per-client
 *     scoping, no Mission Control access, and no write-back.
 *
 * Phase 1.6 R2: the alert/job source semantics (severity whitelist, status vocabularies) come from the
 * SHARED event model in lib/activity_events.php — this file no longer whitelists a source by hand.
 */
declare(strict_types=1);

require_once __DIR__ . '/activity_events.php';
require_once __DIR__ . '/operator_language.php';

// A presentation window for completed failed commands, not a retention or resolution policy.
// Open alerts and outstanding computer/update conditions never age out of current work.
const MP_WORK_RECENT_FAILURE_SECONDS = 7 * 86400;

/** Bounded, fail-closed reader: the most recent failed (error/expired) jobs for non-archived agents. */
function work_queue_recent_failed_jobs(int $limit = 40): array
{
    $limit = max(1, min(200, $limit));
    try {
        $st = tenant_prepare(db(),
            "SELECT j.id, j.agent_id, j.job_type, j.status, j.created_at, j.finished_at,
                    a.hostname, a.display_name, a.os_name, a.rustdesk_id, a.last_seen_at, a.heartbeat_secs,
                    c.name AS client_name
               FROM jobs j
               JOIN agents a ON a.id = j.agent_id AND a.is_archived = 0 AND a.tenant_id = ?
          LEFT JOIN clients c ON c.id = a.client_id AND c.tenant_id = ?
              WHERE j.status IN ('error','expired')
           ORDER BY j.id DESC
              LIMIT $limit"
        );
        $st->execute([tenant_require(), tenant_require()]);
        return $st->fetchAll();
    } catch (TenantScopeMissing|TenantNotScoped $e) { throw $e; }   // a refusal must never read as "no failed jobs"
    catch (Throwable $e) { return []; }
}

/** PURE: relative priority of a work item (higher = more urgent). Deterministic; no I/O. */
function mp_work_item_rank(string $kind, string $severity): int
{
    if ($kind === 'alert')   return $severity === 'critical' ? 100 : ($severity === 'warning' ? 60 : 30);
    if ($kind === 'job')     return 70;   // a failed command is high-priority to a technician
    if ($kind === 'patch')   return $severity === 'critical' ? 85 : 25;
    if ($kind === 'offline') return 50;
    return 10;
}

/**
 * Build the read-only Technician Work Queue snapshot. See the file header for the contract.
 *
 * @param array $alerts     rows shaped like alerts_list('active') (agent_id,severity,status,rule_key,message,opened_at,…).
 * @param array $patchFleet map agent_id => {pending_count,critical_count,reboot_pending,last_scan_at} (patch_fleet()).
 * @param array $agents     non-archived agent rows with id, hostname, display_name, client_name, last_seen_at,
 *                          and a precomputed `_online` bool (the page computes it via agent_is_online_with_presence()).
 * @param array $failedJobs rows shaped like work_queue_recent_failed_jobs().
 * @param bool  $patchOn    whether the patch/update feature is enabled (patch_enabled()) — drives an honest note.
 * @param int   $cap        max rendered items (bounded); the honest total is reported separately.
 * @return array whitelisted safe schema — no body/payload/output/token/ip/secret can leave.
 */
function work_queue_snapshot(array $alerts, array $patchFleet, array $agents, array $failedJobs, bool $patchOn, int $cap = 250, ?int $now = null): array
{
    $now = $now ?? time();
    $cap = max(1, min(1000, $cap));
    // Device lookup by agent id (safe names + online flag only).
    $dev = [];
    foreach ($agents as $a) {
        $id = (int)($a['id'] ?? 0);
        if ($id <= 0) continue;
        $name = (string)($a['display_name'] ?? '') !== '' ? (string)$a['display_name'] : (string)($a['hostname'] ?? ('#' . $id));
        $dev[$id] = ['device' => $name, 'client' => (string)($a['client_name'] ?? ''), 'online' => !empty($a['_online'])];
    }

    $items = [];
    $mk = static function (string $kind, string $severity, string $title, string $detail, int $agentId, string $at, string $href, string $status) use ($dev, $now): array {
        $d = $dev[$agentId] ?? ['device' => ($agentId > 0 ? ('#' . $agentId) : ''), 'client' => '', 'online' => false];
        $age = mp_operator_age($at, $now);
        return [
            'kind'         => $kind,
            'severity'     => $severity,
            'rank'         => mp_work_item_rank($kind, $severity),
            'title'        => $title,
            'detail'       => $detail,
            'device'       => $d['device'],
            'client'       => $d['client'],
            'agent_id'     => $agentId,
            'at'           => $at,
            'href'         => $href,
            'status_label' => $status,
            'review_label' => ['alert' => 'Review alert', 'offline' => 'Review computer', 'patch' => 'Review updates', 'job' => 'Review command'][$kind] ?? 'Review details',
            'technical_detail' => '',
            'age_seconds'  => $age['seconds'],
            'age_label'    => $age['label'],
            'age_context'  => ['alert' => 'Opened', 'offline' => 'Last seen', 'patch' => 'Last scan', 'job' => 'Recorded'][$kind] ?? 'Recorded',
            'is_history'   => $kind === 'job' && $age['seconds'] !== null && $age['seconds'] > MP_WORK_RECENT_FAILURE_SECONDS,
            // lowercased haystack for the client-side text filter — safe fields only.
            'search'       => strtolower(trim($d['device'] . ' ' . $d['client'] . ' ' . $title . ' ' . $detail)),
        ];
    };

    // --- Open/acked alerts. ---------------------------------------------------------------------------
    foreach ($alerts as $al) {
        if (!empty($al['is_ignored'])) continue;
        $status = in_array($al['status'] ?? '', MP_EVENT_ALERT_STATUS, true) ? (string)$al['status'] : 'open';
        if ($status === 'resolved') continue;   // the queue is what still needs attention
        $sev  = mp_event_alert_sev($al['severity'] ?? '');   // the shared event-model whitelist
        $copy = mp_operator_alert_language($al);
        $aid   = (int)($al['agent_id'] ?? 0);
        // Deep-link to the device Timeline tab, where this device's alert events are shown in context, unless the page gave the alert's own.
        $item = $mk('alert', $sev, $copy['title'], $copy['summary'], $aid, (string)($al['opened_at'] ?? ''), $al['page'] ?? 'agent.php?id=' . $aid . '&tab=timeline', $status);
        $item['alert_id'] = (int)($al['id'] ?? 0);
        $item['technical_detail'] = $copy['technical_detail'];
        $item['search'] .= ' ' . strtolower($copy['technical_detail']);
        $items[] = $item;
    }

    // --- Offline / not-recently-seen devices. ---------------------------------------------------------
    foreach ($agents as $a) {
        if (!empty($a['_online']) || !empty($a['_ignore_offline'])) continue;
        $aid = (int)($a['id'] ?? 0);
        if ($aid <= 0) continue;
        $items[] = $mk('offline', 'warning', 'This computer has not checked in', 'It may be turned off or disconnected. Check with the person using it.', $aid, (string)($a['last_seen_at'] ?? ''), 'agent.php?id=' . $aid, 'offline');
    }

    // --- Pending / critical updates (only when the update feature is on). ------------------------------
    if ($patchOn) {
        foreach ($patchFleet as $pid => $p) {
            $aid = (int)$pid;
            if (!isset($dev[$aid])) continue;   // only known, non-archived devices
            $pending  = (int)($p['pending_count'] ?? 0);
            $critical = (int)($p['critical_count'] ?? 0);
            $reboot   = (int)($p['reboot_pending'] ?? 0);
            if ($pending <= 0 && $critical <= 0 && $reboot !== 1) continue;
            $sev   = $critical > 0 ? 'critical' : 'warning';
            $title = $critical > 0
                ? ($critical . ' critical update' . ($critical === 1 ? '' : 's') . ' pending')
                : ($pending > 0 ? ($pending . ' update' . ($pending === 1 ? '' : 's') . ' pending') : 'Restart needed to finish updates');
            $detail = $reboot === 1 ? 'A restart is waiting. Check with the person using this computer before restarting it.' : 'Review the available updates and choose a suitable time with the client.';
            $item = $mk('patch', $sev, $title, $detail, $aid, (string)($p['last_scan_at'] ?? ''), 'agent.php?id=' . $aid . '&tab=software', 'pending');
            if ($reboot === 1 && $critical <= 0 && $pending <= 0) {
                $item['title'] = 'A restart is waiting';
                $item['review_label'] = 'Review restart';
            }
            $items[] = $item;
        }
    }

    // --- Recently failed jobs. ------------------------------------------------------------------------
    foreach ($failedJobs as $j) {
        $aid   = (int)($j['agent_id'] ?? 0);
        $st    = in_array($j['status'] ?? '', MP_EVENT_JOB_FAILED, true) ? (string)$j['status'] : 'error';
        $jt    = (string)($j['job_type'] ?? '');
        $label = MP_EVENT_JOB_LABEL[$jt] ?? 'Command';
        $title = $label . ($st === 'expired' ? ' did not finish in time' : ' reported a failure');
        $at    = (string)($j['finished_at'] ?? '') !== '' ? (string)$j['finished_at'] : (string)($j['created_at'] ?? '');
        // The job reader excludes archived agents, so $dev usually has the device; $mk falls back safely if not.
        // Deep-link to the device Console tab (recent commands + output live there).
        $item = $mk('job', 'warning', $title, 'Review what happened before trying it again.', $aid, $at, 'agent.php?id=' . $aid . '&tab=console', $st);
        $item['technical_detail'] = 'Command #' . (int)($j['id'] ?? 0) . ' · ' . $st;
        $items[] = $item;
    }

    // Sort by priority (desc), then most-recent first. 'at' is 'YYYY-MM-DD HH:MM:SS' UTC — string compare is chronological.
    usort($items, static function (array $x, array $y): int {
        if ($x['rank'] !== $y['rank']) return $y['rank'] <=> $x['rank'];
        return strcmp((string)$y['at'], (string)$x['at']);
    });

    // Preserve older command failures as explicit history; their occurrence is not a current
    // unresolved condition. Unknown dates remain visible in current work, conservatively.
    $history = array_values(array_filter($items, static fn (array $it): bool => $it['is_history']));
    $items = array_values(array_filter($items, static fn (array $it): bool => !$it['is_history']));
    $historyBefore = count($history);
    $historyTruncated = $historyBefore > $cap;
    if ($historyTruncated) $history = array_slice($history, 0, $cap);
    $totalBefore = count($items);
    $truncated = $totalBefore > $cap;
    if ($truncated) $items = array_slice($items, 0, $cap);

    $t = ['items' => count($items), 'alerts' => 0, 'offline' => 0, 'patches' => 0, 'jobs' => 0, 'critical' => 0, 'warning' => 0, 'info' => 0];
    $kindKey = ['alert' => 'alerts', 'offline' => 'offline', 'patch' => 'patches', 'job' => 'jobs'];
    foreach ($items as $it) {
        $k = $kindKey[$it['kind']] ?? null;
        if ($k !== null) $t[$k]++;
        if (isset($t[$it['severity']])) $t[$it['severity']]++;
    }

    return [
        'phase'            => '5.1',
        'items'            => $items,
        'totals'           => $t,
        'empty'            => $items === [],
        'truncated'        => $truncated,
        'total_before_cap' => $totalBefore,
        'cap'              => $cap,
        'patch_on'         => $patchOn,
        'history_items'    => $history,
        'history_totals'   => ['items' => count($history), 'jobs' => count($history)],
        'history_truncated' => $historyTruncated,
        'history_total_before_cap' => $historyBefore,
        'recent_failure_days' => (int)(MP_WORK_RECENT_FAILURE_SECONDS / 86400),
    ];
}
