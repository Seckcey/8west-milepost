<?php
/**
 * Milepost — Phase 6.1c: governed host isolation (portal chain, i1).
 *
 * The portal half of the founder-ruled design (docs/PHASE_6_1C_GOVERNED_HOST_ISOLATION.md — D1–D5
 * ruled 2026-07-31) per its implementation spec (docs/PHASE_6_1C_IMPLEMENTATION_SPEC.md):
 *
 *   - capability map: which governed job types may only dispatch to an agent that ADVERTISES the
 *     matching capability (spec §2.2) — this is what makes portal-before-agent ship order safe;
 *   - the offline/destructive dispatch decision, including the ruled lift carve-out (spec §2.3):
 *     a queued lift only ever RESTORES connectivity, so host_isolate_lift is the ONE action exempt
 *     from the offline-destructive queue-block — audibly, via note=queued_offline_lift;
 *   - heartbeat sanitizers (D5 "Option B": the badge follows MEASURED state, never job history);
 *   - agent-reported transition events (dead-man self-lift / external removal) → latched critical
 *     alert + audit. Self-reversal must be MORE visible than operator action, never less (§8).
 *     The ALERT latches; the LEDGER never does — every event writes its audit row (F1);
 *   - the silent-isolated-device probe predicate (the founder-added half of D5);
 *   - the ISOLATED badge fold (measured flag + invocation tooltip, break-glass line included).
 *
 * PURE by construction except the ONE PDO-injected writer (isolation_record_event): no config,
 * no global db(), no requires at load time. Callers wire the real alert/audit functions
 * (production) or stubs (the hermetic suite). NOTHING here can fire an action — this file never
 * calls tool_invoke, and the repo guard pins the host_isolate namespace to a whitelist.
 */
declare(strict_types=1);

/** The governed isolation actions: action id => agent capability the job type requires. */
function mp_isolation_actions(): array
{
    return [
        'host_isolate'      => 'action_host_isolate',
        'host_isolate_lift' => 'action_host_isolate',
    ];
}

function mp_isolation_wait_notice(string $actionId, string $path): string
{
    if (!isset(mp_isolation_actions()[$actionId])) return '';
    $lift = $actionId === 'host_isolate_lift';
    return match ($path) {
        'queued_behind' => "Waiting. Another isolation action for this computer is not finished yet, so this one will run after it, at the computer's next check-in. "
            . ($lift ? 'This lift has not run yet.' : 'This isolate has not run yet.'),
        'poll', 'rt_fallback' => "Waiting for this computer's next check-in. "
            . ($lift ? 'Network access is not restored yet.' : 'This computer is not isolated yet.'),
        default => '',
    };
}

/**
 * The agent capability a job type requires on the target device, or null for ordinary job types.
 * Keyed by JOB TYPE (what the agent must implement), not action id.
 */
function mp_isolation_required_capability(string $jobType): ?string
{
    $m = mp_isolation_actions();
    return $m[$jobType] ?? null;
}

/**
 * Offline/destructive dispatch decision (spec §2.3 — the founder-ruled carve-out).
 *
 *   online                                → proceed (any tier)
 *   offline, tier below destructive       → proceed (queued; existing behavior for read/standard)
 *   offline, destructive, host_isolate_lift → proceed QUEUED with audible note — the one exemption:
 *                                             a queued lift fires on next contact and only ever
 *                                             RESTORES connectivity (spec §5.2 of the design)
 *   offline, destructive, anything else   → DENY 'offline_destructive' (the existing guard:
 *                                           queueing an isolation to a dark machine stays refused)
 *
 * Self-contained tier rank (duplicated from lib/tools.php deliberately — this lib stays standalone
 * and pure-loadable without the tools library).
 *
 * @return array{deny: bool, reason: string, note: string}
 */
function mp_isolation_offline_decision(string $actionId, string $tier, bool $online): array
{
    if ($online) return ['deny' => false, 'reason' => '', 'note' => ''];
    $rank = ['read' => 0, 'standard' => 1, 'elevated' => 2, 'destructive' => 3][$tier] ?? 1;
    if ($rank < 3) return ['deny' => false, 'reason' => '', 'note' => ''];
    if ($actionId === 'host_isolate_lift') {
        return ['deny' => false, 'reason' => '', 'note' => 'queued_offline_lift'];
    }
    return ['deny' => true, 'reason' => 'offline_destructive', 'note' => ''];
}

/**
 * Sanitize the agent-reported isolation state. 1/0 when reported, null when absent or
 * unrecognizable — null feeds the heartbeat's CASE guard so an old/odd agent can never disturb
 * the stored value (the capabilities_json doctrine, D5).
 *
 * @param mixed $v raw $in['isolated']
 */
function mp_isolation_sanitize_state($v): ?int
{
    if ($v === null) return null;
    if (is_bool($v)) return $v ? 1 : 0;
    if (is_int($v)) return $v === 1 ? 1 : ($v === 0 ? 0 : null);
    if (is_string($v)) {
        $t = trim($v);
        if ($t === '1') return 1;
        if ($t === '0') return 0;
    }
    return null;
}

/**
 * Sanitize the agent-reported isolation transition event. Only the documented kinds pass
 * (the two original plus the three i4 self-lift safeguards); anything else (including invented
 * strings) is dropped — the portal acts ONLY on known events.
 *
 * @param mixed $v raw $in['isolation_event']
 */
function mp_isolation_sanitize_event($v): ?string
{
    if (!is_string($v)) return null;
    $t = trim(mb_substr($v, 0, 40));
    // i4 (2026-08-01): the take-five repairs added three self-lift kinds — report-or-rollback,
    // wedged-apply watchdog, orphan fail-open sweep. All are agent-initiated LIFTS (control only
    // ever reduced), so all pass the same closed world.
    return in_array($t, ['self_lift_deadman', 'lift_external',
        'self_lift_unreportable', 'self_lift_apply_wedged', 'self_lift_orphan_rules'], true) ? $t : null;
}

/** The founder-ruled silence window (D5): three consecutive 5-minute reporting windows. */
function mp_isolation_silent_secs(): int
{
    return 900;
}

/**
 * Is an isolated device silent? (Probe predicate, D5.) Heartbeats run ~60s, so 900s ≈ 15 missed
 * beats — far past the ordinary 2.5×-interval "offline" judgment. A device that has NEVER been
 * seen counts as silent (isolated-with-no-contact is exactly the case the probe exists for).
 */
function mp_isolation_silent(?string $lastSeenAt, int $nowTs, int $silentSecs = 900): bool
{
    if ($lastSeenAt === null || trim($lastSeenAt) === '') return true;
    $ts = strtotime($lastSeenAt . ' UTC');
    if ($ts === false) return true;
    return ($nowTs - $ts) >= $silentSecs;
}

/**
 * The alert spec for an agent-reported isolation event, or null for unknown events.
 * All kinds are CRITICAL and LATCHED (one active alert per device per kind; human-resolved —
 * the canary-trip latch doctrine: a self-lift does not "heal", and an external removal must be
 * explained by a human, not auto-forgotten).
 */
function mp_isolation_event_alert(string $event): ?array
{
    switch ($event) {
        case 'self_lift_deadman':
            return [
                'rule_key'      => 'host_isolation_self_lift',
                'msg'           => 'Isolation self-lifted by the agent dead-man switch — management plane unreachable 15+ min. The device let itself out; verify why the channel was lost.',
                'audit_action'  => 'host_isolation_self_lift',
                'audit_detail'  => 'window_min=15',
            ];
        case 'lift_external':
            return [
                'rule_key'      => 'host_isolation_lift_external',
                'msg'           => 'Isolation removed outside the portal — the documented break-glass (local admin deleted the rule group) and tampering produce this SAME signal, honestly. Confirm which.',
                'audit_action'  => 'host_isolation_lift_external',
                'audit_detail'  => 'source=agent_verify',
            ];
        // i4 (take-five repairs, 2026-08-01): three more agent-initiated self-lifts. SAME rule_key
        // as the dead-man — the latch is "one active self-lift alert per device" regardless of
        // which safeguard fired; the message names the exact mechanism so the human can tell.
        case 'self_lift_unreportable':
            return [
                'rule_key'      => 'host_isolation_self_lift',
                'msg'           => 'Isolation self-lifted — the apply succeeded but the agent could not report it to the portal (report-or-rollback safeguard). The device let itself out rather than stay dark; verify the channel.',
                'audit_action'  => 'host_isolation_self_lift',
                'audit_detail'  => 'mechanism=unreportable',
            ];
        case 'self_lift_apply_wedged':
            return [
                'rule_key'      => 'host_isolation_self_lift',
                'msg'           => 'Isolation self-lifted — the apply wedged past the 15-minute watchdog window with rules possibly live (apply-watchdog safeguard). The device let itself out; investigate the wedge.',
                'audit_action'  => 'host_isolation_self_lift',
                'audit_detail'  => 'mechanism=apply_wedged',
            ];
        case 'self_lift_orphan_rules':
            return [
                'rule_key'      => 'host_isolation_self_lift',
                'msg'           => 'Orphaned isolation rules removed fail-open — the rule group existed with no matching agent state (crash mid-apply, state wipe, or tamper-by-creation). Connectivity beats containment when state and reality disagree; confirm which.',
                'audit_action'  => 'host_isolation_self_lift',
                'audit_detail'  => 'mechanism=orphan_rules',
            ];
    }
    return null;
}

/**
 * Record an agent-reported isolation event: latched critical alert + audit line. The ONLY
 * PDO-injected writer in this lib. The ALERT is idempotent per (device, event kind) while one is
 * active — a flapping agent can never spam the feed — but the LEDGER never latches (i3 finding
 * F1): every event writes its audit row, repeats under a held latch marked latched_repeat=1.
 * Best-effort caller responsibility (heartbeat wraps in try/catch): visibility must never fail a
 * heartbeat.
 */
function isolation_record_event(PDO $pdo, int $agentId, string $event, string $now): void
{
    $spec = mp_isolation_event_alert($event);
    if ($spec === null) return;
    $st = $pdo->prepare("SELECT id FROM alerts WHERE agent_id=? AND rule_key=? AND status IN ('open','acked') LIMIT 1");
    $st->execute([$agentId, $spec['rule_key']]);
    if ($st->fetch()) {   // the ALERT latches (one active per device per kind)…
        // …but the LEDGER never does (i3 finding F1): every event writes its audit row —
        // a repeat under a held latch marked latched_repeat=1 so the timeline stays complete.
        if (function_exists('audit')) audit(null, $agentId, $spec['audit_action'], $spec['audit_detail'] . ' latched_repeat=1');
        return;
    }
    $id = alert_insert($pdo, $agentId, $spec['rule_key'], 'host_isolation', '', 'critical',
                       'eq', null, null, $spec['msg'], $now);
    alert_enqueue($pdo, $id, 'open');
    if (function_exists('svc_notify_alert_event')) svc_notify_alert_event($pdo, $id, 'opened');
    if (function_exists('audit')) audit(null, $agentId, $spec['audit_action'], $spec['audit_detail']);
}

/**
 * The ISOLATED badge (design §7). Measured state only: anything but a stored 1 ⇒ null (no badge —
 * unmeasured is never "isolated", and the badge is never derived from job history). The title
 * carries operator, UTC time, the operator's reason (if given), and the break-glass one-liner.
 * The label says ISOLATED — never "safe", "clean", or "contained" (§2.3 false-comfort rule).
 *
 * @param mixed $isolatedRaw agents.isolated cell (may be absent pre-migration)
 * @param ?array $invocation latest host_isolate/host_isolate_lift tool_invocations row, if any
 * @return ?array{label: string, title: string}
 */
function mp_isolation_badge($isolatedRaw, ?array $invocation): ?array
{
    if ((int)$isolatedRaw !== 1) return null;
    $by = ''; $at = ''; $reason = '';
    if ($invocation) {
        $by = trim((string)($invocation['requested_by'] ?? ''));
        $at = trim((string)($invocation['decided_at'] ?? $invocation['created_at'] ?? ''));
        $p = json_decode((string)($invocation['params_json'] ?? ''), true);
        if (is_array($p)) $reason = trim((string)($p['reason'] ?? ''));
    }
    $title = 'Network quarantined — everything except 8 West management access is blocked.';
    if ($by !== '' || $at !== '') {
        $title .= ' Isolated' . ($by !== '' ? ' by ' . $by : '') . ($at !== '' ? ' at ' . $at . ' UTC' : '') . '.';
    }
    if ($reason !== '') $title .= ' Reason: ' . $reason;
    $title .= ' Break-glass: a local admin can delete the "Milepost Isolation" firewall group (wf.msc or netsh advfirewall).';
    return ['label' => 'ISOLATED', 'title' => $title];
}
