<?php
/**
 * Phase 1.6 — unified activity-event normalization. PURE (no DB, no I/O; hermetically testable).
 *
 * The ONE place that maps a jobs / alerts / automation_runs / audit_log row into the common event
 * shape the device Timeline (and future activity views) render. Extracted verbatim from the inline
 * mapping in public/agent_timeline.php so the "one event model" is a reusable, unit-tested library
 * instead of logic buried in a single HTTP handler — the first concrete step toward a unified
 * event/job/automation model.
 *
 * COMMON EVENT SHAPE (the section-13 output fields + internal sort keys _rank/_id):
 *   { ts, epoch, source, type, title, detail, severity, status, actor, icon, job_id, alert_id,
 *     cursor, _rank, _id }
 *
 * SHARED SOURCE VOCABULARY (Phase 1.6 R2): the status/severity taxonomies below are the ONE
 * place the four sources' vocabularies live. The Timeline mappers, the Work Queue, and the
 * Workspace summary all delegate to them — no consumer re-whitelists a source by hand.
 *
 * LEAK POLICY (load-bearing, unchanged from the timeline): mappers build titles/details ONLY from
 * safe, server-derived fields. The CALLER is responsible for fetching SAFE columns only — these
 * mappers read exactly those columns and NEVER a payload/output/raw-detail/ip/token. The audit
 * mapper parses the raw detail for ONE whitelisted token per action and never emits it verbatim.
 */
declare(strict_types=1);

/** Fixed per-source ranks (tie-break within the same second). */
const MP_EVENT_RANK = ['jobs' => 40, 'alerts' => 30, 'automation' => 20, 'audit' => 10];

/** Friendly, safe labels for job_type (never expose payload). */
const MP_EVENT_JOB_LABEL = [
    'powershell' => 'PowerShell command', 'cmd' => 'CMD command', 'restart' => 'Restart computer',
    'message' => 'Message', 'rustdesk_refresh' => 'Repair remote-access credentials',
    'patch_scan' => 'Windows Update scan', 'patch_install' => 'Install updates',
    'patch_rollback' => 'Roll back updates', 'winget_scan' => 'App-update scan',
    'winget_install' => 'Upgrade apps', 'rustdesk_update' => 'RustDesk client update',
];
const MP_EVENT_JOB_SEV = ['error' => 'critical', 'expired' => 'critical', 'done' => 'ok', 'queued' => 'info', 'running' => 'info'];

/** The ONLY audit_log actions that surface on the timeline (each safe-formatted, never raw detail). */
const MP_EVENT_AUDIT_KEEP = [
    'update_agent_version', 'archive', 'remote_open', 'remote_test_launch',
    'remote_credential_recorded', 'remote_credential_replaced', 'remote_credential_rotated',
    'remote_credential_reset', 'remote_verification_receipt',
    'enroll', 'agent_update', 'tool_action_denied',
    'execution_closed_unknown', 'execution_cancelled_unsent', 'queue_jobs_expired',
];

/* ── Shared source vocabulary (R2) — the ONE whitelist per source semantic ─────────────────────── */

/** Alert severities (matches the alerts.severity ENUM). Unknown values clamp to 'warning'. */
const MP_EVENT_ALERT_SEV = ['info', 'warning', 'critical'];

/** Alert statuses (matches the alerts.status ENUM) — the active-work views read all three. */
const MP_EVENT_ALERT_STATUS = ['open', 'acked', 'resolved'];

/** Job statuses that mean "this job failed" (error + expired) — Work Queue / Workspace summary. */
const MP_EVENT_JOB_FAILED = ['error', 'expired'];

/** The ONE alert-severity whitelist: a valid severity passes through; anything else is 'warning'. */
function mp_event_alert_sev($severity): string
{
    $sev = (string)$severity;
    return in_array($sev, MP_EVENT_ALERT_SEV, true) ? $sev : 'warning';
}

/* ── Opaque cursor + numeric helpers (BIGINT-safe) ─────────────────────────────────────────────── */
function mp_event_b64url(string $s): string { return rtrim(strtr(base64_encode($s), '+/', '-_'), '='); }
function mp_event_cursor(string $ts, int $rank, string $idNum): string { return mp_event_b64url("$ts|$rank|$idNum"); }

/** Numeric-string compare (BIGINT-safe) — DESC sort of ids within one source. */
function mp_event_numcmp(string $a, string $b): int
{
    $a = ltrim($a, '0') ?: '0'; $b = ltrim($b, '0') ?: '0';
    if (strlen($a) !== strlen($b)) return strlen($a) <=> strlen($b);
    return strcmp($a, $b);
}

/** Parse+validate an opaque timeline cursor. Returns ['ts','rank','id'] or null (malformed). Pure. */
function mp_event_cursor_parse(string $token): ?array
{
    if ($token === '' || !preg_match('/^[A-Za-z0-9_-]{1,128}$/', $token)) return null;
    $dec = base64_decode(strtr($token, '-_', '+/'), true);
    if ($dec === false) return null;
    $p = explode('|', $dec);
    if (count($p) !== 3) return null;
    [$ts, $rank, $idNum] = $p;
    if (!preg_match('/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/', $ts)) return null;   // strict UTC DATETIME
    if (!preg_match('/^-?\d{1,3}$/', $rank) || !in_array((int)$rank, array_values(MP_EVENT_RANK), true)) return null;
    if (!preg_match('/^\d{1,20}$/', $idNum)) return null;                            // 64-bit-safe (alerts.id BIGINT)
    return ['ts' => $ts, 'rank' => (int)$rank, 'id' => $idNum];
}

/* ── Row → event mappers (each mirrors the timeline's inline mapping exactly) ─────────────────── */

/** jobs row → event. Expects: id, job_type, status, exit_code, created_at, created_by, action_name, au, an.
 *  Sparse rows (missing keys) degrade to safe defaults instead of warnings; full rows are unaffected. */
function mp_event_from_job(array $r): array
{
    $ts = (string)($r['created_at'] ?? '');
    $exit = ($r['exit_code'] ?? null) !== null ? (int)$r['exit_code'] : null;
    $status = (string)($r['status'] ?? '');
    $detail = ucfirst($status) . ($exit !== null ? ' · exit ' . $exit : '');
    $actor = ($r['an'] ?? null) !== null && $r['an'] !== '' ? (string)$r['an']
           : (($r['au'] ?? null) !== null ? (string)$r['au'] : (($r['created_by'] ?? null) === null ? 'System' : null));
    $isQa = ($r['action_name'] ?? null) !== null && $r['action_name'] !== '';
    $jt = (string)($r['job_type'] ?? '');
    $id = (string)($r['id'] ?? '');
    return [
        'ts' => $ts, 'epoch' => strtotime($ts . ' UTC'), 'source' => 'jobs',
        'type' => $isQa ? 'quick_action' : 'command',
        'title' => $isQa ? (string)$r['action_name'] : (MP_EVENT_JOB_LABEL[$jt] ?? $jt),
        'detail' => $detail, 'severity' => MP_EVENT_JOB_SEV[$status] ?? 'info', 'status' => $status,
        'actor' => $actor, 'icon' => $isQa ? 'action' : 'job',
        'job_id' => (int)$id, 'alert_id' => null,
        'cursor' => mp_event_cursor($ts, MP_EVENT_RANK['jobs'], $id),
        '_rank' => MP_EVENT_RANK['jobs'], '_id' => $id,
    ];
}

/** alerts row → event. Expects: id, rule_key, severity, status, message, opened_at.
 *  Severity flows through the shared mp_event_alert_sev whitelist; sparse rows degrade safely. */
function mp_event_from_alert(array $r): array
{
    $ts = (string)($r['opened_at'] ?? '');
    $sev = mp_event_alert_sev($r['severity'] ?? '');
    $id = (string)($r['id'] ?? '');
    return [
        'ts' => $ts, 'epoch' => strtotime($ts . ' UTC'), 'source' => 'alerts', 'type' => 'alert',
        'title' => 'Alert: ' . (string)($r['rule_key'] ?? ''),
        'detail' => (string)($r['message'] ?? ''), 'severity' => $sev, 'status' => (string)($r['status'] ?? ''),
        'actor' => null, 'icon' => 'alert', 'job_id' => null, 'alert_id' => $id,
        'cursor' => mp_event_cursor($ts, MP_EVENT_RANK['alerts'], $id),
        '_rank' => MP_EVENT_RANK['alerts'], '_id' => $id,
    ];
}

/** automation_runs row → event. Expects: id, alert_id, job_id, created_at, aname.
 *  Sparse rows degrade to safe defaults; full rows are unaffected. */
function mp_event_from_automation_run(array $r): array
{
    $ts = (string)($r['created_at'] ?? '');
    $name = (($r['aname'] ?? null) !== null && $r['aname'] !== '') ? (string)$r['aname'] : 'automation';
    $id = (string)($r['id'] ?? '');
    return [
        'ts' => $ts, 'epoch' => strtotime($ts . ' UTC'), 'source' => 'automation', 'type' => 'self_heal',
        'title' => 'Self-healing: ' . $name, 'detail' => 'Automated self-heal script ran on this device.',
        'severity' => 'info', 'status' => 'ran', 'actor' => 'System', 'icon' => 'automation',
        'job_id' => ($r['job_id'] ?? null) !== null ? (int)$r['job_id'] : null,
        'alert_id' => ($r['alert_id'] ?? null) !== null ? (string)$r['alert_id'] : null,
        'cursor' => mp_event_cursor($ts, MP_EVENT_RANK['automation'], $id),
        '_rank' => MP_EVENT_RANK['automation'], '_id' => $id,
    ];
}

/** audit_log row → event. Expects: id, action, detail, created_at, user_id, au, an. Safe per-action
 *  formatting; the raw detail is parsed for ONE whitelisted token and never emitted verbatim.
 *  Sparse rows degrade to safe defaults; full rows are unaffected. */
function mp_event_from_audit(array $r): array
{
    $ts = (string)($r['created_at'] ?? '');
    $action = (string)($r['action'] ?? '');
    $raw = (string)($r['detail'] ?? '');   // parsed for a token ONLY — never emitted verbatim
    $title = 'Activity'; $detail = ''; $sev = 'info'; $icon = 'audit';
    switch ($action) {
        case 'update_agent_version':
            $title = 'Agent update targeted'; $icon = 'update';
            if (preg_match('/target=([0-9A-Za-z.\-]{1,32})/', $raw, $m)) $detail = 'Target version ' . $m[1];
            break;
        case 'agent_update':
            $title = 'Agent self-update'; $icon = 'update';
            if (preg_match('/variant=([a-z]{1,16})/', $raw, $m)) $detail = 'Variant ' . $m[1];
            break;
        case 'enroll':
            $title = 'Device enrolled'; $icon = 'enroll';
            if (preg_match('/host=([A-Za-z0-9._\-]{1,64})/', $raw, $m)) $detail = 'Host ' . $m[1];
            break;
        case 'archive':
            $title = 'Device archived'; $icon = 'archive'; $sev = 'warning';
            break;
        case 'remote_open':
            $title = 'Remote session opened'; $icon = 'remote';   // RustDesk id intentionally masked
            if (preg_match('/(?:^| )mode=attended_user(?: |$)/', $raw) === 1) {
                $title = 'Attended remote session opened';
                $detail = 'The person at the computer had to accept in RustDesk.';
            }
            break;
        case 'remote_test_launch':
            $title = 'Remote verification test opened'; $icon = 'remote';
            break;
        case 'remote_credential_recorded':
            $title = 'Remote credential recorded'; $icon = 'remote';
            break;
        case 'remote_credential_replaced':
            $title = 'Remote credential replaced'; $icon = 'remote';
            break;
        case 'remote_credential_rotated':
            $title = 'Unattended password set automatically'; $icon = 'remote';
            $detail = 'A new controlled test is required.';
            break;
        case 'remote_credential_reset':
            $title = 'Unattended password reset'; $icon = 'remote'; $sev = 'warning';
            $detail = 'The computer sets and reports a new one.';
            break;
        case 'remote_verification_receipt':
            $icon = 'remote';
            if (preg_match('/(?:^| )outcome=(success|failed)(?: |$)/', $raw, $m)) {
                $title = $m[1] === 'success' ? 'Remote access verified' : 'Remote verification failed';
                $detail = $m[1] === 'success' ? 'Current endpoint generation passed.' : 'Remote In remains withheld.';
                if ($m[1] === 'failed') $sev = 'warning';
            } else {
                $title = 'Remote verification recorded';
            }
            break;
        case 'execution_closed_unknown':
            $title = 'Command ended, result unknown'; $sev = 'warning';
            $detail = 'An administrator confirmed the end after a restart.';
            break;
        case 'execution_cancelled_unsent':
            $title = 'Command cancelled before delivery';
            $detail = 'An administrator cancelled it. It was never sent.';
            break;
        case 'queue_jobs_expired':
            $title = 'Commands expired after waiting 7 days';
            $detail = preg_match('/(?:^| )unconfirmed=0(?: |$)/', $raw)
                ? 'This computer never picked them up. Nothing was run. You can send them again.'
                : 'Some may have reached this computer. Check it before sending them again.';
            break;
        case 'tool_action_denied':
            $title = 'Quick action blocked'; $icon = 'denied'; $sev = 'warning';
            if (preg_match('/reason=([a-z_]{1,32})/', $raw, $m)) $detail = 'Reason: ' . $m[1];
            break;
    }
    $actor = (($r['an'] ?? null) !== null && $r['an'] !== '') ? (string)$r['an']
           : (($r['au'] ?? null) !== null ? (string)$r['au'] : 'System');
    return [
        'ts' => $ts, 'epoch' => strtotime($ts . ' UTC'), 'source' => 'audit', 'type' => 'audit:' . $action,
        'title' => $title, 'detail' => $detail, 'severity' => $sev, 'status' => null,
        'actor' => $actor, 'icon' => $icon, 'job_id' => null, 'alert_id' => null,
        'cursor' => mp_event_cursor($ts, MP_EVENT_RANK['audit'], (string)($r['id'] ?? '')),
        '_rank' => MP_EVENT_RANK['audit'], '_id' => (string)($r['id'] ?? ''),
    ];
}

/** Merge/sort events DESC by (epoch, source_rank, id). Returns a new sorted list (does not slice). Pure. */
function mp_events_merge(array $events): array
{
    usort($events, static function ($a, $b) {
        if ($a['epoch'] !== $b['epoch']) return $b['epoch'] <=> $a['epoch'];
        if ($a['_rank'] !== $b['_rank']) return $b['_rank'] <=> $a['_rank'];
        return mp_event_numcmp($b['_id'], $a['_id']);
    });
    return $events;
}

/** Project one event to the PUBLIC output fields only (drops the internal _rank/_id sort keys). Pure. */
function mp_event_public(array $e): array
{
    return [
        'ts' => $e['ts'], 'epoch' => (int)$e['epoch'], 'source' => $e['source'], 'type' => $e['type'],
        'title' => $e['title'], 'detail' => $e['detail'], 'severity' => $e['severity'],
        'status' => $e['status'], 'actor' => $e['actor'], 'icon' => $e['icon'],
        'job_id' => $e['job_id'], 'alert_id' => $e['alert_id'], 'cursor' => $e['cursor'],
    ];
}
