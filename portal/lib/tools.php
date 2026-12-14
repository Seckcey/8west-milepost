<?php
/**
 * Milepost — Phase 5 (Modern Remote Tools & Technician UX), Tier A: Governed Quick Actions.
 *
 * A curated, admin-managed catalog (`tool_actions`) of one-click actions a technician can run on a
 * single device. Every run is governed and audited via `tool_invocations`, dispatched through the
 * existing RT-first / poll-fallback path (lib/realtime.php + jobs), and links back via jobs.tool_action_id.
 *
 * SECURITY (the load-bearing parts):
 *   - The browser NEVER sends a command. It sends action_id + declared params only; the server loads
 *     payload_tmpl from tool_actions and substitutes STRICTLY-VALIDATED params (tool_params_validate)
 *     with job_type-aware escaping (tool_escape). Params are data, never command syntax.
 *   - payload_tmpl / rendered command are NEVER exposed to the browser (see tool_action_display).
 *   - tier -> role gate is enforced server-side (tool_role_allowed); read/standard = admin+tech,
 *     elevated/destructive = admin-only (+ confirm). Blast radius is always 1 (single device).
 *   - Everything is config-gated by tools.enabled (default OFF).
 */
declare(strict_types=1);
require_once __DIR__ . '/script_runs.php';

/**
 * Mark a dispatch failure only while the invocation is still approved.
 * Suspend/close changes approved/dispatched rows to expired, and a stale request must not overwrite
 * that lifecycle decision after its guarded job dispatch has been refused.
 */
function tool_invocation_mark_dispatch_failed(PDO $pdo, int $invocationId): bool
{
    if ($invocationId <= 0) return false;
    $st = $pdo->prepare(
        "UPDATE tool_invocations
            SET status='error', reason='dispatch_failed'
          WHERE id=? AND status='approved'"
    );
    return $st instanceof PDOStatement
        && $st->execute([$invocationId]) === true
        && $st->rowCount() === 1;
}

/**
 * Link a minted job without reviving a lifecycle-expired invocation or missing a fast terminal job.
 *
 * The invocation deliberately locks before the job. Tenant lifecycle transitions update governed
 * invocations before jobs, and the RT requeue path commits its job decision before closing the
 * invocation. That shared order avoids an invocation<->job deadlock. The job status is then read
 * under lock, so a result/refusal that beat this late link is reflected immediately instead of
 * leaving the ledger stranded as `dispatched` forever.
 */
function tool_invocation_link_dispatched(PDO $pdo, int $invocationId, int $jobId): bool
{
    if ($invocationId <= 0 || $jobId <= 0) return false;
    if ($pdo->inTransaction()) {
        throw new RuntimeException('tool invocation link requires a standalone transaction');
    }
    if (!$pdo->beginTransaction() || !$pdo->inTransaction()) {
        if ($pdo->inTransaction()) $pdo->rollBack();
        throw new RuntimeException('tool invocation link transaction unavailable');
    }

    try {
        $lock = $pdo->getAttribute(PDO::ATTR_DRIVER_NAME) === 'sqlite' ? '' : ' FOR UPDATE';
        $inv = $pdo->prepare(
            "SELECT status, job_id, reason FROM tool_invocations
              WHERE id=? AND status IN ('approved','expired')" . $lock
        );
        if (!$inv instanceof PDOStatement || $inv->execute([$invocationId]) !== true) {
            throw new RuntimeException('tool invocation link could not lock invocation');
        }
        $invRow = $inv->fetch(PDO::FETCH_ASSOC);
        if (!is_array($invRow)
            || ($invRow['job_id'] !== null && (int)$invRow['job_id'] !== $jobId)) {
            $pdo->rollBack();
            return false;
        }

        $job = $pdo->prepare('SELECT status FROM jobs WHERE id=?' . $lock);
        if (!$job instanceof PDOStatement || $job->execute([$jobId]) !== true) {
            throw new RuntimeException('tool invocation link could not lock job');
        }
        $jobStatus = $job->fetchColumn();
        if (!is_string($jobStatus)
            || !in_array($jobStatus, ['queued', 'running', 'done', 'error', 'expired'], true)) {
            $pdo->rollBack();
            return false;
        }

        $invStatus = (string)$invRow['status'];
        $nextStatus = $invStatus === 'expired'
            ? 'expired'
            : match ($jobStatus) {
                'done' => 'done',
                'error' => 'error',
                'expired' => 'expired',
                default => 'dispatched',
            };
        $reason = $invRow['reason'];
        if ($invStatus === 'approved' && $jobStatus === 'expired') $reason = 'job expired';

        $update = $pdo->prepare(
            "UPDATE tool_invocations
                SET job_id=?, status=?, reason=?
              WHERE id=? AND status=? AND (job_id IS NULL OR job_id=?)"
        );
        if (!$update instanceof PDOStatement
            || $update->execute([$jobId, $nextStatus, $reason, $invocationId, $invStatus, $jobId]) !== true
            || $update->rowCount() !== 1) {
            $pdo->rollBack();
            return false;
        }
        if (!$pdo->commit()) throw new RuntimeException('tool invocation link commit failed');
        return true;
    } catch (Throwable $e) {
        if ($pdo->inTransaction()) $pdo->rollBack();
        throw $e;
    }
}

/**
 * Close one already-linked invocation after its job was committed expired.
 * This intentionally touches only tool_invocations: the late-link seam owns the invocation->job
 * lock order and will observe the terminal job itself when it wins the race.
 */
function tool_invocation_expire_for_job(PDO $pdo, int $jobId): int
{
    if ($jobId <= 0) return 0;
    script_runs_assert_legacy_job($pdo, $jobId);
    $st = $pdo->prepare(
        "UPDATE tool_invocations
            SET status='expired', reason='job expired', decided_at=COALESCE(decided_at, CURRENT_TIMESTAMP)
          WHERE job_id=? AND status IN ('approved','dispatched')"
    );
    if (!$st instanceof PDOStatement || $st->execute([$jobId]) !== true) return 0;
    return $st->rowCount();
}

if (defined('MP_TOOLS_LIFECYCLE_SEAM_ONLY') && MP_TOOLS_LIFECYCLE_SEAM_ONLY === true) return;

require_once __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/tenancy.php';        // Phase 7 / T-1: the scoping seam (tool_actions is scoped)
require_once __DIR__ . '/settings_access.php';
require_once __DIR__ . '/realtime.php';
require_once __DIR__ . '/jobs.php';
require_once __DIR__ . '/job_dispatch.php';
require_once __DIR__ . '/capabilities.php';   // 6.1c: capability-gated dispatch (spec §2.2)
require_once __DIR__ . '/isolation.php';      // 6.1c: governed host isolation decisions (pure)

/** Master kill-switch (config tools.enabled). While false the whole Quick Actions surface is off. */
function tools_enabled(): bool
{
    $t = cfg('tools', []);
    return is_array($t) && !empty($t['enabled']);
}

/** Tier ordering (higher = more privileged). */
function tool_tier_rank(string $tier): int
{
    return ['read' => 0, 'standard' => 1, 'elevated' => 2, 'destructive' => 3][$tier] ?? 1;
}

/** May a role run an action of this tier? read/standard = admin+tech; elevated/destructive = admin only. */
function tool_role_allowed(string $tier, string $role): bool
{
    if (!in_array($role, ['admin', 'tech'], true)) return false;   // internal only; future client roles denied
    if (tool_tier_rank($tier) >= tool_tier_rank('elevated')) return $role === 'admin';
    return true;
}

/** An action needs an explicit confirmation before running? (destructive/elevated, or requires_approval). */
function tool_requires_confirm(array $row): bool
{
    return !empty($row['requires_approval']) || tool_tier_rank((string)$row['tier']) >= tool_tier_rank('elevated');
}

/** One raw catalog row (server-side only — INCLUDES payload_tmpl; never hand this to the browser). */
function tool_get(string $id): ?array
{
    try { $st = tenant_prepare(db(), 'SELECT * FROM tool_actions WHERE id=? AND (tenant_id IS NULL OR tenant_id=?)'); $st->execute([$id, tenant_require()]); return $st->fetch() ?: null; }
    catch (TenantScopeMissing|TenantNotScoped $e) { throw $e; }   // a refusal must never read as "no such action"
    catch (Throwable $e) { return null; }
}

/** All catalog rows (admin view — includes disabled). Server-side only. */
function tool_catalog_all(): array
{
    try { return tenant_query(db(), 'SELECT * FROM tool_actions WHERE tenant_id IS NULL OR tenant_id = ? ORDER BY tier, display_name', [tenant_require()])->fetchAll(); }
    catch (TenantScopeMissing|TenantNotScoped $e) { throw $e; }   // an empty catalog looks exactly like a real one
    catch (Throwable $e) { return []; }
}

/**
 * BROWSER-SAFE display for one action. Returns ONLY safe fields — id, display_name, description, tier,
 * job_type, requires_confirm, and the param form fields (name/label/type/enum). NEVER payload_tmpl.
 */
function tool_action_display(array $row): array
{
    $schema = json_decode((string)($row['params_schema'] ?? '{}'), true);
    $props  = (is_array($schema) && isset($schema['properties']) && is_array($schema['properties'])) ? $schema['properties'] : [];
    $req    = (is_array($schema) && isset($schema['required']) && is_array($schema['required'])) ? $schema['required'] : [];
    $params = [];
    foreach ($props as $name => $spec) {
        if (!is_array($spec)) continue;
        $params[] = [
            'name'     => (string)$name,
            'label'    => (string)($spec['label'] ?? $name),
            'type'     => (string)($spec['type'] ?? 'string'),
            'enum'     => (isset($spec['enum']) && is_array($spec['enum'])) ? array_values($spec['enum']) : null,
            'required' => in_array($name, $req, true),
        ];
    }
    return [
        'id'               => (string)$row['id'],
        'display_name'     => (string)$row['display_name'],
        'description'      => (string)($row['description'] ?? ''),
        'tier'             => (string)$row['tier'],
        'job_type'         => (string)$row['job_type'],
        'requires_confirm' => tool_requires_confirm($row),
        'params'           => $params,
        // For the admin management view only; the run UI ignores it:
        'is_enabled'       => (int)($row['is_enabled'] ?? 0) === 1,
    ];
}

/** Browser-safe catalog the given role may RUN (enabled + role-visible). No payload_tmpl. */
function tools_catalog_for_role(string $role): array
{
    $out = [];
    foreach (tool_catalog_all() as $row) {
        if ((int)$row['is_enabled'] !== 1) continue;
        if (!tool_role_allowed((string)$row['tier'], $role)) continue;
        $out[] = tool_action_display($row);
    }
    return $out;
}

/** Browser-safe FULL catalog for the admin management view (includes disabled). No payload_tmpl. */
function tools_catalog_admin(): array
{
    return array_map('tool_action_display', tool_catalog_all());
}

/* ── Parameter validation (strict) ───────────────────────────────────────────────────────────────
   Reject unknown/extra keys, missing required, wrong types, out-of-enum, bad pattern, length/range.
   Returns ['ok'=>bool,'error'=>string,'clean'=>array] — clean holds ONLY declared, validated values. */
function tool_params_validate($schemaJson, array $params): array
{
    $schema = is_array($schemaJson) ? $schemaJson : json_decode((string)$schemaJson, true);
    if (!is_array($schema)) return ['ok' => false, 'error' => 'Bad action schema.'];
    $props = (isset($schema['properties']) && is_array($schema['properties'])) ? $schema['properties'] : [];
    $req   = (isset($schema['required']) && is_array($schema['required'])) ? $schema['required'] : [];

    // Reject unknown/extra keys (additionalProperties is never allowed).
    foreach (array_keys($params) as $k) {
        if (!array_key_exists($k, $props)) return ['ok' => false, 'error' => 'Unknown parameter: ' . $k];
    }
    // Reject missing required.
    foreach ($req as $r) {
        if (!array_key_exists($r, $params) || $params[$r] === '' || $params[$r] === null) {
            return ['ok' => false, 'error' => 'Missing required parameter: ' . $r];
        }
    }

    $clean = [];
    foreach ($props as $name => $spec) {
        if (!array_key_exists($name, $params)) continue;   // optional + absent
        if (!is_array($spec)) return ['ok' => false, 'error' => 'Bad schema for: ' . $name];
        $v    = $params[$name];
        $type = (string)($spec['type'] ?? 'string');

        // Type check + coercion (POST values arrive as strings).
        if ($type === 'integer') {
            if (!is_string($v) && !is_int($v)) return ['ok' => false, 'error' => $name . ': integer required'];
            $s = (string)$v;
            if (!preg_match('/^-?\d+$/', $s)) return ['ok' => false, 'error' => $name . ': integer required'];
            $v = (int)$s;
        } elseif ($type === 'number') {
            if (!is_numeric($v)) return ['ok' => false, 'error' => $name . ': number required'];
            $v = (float)$v;
        } elseif ($type === 'boolean') {
            if (in_array($v, ['1', 'true', true, 1], true)) $v = true;
            elseif (in_array($v, ['0', 'false', false, 0], true)) $v = false;
            else return ['ok' => false, 'error' => $name . ': boolean required'];
        } else { // string
            if (!is_string($v)) return ['ok' => false, 'error' => $name . ': string required'];
            if (strpos($v, "\0") !== false) return ['ok' => false, 'error' => $name . ': invalid character'];
        }

        // enum
        if (isset($spec['enum']) && is_array($spec['enum']) && !in_array($v, $spec['enum'], true)) {
            return ['ok' => false, 'error' => $name . ': not an allowed value'];
        }
        // string length
        if ($type === 'string') {
            $len = mb_strlen($v);
            if (isset($spec['minLength']) && $len < (int)$spec['minLength']) return ['ok' => false, 'error' => $name . ': too short'];
            if (isset($spec['maxLength']) && $len > (int)$spec['maxLength']) return ['ok' => false, 'error' => $name . ': too long'];
            if (isset($spec['pattern']) && !preg_match('/' . str_replace('/', '\/', (string)$spec['pattern']) . '/u', $v)) {
                return ['ok' => false, 'error' => $name . ': invalid format'];
            }
        }
        // numeric range
        if ($type === 'integer' || $type === 'number') {
            if (isset($spec['minimum']) && $v < $spec['minimum']) return ['ok' => false, 'error' => $name . ': below minimum'];
            if (isset($spec['maximum']) && $v > $spec['maximum']) return ['ok' => false, 'error' => $name . ': above maximum'];
        }
        $clean[$name] = $v;
    }
    return ['ok' => true, 'error' => '', 'clean' => $clean];
}

/**
 * Escape ONE validated value as a job_type-appropriate quoted LITERAL — the value can never break out
 * into command syntax. PowerShell: single-quoted literal (doubling `'`), which treats ; | ` $() & and
 * newlines literally. CMD: strip the chars that stay dangerous inside double quotes (`"` `%` `!` and
 * control chars), then double-quote.
 */
function tool_escape($value, string $jobType): string
{
    $s = is_bool($value) ? ($value ? 'true' : 'false') : (string)$value;
    if ($jobType === 'cmd') {
        $s = str_replace(["\0", "\r", "\n"], '', $s);
        $s = str_replace(['"', '%', '!', '^', '&', '|', '<', '>'], '', $s);   // defense-in-depth (enum params carry none)
        return '"' . $s . '"';
    }
    // host_isolate / host_isolate_lift: the payload is a small JSON document ({"reason":{{reason}}}),
    // so the value must be a JSON string literal — json_encode, never shell quoting. The agent reads
    // the reason for its local audit line ONLY; the payload still carries no firewall instructions.
    if ($jobType === 'host_isolate' || $jobType === 'host_isolate_lift') {
        $s = str_replace("\0", '', $s);
        return json_encode($s, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    }
    // powershell (and any other shell-ish default): single-quoted literal.
    $s = str_replace("\0", '', $s);
    return "'" . str_replace("'", "''", $s) . "'";
}

/** Render payload_tmpl by substituting {{param}} placeholders with escaped, validated values. */
function tool_render_payload(string $tmpl, array $clean, string $jobType): string
{
    $out = $tmpl;
    foreach ($clean as $k => $v) {
        $rep = tool_escape($v, $jobType);
        // Use preg_replace_CALLBACK (not preg_replace) so `$N` / `\N` / `\` inside the escaped value are
        // inserted LITERALLY and never interpreted as replacement-string backreferences. (No exploit with
        // the enum-only starter catalog, but this is the correct behavior for any future free-text param.)
        $out = preg_replace_callback('/\{\{\s*' . preg_quote($k, '/') . '\s*\}\}/', static fn() => $rep, $out);
    }
    return $out;
}

/** Safe audit for a DENIED/INVALID quick-action attempt (no params/command/secret — category + ids only). */
function tool_audit_denied(int $uid, string $actionId, int $agentId, string $reason): void
{
    try {
        audit($uid > 0 ? $uid : null, $agentId > 0 ? $agentId : null, 'tool_action_denied',
              'action=' . mb_substr($actionId, 0, 64) . ' reason=' . $reason);
    } catch (Throwable $e) { /* never let auditing break the request */ }
}

/**
 * Run a governed quick action on ONE device. Full lifecycle: gate -> validate -> invocation row ->
 * mint+dispatch job (RT-first/poll-fallback) -> link -> audit. Returns a result array.
 *
 * @param array $user  the acting user row (must be an internal role).
 */
function tool_invoke(string $actionId, int $agentId, array $rawParams, array $user, bool $confirmed): array
{
    // Every DENIED/INVALID attempt is audited (safe metadata only) and stops BEFORE template rendering or
    // job creation — this surfaces probing/injection attempts without a partial tool_invocations row.
    $uid  = (int)($user['id'] ?? 0);
    $role = (string)($user['role'] ?? '');
    if (!tools_enabled())        { tool_audit_denied($uid, $actionId, $agentId, 'kill_switch');       return ['ok' => false, 'error' => 'Quick Actions are turned off.', 'code' => 503]; }
    if (!in_array($role, ['admin', 'tech'], true)) { tool_audit_denied($uid, $actionId, $agentId, 'unauthorized_role'); return ['ok' => false, 'error' => 'Your account cannot run actions.', 'code' => 403]; }

    $row = tool_get($actionId);
    if (!$row || (int)$row['is_enabled'] !== 1) { tool_audit_denied($uid, $actionId, $agentId, 'unknown_action'); return ['ok' => false, 'error' => 'Unknown or disabled action.', 'code' => 404]; }
    $tier    = (string)$row['tier'];
    $jobType = (string)$row['job_type'];

    if (!tool_role_allowed($tier, $role))          { tool_audit_denied($uid, $actionId, $agentId, 'unauthorized_tier'); return ['ok' => false, 'error' => 'You are not allowed to run this action.', 'code' => 403]; }
    if (tool_requires_confirm($row) && !$confirmed){ tool_audit_denied($uid, $actionId, $agentId, 'needs_confirm');     return ['ok' => false, 'error' => 'This action requires confirmation.', 'code' => 400]; }

    // Blast radius is always 1 in Tier A (single device); the endpoint passes a single agent id.
    //
    // OWNERSHIP, not merely existence. Every gate above this line asks WHAT is being run and BY WHICH
    // ROLE — none of them asks WHOSE MACHINE IT IS, and $agentId arrives straight from the request
    // body. Under one tenant that is harmless. Under two it means an admin at one MSP can change one
    // number in a form post and isolate — or LIFT containment on, mid-incident — a device belonging to
    // another, which is more cross-tenant power than the deliberate break-glass grant (T-0 §2.2)
    // allows anyone, since that grant is read-only and excludes remote action entirely.
    //
    // Routed through the seam via `clients`, so T-2's tenant predicate lands here with no further
    // edit. The INNER join additionally fails closed for a device with no client row — correct for a
    // destructive action, and consistent with the founder ruling (T-0 §10.3) that a device is never
    // customer-less. Measured on production 2026-08-09: zero agents have a null client_id, so this
    // changes no behaviour today.
    $agSt = tenant_prepare(db(), 'SELECT a.id FROM agents a JOIN clients c ON c.id = a.client_id AND c.tenant_id = ? WHERE a.id=? AND a.is_archived=0');
    $agSt->execute([tenant_require(), $agentId]);
    if (!$agSt->fetch())                           { tool_audit_denied($uid, $actionId, $agentId, 'unknown_device'); return ['ok' => false, 'error' => 'Device not found.', 'code' => 404]; }

    // Phase 6.1c — capability-gated dispatch (spec §2.2): a governed action whose job type requires
    // an agent capability may ONLY dispatch to an agent that advertises it. This is what makes
    // portal-before-agent ship order safe: the rows can exist (disabled), the portal can know about
    // the job type, and no old agent can ever receive it. Unreadable/absent capabilities = honest
    // "not advertised" => refusal, never a guess.
    $reqCap = mp_isolation_required_capability($jobType);
    if ($reqCap !== null) {
        $capSet = [];
        try {
            // Second read of the same request-supplied id — scoped like the first, so the two can
            // never disagree about whose device this is.
            $cSt = tenant_prepare(db(), 'SELECT a.capabilities_json FROM agents a JOIN clients c ON c.id = a.client_id AND c.tenant_id = ? WHERE a.id=?');
            $cSt->execute([tenant_require(), $agentId]);
            $capSet = mp_capabilities_from_stored($cSt->fetchColumn());
        } catch (Throwable $e) { $capSet = []; }
        if (!in_array($reqCap, $capSet, true)) {
            tool_audit_denied($uid, $actionId, $agentId, 'capability_missing');
            return ['ok' => false, 'error' => 'This device\'s agent does not support that action yet.', 'code' => 409];
        }
    }

    // Validate params BEFORE rendering/creating anything (reject unknown/extra/missing/bad values).
    $vr = tool_params_validate($row['params_schema'], $rawParams);
    if (empty($vr['ok']))                          { tool_audit_denied($uid, $actionId, $agentId, 'invalid_param'); return ['ok' => false, 'error' => $vr['error'], 'code' => 400]; }
    $clean = $vr['clean'];

    // Offline guard: destructive actions must NOT be silently queued for later (deferred class anyway).
    // Phase 6.1c: the decision (including the founder-ruled host_isolate_lift carve-out — a queued
    // lift only ever RESTORES connectivity, so it may queue with the audible note) lives in the pure
    // mp_isolation_offline_decision() so the hermetic suite pins the whole table (spec §2.3).
    $online = rt_enabled() && rt_agent_online($agentId, tenant_effective());
    $od = mp_isolation_offline_decision($actionId, $tier, $online);
    if ($od['deny']) {
        tool_audit_denied($uid, $actionId, $agentId, $od['reason']);
        return ['ok' => false, 'error' => 'Device is offline — this action cannot be queued.', 'code' => 409];
    }
    $offlineNote = $od['note'];   // 'queued_offline_lift' on the carve-out path, else ''

    $payload = tool_render_payload((string)$row['payload_tmpl'], $clean, $jobType);

    // 1) Governance/audit ledger row (self-approved within tier; no separate approver in Tier A).
    db()->prepare(
        'INSERT INTO tool_invocations (action_id, agent_id, params_json, tier, blast_radius, requested_by, status, approved_by, decided_at)
         VALUES (?,?,?,?,1,?,\'approved\',?,NOW())'
    )->execute([$actionId, $agentId, json_encode($clean, JSON_UNESCAPED_SLASHES), $tier, mb_substr((string)($user['username'] ?? (string)$uid), 0, 64), $uid]);
    $invId = (int)db()->lastInsertId();

    // 2) Mint + dispatch the job (RT-first, poll fallback) — mirrors agent.php queue_job, with tool link.
    // 2b) RT-first with a guaranteed polling floor — the shared orchestration. The online check
    // above already probed presence for the offline-destructive guard, so inject it (one probe,
    // one answer — the dispatch decision can never disagree with the guard's).
    // 2c) Fail SAFE, never fatal: if the dispatch layer throws (e.g. the jobs table cannot store the
    // governed job type — the i3 drill-2 jobs.job_type ENUM gap), the invocation must not be stranded
    // 'approved' behind an HTTP 500. Mark it 'error' (the ledger stays honest), audit the denial, and
    // return a clean JSON failure the quick-action UI can display.
    try {
        $d = mp_job_dispatch_rt(db(), $agentId, $uid, $jobType, $payload,
            ['tool_action_id' => $actionId, 'timeout_secs' => 300, 'offline_explicit_poll' => true],
            static fn (int $aid): bool => $online);
    } catch (Throwable $e) {
        try { tool_invocation_mark_dispatch_failed(db(), $invId); }
        catch (Throwable $markError) {
            error_log('tool invocation dispatch-failure mark failed: invocation=' . $invId);
        }
        $text = repair_execution_refusal_text($e, 'this action', $role === 'admin');
        if ($text !== null) {
            tool_audit_denied($uid, $actionId, $agentId, 'execution_refused');
            return ['ok' => false, 'error' => $text, 'code' => 409];
        }
        tool_audit_denied($uid, $actionId, $agentId, 'dispatch_failed');
        return ['ok' => false, 'error' => 'The action was approved but could not be dispatched — no command reached the device. The failure has been logged for review.', 'code' => 500];
    }
    $jobId = $d['job_id'];
    $via   = $d['via'];

    // 3) Link the invocation to the job. If lifecycle already expired the row, retain that terminal
    // status and reason while recording the immutable job lineage.
    try { $linked = tool_invocation_link_dispatched(db(), $invId, $jobId); }
    catch (Throwable $linkError) { $linked = false; }
    if (!$linked) {
        tool_audit_denied($uid, $actionId, $agentId, 'invocation_state_changed');
        return [
            'ok' => false,
            'error' => 'The action was dispatched, but its governance record changed before the job could be linked. Review the audit log before retrying.',
            'code' => 409,
        ];
    }

    // 4) Audit (who/what/when/device) — NEVER the rendered command body. The carve-out note makes
    // a queued-offline lift unmistakable in the ledger (6.1c spec §2.3).
    audit($uid, $agentId, 'tool_action', "action=$actionId tier=$tier via=$via job=$jobId inv=$invId"
        . ($offlineNote !== '' ? " note=$offlineNote" : '')
        . ($d['path'] === 'queued_behind' ? ' note=queued_behind' : ''));

    $notice = $via === 'poll' ? mp_isolation_wait_notice($actionId, $d['path']) : '';
    return ['ok' => true, 'job_id' => $jobId, 'invocation_id' => $invId, 'via' => $via, 'tier' => $tier, 'notice' => $notice];
}

/**
 * Close any tool_invocation linked to a finished job (poll result path — the RT path already does this
 * in svc/job_result.php). Defensive + idempotent: only advances still-open invocations, never throws.
 */
function tool_invocation_close_for_job(int $jobId, string $jobStatus): void
{
    if ($jobId <= 0) return;
    $st = in_array($jobStatus, ['done', 'error', 'expired'], true) ? ($jobStatus === 'done' ? 'done' : 'error') : null;
    if ($st === null) return;
    try {
        db()->prepare(
            'UPDATE tool_invocations SET status=?, decided_at=COALESCE(decided_at, NOW())
              WHERE job_id=? AND status IN (\'dispatched\',\'approved\')'
        )->execute([$st, $jobId]);
    } catch (Throwable $e) { /* tool tables optional / not migrated — never break the job result write */ }
}

/**
 * Close tool invocations whose linked job has EXPIRED (the job-expiry sweep in api/jobs.php does not
 * post a result, so those invocations would otherwise stay 'dispatched' forever). It reads candidate
 * ids before invocation-only exact updates; idempotent and
 * defensive — sets status='expired' with a clear reason and preserves the job_id link. Also self-heals
 * any previously-expired-but-unclosed invocation for the agent.
 */
function tool_close_expired_invocations(int $agentId): void
{
    if ($agentId <= 0) return;
    try {
        $pdo = db();
        $find = $pdo->prepare(
            script_runs_legacy_sql($pdo, "SELECT DISTINCT ti.job_id
               FROM tool_invocations ti JOIN jobs j ON j.id = ti.job_id
              WHERE j.agent_id=? AND j.status='expired'
                AND ti.status IN ('dispatched','approved')/*script_run_legacy*/", 'j')
        );
        if (!$find instanceof PDOStatement || $find->execute([$agentId]) !== true) return;
        $jobIds = $find->fetchAll(PDO::FETCH_COLUMN);
        foreach ($jobIds as $expiredJobId) {
            tool_invocation_expire_for_job($pdo, (int)$expiredJobId);
        }
    } catch (Throwable $e) { /* tool tables optional / not migrated — never break the poll */ }
}

/** Until per-tenant overrides ship, only a house admin may change a shared catalogue switch. */
function tool_toggle_allowed(array $user, array $toolRow): bool|string
{
    if (($user['role'] ?? '') !== 'admin') return 'Admins only';
    if (array_key_exists('tenant_id', $toolRow)) {
        if ($toolRow['tenant_id'] === null) {
            return mp_settings_platform($user) ? true : 'Only a house administrator can change a shared action.';
        }
        $tenantId = (int)($user['tenant_id'] ?? 0);
        if ($tenantId > 0 && (int)$toolRow['tenant_id'] === $tenantId) return true;
    }
    return 'This action belongs to another MSP.';
}

function tool_set_enabled(string $id, bool $on): bool
{
    try {
        $tenantId = tenant_require();
        $user = current_user();
        if (($user['role'] ?? '') !== 'admin' || (int)($user['tenant_id'] ?? 0) !== $tenantId) return false;
        // Check ownership in the UPDATE too: a catalogue row can change after the endpoint reads it.
        $st = tenant_prepare(db(), 'UPDATE tool_actions SET is_enabled=? WHERE id=? AND (tenant_id=? OR (tenant_id IS NULL AND ?))');
        if (!$st->execute([(int)$on, $id, $tenantId, (int)mp_settings_platform($user)])) return false;
        if ($st->rowCount() === 1) return true;

        // MySQL also reports zero changed rows when the allowed switch is already in this state.
        $row = tool_get($id);
        return $row !== null && tool_toggle_allowed($user, $row) === true && (int)$row['is_enabled'] === (int)$on;
    }
    catch (TenantScopeMissing|TenantNotScoped $e) { throw $e; }   // else the toggle audits a write that never happened
    catch (Throwable $e) { return false; }
}
