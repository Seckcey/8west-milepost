<?php
/**
 * JSON (read-only): recent jobs + live status/output for one device — the near-real-time output the
 * device console polls after a command or quick action. Session-authed; 404 for missing/archived agent.
 *
 *   GET agent_jobs.php?id=<agent>            -> recent jobs (short output preview) + any active job
 *   GET agent_jobs.php?id=<agent>&job=<id>   -> that single job's status + full stored output
 *
 * Only the detail response includes the command description and viewer-authorized text.
 * The list stays display-only. Read-only — no state change.
 */
declare(strict_types=1);
require_once __DIR__ . '/../lib/render.php';
require_once __DIR__ . '/../lib/tenancy.php';   // Phase 7 / T-1: the scoping seam
enforce_https();
if (!current_user()) json_err('Unauthorized', 401);

$id = (int)($_GET['id'] ?? 0);
// Ownership, not existence: the device must be MINE. Routed through the seam via `clients` so T-2's
// tenant predicate lands here unedited. Without it, this page's entitlement decision is "this device
// exists", and the full stored output of another tenant's jobs — including isolation receipts — is
// one id away.
$st = tenant_prepare(db(), 'SELECT a.id FROM agents a JOIN clients c ON c.id = a.client_id AND c.tenant_id = ? WHERE a.id=? AND a.is_archived=0');
$st->execute([tenant_require(), $id]);
if (!$st->fetch()) json_err('Not found', 404);

$jobId = (int)($_GET['job'] ?? 0);
require_once __DIR__ . '/../lib/native_management.php';
$nativeVisibility = mp_native_job_visibility_sql();
$runHistory = script_runs_history_filter(db(), 'j');

// Single-job detail: full stored output (already capped at 1,000,000 bytes on write).
if ($jobId > 0) {
    header('Cache-Control: no-store');
    require_once __DIR__ . '/../lib/job_command_view.php';
    $viewer = current_user();
    $admin = ($viewer['role'] ?? null) === 'admin';
    $runIdColumn = script_runs_job_column(db()) ? 'j.script_run_id' : 'NULL';
    // Do not fetch ticket-bearing payloads or script bodies. One extra character detects truncation.
    $textTypes = $admin ? MP_JOB_COMMAND_TEXT_TYPES : [];
    $payload = $textTypes !== []
        ? 'CASE WHEN j.job_type IN (' . implode(', ', array_fill(0, count($textTypes), '?')) . ') AND ' . $runIdColumn . ' IS NULL
                THEN SUBSTR(j.payload, 1, ' . (MP_JOB_COMMAND_MAX_CHARS + 1) . ') END'
        : 'NULL';
    $tenant = tenant_require();
    $j = tenant_prepare(db(), 'SELECT j.id, j.job_type, j.status, j.exit_code, j.output, j.created_at, j.finished_at,
                j.delivered_via, j.tool_action_id, t.display_name AS action_name,
                ' . $runIdColumn . ' AS script_run_id, ' . $payload . ' AS payload
           FROM jobs j
           JOIN agents a ON a.id = j.agent_id AND a.tenant_id = ? AND a.is_archived = 0
           JOIN clients c ON c.id = a.client_id AND c.tenant_id = ?
           LEFT JOIN tool_actions t ON t.id = j.tool_action_id AND (t.tenant_id IS NULL OR t.tenant_id = ?)
          WHERE j.id=? AND j.agent_id=? AND j.job_type NOT IN ("file_push","file_pull")
            AND ' . $nativeVisibility . ' AND ' . $runHistory['sql']
    );
    $j->execute(array_merge($textTypes,
        [$tenant, $tenant, $tenant, $jobId, $id], $runHistory['params']));
    $row = $j->fetch();
    if (!$row) json_err('Not found', 404);
    $run = $body = null;
    if ($row['script_run_id'] !== null && in_array($row['job_type'], MP_JOB_COMMAND_TEXT_TYPES, true)) {
        require_once __DIR__ . '/../lib/script_run_view.php';
        $runId = (int)$row['script_run_id'];
        // Keep only display metadata from the run snapshot. Body access is a separate decision.
        try {
            $run = array_intersect_key(script_run_snapshot(db(), $runId)['run'], ['script_name' => true, 'script_risk' => true]);
        } catch (ScriptRunNotFound) {
            json_err('Not found', 404);
        }
        if ($admin) $body = script_run_admin_body(db(), $runId, (int)$viewer['id']);
    }
    json_out(['ok' => true, 'job' => [
        'id'           => (int)$row['id'],
        'command'      => mp_job_command_view($row, $viewer, $run, $row['action_name'], $body),
        'job_type'     => (string)$row['job_type'],
        'status'       => (string)$row['status'],
        'exit_code'    => $row['exit_code'] !== null ? (int)$row['exit_code'] : null,
        'output'       => (string)($row['output'] ?? ''),
        'delivered_via'=> (string)($row['delivered_via'] ?? 'poll'),
        'action_name'  => $row['action_name'] !== null ? (string)$row['action_name'] : null,
        'created_at'   => (string)$row['created_at'],
        'finished_at'  => $row['finished_at'] !== null ? (string)$row['finished_at'] : null,
        'running'      => in_array($row['status'], ['queued', 'running'], true),
    ]]);
}

// Recent-jobs list (short preview only, to keep the poll light). LIMIT matches the row count
// agent.php server-renders (ORDER BY id DESC LIMIT 20) so the in-place reconciler in app.js covers
// every rendered row — no orphaned/stale rows past the poll window.
$runIdColumn = script_runs_job_column(db()) ? 'j.script_run_id' : 'NULL';
$rows = tenant_prepare(db(), 'SELECT j.id, j.job_type, j.status, j.exit_code, j.output, j.created_at, j.finished_at,
            j.delivered_via, j.tool_action_id, j.picked_at, t.display_name AS action_name, ' . $runIdColumn . ' AS script_run_id
       FROM jobs j LEFT JOIN tool_actions t ON t.id = j.tool_action_id AND (t.tenant_id IS NULL OR t.tenant_id = ?)
      WHERE j.agent_id=? AND j.job_type NOT IN ("file_push","file_pull")
        AND ' . $nativeVisibility . ' AND ' . $runHistory['sql'] . ' ORDER BY j.id DESC LIMIT 20'
);
$rows->execute(array_merge([tenant_require(), $id], $runHistory['params']));
$jobRows = $rows->fetchAll();
$priorClaims = tenant_recent_job_prior_claims(db(), $id, $jobRows);
$out = [];
foreach ($jobRows as $row) {
    $preview = (string)($row['output'] ?? '');
    if (mb_strlen($preview) > 2000) $preview = mb_substr($preview, 0, 2000) . "\n…";
    $out[] = [
        'script_run_id'=> $row['script_run_id'] === null || (current_user()['role'] ?? '') !== 'admin' ? null : (int)$row['script_run_id'],
        'saved_run'    => $row['script_run_id'] !== null,
        'picked_at'    => $row['picked_at'],
        'prior_claim'  => isset($priorClaims[$row['id']]),
        'id'           => (int)$row['id'],
        'job_type'     => (string)$row['job_type'],
        'status'       => (string)$row['status'],
        'exit_code'    => $row['exit_code'] !== null ? (int)$row['exit_code'] : null,
        'output'       => $preview,
        'delivered_via'=> (string)($row['delivered_via'] ?? 'poll'),
        'action_name'  => $row['action_name'] !== null ? (string)$row['action_name'] : null,
        'created_at'   => (string)$row['created_at'],
        'finished_at'  => $row['finished_at'] !== null ? (string)$row['finished_at'] : null,
        'running'      => in_array($row['status'], ['queued', 'running'], true),
    ];
}
json_out(['ok' => true, 'id' => $id, 'jobs' => $out]);
