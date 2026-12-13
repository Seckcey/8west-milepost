<?php
/** JSON: status + output for the most recent jobs of an agent (for live console updates).
 *  Session-authed; 404 for a missing/archived/other-tenant device (same contract as agent_jobs.php). */
declare(strict_types=1);
require_once __DIR__ . '/../lib/render.php';
require_once __DIR__ . '/../lib/tenancy.php';   // Phase 7 / T-1: the scoping seam
enforce_https();
if (!current_user()) json_err('Unauthorized', 401);

$agentId = (int)($_GET['agent'] ?? 0);
// Ownership, not existence (T-7, pre-flight finding #6): this endpoint returns the full stored
// output of a device's recent jobs, and `jobs` sits outside the closed world — it reaches its
// tenant through the device. Without this check the entitlement decision is "the device exists",
// and another tenant's command output is one id away.
//
// The clients-join form, identical to agent_jobs.php — the sibling that serves the SAME job output
// to the same console. This is the pinned shape for an operator surface that resolves a device from
// a request-supplied id (tests/repo/device_ownership_scoping.test.js), and its INNER join fails
// closed for a device with no client row, per the founder ruling that a device is never
// customer-less. (The agents.tenant_id shape is deliberately the OTHER contract — the svc/*
// write-back paths, where a result for a client-less device must still land.) This page was missed
// by the 2026-08-09 ownership pass because it was not on that guard's surface list; T-7 adds it.
$own = tenant_prepare(db(), 'SELECT a.id FROM agents a JOIN clients c ON c.id = a.client_id AND c.tenant_id = ? WHERE a.id=? AND a.is_archived=0');
$own->execute([tenant_require(), $agentId]);
if (!$own->fetch()) json_err('Not found', 404);

require_once __DIR__ . '/../lib/native_management.php';
$runHistory = script_runs_history_filter(db());
$stmt = db()->prepare('SELECT id, status, exit_code, output FROM jobs WHERE agent_id=? AND job_type NOT IN ("file_push","file_pull")
    AND ' . mp_native_job_visibility_sql('jobs')
    . ' AND ' . $runHistory['sql'] . ' ORDER BY id DESC LIMIT 20');
$stmt->execute(array_merge([$agentId], $runHistory['params']));
$jobs = [];
foreach ($stmt->fetchAll() as $j) {
    $jobs[] = [
        'id'        => (int)$j['id'],
        'status'    => $j['status'],
        'exit_code' => $j['exit_code'] === null ? null : (int)$j['exit_code'],
        'output'    => (string)($j['output'] ?? ''),
    ];
}
json_out(['ok' => true, 'jobs' => $jobs]);
