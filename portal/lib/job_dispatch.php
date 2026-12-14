<?php
/**
 * Milepost — Phase 1.6 slice 3: the shared RT-first job dispatch orchestration.
 *
 * The one authoritative "send a command to a device" sequence, previously hand-inlined in
 * agent.php (queue_job) and lib/tools.php (tool_invoke):
 *
 *   online?  → mint the row PRE-CLAIMED (status='running', delivered_via='realtime') via
 *              mp_job_insert() so the 60s poller can never double-grab it
 *            → push over the RT channel
 *            → delivered: done (path 'realtime')
 *            → not delivered: demote through the guarded mp_job_demote_to_poll() (path
 *              'rt_fallback' — the job survives on the polling floor)
 *   offline? → mint straight onto the polling queue (path 'poll')
 *
 * This file is ORCHESTRATION, not policy: authorization, CSRF, kill-switches, payload validation,
 * audit lines, and operator messaging all stay at the call sites, which branch on the returned
 * `path`. It deliberately requires only lib/jobs.php — the RT probes default to the global
 * rt_enabled()/rt_agent_online()/rt_dispatch_command() helpers (loaded by every real call site via
 * lib/realtime.php) and are INJECTABLE, so the hermetic suite proves the whole decision tree with
 * fakes and no bootstrap.
 *
 * Nothing mints jobs outside this file any more: api/svc/job_create.php was retired 2026-08-09 and
 * the Phase 5.2 queued terminal endpoint on 2026-11-15 (both caller-less).
 */
declare(strict_types=1);
require_once __DIR__ . '/jobs.php';

/**
 * Dispatch one command RT-first with a guaranteed polling floor.
 *
 * $opts:
 *   tool_action_id        null | non-empty string — links a Governed Quick Action (mint + push)
 *   timeout_secs          null | int — RT execution timeout forwarded to the backend
 *   offline_explicit_poll bool (default false) — offline mint writes delivered_via='poll'
 *                         (+ the tool link) explicitly, as tool_invoke always did; false keeps
 *                         the classic bare four-column mint queue_job always used
 *
 * @param callable|null $rtOnline   fn(int $agentId): bool            (tests inject; defaults live)
 * @param callable|null $rtDispatch fn(int, int, string, string, ?int, ?string): array{delivered?:bool}
 * @param callable|null $rtAcceptsPush fn(int $agentId): bool  may this agent be PUSHED to at all? An
 *        agent older than the wake-up version is online for presence but is never pushed to: its
 *        job is minted straight onto the polling queue. Defaults to rt_agent_accepts_push().
 * @return array{job_id:int, via:'realtime'|'poll', path:'realtime'|'rt_fallback'|'poll'|'queued_behind'}
 */
function mp_job_dispatch_rt(
    PDO $pdo,
    int $agentId,
    ?int $createdBy,
    string $type,
    string $payload,
    array $opts = [],
    ?callable $rtOnline = null,
    ?callable $rtDispatch = null,
    ?callable $rtAcceptsPush = null
): array {
    $authority = array_intersect_key($opts, ['execution'=>true, 'person_act'=>true]);
    // Guarded executions use the durable polling claim. No ambiguous RT retry can redeliver them.
    if (in_array($type, ['powershell','cmd'], true) && repair_execution_required($pdo,$agentId)) {
        $id=mp_job_insert($pdo,$agentId,$createdBy,$type,$payload,$authority + ['execution'=>[], 'tool_action_id'=>$opts['tool_action_id']??null]);
        return ['job_id'=>$id,'via'=>'poll','path'=>'poll'];
    }
    $tool    = $opts['tool_action_id'] ?? null;
    $timeout = $opts['timeout_secs'] ?? null;

    // T-5: the tenant forwarded to the RT backend is the DEVICE'S lineage (agents.tenant_id),
    // never the session — cron dispatchers have no session, and the backend cross-checks it
    // against the connection's verified identity. function_exists keeps this file
    // standalone-loadable (the hermetic suite injects both probes, so this never runs there).
    $rtTenant = ($rtOnline === null || $rtDispatch === null) && function_exists('mp_agent_tenant_lineage')
        ? mp_agent_tenant_lineage($pdo, $agentId)
        : null;

    $online = $rtOnline !== null
        ? (bool)$rtOnline($agentId)
        : (rt_enabled() && rt_agent_online($agentId, $rtTenant));

    // Presence is not permission to push. Only an agent that treats a realtime frame as a wake-up
    // (and claims the job from the portal) is pushed to; any other connected agent polls.
    if ($online) {
        $online = $rtAcceptsPush !== null
            ? (bool)$rtAcceptsPush($agentId)
            : (function_exists('rt_agent_accepts_push') ? rt_agent_accepts_push($agentId, $rtTenant) : true);
    }

    $pollPath = 'poll';
    if ($online) {
        $mintOpts = $authority + ['status' => 'running', 'delivered_via' => 'realtime'];
        if ($tool !== null) $mintOpts['tool_action_id'] = $tool;
        try {
            $jobId = mp_job_insert($pdo, $agentId, $createdBy, $type, $payload, $mintOpts);
        } catch (MpJobQueueBehind $e) {
            $pollPath = 'queued_behind';
        }
    }

    if (isset($jobId)) {
        $res = mp_job_active_tenant_effect(
            $pdo,
            $agentId,
            $jobId,
            static function (PDO $transactionPdo) use (
                $rtDispatch, $agentId, $jobId, $type, $payload, $timeout, $tool, $rtTenant
            ): array {
                $result = $rtDispatch !== null
                    ? $rtDispatch($agentId, $jobId, $type, $payload, $timeout, $tool)
                    : rt_dispatch_command(
                        $agentId,
                        $jobId,
                        $type,
                        $payload,
                        $timeout ?? 300,
                        $tool,
                        $rtTenant
                    );
                if (empty($result['delivered'])) {
                    // The fallback update stays under the same lifecycle lock as the attempted push.
                    mp_job_demote_to_poll($transactionPdo, $jobId);
                }
                return $result;
            }
        );

        if (!empty($res['delivered'])) {
            return ['job_id' => $jobId, 'via' => 'realtime', 'path' => 'realtime'];
        }
        // Backend up but the agent socket dropped: the guarded demotion already returned the SAME
        // row to the polling queue while the lifecycle lock was held.
        return ['job_id' => $jobId, 'via' => 'poll', 'path' => 'rt_fallback'];
    }

    $mintOpts = $authority;
    if ($pollPath === 'queued_behind' || !empty($opts['offline_explicit_poll'])) {
        $mintOpts['delivered_via'] = 'poll';
        if ($tool !== null) $mintOpts['tool_action_id'] = $tool;
    }
    $jobId = mp_job_insert($pdo, $agentId, $createdBy, $type, $payload, $mintOpts);
    return ['job_id' => $jobId, 'via' => 'poll', 'path' => $pollPath];
}
