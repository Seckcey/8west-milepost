<?php
/**
 * Milepost — the by-id claim for a realtime-dispatched job.
 *
 * The realtime (RT) backend pushes a `command` frame to an online agent. The backend is an
 * untrusted relay: an agent that ran whatever type and payload a frame carried would run, as
 * SYSTEM, anything a hostile or compromised backend sent. So the frame is only a WAKE-UP. The
 * agent takes the job id from it and asks the portal, over HTTPS with its bearer token, for that
 * one job (GET /api/jobs.php?job_id=N). It runs only the type, payload and deadline returned here.
 *
 * A job is handed out only when ALL of these hold, under the same tenant-then-agent row locks the
 * polling claim takes:
 *   - the tenant is active and the authenticated agent row is current (not archived, same token);
 *   - the job belongs to THIS agent and is in the realtime-dispatched state the portal minted it
 *     in (status 'running', delivered_via 'realtime'), so an unknown id, another agent's job, a
 *     queued/polled job or a finished one gives nothing;
 *   - its type is allowed for this agent's platform and capabilities (the polling claim's contract);
 *   - a powershell/cmd payload is not known cleanup the owner stopped for this computer;
 *   - it is claimed within 300 s of the push (picked_at), the portal's own default push deadline.
 *
 * A refusal answers job:null with a reason. A held rollout restart is closed and unlinked.
 * On other refusals, the agent declines the frame, the backend requeues the job, and the
 * polling claim (with all of its gates) decides. jobs.id stays the end-to-end idempotency key.
 */
declare(strict_types=1);
require_once __DIR__ . '/script_runs.php';

/**
 * How long after the push a wake-up may still be claimed. The portal sets jobs.picked_at when it
 * mints and pushes a realtime job, and its own push deadline is "now + timeout" with a default of
 * 300 s (rt_dispatch_command). The claim deadline is therefore the push time + 300 s, decided here
 * from the portal's own row: a backend that withholds a frame, or drops its not_after, cannot make
 * a job start later than that. The jobs table has no per-job deadline column, so a caller's shorter
 * timeout is not known here; storing it would need a migration.
 */
const MP_JOB_RT_CLAIM_WINDOW_SECS = 300;

/** PURE: a job id from a query string: 1–10 decimal digits, else 0. */
function mp_job_rt_claim_id($raw): int
{
    return (is_string($raw) && preg_match('/^[0-9]{1,10}$/D', $raw) === 1) ? (int)$raw : 0;
}

/**
 * Claim one realtime-dispatched job by id for the authenticated agent.
 *
 * @param array $agent the row require_agent() returned (id, auth_token_hash)
 * @return array{job: ?array{id:int,job_type:string,payload:string,not_after:int}, reason: string}
 *         reason: ok | bad_id | tenant_inactive | unauthorized | not_claimable | job_type_refused
 *                 | cleanup_stopped | expired | polling_required | maintenance_window | updates_held
 */
function mp_job_rt_claim(PDO $pdo, array $agent, int $tenantId, int $jobId, int $now): array
{
    $none = static fn(string $reason): array => ['job' => null, 'reason' => $reason];
    if ($jobId <= 0) return $none('bad_id');
    if (script_runs_job_is_linked($pdo, $jobId, (int)($agent['id'] ?? 0))) return $none('polling_required');

    if ($pdo->inTransaction() || !$pdo->beginTransaction()) {
        throw new RuntimeException('job claim transaction unavailable');
    }
    try {
        $tenant = $pdo->prepare('SELECT status FROM tenants WHERE id=? FOR UPDATE');
        $tenant->execute([$tenantId]);
        if ($tenant->fetchColumn() !== 'active') { $pdo->rollBack(); return $none('tenant_inactive'); }

        $current = $pdo->prepare(
            'SELECT id, os_name, capabilities_json, agent_version, client_id
               FROM agents
              WHERE id=? AND tenant_id=? AND is_archived=0 AND auth_token_hash=? FOR UPDATE'
        );
        $current->execute([(int)($agent['id'] ?? 0), $tenantId, (string)($agent['auth_token_hash'] ?? '')]);
        $claimAgent = $current->fetch();
        if (!is_array($claimAgent)) { $pdo->rollBack(); return $none('unauthorized'); }

        $stmt = $pdo->prepare(
            script_runs_legacy_sql($pdo, 'SELECT id, job_type, payload, UNIX_TIMESTAMP(picked_at) AS picked_ts FROM jobs
              WHERE id=? AND agent_id=? AND status="running" AND delivered_via="realtime"/*script_run_legacy*/ FOR UPDATE')
        );
        $stmt->execute([$jobId, (int)$claimAgent['id']]);
        $job = $stmt->fetch();
        if (!is_array($job)) {
            // A wake-up naming a polling-only install must leave the queued row and its account intact.
            $queued = $pdo->prepare(script_runs_legacy_sql($pdo, 'SELECT id FROM jobs WHERE id=? AND agent_id=?
                AND job_type="lan_install" AND status="queued"/*script_run_legacy*/ FOR UPDATE'));
            $queued->execute([$jobId, (int)$claimAgent['id']]);
            $polling = $queued->fetchColumn() !== false;
            $pdo->rollBack();
            return $none($polling ? 'polling_required' : 'not_claimable');
        }

        $type = (string)$job['job_type'];
        // Only the polling claim reconciles and consumes an install job's delivery-only fields.
        if ($type === 'lan_install' || in_array($type, ['file_push','file_pull'], true)) {
            $pdo->rollBack();
            return $none('polling_required');
        }
        $allowed = in_array($type, mp_agent_allowed_job_types($claimAgent), true);
        if ($type === 'restart') {
            require_once __DIR__ . '/patch_restart_gate.php';
            // Even a platform refusal must release a rollout waiting for a person.
            if (($allowed || patch_restart_needs_person_now($pdo, (int)$claimAgent['id'], $claimAgent))
                && !patch_restart_claim_allowed($pdo, (int)$claimAgent['id'], $job)) {
                if (!$pdo->commit()) throw new RuntimeException('Restart hold commit failed');
                return $none('maintenance_window');
            }
        }
        if (!$allowed) {
            $pdo->rollBack();
            return $none('job_type_refused');
        }
        if (in_array($type, ['patch_install','winget_install'], true)) {
            require_once __DIR__ . '/patch_stop.php';
            if (!patch_install_claim_allowed($pdo, (int)$claimAgent['id'], $job)) {
                if (!$pdo->commit()) throw new RuntimeException('Install hold commit failed');
                return $none('updates_held');
            }
        }
        if (in_array($type, ['powershell', 'cmd'], true) && function_exists('mp_cleanup_payload_stopped')
            && mp_cleanup_payload_stopped($pdo, (int)$claimAgent['id'], (string)$job['payload'])) {
            $pdo->rollBack();
            return $none('cleanup_stopped');
        }
        $picked = (int)($job['picked_ts'] ?? 0);
        $notAfter = $picked + MP_JOB_RT_CLAIM_WINDOW_SECS;
        if ($picked <= 0 || $now > $notAfter) { $pdo->rollBack(); return $none('expired'); }
        if (!$pdo->commit()) throw new RuntimeException('Job claim commit failed');
        return ['job' => [
            'id'        => (int)$job['id'],
            'job_type'  => $type,
            'payload'   => (string)$job['payload'],
            'not_after' => $notAfter,
        ], 'reason' => 'ok'];
    } catch (Throwable $e) {
        if ($pdo->inTransaction()) $pdo->rollBack();
        throw $e;
    }
}
