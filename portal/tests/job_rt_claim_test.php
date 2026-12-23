<?php
/**
 * lib/job_rt_claim.php: the by-id claim an agent makes after a realtime wake-up. CLI only, hermetic.
 *
 *   php portal/tests/job_rt_claim_test.php
 *
 * A scripted PDO stands in for MySQL and records every statement. The real capability contract
 * (lib/capabilities.php) decides the allowed job types. What matters:
 *   - the job handed out is the PORTAL's row (type, payload, deadline), for this agent only;
 *   - an unknown id, another agent's job, a queued or finished job, a refused type, stopped cleanup,
 *     a suspended tenant, a rotated token and a job past the running window all hand out nothing,
 *     roll back, and change nothing;
 *   - the locks are taken tenant first, then agent, then job, in one transaction.
 */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') exit(2);
require_once __DIR__ . '/../lib/capabilities.php';
require_once __DIR__ . '/../lib/job_rt_claim.php';
require_once __DIR__ . '/../lib/rt_wakeup.php';

$count = 0;
function claim_check(bool $ok, string $why): void { global $count; if (!$ok) throw new RuntimeException($why); ++$count; }

final class ClaimStmt extends PDOStatement
{
    private array $params = [];
    public function __construct(private ClaimPdo $pdo, private string $sql) {}
    public function execute(?array $params = null): bool
    {
        $this->params = $params ?? [];
        $this->pdo->executed[] = ['sql' => trim((string)preg_replace('/\s+/', ' ', $this->sql)), 'params' => $this->params];
        return true;
    }
    public function fetchColumn(int $column = 0): mixed
    {
        return str_contains($this->sql, 'FROM tenants') ? $this->pdo->tenantStatus : false;
    }
    public function fetch(int $mode = PDO::FETCH_DEFAULT, int $cursorOrientation = PDO::FETCH_ORI_NEXT, int $cursorOffset = 0): mixed
    {
        if (str_contains($this->sql, 'FROM agents')) {
            // id, tenant, token hash must all match the stored row
            $a = $this->pdo->agentRow;
            return ($a !== null && (int)$this->params[0] === (int)$a['id'] && (int)$this->params[1] === $this->pdo->tenantId
                && $this->params[2] === $this->pdo->storedTokenHash) ? $a : false;
        }
        if (str_contains($this->sql, 'FROM jobs')) {
            foreach ($this->pdo->jobs as $j) {
                if ((int)$j['id'] === (int)$this->params[0] && (int)$j['agent_id'] === (int)$this->params[1]
                    && $j['status'] === 'running' && $j['delivered_via'] === 'realtime') {
                    return ['id' => $j['id'], 'job_type' => $j['job_type'], 'payload' => $j['payload'], 'picked_ts' => $j['picked_ts']];
                }
            }
            return false;
        }
        return false;
    }
}
final class ClaimPdo extends PDO
{
    public array $executed = [];
    public string|false $tenantStatus = 'active';
    public int $tenantId = 7;
    public string $storedTokenHash = 'hash-current';
    public ?array $agentRow = ['id' => 42, 'os_name' => 'Microsoft Windows 11 Pro', 'capabilities_json' => '["powershell_jobs"]',
        'agent_version' => '1.27.0', 'client_id' => 3];
    public array $jobs = [];
    public int $commits = 0;
    public int $rollbacks = 0;
    private bool $tx = false;
    public function __construct() {}
    public function query(string $query, ?int $fetchMode = null, mixed ...$fetchModeArgs): PDOStatement|false
    {
        if ($query !== 'SELECT script_run_id FROM jobs LIMIT 0') throw new LogicException('Unexpected probe');
        $e = new PDOException('Legacy fixture has no script-run column');
        $e->errorInfo = ['42S22', 1054, 'column absent']; throw $e;
    }
    public function prepare(string $query, array $options = []): PDOStatement|false { return new ClaimStmt($this, $query); }
    public function beginTransaction(): bool { if ($this->tx) return false; $this->tx = true; return true; }
    public function inTransaction(): bool { return $this->tx; }
    public function commit(): bool { $this->commits++; $this->tx = false; return true; }
    public function rollBack(): bool { $this->rollbacks++; $this->tx = false; return true; }
}

$NOW = 1_800_000_000;
$agent = ['id' => 42, 'auth_token_hash' => 'hash-current'];
$job = static fn(array $over = []): array => $over + ['id' => 500, 'agent_id' => 42, 'status' => 'running', 'delivered_via' => 'realtime',
    'job_type' => 'powershell', 'payload' => 'Get-Service', 'picked_ts' => $NOW - 5];
$fresh = static function (array $jobs = []) use ($job): ClaimPdo { $p = new ClaimPdo(); $p->jobs = $jobs ?: [$job()]; return $p; };

claim_check(in_array('powershell', mp_agent_allowed_job_types((new ClaimPdo())->agentRow), true), 'fixture: this agent may run powershell jobs');

// The portal's row is what is handed out.
$pdo = $fresh();
$r = mp_job_rt_claim($pdo, $agent, 7, 500, $NOW);
claim_check($r['reason'] === 'ok' && $r['job'] === ['id' => 500, 'job_type' => 'powershell', 'payload' => 'Get-Service', 'not_after' => $NOW - 5 + 300],
    'a realtime-dispatched job of this agent is handed out with the portal\'s type, payload and deadline');
claim_check($pdo->commits === 1 && $pdo->rollbacks === 0 && !$pdo->inTransaction(), 'one transaction, committed');
claim_check(str_starts_with($pdo->executed[0]['sql'], 'SELECT status FROM tenants WHERE id=? FOR UPDATE')
    && str_contains($pdo->executed[1]['sql'], 'FROM agents WHERE id=? AND tenant_id=? AND is_archived=0 AND auth_token_hash=? FOR UPDATE')
    && str_contains($pdo->executed[2]['sql'], 'FROM jobs WHERE id=? AND agent_id=? AND status="running" AND delivered_via="realtime" FOR UPDATE')
    && count($pdo->executed) === 3, 'tenant is locked first, then the agent, then the job; nothing is written');
claim_check($pdo->executed[2]['params'] === [500, 42], 'the job is looked up by id AND this agent');

// Nothing is handed out, and nothing changes, in every other case.
$none = static function (ClaimPdo $pdo, array $agent, int $jobId, string $reason, string $why) use ($NOW): void {
    $r = mp_job_rt_claim($pdo, $agent, 7, $jobId, $NOW);
    claim_check($r === ['job' => null, 'reason' => $reason], $why . " ($reason)");
    claim_check($pdo->commits === 0 && !$pdo->inTransaction(), $why . ': rolled back, nothing committed');
    foreach ($pdo->executed as $e) claim_check(!preg_match('/^\s*(UPDATE|INSERT|DELETE)/i', $e['sql']), $why . ': no write statement');
};
$none($fresh(), $agent, 501, 'not_claimable', 'an unknown job id gives nothing');
$none($fresh([$job(['agent_id' => 43])]), $agent, 500, 'not_claimable', 'another agent\'s job gives nothing');
$none($fresh([$job(['status' => 'queued', 'delivered_via' => 'poll'])]), $agent, 500, 'not_claimable', 'a queued (polling) job gives nothing');
$none($fresh([$job(['status' => 'done'])]), $agent, 500, 'not_claimable', 'a finished job gives nothing');
$none($fresh([$job(['delivered_via' => 'poll'])]), $agent, 500, 'not_claimable', 'a job the poller claimed gives nothing');
$none($fresh([$job(['job_type' => 'winget_install'])]), $agent, 500, 'job_type_refused', 'a type outside this agent\'s contract gives nothing');
$none($fresh([$job(['job_type' => 'bitdefender_install'])]), $agent, 500, 'polling_required', 'an installation is handed out only by the poll that checks it');
$none($fresh([$job(['picked_ts' => $NOW - 301])]), $agent, 500, 'expired', 'a job pushed more than 300 s ago gives nothing');
claim_check(mp_job_rt_claim($fresh([$job(['picked_ts' => $NOW - 300])]), $agent, 7, 500, $NOW)['reason'] === 'ok', 'exactly 300 s after the push is still inside the window');
claim_check(MP_JOB_RT_CLAIM_WINDOW_SECS === 300, 'the claim window is the default push deadline');
$none($fresh([$job(['picked_ts' => 0])]), $agent, 500, 'expired', 'a job with no claim time gives nothing');
$p = $fresh(); $p->tenantStatus = 'suspended';
$none($p, $agent, 500, 'tenant_inactive', 'a suspended tenant gives nothing');
$none($fresh(), ['id' => 42, 'auth_token_hash' => 'hash-old'], 500, 'unauthorized', 'a token that has been rotated away gives nothing');
$p = $fresh(); $p->agentRow = null;
$none($p, $agent, 500, 'unauthorized', 'an archived or missing agent gives nothing');
$p = $fresh(); $p->agentRow['capabilities_json'] = '[]';
$none($p, $agent, 500, 'job_type_refused', 'an agent that reports no capabilities is handed nothing');

// Bad ids never reach the database.
$pdo = $fresh();
claim_check(mp_job_rt_claim($pdo, $agent, 7, 0, $NOW) === ['job' => null, 'reason' => 'bad_id'] && $pdo->executed === [], 'id 0 is refused before any query');
claim_check(mp_job_rt_claim_id('500') === 500 && mp_job_rt_claim_id('0500') === 500 && mp_job_rt_claim_id('5x') === 0 && mp_job_rt_claim_id('-5') === 0
    && mp_job_rt_claim_id(['500']) === 0 && mp_job_rt_claim_id('') === 0 && mp_job_rt_claim_id('12345678901') === 0 && mp_job_rt_claim_id(null) === 0,
    'the id is 1 to 10 decimal digits or nothing');

// Stopped cleanup: the owner's stop wins over a realtime wake-up.
function mp_cleanup_payload_stopped(PDO $pdo, int $agentId, string $payload): bool { return str_contains($payload, 'KNOWN-CLEANUP'); }
$none($fresh([$job(['payload' => 'KNOWN-CLEANUP run'])]), $agent, 500, 'cleanup_stopped', 'cleanup the owner stopped is not handed out');
claim_check(mp_job_rt_claim($fresh(), $agent, 7, 500, $NOW)['reason'] === 'ok', 'an ordinary command is still handed out');

// Which agents the portal reaches over realtime at all.
claim_check(rt_version_takes_wakeups('Microsoft Windows 11 Pro', '1.27.0') && rt_version_takes_wakeups('Windows Server 2022', '1.30.4'),
    'a Windows agent on 1.27.0 or later takes wake-ups');
claim_check(!rt_version_takes_wakeups('Microsoft Windows 11 Pro', '1.26.24') && !rt_version_takes_wakeups('Microsoft Windows 11 Pro', '1.9.9'),
    'an older Windows agent does not: it would run what a frame carries');
claim_check(!rt_version_takes_wakeups('Microsoft Windows 11 Pro', '') && !rt_version_takes_wakeups('Microsoft Windows 11 Pro', 'junk')
    && !rt_version_takes_wakeups('Microsoft Windows 11 Pro', '1.27') && !rt_version_takes_wakeups('Microsoft Windows 11 Pro', '1.27.0-beta'),
    'an unknown or unparseable version does not');
claim_check(!rt_version_takes_wakeups('macOS', '1.27.0') && !rt_version_takes_wakeups('Ubuntu Linux', '2.0.0') && !rt_version_takes_wakeups('', '1.27.0'),
    'only Windows agents use the realtime channel');
claim_check(MP_RT_WAKEUP_MIN_VERSION === '1.27.0', 'the first wake-up version is 1.27.0');

echo "Job realtime claim: $count checks passed\n";
