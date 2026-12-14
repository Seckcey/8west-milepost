<?php
/**
 * Phase 1.6 slice 3 - RT-first dispatch orchestration tests. CLI only and hermetic.
 *
 * The capture PDO includes the active-tenant and owned-agent locks performed by mp_job_insert().
 */
declare(strict_types=1);

if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }

// Run the real dispatcher against a recording mint. The parent still exercises the real mint/PDO.
if (($argv[1] ?? '') === '--capture-recipe-options') {
    $dir = sys_get_temp_dir().'/mp-dispatch-opts-'.bin2hex(random_bytes(8));
    mkdir($dir, 0700);
    register_shutdown_function(static function () use ($dir): void {
        foreach (glob($dir.'/*.php') as $file) unlink($file);
        rmdir($dir);
    });
    copy(__DIR__.'/../lib/job_dispatch.php', $dir.'/job_dispatch.php');
    file_put_contents($dir.'/jobs.php', '<?php');
    function repair_execution_required(PDO $pdo, int $agentId): bool { return $GLOBALS['fenced']; }
    function mp_job_insert(PDO $pdo, int $agentId, ?int $uid, string $type, string $body, array $opts): int {
        $GLOBALS['minted'][] = $opts;
        return 17;
    }
    function mp_job_active_tenant_effect(PDO $pdo, int $agentId, int $jobId, callable $send): mixed { return $send($pdo); }
    require $dir.'/job_dispatch.php';
    $pdo = new class extends PDO { public function __construct() {} };
    $input = ['person_act'=>['user_id'=>3, 'entry'=>'agent_queue_job', 'script_run_id'=>null],
        'execution'=>['kind'=>'operator']];
    $observed = [];
    foreach (['fenced', 'realtime', 'offline'] as $branch) {
        $GLOBALS['fenced'] = $branch === 'fenced';
        $GLOBALS['minted'] = [];
        $result = mp_job_dispatch_rt($pdo, 7, 3, 'powershell', 'Get-Date', $input,
            static fn()=>$branch !== 'offline', static fn()=>['delivered'=>true], static fn()=>true);
        $opts = $GLOBALS['minted'][0] ?? [];
        $observed[$branch] = count($GLOBALS['minted']) === 1 && $result['path'] === ($branch === 'realtime' ? 'realtime' : 'poll')
            && ($opts['execution'] ?? null) === $input['execution'] && ($opts['person_act'] ?? null) === $input['person_act'];
    }
    echo json_encode($observed, JSON_THROW_ON_ERROR);
    exit(0);
}

$MP_DISPATCH_TEST_TENANT_ID = 7;
function tenant_require(): int
{
    global $MP_DISPATCH_TEST_TENANT_ID;
    return $MP_DISPATCH_TEST_TENANT_ID;
}

// Historical no-migration fixture; installed-schema behavior has real MySQL coverage.
function tenant_query(PDO $pdo, string $sql, array $params = []): PDOStatement
{
    $e = new PDOException('Repair schema absent in legacy fixture');
    $e->errorInfo = ['42S02', 1146, 'table absent'];
    throw $e;
}
require_once __DIR__.'/fixtures/job_mint_approval.php';
require_once dirname(__DIR__) . '/lib/jobs.php';
require_once dirname(__DIR__) . '/lib/job_dispatch.php';
require_once dirname(__DIR__) . '/lib/isolation.php';

$PASS = 0; $FAIL = 0;
function t(string $name, bool $cond): void
{
    global $PASS, $FAIL;
    if ($cond) { $PASS++; echo "  ok  $name\n"; }
    else { $FAIL++; echo "FAIL  $name\n"; }
}

final class CaptureStmt extends PDOStatement
{
    /** @var array{sql:string,params:?array} */
    public array $rec;
    private CapturePdo $pdo;

    public function __construct(CapturePdo $pdo, string $sql)
    {
        $this->pdo = $pdo;
        $this->rec = ['sql' => $sql, 'params' => null];
    }

    public function execute(?array $params = null): bool
    {
        $this->rec['params'] = $params;
        $this->pdo->executed[] = $this->rec;
        if (stripos($this->rec['sql'], 'INSERT INTO jobs') !== false) {
            $this->pdo->jobType = (string)($params[2] ?? '');
            $this->pdo->jobPayload = (string)($params[3] ?? '');
        }
        return true;
    }

    public function fetchColumn(int $column = 0): mixed
    {
        if (stripos($this->rec['sql'], 'SELECT status FROM tenants') !== false) {
            return $this->pdo->tenantStatus;
        }
        if (str_contains($this->rec['sql'], 'SELECT id FROM jobs')) {
            return $this->pdo->unfinishedIsolation ? 41 : false;
        }
        return false;
    }

    public function fetch(int $mode = PDO::FETCH_DEFAULT, int $cursorOrientation = PDO::FETCH_ORI_NEXT, int $cursorOffset = 0): mixed
    {
        if (stripos($this->rec['sql'], 'FROM agents') !== false && $this->pdo->agentFound) {
            return [
                'id' => $this->rec['params'][0] ?? 1,
                'os_name' => $this->pdo->agentOsName,
                'capabilities_json' => $this->pdo->agentCapabilities,
                'agent_version' => $this->pdo->agentVersion,
            ];
        }
        if (stripos($this->rec['sql'], 'FROM jobs') !== false && $this->pdo->jobFound) {
            return ['id' => $this->rec['params'][0] ?? 1, 'job_type' => $this->pdo->jobType, 'payload'=>$this->pdo->jobPayload];
        }
        return false;
    }
}

final class CapturePdo extends PDO
{
    /** @var list<array{sql:string,params:?array}> */
    public array $executed = [];
    public string|false $tenantStatus = 'active';
    public bool $agentFound = true;
    public bool $unfinishedIsolation = false;
    public bool $jobFound = true;
    public string $agentOsName = 'Microsoft Windows 11 Pro';
    public string $agentCapabilities = '["powershell_jobs"]';
    public string $agentVersion = '1.21.3';
    public string $jobType = '';
    public string $jobPayload = '';
    public bool $suspendAfterFirstCommit = false;
    public bool $removeCapabilitiesAfterFirstCommit = false;
    public bool $downgradeAfterFirstCommit = false;
    public string $insertId = '55';
    public int $begins = 0;
    public int $commits = 0;
    public int $rollbacks = 0;
    private bool $transaction = false;

    public function __construct() {}
    public function getAttribute(int $attribute): mixed { return $attribute===PDO::ATTR_DRIVER_NAME?'mysql':null; }
    public function query(string $query,?int $fetchMode=null,mixed ...$fetchModeArgs): PDOStatement|false
    {
        if ($query === 'SELECT script_run_id FROM jobs LIMIT 0') {
            $e = new PDOException('Legacy fixture has no script-run column');
            $e->errorInfo = ['42S22', 1054, 'column absent']; throw $e;
        }
        if(str_contains($query,'information_schema.tables'))return new CaptureStmt($this,$query);
        throw new RuntimeException('Unexpected capture query');
    }
    public function prepare(string $query, array $options = []): PDOStatement|false
    {
        return new CaptureStmt($this, $query);
    }
    public function lastInsertId(?string $name = null): string|false { return $this->insertId; }
    public function beginTransaction(): bool
    {
        $this->begins++;
        if ($this->transaction) return false;
        $this->transaction = true;
        return true;
    }
    public function inTransaction(): bool { return $this->transaction; }
    public function commit(): bool
    {
        $this->commits++;
        $this->transaction = false;
        if ($this->suspendAfterFirstCommit && $this->commits === 1) {
            $this->tenantStatus = 'suspended';
        }
        if ($this->removeCapabilitiesAfterFirstCommit && $this->commits === 1) {
            $this->agentCapabilities = '[]';
        }
        if ($this->downgradeAfterFirstCommit && $this->commits === 1) {
            $this->agentVersion = '1.21.2';
        }
        return true;
    }
    public function rollBack(): bool
    {
        $this->rollbacks++;
        $this->transaction = false;
        return true;
    }
}

function sqlnorm(string $sql): string { return trim((string)preg_replace('/\s+/', ' ', $sql)); }
/** @return array{sql:string,params:?array}|null */
function first_record(CapturePdo $pdo, string $needle): ?array
{
    foreach ($pdo->executed as $rec) {
        if (stripos($rec['sql'], $needle) !== false) return $rec;
    }
    return null;
}
function runtime_throws(callable $f): bool
{
    try { $f(); return false; } catch (RuntimeException $e) { return true; }
}

$online = static fn (int $aid): bool => true;
$offline = static fn (int $aid): bool => false;

/* A. Online + delivered: locked mint, then push, no demotion. */
$pdo = new CapturePdo();
$calls = [];
$deliver = static function ($aid, $jid, $type, $payload, $timeout, $tool) use (&$calls) {
    $calls[] = func_get_args();
    return ['delivered' => true];
};
$r = mp_job_dispatch_rt($pdo, 7, 3, 'powershell', 'Get-Date', [], $online, $deliver);
$insert = first_record($pdo, 'INSERT INTO jobs');
t('A: result is realtime', $r === ['job_id' => 55, 'via' => 'realtime', 'path' => 'realtime']);
t('A: mint and pre-push recheck both lock tenant/agent; job is locked before side effect', count($pdo->executed) === 6
    && stripos($pdo->executed[0]['sql'], 'SELECT status FROM tenants') !== false
    && $pdo->executed[0]['params'] === [7]
    && stripos($pdo->executed[1]['sql'], 'FROM agents') !== false
    && $pdo->executed[1]['params'] === [7, 7]
    && stripos($pdo->executed[3]['sql'], 'SELECT status FROM tenants') !== false
    && stripos($pdo->executed[4]['sql'], 'FROM agents') !== false
    && stripos($pdo->executed[5]['sql'], 'FROM jobs') !== false
    && $pdo->executed[5]['params'] === [55, 7]
    && $insert !== null);
t('A: mint is pre-claimed RT', $insert !== null
    && strpos($insert['sql'], "'running',NOW(),NOW(),'realtime'") !== false);
t('A: mint commits before dispatch; side effect commits under its own lifecycle lock', $pdo->begins === 2
    && $pdo->commits === 2 && $pdo->rollbacks === 0 && !$pdo->inTransaction());
t('A: dispatch got the minted id + payload', $calls[0][0] === 7
    && $calls[0][1] === 55 && $calls[0][3] === 'Get-Date');
t('A: no tool/timeout by default', $calls[0][4] === null && $calls[0][5] === null);

[$isolate, $lift] = array_keys(mp_isolation_actions());
foreach ([true, false] as $waiting) {
    $pdo = new CapturePdo();
    $pdo->agentCapabilities = json_encode([mp_isolation_required_capability($lift)]);
    $pdo->unfinishedIsolation = $waiting;
    $calls = [];
    $r = mp_job_dispatch_rt($pdo, 7, 3, $lift, '', ['tool_action_id' => $lift], $online, $deliver);
    $insert = first_record($pdo, 'INSERT INTO jobs');
    $check = first_record($pdo, 'SELECT id FROM jobs');
    t('isolation checks both types under lock', $check !== null && $check['params'] === [7, $isolate, $lift]
        && str_contains($check['sql'], "status IN ('queued','running')") && str_contains($check['sql'], 'FOR UPDATE'));
    if ($waiting) {
        t('unfinished isolation queues without pushing', !$calls && $pdo->rollbacks === 1
            && $r === ['job_id' => 55, 'via' => 'poll', 'path' => 'queued_behind']);
        t('one polling mint keeps the tool link', count(array_filter($pdo->executed,
            static fn(array $rec): bool => str_contains($rec['sql'], 'INSERT INTO jobs'))) === 1
            && str_contains($insert['sql'], "'poll',?") && $insert['params'] === [7, 3, $lift, '', $lift]);
    } else {
        t('no unfinished isolation pushes once', count($calls) === 1 && str_contains($insert['sql'], "'running'")
            && $r === ['job_id' => 55, 'via' => 'realtime', 'path' => 'realtime']);
    }
}

/* B. Online + not delivered: demote the same row, never mint twice. */
$pdo = new CapturePdo();
$r = mp_job_dispatch_rt($pdo, 7, 3, 'cmd', 'ipconfig', [], $online, static fn () => []);
$insertCount = 0;
foreach ($pdo->executed as $rec) if (stripos($rec['sql'], 'INSERT INTO jobs') !== false) $insertCount++;
$demote = first_record($pdo, 'UPDATE jobs SET');
t('B: result is rt_fallback on the polling floor', $r === ['job_id' => 55, 'via' => 'poll', 'path' => 'rt_fallback']);
t('B: two ownership checks + one mint + locked demotion, never a second mint', count($pdo->executed) === 7
    && $insertCount === 1 && $demote !== null
    && sqlnorm($demote['sql']) === "UPDATE jobs SET status='queued', picked_at=NULL, delivered_via='poll' WHERE id=? AND status='running'");
t('B: demotion targets the minted row', $demote !== null && $demote['params'] === [55]);

/* C. Offline classic queue shape. */
$pdo = new CapturePdo();
$r = mp_job_dispatch_rt($pdo, 7, 3, 'powershell', 'x', [], $offline, static function () {
    throw new RuntimeException('dispatch must never be called offline');
});
$insert = first_record($pdo, 'INSERT INTO jobs');
t('C: result is poll', $r === ['job_id' => 55, 'via' => 'poll', 'path' => 'poll']);
t('C: bare mint keeps polling defaults', $insert !== null
    && sqlnorm($insert['sql']) === 'INSERT INTO jobs (agent_id, created_by, job_type, payload) VALUES (?,?,?,?)');

/* D. Offline tool shape. */
$pdo = new CapturePdo();
mp_job_dispatch_rt($pdo, 7, 3, 'powershell', 'x',
    ['tool_action_id' => 'flush_dns', 'timeout_secs' => 300, 'offline_explicit_poll' => true],
    $offline, static fn () => []);
$insert = first_record($pdo, 'INSERT INTO jobs');
t('D: offline tool mint keeps explicit poll + link', $insert !== null
    && sqlnorm($insert['sql']) === "INSERT INTO jobs (agent_id, created_by, job_type, payload, delivered_via, tool_action_id) VALUES (?,?,?,?,'poll',?)");

/* E. Online tool dispatch forwards link and timeout. */
$pdo = new CapturePdo();
$calls = [];
mp_job_dispatch_rt($pdo, 7, 3, 'powershell', 'x',
    ['tool_action_id' => 'flush_dns', 'timeout_secs' => 300],
    $online, static function (...$a) use (&$calls) { $calls[] = $a; return ['delivered' => true]; });
$insert = first_record($pdo, 'INSERT INTO jobs');
t('E: RT mint carries the tool link', $insert !== null
    && strpos($insert['sql'], 'tool_action_id') !== false
    && $insert['params'] === [7, 3, 'powershell', 'x', 'flush_dns']);
t('E: dispatch got timeout + tool', $calls[0][4] === 300 && $calls[0][5] === 'flush_dns');

/* F. Injected online probe remains authoritative. */
$probed = [];
$probe = static function (int $aid) use (&$probed): bool { $probed[] = $aid; return false; };
mp_job_dispatch_rt(new CapturePdo(), 42, null, 'cmd', '', [], $probe, static fn () => []);
t('F: the probe is consulted with the agent id', $probed === [42]);

/* G. Suspension prevents a push and leaves no job row behind. */
$pdo = new CapturePdo();
$pdo->tenantStatus = 'suspended';
$delivered = false;
t('G: suspended tenant refuses dispatch', runtime_throws(fn() => mp_job_dispatch_rt(
    $pdo, 7, 3, 'cmd', 'whoami', [], $online,
    static function () use (&$delivered) { $delivered = true; return ['delivered' => true]; }
)));
t('G: refusal happens before INSERT and RT push', first_record($pdo, 'INSERT INTO jobs') === null
    && !$delivered && count($pdo->executed) === 1);
t('G: refused mint transaction is rolled back', $pdo->begins === 1
    && $pdo->commits === 0 && $pdo->rollbacks === 1 && !$pdo->inTransaction());

/* H. Suspension in the old post-commit/pre-push gap is rechecked and suppresses the side effect. */
$pdo = new CapturePdo();
$pdo->suspendAfterFirstCommit = true;
$delivered = false;
t('H: suspension after mint but before push refuses the side effect', runtime_throws(fn() => mp_job_dispatch_rt(
    $pdo, 7, 3, 'cmd', 'whoami', [], $online,
    static function () use (&$delivered) { $delivered = true; return ['delivered' => true]; }
)));
t('H: committed job is visible, but no RT push occurs after suspension wins',
    first_record($pdo, 'INSERT INTO jobs') !== null && !$delivered);
t('H: the pre-push transaction rolls back and releases its lifecycle lock',
    $pdo->begins === 2 && $pdo->commits === 1 && $pdo->rollbacks === 1 && !$pdo->inTransaction());

/* I. A capability loss in the post-mint/pre-push gap expires the row and suppresses delivery. */
$pdo = new CapturePdo();
$pdo->removeCapabilitiesAfterFirstCommit = true;
$delivered = false;
$contractRefused = false;
try {
    mp_job_dispatch_rt(
        $pdo, 7, 3, 'powershell', 'whoami', [], $online,
        static function () use (&$delivered) { $delivered = true; return ['delivered' => true]; }
    );
} catch (MpJobContractRefused $e) {
    $contractRefused = true;
}
$expired = first_record($pdo, "UPDATE jobs SET status='expired'");
t('I: capability loss raises the typed contract refusal and never pushes', $contractRefused && !$delivered);
t('I: the running row is terminalized instead of returned to polling', $expired !== null
    && $expired['params'] === ['Refused by the agent platform and capability contract.', 55, 7]);
t('I: the terminal refusal commits under the second lock transaction', $pdo->begins === 2
    && $pdo->commits === 2 && $pdo->rollbacks === 0 && !$pdo->inTransaction());

/* J. A RustDesk repair downgrade after RT mint is rechecked before payload delivery. */
$pdo = new CapturePdo();
$pdo->agentCapabilities = '["rustdesk_remote_in"]';
$pdo->downgradeAfterFirstCommit = true;
$delivered = false;
$contractRefused = false;
try {
    mp_job_dispatch_rt(
        $pdo, 7, 3, 'rustdesk_refresh', '', [], $online,
        static function () use (&$delivered) { $delivered = true; return ['delivered' => true]; }
    );
} catch (MpJobContractRefused $e) {
    $contractRefused = true;
}
$expired = first_record($pdo, "UPDATE jobs SET status='expired'");
t('J: post-mint downgrade raises the typed contract refusal before any RT push',
    $contractRefused && !$delivered);
t('J: downgraded RustDesk repair is terminalized and never demoted to poll',
    $expired !== null && first_record($pdo, "status='queued'") === null);
t('J: real-time authorization locks and selects the current agent version',
    count(array_filter($pdo->executed, static fn(array $rec): bool =>
        stripos($rec['sql'], 'FROM agents') !== false
        && stripos($rec['sql'], 'agent_version') !== false)) === 2);

/* P. Presence is not permission to push: an agent that is online but would run a frame's own
   payload (older than the wake-up version) is never pushed to; its job goes straight to polling. */
$pdo = new CapturePdo();
$pushed = 0;
$r = mp_job_dispatch_rt($pdo, 7, 3, 'powershell', 'Get-Date', [], $online,
    static function () use (&$pushed) { $pushed++; return ['delivered' => true]; },
    static fn (int $aid): bool => false);
$insert = first_record($pdo, 'INSERT INTO jobs');
t('P: an online agent that does not accept pushes gets a polling job', $r === ['job_id' => 55, 'via' => 'poll', 'path' => 'poll']);
t('P: nothing is pushed to it', $pushed === 0);
t('P: its job is minted queued, never pre-claimed for realtime', $insert !== null
    && strpos($insert['sql'], "'running'") === false && strpos($insert['sql'], "'realtime'") === false);
$pdo = new CapturePdo();
$asked = [];
$r = mp_job_dispatch_rt($pdo, 7, 3, 'powershell', 'Get-Date', [], $online,
    static function () use (&$pushed) { $pushed++; return ['delivered' => true]; },
    static function (int $aid) use (&$asked): bool { $asked[] = $aid; return true; });
t('P: an online agent that accepts pushes is pushed to', $r === ['job_id' => 55, 'via' => 'realtime', 'path' => 'realtime'] && $pushed === 1 && $asked === [7]);
$pdo = new CapturePdo();
$askedOffline = 0;
mp_job_dispatch_rt($pdo, 7, 3, 'powershell', 'Get-Date', [], $offline, static fn () => [],
    static function (int $aid) use (&$askedOffline): bool { $askedOffline++; return true; });
t('P: an offline agent is not even asked', $askedOffline === 0);

$child = proc_open([PHP_BINARY, __FILE__, '--capture-recipe-options'], [1=>['pipe','w'], 2=>STDERR], $pipes);
$captured = [];
if (is_resource($child)) {
    $json = stream_get_contents($pipes[1]);
    fclose($pipes[1]);
    if (proc_close($child) === 0) $captured = json_decode($json, true) ?? [];
}
foreach (['fenced', 'realtime', 'offline'] as $branch) {
    t("execution and person_act forwarded on the $branch branch", ($captured[$branch] ?? null) === true);
}

echo "\n";
if ($FAIL > 0) { echo "PHASE 1.6.3 DISPATCH TESTS FAILED: $FAIL of " . ($PASS + $FAIL) . " failed.\n"; exit(1); }
echo "PHASE 1.6.3 DISPATCH TESTS PASSED: all $PASS checks passed.\n";
exit(0);
