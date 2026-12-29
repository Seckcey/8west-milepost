<?php
/**
 * Westy Remote Diagnostics (Phase 6.3 slice C): portal unit tests for lib/westy_diag.php.
 * CLI only. FULLY HERMETIC.
 *
 *   php portal/tests/westy_diag_test.php
 *
 * No external DB or web server; fully ISOLATED FROM THE CHECKOUT (private temp tree; copies the ACTUAL
 * bootstrap.php + tenancy.php + capabilities.php + westy_probe_policy.php + westy_diag.php; fixture
 * config inside that tree). The REAL tenancy seam therefore verifies every westy_diag_sessions
 * statement this suite runs — a missing tenant predicate is a thrown TenantPredicateMissing here,
 * not a code review hope. The REAL §2 classifier answers classification, so the gate matrix is
 * pinned against the shipped policy, not a re-implemented one. The §3 permission getter is STUBBED
 * (defined below before the lib loads — the lib's function_exists guard then skips westy_perm.php)
 * so the fresh-level/no-cache property is exercisable without a users table.
 *
 * Covered: the §3 level matrix (fail-closed on any unknown level/class), the 8-probe cap, the 8 KB
 * excerpt (UTF-8 boundary, marker inside the budget), provider-turn normalization (prose truncates,
 * CODE refuses — a truncated script is a different script than its sha256 binds), the §4 step-4
 * approval hash binding (malformed hash refused BEFORE the driver; mismatch matches zero rows),
 * the append-only update guards, the session status machine's guarded transitions, transcript
 * folding, typed execution/outcome projection (in-memory SQLite), and the one-constant system prompt. Exit 0 = all pass. NEVER deploy portal/tests/ to
 * the web host (CLI harness only).
 */
declare(strict_types=1);

if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }

$tmpParent = realpath(sys_get_temp_dir());
if ($tmpParent === false || $tmpParent === '') { fwrite(STDERR, "no usable temp dir\n"); exit(2); }
$FIXTURE_PREFIX = 'mp-westydiag-';
$root = $tmpParent . DIRECTORY_SEPARATOR . $FIXTURE_PREFIX . bin2hex(random_bytes(9));

$hermetic_rmtree = static function (string $dir) use ($tmpParent, $FIXTURE_PREFIX): void {
    if ($dir === '') return;
    if (is_link($dir)) return;
    $real = realpath($dir);
    if ($real === false) return;
    $realN   = str_replace('\\', '/', $real);
    $parentN = str_replace('\\', '/', $tmpParent);
    if (strpos($realN, $parentN . '/') !== 0) return;
    if (strlen($realN) <= strlen($parentN) + 1) return;
    if (strncmp(basename($realN), $FIXTURE_PREFIX, strlen($FIXTURE_PREFIX)) !== 0) return;
    $it = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($real, FilesystemIterator::SKIP_DOTS),
        RecursiveIteratorIterator::CHILD_FIRST
    );
    foreach ($it as $p) {
        $path = $p->getPathname();
        if (is_link($path) || $p->isFile()) { @unlink($path); }
        elseif ($p->isDir()) { @rmdir($path); }
    }
    @rmdir($real);
};
register_shutdown_function(static function () use ($hermetic_rmtree, $root): void { $hermetic_rmtree($root); });

if (!@mkdir($root, 0700, true) || !@mkdir($root . '/portal/lib', 0700, true) || !@mkdir($root . '/portal/config', 0700, true)) {
    fwrite(STDERR, "could not create the private fixture tree\n"); exit(2);
}
echo "MP_TEMP_ROOT=$root\n";

$portalDir = dirname(__DIR__);
if (!mkdir($root.'/portal/resources', 0700) ||
    !copy($portalDir.'/resources/endpoint-shell-policy.json', $root.'/portal/resources/endpoint-shell-policy.json')) exit(2);
foreach (['bootstrap.php', 'tenancy.php', 'capabilities.php', 'westy_probe_policy.php', 'westy_diag.php','westy_capability_policy.php','computer_clock.php','ai_staff.php','westy_stop.php',
    'execution_review.php','westy_autonomy.php','westy_threat.php','westy_threat_checks.php','westy_crash_checks.php','westy_memory_test.php','westy_memory_follow.php','westy_threat_describe.php','westy_adaptive.php','endpoint_terminal_policy.php','westy_sponsor.php','westy_recipe_allow.php',
    'repair_execution.php','repair_settlement.php','script_runs.php','westy_alert_queue.php','westy_queue_policy.php','westy_workflow_policy.php','endpoint_shell_policy.php',
    'baseline_repair.php','baseline_alerts.php','alert_rule_keys.php','self_healing.php','repair_observation.php','repair_recipes.php','westy_case_check_parser.php','script_catalog.php','script_catalog_pins.php'] as $f) {
    if (!@copy($portalDir . '/lib/' . $f, $root . '/portal/lib/' . $f)) { fwrite(STDERR, "copy failed: $f\n"); exit(2); }
}
$fixture = "<?php\nreturn " . var_export([
    'app_secret' => str_repeat('a5', 32),   // fixture-only, obviously not a real secret
], true) . ";\n";
if (file_put_contents($root . '/portal/config/config.php', $fixture) === false) {
    fwrite(STDERR, "could not write the fixture config\n"); exit(2);
}

if (!function_exists('mb_internal_encoding')) {
    function mb_internal_encoding($encoding = null) { return true; }
    function mb_substr($s, $start, $len = null, $enc = null) { return substr((string)$s, (int)$start, $len === null ? null : (int)$len); }
    function mb_strlen($s, $enc = null) { return strlen((string)$s); }
    function mb_strcut($s, $start, $len = null, $enc = null) { return substr((string)$s, (int)$start, $len); }
    function mb_check_encoding($s, $enc = null) { return preg_match('//u', (string)$s) === 1; }
}

/* The §3 permission getter, STUBBED so the suite drives levels without a users table. Defined
   BEFORE the lib loads: westy_diag.php's function_exists guard then never requires westy_perm.php.
   The stub returns scripted levels in sequence, which is exactly what the fresh-read pin needs. */
$WESTY_LEVELS = [];
function westy_permission_level(PDO $pdo, int $userId): string
{
    global $WESTY_LEVELS;
    return $WESTY_LEVELS ? (string)array_shift($WESTY_LEVELS) : 'ask';
}

require_once $root . '/portal/lib/tenancy.php';      // pulls the fixture bootstrap; the REAL seam
require_once $root . '/portal/lib/westy_diag.php';   // pulls capabilities + the REAL §2 classifier

$PASS = 0; $FAIL = 0;
function t(string $name, bool $cond): void
{
    global $PASS, $FAIL;
    if ($cond) { $PASS++; echo "  ok  $name\n"; }
    else { $FAIL++; echo "FAIL  $name\n"; }
}

/* Recording stub PDO/statement (the lan_deploy_test pattern, widened for rowCount/fetchColumn/
   fetchAll). PUBLIC constructor on purpose — see lan_deploy_test.php for why widening is legal
   and narrowing broke the stub. */
class WdStubStatement extends PDOStatement
{
    public $params = null;
    private $pdo;
    public function __construct(WdStubPdo $pdo) { $this->pdo = $pdo; }
    public function execute($params = null): bool { $this->params = $params; return true; }
    public function fetch($mode = null, $cursorOrientation = PDO::FETCH_ORI_NEXT, $cursorOffset = 0): mixed { return $this->pdo->fetchRow; }
    public function fetchAll($mode = null, ...$args): array { return $this->pdo->fetchRows; }
    public function fetchColumn($column = 0): mixed { return $this->pdo->column; }
    public function rowCount(): int { return $this->pdo->count; }
}
class WdStubPdo extends PDO
{
    public $sql = null;            // last prepared SQL
    public $statements = [];       // every prepared statement (params recorded on execute)
    public $fetchRow = false;      // scripted fetch() return
    public $fetchRows = [];        // scripted fetchAll() return
    public $column = false;        // scripted fetchColumn() return
    public $count = 0;             // scripted rowCount() return
    public $insertId = '55';       // scripted lastInsertId()
    public $failOnPrepare = false; // true = any prepare() throws (driver-touch detection)
    public $failOnQuery = false;   // true = any query() throws (the missing-table direction)
    public function __construct() {}
    public function prepare($query, $options = []): PDOStatement|false
    {
        if ($this->failOnPrepare) throw new RuntimeException('driver touched');
        $this->sql = (string)$query;
        $st = new WdStubStatement($this);
        $this->statements[] = $st;
        return $st;
    }
    public function query($query, $fetchMode = null, ...$fetchModeArgs): PDOStatement|false
    {
        if(preg_match('/FROM westy_(tenant_policies|automatic_intake|automatic_queue_origins) /',$query)){
            $missing=new PDOException('Fixture has no capability tables');$missing->errorInfo=['42S02',1146,'missing fixture table'];throw $missing;
        }
        if ($this->failOnQuery) throw new RuntimeException('no such table');
        $this->sql = (string)$query;
        return new WdStubStatement($this);
    }
    public function lastInsertId($name = null): string|false { return $this->insertId; }
    public function inTransaction(): bool { return false; }
    /** Whitespace-normalized last SQL, for shape assertions. */
    public function norm(): string { return trim((string)preg_replace('/\s+/', ' ', (string)$this->sql)); }
}

echo "westy diagnostics: permission matrix, prompt/schema, normalization, persistence guards\n";

/* ── §3 permission matrix (PURE; level is always the FRESH read) ───────────────────────────── */
t('ask asks before a read-only probe',      westy_diag_probe_gate('ask', 'read_only') === 'prompt');
t('ask asks before a mutating probe',       westy_diag_probe_gate('ask', 'mutating') === 'prompt');
t('ask asks before an unknown probe',       westy_diag_probe_gate('ask', 'unknown') === 'prompt');
t('auto runs a read-only probe',            westy_diag_probe_gate('auto', 'read_only') === 'run');
t('auto still prompts for mutating',        westy_diag_probe_gate('auto', 'mutating') === 'prompt');
t('auto treats unknown like mutating',      westy_diag_probe_gate('auto', 'unknown') === 'prompt');
t('yolo runs a read-only probe',            westy_diag_probe_gate('yolo', 'read_only') === 'run');
t('legacy yolo prompts for a mutating probe', westy_diag_probe_gate('yolo', 'mutating') === 'prompt');
t('legacy yolo prompts for an unknown probe', westy_diag_probe_gate('yolo', 'unknown') === 'prompt');
t('an unknown LEVEL fails closed to prompt', westy_diag_probe_gate('everything', 'read_only') === 'prompt');
t('an unknown CLASS fails closed to prompt', westy_diag_probe_gate('yolo', 'scary') === 'prompt');
t('both unknown still prompts',             westy_diag_probe_gate('', '') === 'prompt');

/* ── The matrix fed by the REAL §2 classifier (cross-slice contract) ────────────────────────── */
$roProbe  = "Get-PhysicalDisk | Select-Object FriendlyName, MediaType, HealthStatus | Format-Table -AutoSize";
$mutProbe = "Set-Service -Name spooler -StartupType Disabled";
$roClass  = (string)(westy_probe_classify($roProbe)['class'] ?? '');
$mutClass = (string)(westy_probe_classify($mutProbe)['class'] ?? '');
t('classifier: a PTSERVER-style probe is read_only', $roClass === 'read_only');
t('classifier: Set-Service is mutating', $mutClass === 'mutating');
t('auto + real read_only probe runs',  westy_diag_probe_gate('auto', $roClass) === 'run');
t('auto + real mutating probe prompts', westy_diag_probe_gate('auto', $mutClass) === 'prompt');
t('legacy yolo + real mutating probe prompts', westy_diag_probe_gate('yolo', $mutClass) === 'prompt');

/* ── Fresh level, never cached (the mid-session flip, spec §3) ───────────────────────────────── */
$WESTY_LEVELS = ['yolo', 'ask'];
$pdo = new WdStubPdo();
t('level is re-read at every call (yolo then ask)', westy_diag_fresh_level($pdo, 9) === 'yolo' && westy_diag_fresh_level($pdo, 9) === 'ask');
t('the gate follows the FRESH level, not a snapshot',
    westy_diag_probe_gate('ask', 'read_only') === 'prompt' && westy_diag_probe_gate('yolo', 'read_only') === 'run');
$WESTY_LEVELS = ['nonsense'];
t('an unrecognized stored level fails closed to ask', westy_diag_fresh_level($pdo, 9) === 'ask');

/* ── The §4 hard cap ─────────────────────────────────────────────────────────────────────────── */
t('cap constant is 8 (spec §4)', WESTY_DIAG_MAX_PROBES === 8);
t('7 probes is under the cap', westy_diag_cap_reached(7) === false);
t('8 probes hits the cap', westy_diag_cap_reached(8) === true);
t('beyond the cap stays capped', westy_diag_cap_reached(9) === true);
$pdo = new WdStubPdo(); $pdo->column = '8';
t('probe count feeds the cap (denied/pending proposals count)',
    westy_diag_cap_reached(westy_diag_probe_count($pdo, 44)) === true && $pdo->norm() === 'SELECT COUNT(*) FROM westy_diag_probes WHERE session_id = ?');
t('without a not-started receipt all eight proposals still count as attempts',
    tenant_scope(1, static fn() => westy_diag_probe_count($pdo, 44, true)) === 8);

/* ── The 8 KB excerpt (spec §7) ──────────────────────────────────────────────────────────────── */
t('short output passes through untouched', westy_diag_excerpt('abc') === 'abc');
$exact = str_repeat('x', WESTY_DIAG_EXCERPT_BYTES);
t('exactly 8192 bytes passes through', westy_diag_excerpt($exact) === $exact);
$long = str_repeat('y', 9000);
$ex = westy_diag_excerpt($long);
t('overlong output is cut to the budget, marker inside it',
    strlen($ex) <= WESTY_DIAG_EXCERPT_BYTES && str_ends_with($ex, '...[truncated]'));
$mb = str_repeat('é', 5000);   // 10000 bytes, 5000 chars
$exMb = westy_diag_excerpt($mb);
t('multibyte cut stays valid UTF-8 within the budget',
    strlen($exMb) <= WESTY_DIAG_EXCERPT_BYTES && mb_check_encoding($exMb, 'UTF-8'));

/* ── Provider-turn normalization: prose truncates, CODE refuses ──────────────────────────────── */
$n = westy_diag_turn_normalize(['hypothesis' => 'disk is slow', 'probe_script' => 'Get-Date', 'explanation' => 'check clock', 'done' => false, 'report' => null]);
t('a valid probe turn normalizes', !empty($n['ok']) && $n['turn']['probe_script'] === 'Get-Date' && $n['turn']['done'] === false && $n['turn']['report'] === null);
require_once $root.'/portal/lib/westy_autonomy.php';
$pipeline = [['command'=>'Get-Service','parameters'=>[['name'=>'Name','values'=>['Sample']]]]];
$normalize = static fn(string $script): array => westy_diag_turn_normalize(['probe_script'=>$script] + $n['turn']);
$plain = endpoint_shell_compile($pipeline);
t('plain plan compiles', $normalize(json_encode($pipeline, JSON_THROW_ON_ERROR))['turn']['probe_script'] === $plain);
$value = 'Sample'.chr(0xC4).chr(0x80);
$pipeline[0]['parameters'][0]['values'][0] = $value;
foreach ([0, JSON_UNESCAPED_UNICODE] as $flags) {
    $result = $normalize(json_encode($pipeline, JSON_THROW_ON_ERROR | $flags));
    t('values outside plain printable text are refused', !$result['ok'] && $result['error'] === 'invalid diagnostic command pipeline: command 1 (Get-Service -Name): each value must be at most 200 plain printable ASCII characters' && $result['turn'] === null);
}
t('a script that only looks like a pipeline is refused with that reason',
    str_contains((string)$normalize('[datetime]::Now')['error'], 'not valid JSON'));
$ready = str_replace('Sample', $value, $plain);
$result = $normalize($ready);
t('ordinary script keeps its bytes without a built-in identity', $result['ok'] && $result['turn']['probe_script'] === $ready
    && westy_autonomy_identity($result['turn']['probe_script']) === null);
$spaced = westy_diag_turn_normalize(['hypothesis'=>'exact bytes','probe_script'=>" Get-Date \r\n",'explanation'=>'inspect','done'=>false,'report'=>null]);
t('S0 normalization trims outer whitespace once, so the stored, hashed and sent script are the same bytes', !empty($spaced['ok']) && $spaced['turn']['probe_script'] === 'Get-Date');
$catalogCopy = westy_diag_turn_normalize(['hypothesis'=>'catalog','probe_script'=>'Get-Service | Select-Object -First 100 Name,Status,StartType | ConvertTo-Json -Compress'."\n",'explanation'=>'inspect','done'=>false,'report'=>null]);
t('S0 a catalog check copied with a trailing newline is still the server\'s exact bytes', $catalogCopy['turn']['probe_script'] === 'Get-Service | Select-Object -First 100 Name,Status,StartType | ConvertTo-Json -Compress');
$n = westy_diag_turn_normalize(['hypothesis' => 'conclusion', 'probe_script' => null, 'explanation' => '', 'done' => true, 'report' => 'Root cause: mechanical disk.']);
t('a done turn carries its report', !empty($n['ok']) && $n['turn']['done'] === true && $n['turn']['report'] !== '' && $n['turn']['probe_script'] === null);
t('done without a report refuses', empty(westy_diag_turn_normalize(['hypothesis' => '', 'probe_script' => null, 'explanation' => '', 'done' => true, 'report' => null])['ok']));
t('a probe turn without a script refuses', empty(westy_diag_turn_normalize(['hypothesis' => 'h', 'probe_script' => null, 'explanation' => '', 'done' => false, 'report' => null])['ok']));
t('a probe without a stated hypothesis refuses (spec §1)', empty(westy_diag_turn_normalize(['hypothesis' => ' ', 'probe_script' => 'Get-Date', 'explanation' => '', 'done' => false, 'report' => null])['ok']));
t('a non-boolean done refuses', empty(westy_diag_turn_normalize(['hypothesis' => 'h', 'probe_script' => 'Get-Date', 'explanation' => '', 'done' => 'yes', 'report' => null])['ok']));
t('a non-string script refuses', empty(westy_diag_turn_normalize(['hypothesis' => 'h', 'probe_script' => 42, 'explanation' => '', 'done' => false, 'report' => null])['ok']));
t('non-array input refuses', empty(westy_diag_turn_normalize('garbage')['ok']));
// Westy asks for the blue screen check by its name. A wrong ask gets the reason, so that his corrected try can use it.
t('a named check gets the script from Milepost', $normalize('[{"check":"crash_dumps"}]')['turn']['probe_script'] === westy_crash_check_script());
$named = $normalize('[{"check":"crash_dumps","path":"x"}]');
t('a named check with more in it is refused with the reason', empty($named['ok']) && $named['error'] === 'invalid named check: a named check takes nothing but its name');
$bigScript = ['hypothesis' => 'h', 'probe_script' => str_repeat('g', 8193), 'explanation' => '', 'done' => false, 'report' => null];
t('an overlong script REFUSES — never truncated into a different hash', empty(westy_diag_turn_normalize($bigScript)['ok']));
$bigReport = westy_diag_turn_normalize(['hypothesis' => '', 'probe_script' => null, 'explanation' => '', 'done' => true, 'report' => str_repeat('r', 9000)]);
t('an overlong report truncates as prose', !empty($bigReport['ok']) && mb_strlen($bigReport['turn']['report']) === 8192);
$longHyp = westy_diag_turn_normalize(['hypothesis' => str_repeat('h', 600), 'probe_script' => 'Get-Date', 'explanation' => str_repeat('e', 3000), 'done' => false, 'report' => null]);
t('hypothesis/explanation bound to their columns', !empty($longHyp['ok']) && mb_strlen($longHyp['turn']['hypothesis']) === 500 && mb_strlen($longHyp['turn']['explanation']) === 2000);

/* ── jobs terminal vocabulary ────────────────────────────────────────────────────────────────── */
t('done/error/expired are terminal', westy_diag_terminal_status('done') && westy_diag_terminal_status('error') && westy_diag_terminal_status('expired'));
t('queued/running are not terminal', !westy_diag_terminal_status('queued') && !westy_diag_terminal_status('running'));

/* ── Device grounding + transcript fold (PURE, bounded) ──────────────────────────────────────── */
$alerts = [];
for ($i = 1; $i <= 12; $i++) $alerts[] = ['severity' => 'warning', 'status' => 'open', 'message' => str_repeat('m', 300), 'opened_at' => '2026-09-0' . ($i % 10) . ' 00:00:00'];
$ctx = westy_diag_device_context(['id' => 7, 'display_name' => '', 'hostname' => 'PTSERVER', 'os_name' => 'Windows Server 2022', 'os_version' => '', 'agent_version' => '1.23.0', 'last_user' => ''], $alerts);
t('device context names the device and bounds alerts to 10', str_contains($ctx, 'PTSERVER (id 7)') && substr_count($ctx, "\n- [") === 10);
t('alert messages are capped at 200 chars', !str_contains($ctx, str_repeat('m', 201)));
t('no alerts grounds as (none)', str_contains(westy_diag_device_context(['id' => 7], []), '(none)'));

$session = ['id' => 5, 'agent_id' => 7, 'problem' => 'SQL feels stuck'];
$probes = [
    ['seq' => 1, 'hypothesis' => 'disk bound', 'decision' => 'auto',     'result_excerpt' => 'RESULT-ONE'],
    ['seq' => 2, 'hypothesis' => 'restart sql', 'decision' => 'denied',  'result_excerpt' => null],
    ['seq' => 3, 'hypothesis' => 'memory',      'decision' => 'pending', 'result_excerpt' => null],
];
$turn = westy_diag_user_turn($session, $probes, $ctx, 'The technician DENIED that probe script.');
t('the transcript carries the problem verbatim', str_contains($turn, 'SQL feels stuck'));
t('a run probe narrates its stored excerpt', str_contains($turn, 'RESULT-ONE'));
t('a denied probe is narrated as denied, never dropped', str_contains($turn, 'DENIED by the technician'));
t('a pending probe is narrated as not yet run', str_contains($turn, "awaiting the technician's approval"));
t('the driver note rides the turn', str_contains($turn, 'NOTE: The technician DENIED that probe script.'));
t('the turn closes with the next-step instruction', str_contains($turn, 'done=true'));

/* ── Response mappers (the session-UI contract) ──────────────────────────────────────────────── */
$row = ['id' => 9, 'seq' => 2, 'hypothesis' => 'h', 'explanation' => 'e', 'script' => 'Get-Date',
        'script_sha256' => hash('sha256', 'Get-Date'), 'class' => 'read_only', 'decision' => 'pending',
        'job_id' => null, 'result_excerpt' => null];
$pub = westy_diag_probe_public($row);
t('probes[] carries the contract keys',
    $pub['id'] === 9 && $pub['seq'] === 2 && $pub['explanation'] === 'e' && $pub['job_id'] === null && $pub['result_excerpt'] === null);
$card = westy_diag_pending_card($row);
t('the approval card binds probe_id + the exact script + its sha256',
    $card['probe_id'] === 9 && $card['script'] === 'Get-Date' && $card['script_sha256'] === hash('sha256', 'Get-Date') && !isset($card['decision']));

t('a proposed or denied probe does not acquire execution evidence', $pub['execution'] === null);
$expired = westy_diag_probe_public(array_replace($row, ['decision'=>'auto','job_id'=>501,
    'job_status'=>'expired','job_exit_code'=>null,'result_excerpt'=>'The repair succeeded.']));
t('expired execution stays distinct from automatic authorization and excerpt prose',
    $expired['decision'] === 'auto' && $expired['execution'] === ['status'=>'expired','exit_code'=>null]
    && westy_diag_public_outcome('done', [$expired]) === 'inconclusive');
foreach (['queued','running','error','expired','unknown','unavailable'] as $jobStatus) {
    $p = westy_diag_probe_public(array_replace($row, ['decision'=>'approved','job_id'=>501,'job_status'=>$jobStatus,'job_exit_code'=>null]));
    t('a report cannot convert '.$jobStatus.' into successful execution', westy_diag_public_outcome('done', [$p]) === 'inconclusive');
}
$completed = westy_diag_probe_public(array_replace($row, ['decision'=>'auto','job_id'=>501,'job_status'=>'done','job_exit_code'=>'0']));
t('a known zero exit is typed and supports completed checks, not recovery',
    $completed['execution'] === ['status'=>'done','exit_code'=>0] && westy_diag_public_outcome('done', [$completed]) === 'completed');
foreach ([null, '1'] as $exitCode) {
    $p = westy_diag_probe_public(array_replace($row, ['decision'=>'auto','job_id'=>501,'job_status'=>'done','job_exit_code'=>$exitCode]));
    t('done with '.($exitCode ?? 'unknown').' exit remains inconclusive', westy_diag_public_outcome('done', [$p]) === 'inconclusive');
}
// Windows answers an event query that matches nothing with an error. The check did its work, and the answer is that there is nothing.
$events = endpoint_shell_compile([['command'=>'Get-WinEvent','parameters'=>[['name'=>'LogName','values'=>['System']],['name'=>'MaxEvents','values'=>['30']]]]]);
$none = "\nNo events were found that match the specified selection criteria.\r\n";
$ran = ['decision'=>'auto','job_id'=>501,'job_status'=>'error','job_exit_code'=>'1','script'=>$events];
foreach (['as it was stored before'=>"[job status: error, exit code: 1]\n".$none,'as it is stored now'=>ENDPOINT_SHELL_NOTHING] as $how=>$stored) {
    $p = westy_diag_probe_public(array_replace($row, $ran, ['result_excerpt'=>$stored]));
    t('an event query that found nothing is a completed check, '.$how, $p['execution'] === ['status'=>'error','exit_code'=>1,'found_nothing'=>true]
        && $p['result_excerpt'] === ENDPOINT_SHELL_NOTHING
        && westy_diag_public_outcome('done', [$completed, $p]) === 'completed' && westy_diag_public_outcome('done', [$p, $expired]) === 'inconclusive');
}
foreach (['another error'=>['result_excerpt'=>'Access is denied.'],'more than that sentence'=>['result_excerpt'=>$none.'Access is denied.'],'no answer yet'=>['result_excerpt'=>null],
    'another script'=>['script'=>'Get-WinEvent -LogName System; Restart-Service Spooler'],'another command'=>['script'=>endpoint_shell_compile([['command'=>'Get-HotFix','parameters'=>[]]])],
    'another exit code'=>['job_exit_code'=>'2'],'no exit code'=>['job_exit_code'=>null],'an expired job'=>['job_status'=>'expired']] as $what=>$change) {
    $p = westy_diag_probe_public(array_replace($row, $ran, ['result_excerpt'=>$none], $change));
    t('nothing was found is not said of '.$what, !isset($p['execution']['found_nothing']) && westy_diag_public_outcome('done', [$p]) === 'inconclusive');
}
t('one successful check cannot hide an expired check', westy_diag_public_outcome('done', [$completed, $expired]) === 'inconclusive');
t('a report without a successful device result is inconclusive', westy_diag_public_outcome('done', []) === 'inconclusive');
t('a denial remains history without inventing a job', westy_diag_public_outcome('done', [$completed, array_replace($pub,['decision'=>'denied'])]) === 'completed');
foreach (['active','awaiting_approval','aborted','error'] as $state) {
    t($state.' retains its existing session meaning', westy_diag_public_outcome($state, [$expired]) === null);
}

// Exercise the real read-only join, including a broken cross-device job link.
tenant_bind(1);
$projection = new PDO('sqlite::memory:', null, null, [PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION]);
$projection->exec('CREATE TABLE westy_diag_sessions(id INTEGER,tenant_id INTEGER,agent_id INTEGER);
    CREATE TABLE westy_diag_probes(id INTEGER,session_id INTEGER,seq INTEGER,hypothesis TEXT,explanation TEXT,
      script TEXT,script_sha256 TEXT,class TEXT,decision TEXT,job_id INTEGER,result_excerpt TEXT);
    CREATE TABLE jobs(id INTEGER,agent_id INTEGER,status TEXT,exit_code INTEGER);
    INSERT INTO westy_diag_sessions VALUES(301,1,7),(302,2,7);
    INSERT INTO jobs VALUES(501,7,"expired",NULL),(502,8,"done",0);
    INSERT INTO westy_diag_probes VALUES
      (901,301,1,"h","e","Get-Date","sha","mutating","auto",501,"[job status: expired, exit code: unknown]"),
      (902,301,2,"h","e","Get-Date","sha","read_only","approved",502,"untrusted output"),
      (903,302,1,"other tenant","e","Get-Date","sha","read_only","approved",501,NULL)');
$projected = westy_diag_public_probes($projection,1,301,7);
t('the UI projection preserves exact history with typed expired outcome',
    count($projected) === 2 && $projected[0]['id'] === 901 && $projected[0]['execution']['status'] === 'expired'
    && $projected[0]['result_excerpt'] === '[job status: expired, exit code: unknown]');
t('another device cannot supply successful execution to the session', $projected[1]['execution'] === ['status'=>'unavailable','exit_code'=>null]);
t('another tenant or agent cannot read the projection',
    westy_diag_public_probes($projection,2,301,7) === [] && westy_diag_public_probes($projection,1,301,8) === []);
t('the projection does not mutate stored sessions, decisions or jobs',
    (int)$projection->query('SELECT COUNT(*) FROM westy_diag_sessions')->fetchColumn() === 2
    && $projection->query('SELECT decision FROM westy_diag_probes WHERE id=901')->fetchColumn() === 'auto'
    && $projection->query('SELECT status FROM jobs WHERE id=501')->fetchColumn() === 'expired');

/* ── The one-constant prompt + tiny strict schema (spec §6 + the 2026-08-07 grammar lesson) ──── */
t('the prompt lives in one constant and names the probe contract',
    WESTY_DIAG_SYSTEM_PROMPT === westy_diag_system_prompt()
    && str_contains(WESTY_DIAG_SYSTEM_PROMPT, 'probe_script')
    && str_contains(WESTY_DIAG_SYSTEM_PROMPT, 'PowerShell')
    && str_contains(WESTY_DIAG_SYSTEM_PROMPT, 'done=true')
    && str_contains(WESTY_DIAG_SYSTEM_PROMPT, '8 probes'));
$schema = westy_diag_schema();
$props = array_keys($schema['properties']);
sort($props);
t('schema is the §4 step-2 shape', $props === ['done', 'explanation', 'hypothesis', 'probe_script', 'report']
    && $schema['required'] === ['hypothesis', 'probe_script', 'explanation', 'done', 'report']
    && $schema['additionalProperties'] === false);
$unionEnum = false;
foreach ($schema['properties'] as $p) { if (is_array($p['type']) && isset($p['enum'])) $unionEnum = true; }
t('no union-nullable field carries an enum (provider-compat, field-found 2026-07-31)', !$unionEnum);

/* ── Session persistence THROUGH THE REAL SEAM (a predicate regression throws here) ──────────── */
tenant_bind(1);
$pdo = new WdStubPdo();
$sid = westy_diag_session_create($pdo, 1, 9, 7, 'SQL feels stuck', 'auto');
t('session mint names tenant_id and returns the id',
    $sid === 55 && str_contains($pdo->norm(), 'INSERT INTO westy_diag_sessions (tenant_id, user_id, agent_id, problem, status, permission_snapshot)'));
t('session mint binds [tenant, user, agent, problem, snapshot]',
    $pdo->statements[0]->params === [1, 9, 7, 'SQL feels stuck', 'auto']);
$pdo = new WdStubPdo();
westy_diag_session_create($pdo, 1, 9, 7, 'p', 'bogus');
t('an unknown snapshot normalizes to ask', $pdo->statements[0]->params === [1, 9, 7, 'p', 'ask']);

$pdo = new WdStubPdo(); $pdo->fetchRow = ['id' => 5, 'status' => 'active'];
$s = westy_diag_session_get($pdo, 1, 5);
t('session fetch is tenant-scoped through the seam',
    is_array($s) && str_contains($pdo->norm(), 'FROM westy_diag_sessions WHERE id = ? AND tenant_id = ?')
    && $pdo->statements[0]->params === [5, 1]);

$pdo = new WdStubPdo(); $pdo->count = 1;
t('set_open re-asserts the open vocabulary', westy_diag_session_set_open($pdo, 1, 5, 'awaiting_approval') === true
    && str_contains($pdo->norm(), "AND status IN ('active','awaiting_approval')") && str_contains($pdo->norm(), 'tenant_id = ?'));
$pdo = new WdStubPdo(); $pdo->count = 0;
t('a closed session cannot be reopened (guarded rowCount)', westy_diag_session_set_open($pdo, 1, 5, 'active') === false);
$threw = false;
try { westy_diag_session_set_open(new WdStubPdo(), 1, 5, 'done'); } catch (InvalidArgumentException $e) { $threw = true; }
t('set_open refuses a terminal status', $threw);

$pdo = new WdStubPdo(); $pdo->count = 1;
t('close stamps closed_at and stores the report on done', westy_diag_session_close($pdo, 1, 5, 'done', 'Root cause: disk.') === true
    && count($pdo->statements) === 2 && $pdo->statements[0]->params === [5, 1]
    && str_contains($pdo->norm(), 'closed_at = NOW()') && $pdo->statements[1]->params === ['done', 'Root cause: disk.', 5, 1]);
$pdo = new WdStubPdo(); $pdo->count = 1;
westy_diag_session_close($pdo, 1, 5, 'aborted', 'should not be stored');
t('abort/error never store a report', count($pdo->statements) === 2 && $pdo->statements[0]->params === [5, 1]
    && $pdo->statements[1]->params === ['aborted', null, 5, 1]);
$threw = false;
try { westy_diag_session_close(new WdStubPdo(), 1, 5, 'active', null); } catch (InvalidArgumentException $e) { $threw = true; }
t('close refuses a non-terminal status', $threw);
$threw = false;
try { westy_diag_session_close(new WdStubPdo(), 1, 5, 'error', null, 'invalid'); } catch (InvalidArgumentException $e) { $threw = $e->getMessage() === 'invalid_escalation_cause'; }
t('a typed close rejects an unknown escalation cause', $threw);

// The negative control: the seam must REFUSE a sessions statement that dropped its predicate.
$threw = false;
try { tenant_prepare(new WdStubPdo(), 'SELECT id FROM westy_diag_sessions WHERE id = ?', 1); }
catch (TenantPredicateMissing $e) { $threw = true; }
t('a sessions statement without its tenant predicate is refused by the real seam', $threw);

/* ── Probe persistence: birth vocabulary, hash binding, append-only guards ───────────────────── */
$pdo = new WdStubPdo();
$add = westy_diag_probe_add($pdo, 5, 1, 'disk bound', 'checking disks', $roProbe, 'read_only', 'pending');
t('probe mint computes the sha256 of the exact stored body',
    $add['id'] === 55 && $add['script_sha256'] === hash('sha256', $roProbe));
t('probe mint binds [session, seq, hypothesis, explanation, script, sha, class, decision]',
    $pdo->statements[0]->params === [5, 1, 'disk bound', 'checking disks', $roProbe, hash('sha256', $roProbe), 'read_only', 'pending']);
$threw = false;
try { westy_diag_probe_add(new WdStubPdo(), 5, 1, 'h', 'e', 'x', 'read_only', 'approved'); } catch (InvalidArgumentException $e) { $threw = true; }
t('a probe is never BORN approved (decisions arrive only through the guarded decide)', $threw);
$threw = false;
try { westy_diag_probe_add(new WdStubPdo(), 5, 1, 'h', 'e', '', 'read_only', 'auto'); } catch (InvalidArgumentException $e) { $threw = true; }
t('an empty script is refused', $threw);
$threw = false;
try { westy_diag_probe_add(new WdStubPdo(), 5, 1, 'h', 'e', 'x', 'bogus', 'auto'); } catch (InvalidArgumentException $e) { $threw = true; }
t('an unknown class is refused', $threw);

// §4 step 4: the approval hash binding.
$pdo = new WdStubPdo(); $pdo->count = 1;
$sha = hash('sha256', $roProbe);
t('approve binds pending + the exact hash in one guarded UPDATE',
    westy_diag_probe_decide($pdo, 9, 5, 'approved', $sha) === true
    && str_contains($pdo->norm(), "decision = 'pending'") && str_contains($pdo->norm(), 'script_sha256 = ?')
    && $pdo->statements[0]->params === ['approved', 9, 5, $sha]);
$pdo = new WdStubPdo(); $pdo->count = 0;
t('a mutated script matches zero rows — approving it is impossible',
    westy_diag_probe_decide($pdo, 9, 5, 'approved', hash('sha256', 'mutated')) === false);
$pdo = new WdStubPdo(); $pdo->failOnPrepare = true;
t('a malformed hash is refused BEFORE the driver is touched',
    westy_diag_probe_decide($pdo, 9, 5, 'approved', 'not-a-hash') === false);
$threw = false;
try { westy_diag_probe_decide(new WdStubPdo(), 9, 5, 'auto', $sha); } catch (InvalidArgumentException $e) { $threw = true; }
t('decide only resolves human decisions (approved/denied)', $threw);

$pdo = new WdStubPdo(); $pdo->count = 1;
t('the job link is written once (IS NULL guard)',
    westy_diag_probe_attach_job($pdo, 9, 77) === true && str_contains($pdo->norm(), 'job_id IS NULL')
    && $pdo->statements[0]->params === [77, 9]);
$pdo = new WdStubPdo(); $pdo->count = 0;
t('the job link never moves once attached', westy_diag_probe_attach_job($pdo, 9, 78) === false);
$pdo = new WdStubPdo(); $pdo->count = 1;
t('the result excerpt is append-once (IS NULL guard)',
    westy_diag_probe_store_result($pdo, 9, 'excerpt') === true && str_contains($pdo->norm(), 'result_excerpt IS NULL'));
$pdo = new WdStubPdo(); $pdo->count = 2;
t('abort cancels every pending probe of the session', westy_diag_probe_cancel_pending($pdo, 5) === 2
    && str_contains($pdo->norm(), "decision = 'pending'"));

// The executing/pending lookups are shaped so the driver can never confuse the states.
$pdo = new WdStubPdo(); $pdo->fetchRow = false;
t('no executing probe reads as null',
    westy_diag_probe_executing($pdo, 5) === null
    && str_contains($pdo->norm(), "decision IN ('auto','approved')") && str_contains($pdo->norm(), 'job_id IS NOT NULL') && str_contains($pdo->norm(), 'result_excerpt IS NULL'));
$pdo = new WdStubPdo(); $pdo->fetchRow = ['id' => 9];
t('the pending probe lookup binds the session', westy_diag_probe_pending($pdo, 5) === ['id' => 9]
    && str_contains($pdo->norm(), "decision = 'pending'") && $pdo->statements[0]->params === [5]);
$pdo = new WdStubPdo(); $pdo->fetchRow = ['id' => 77, 'status' => 'done'];
t('the job read is pinned to the session\'s agent',
    westy_diag_job_for_probe($pdo, 77, 7) === ['id' => 77, 'status' => 'done'] && $pdo->statements[0]->params === [77, 7]);

/* ── Follow-up Q&A (spec §10): prompt, probe-free schema, normalization, fold, persistence ────── */
t('follow-up cap is 20 and the bounds match problem/report',
    WESTY_DIAG_MAX_FOLLOWUPS === 20 && WESTY_DIAG_FOLLOWUP_QUESTION_CHARS === 2000 && WESTY_DIAG_FOLLOWUP_ANSWER_CHARS === 8192);

$fschema = westy_diag_followup_schema();
t('the follow-up schema is answer-only and strict',
    $fschema['required'] === ['answer'] && $fschema['additionalProperties'] === false
    && array_keys($fschema['properties']) === ['answer']);
t('the follow-up schema has NO probe_script field — a closed session never re-opens the loop',
    !isset($fschema['properties']['probe_script']));

t('a valid follow-up answer normalizes', westy_diag_followup_normalize(['answer' => 'Fix the disk first.'])['answer'] === 'Fix the disk first.');
t('non-array follow-up input refuses', empty(westy_diag_followup_normalize('garbage')['ok']));
t('a missing answer refuses', empty(westy_diag_followup_normalize([])['ok']));
t('a non-string answer refuses', empty(westy_diag_followup_normalize(['answer' => 42])['ok']));
t('an empty answer refuses', empty(westy_diag_followup_normalize(['answer' => '  '])['ok']));
$bigAnswer = westy_diag_followup_normalize(['answer' => str_repeat('a', 9000)]);
t('an overlong answer truncates as prose at the report bound',
    !empty($bigAnswer['ok']) && mb_strlen($bigAnswer['answer']) === 8192);

t('the follow-up prompt lives in one constant and forbids new probes',
    WESTY_DIAG_FOLLOWUP_SYSTEM_PROMPT === westy_diag_followup_system_prompt()
    && str_contains(WESTY_DIAG_FOLLOWUP_SYSTEM_PROMPT, 'cannot run new probes')
    && str_contains(WESTY_DIAG_FOLLOWUP_SYSTEM_PROMPT, 'structured JSON'));

$fold = westy_diag_transcript_fold($probes);
t('the shared fold narrates run/denied/pending honestly',
    str_contains($fold, 'RESULT-ONE') && str_contains($fold, 'DENIED by the technician') && str_contains($fold, "awaiting the technician's approval"));
t('an empty transcript folds to nothing', westy_diag_transcript_fold([]) === '');
t('the loop turn still embeds the byte-identical fold',
    str_contains(westy_diag_user_turn($session, $probes, $ctx, null), $fold));

$closedSession = ['id' => 5, 'agent_id' => 7, 'problem' => 'SQL feels stuck', 'report' => 'Root cause: mechanical disk.'];
$followupRows = [['seq' => 1, 'question' => 'Which fix first?', 'answer' => 'The disk.']];
$fturn = westy_diag_followup_turn($closedSession, $probes, $followupRows, $ctx, 'And how?');
t('the follow-up turn carries the problem, transcript, report, prior Q&A, and the question',
    str_contains($fturn, 'SQL feels stuck') && str_contains($fturn, 'RESULT-ONE')
    && str_contains($fturn, 'Root cause: mechanical disk.') && str_contains($fturn, 'Q1: Which fix first?')
    && str_contains($fturn, 'A1: The disk.') && str_contains($fturn, "FOLLOW-UP QUESTION:\nAnd how?"));
t('the follow-up turn closes with the no-new-probes instruction', str_contains($fturn, 'no new probes are possible'));
$fnorpt = westy_diag_followup_turn(['id' => 5, 'problem' => 'p', 'report' => null], [], [], $ctx, 'q?');
t('a missing report degrades to the transcript alone', !str_contains($fnorpt, 'FINAL REPORT DELIVERED') && !str_contains($fnorpt, 'INVESTIGATION SO FAR'));

$pdo = new WdStubPdo();
$fid = westy_diag_followup_add($pdo, 5, 1, 'Which fix first?', 'The disk.');
t('follow-up mint binds [session, seq, question, answer] and returns the id',
    $fid === 55 && $pdo->statements[0]->params === [5, 1, 'Which fix first?', 'The disk.']
    && str_contains($pdo->norm(), 'INSERT INTO westy_diag_followups (session_id, seq, question, answer)'));
$threw = false;
try { westy_diag_followup_add(new WdStubPdo(), 5, 1, ' ', 'a'); } catch (InvalidArgumentException $e) { $threw = true; }
t('an empty question is refused', $threw);
$threw = false;
try { westy_diag_followup_add(new WdStubPdo(), 5, 1, 'q', ' '); } catch (InvalidArgumentException $e) { $threw = true; }
t('an empty answer is refused', $threw);
$pdo = new WdStubPdo();
westy_diag_followup_add($pdo, 5, 2, str_repeat('q', 2100), str_repeat('a', 9000));
t('question/answer bound to their budgets at the persistence layer',
    mb_strlen($pdo->statements[0]->params[2]) === 2000 && mb_strlen($pdo->statements[0]->params[3]) === 8192);

$pdo = new WdStubPdo(); $pdo->fetchRows = [['id' => 3, 'seq' => 1, 'question' => 'q', 'answer' => 'a', 'created_at' => '2026-09-04 20:00:00']];
$fs = westy_diag_followups_for($pdo, 5);
t('the follow-up ledger reads chronological, session-bound',
    count($fs) === 1 && $pdo->statements[0]->params === [5] && str_contains($pdo->norm(), 'ORDER BY seq ASC'));
$fpub = westy_diag_followup_public($fs[0]);
t('followups[] carries the contract keys',
    $fpub['id'] === 3 && $fpub['seq'] === 1 && $fpub['question'] === 'q' && $fpub['answer'] === 'a' && $fpub['created_at'] === '2026-09-04 20:00:00');
$pdo = new WdStubPdo(); $pdo->column = '20';
t('the follow-up count feeds the cap',
    westy_diag_followup_count($pdo, 5) === 20 && str_contains($pdo->norm(), 'SELECT COUNT(*) FROM westy_diag_followups WHERE session_id = ?'));

$pdo = new WdStubPdo();
t('the availability probe reads true when the table answers',
    westy_diag_followups_available($pdo) === true && str_contains($pdo->norm(), 'SELECT 1 FROM westy_diag_followups LIMIT 0'));
$pdo = new WdStubPdo(); $pdo->failOnQuery = true;
t('the availability probe reads false when the migration is absent', westy_diag_followups_available($pdo) === false);

echo "\n$PASS passed, $FAIL failed\n";
exit($FAIL === 0 ? 0 : 1);
