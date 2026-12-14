<?php
/** Real enrollment, heartbeat and poll requests in the disposable hello-v2 MySQL fixture. */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') exit(2);
define('MP_KEY_CHANGE_JOB_HOLD_FIXTURE', true);
require __DIR__.'/rt_hello_mysql_test.php';
require_once $root.'/lib/jobs.php';
copy(__DIR__.'/../public/api/jobs.php', $root.'/public/api/jobs.php');
mkdir($root.'/public/api/svc', 0700);
foreach (['verify_agent', 'job_requeue'] as $route) {
    copy(__DIR__.'/../public/api/svc/'.$route.'.php', $root.'/public/api/svc/'.$route.'.php');
}
// Same CLI service boundary as script_runs_legacy_mysql_cases.php. Device auth and ownership are real.
file_put_contents($root.'/lib/svc_auth.php', "<?php require_once __DIR__.'/bootstrap.php'; function require_service(): void {}\n");
require __DIR__.'/key_change_poll_mysql_fixture.php';

function hold_poll(string $token): array
{
    $reply = au_page('api/jobs.php', ['method'=>'GET', 'auth'=>$token]);
    if (($reply['ok'] ?? false) !== true || !array_key_exists('job', $reply)) throw new RuntimeException('Poll failed');
    return $reply;
}
function hold_queue(int $id, bool $realtime = false): int
{
    global $p;
    $p->prepare("INSERT INTO jobs(agent_id,job_type,payload,status,delivered_via,picked_at)
        VALUES (?,'powershell','synthetic',?,?,IF(?,NOW(),NULL))")
        ->execute([$id, $realtime ? 'running' : 'queued', $realtime ? 'realtime' : 'poll', (int)$realtime]);
    return (int)$p->lastInsertId();
}
function hold_jobs(int $id): array
{
    global $p;
    $q = $p->prepare('SELECT id,status FROM jobs WHERE agent_id=? ORDER BY id');
    $q->execute([$id]);
    return $q->fetchAll(PDO::FETCH_KEY_PAIR);
}
function hold_check_poll(int $id, string $token, array $expected, string $why): void
{
    au_check(hold_poll($token)['job'] === null && hold_jobs($id) === $expected
        && rth_audits($id, 'job_contract_refuse') === [], $why);
}
function hold_check_demoted(int $job, string $why): void
{
    global $p;
    $q = $p->prepare("SELECT id FROM jobs WHERE id=? AND status='queued' AND delivered_via='poll'
        AND picked_at IS NULL AND finished_at IS NULL AND output IS NULL");
    $q->execute([$job]);
    au_check((int)$q->fetchColumn() === $job, $why);
}

// Reproduce the loss first, before making any assertion about the new storage format.
$uid = '00000000-0000-4000-8000-000000000501';
$version = '1.27.0';
$report = ['agent_version'=>$version, 'capabilities'=>['powershell_jobs']];
$first = rth_enroll($uid, $version)['token'];
$win = rth_id($uid);
au_check(rth_caps($win) === ['token_rotated_v2'], 'first Windows enrollment is unchanged');
au_check(rth_beat($first, $report)['ok'] && in_array('powershell_jobs', rth_caps($win), true), 'Windows reports job support');
$one = hold_queue($win);
$two = hold_queue($win);
$new = rth_enroll($uid, $version)['token'];
$queued = [$one=>'queued', $two=>'queued'];
hold_check_poll($win, $new, $queued, 'new-key Windows poll preserves both queued jobs without refusal');
$held = ['token_rotated_v2', 'key_changed'];
au_check($first !== $new && rth_id($uid) === $win && rth_caps($win) === $held, 'only the two server entries survive reattachment');
au_check(empty(rth_beat($first, $report)['ok']) && rth_caps($win) === $held, 'old-key heartbeat cannot release jobs');
hold_check_poll($win, $new, $queued, 'repeated polling remains held');
au_check(rth_beat($new, ['capabilities'=>['key_changed','powershell_jobs']] + $report)['ok']
    && rth_caps($win) === ['powershell_jobs','token_rotated_v2'], 'new heartbeat releases jobs and ignores a claimed hold');
au_check(hold_poll($new)['job']['id'] === $one && hold_jobs($win) === [$one=>'running', $two=>'queued']
    && hold_poll($new)['job']['id'] === $two, 'one Windows job per poll, oldest first');

$macUid = '00000000-0000-4000-8000-000000000502';
$macReport = ['agent_version'=>'0.6.0', 'capabilities'=>['native_jobs_macos']];
$oldMac = rth_enroll($macUid, '0.6.0', 'macOS')['token'];
$mac = rth_id($macUid);
au_check(au_agent($mac)['capabilities_json'] === null && rth_beat($oldMac, $macReport)['ok']
    && rth_caps($mac) === ['native_jobs_macos'], 'first Mac enrollment starts NULL and accepts native support');
$input = ['schema'=>'milepost.native_job.v1', 'operation'=>'diagnostics'];
$overdue = mp_native_request($p, $mac, 7, str_repeat('1', 32), $input, '');
$live = mp_native_request($p, $mac, 7, str_repeat('2', 32), $input, '');
$macToken = rth_enroll($macUid, '0.6.0', 'macOS')['token'];
$p->prepare('UPDATE native_job_requests SET expires_at=NOW()-INTERVAL 1 MINUTE WHERE job_id=?')->execute([$overdue]);
hold_check_poll($mac, $macToken, [$overdue=>'queued', $live=>'queued'], 'Mac poll holds both operations, even one past its deadline');
au_check(rth_caps($mac) === ['key_changed'] && rth_beat($macToken, $macReport)['ok']
    && hold_poll($macToken)['job'] === null && hold_jobs($mac) === [$overdue=>'expired', $live=>'queued']
    && hold_poll($macToken)['job']['id'] === $live, 'Mac deadline still expires the overdue job after check-in and the live job follows');

// Both real-time fallback paths must return the same running row to polling without sending it.
$svcJob = hold_queue($win, true);
$pushJob = hold_queue($win, true);
$timeout = hold_queue($win, true);
$p->prepare('UPDATE jobs SET picked_at=NOW()-INTERVAL 2 HOUR WHERE id=?')->execute([$timeout]);
$new = rth_enroll($uid, $version)['token'];
$result = au_page('api/svc/job_requeue.php', ['method'=>'POST'], ['agent_id'=>$win,'tenant_id'=>1,'job_id'=>$svcJob]);
au_check($result === ['ok'=>true,'requeued'=>true,'refused'=>false], 'service requeue reports polling fallback');
hold_check_demoted($svcJob, 'service requeue clears pickup during the hold');
$result = mp_job_active_tenant_effect($p, $win, $pushJob, static function (): never {
    throw new RuntimeException('Unexpected real-time push during hold');
});
au_check(($result['delivered'] ?? null) === false, 'pre-push check returns non-delivery to the dispatcher');
hold_check_demoted($pushJob, 'pre-push check returns the job to polling');
$raw = au_page('api/svc/verify_agent.php', ['method'=>'POST'], ['token'=>$new]);
au_check($raw === ['ok'=>false,'error'=>'unknown token'] && rth_caps($win) === ['key_changed'],
    'raw-token hello revokes rotation only');
hold_check_poll($win, $new, [$one=>'running',$two=>'running',$svcJob=>'queued',$pushJob=>'queued',$timeout=>'expired'],
    'raw hello leaves jobs held while running-job timeouts still apply');
au_check(rth_beat($new, $report)['ok'] && rth_caps($win) === ['powershell_jobs']
    && hold_poll($new)['job']['id'] === $svcJob && hold_poll($new)['job']['id'] === $pushJob,
    'after raw hello the next heartbeat releases both fallbacks without restoring rotation');

foreach ([
    ['Windows 11', '1.27.0', null, ['token_rotated_v2']],
    ['Windows 11', '1.26.24', null, null],
    ['macOS', '0.6.0', null, null],
    ['Windows 11', '1.27.0', [], ['token_rotated_v2']],
    ['macOS', '0.6.0', [], []],
] as $index => [$os, $ver, $list, $expected]) {
    $device = sprintf('00000000-0000-4000-8000-%012d', 510 + $index);
    $token = rth_enroll($device, $ver, $os)['token'];
    $id = rth_id($device);
    $baseline = hold_queue($id);
    au_check(hold_poll($token)['job'] === null && hold_jobs($id) === [$baseline=>'expired']
        && count(rth_audits($id, 'job_contract_refuse')) === 1, "$os $ver first enrollment has no hold");
    $job = hold_queue($id);
    $token = rth_enroll($device, $ver, $os)['token'];
    $body = ['agent_version'=>$ver];
    if ($list !== null) $body['capabilities'] = $list;
    au_check(in_array('key_changed', rth_caps($id), true) && rth_beat($token, $body)['ok']
        && ($expected === null ? au_agent($id)['capabilities_json'] === null
            : json_decode(au_agent($id)['capabilities_json'], true, 16, JSON_THROW_ON_ERROR) === $expected)
        && hold_poll($token)['job'] === null && hold_jobs($id)[$job] === 'expired'
        && count(rth_audits($id, 'job_contract_refuse')) === 2,
        "$os $ver ".($list === null ? 'omitted' : 'empty').' list releases the hold and ordinary expiry resumes');
}
// Run the real dispatcher. Reattach exactly between the committed mint and its pre-push lock.
require_once $root.'/lib/job_dispatch.php';
$dispatch = new class("mysql:host=$host;port=$port;dbname=$schema;charset=utf8mb4", $user, $pass, $opts) extends PDO {
    public ?Closure $afterMint = null;
    public function commit(): bool
    {
        $ok = parent::commit();
        if ($ok && $this->afterMint !== null) {
            $callback = $this->afterMint;
            $this->afterMint = null;
            $callback();
        }
        return $ok;
    }
};
$beforeDispatch = hold_jobs($win);
$dispatch->afterMint = static function () use ($win, $beforeDispatch, $uid, $version, &$minted): void {
    $added = array_diff_key(hold_jobs($win), $beforeDispatch);
    au_check(array_values($added) === ['running'], 'dispatch commits one running job before reattachment');
    $minted = array_key_first($added);
    rth_enroll($uid, $version);
};
$pushed = false;
$result = mp_job_dispatch_rt($dispatch, $win, 7, 'powershell', 'synthetic', [], static fn() => true,
    static function () use (&$pushed): array { $pushed = true; return ['delivered'=>true]; }, static fn() => true);
au_check(!$pushed && rth_caps($win) === $held && $result === ['job_id'=>$minted, 'via'=>'poll', 'path'=>'rt_fallback']
    && hold_jobs($win) === $beforeDispatch + [$minted=>'queued'],
    'dispatch sees the new hold before pushing and reports polling fallback');
hold_check_demoted($result['job_id'], 'the dispatcher returns its minted job to polling');

// The fixture lacks modules_json. Only the full retry can store rustdesk_version.
au_check(!$p->query("SHOW COLUMNS FROM agents LIKE 'modules_json'")->fetch(), 'fixture predates the modules column');
$retry = rth_enroll($uid, $version)['token'];
au_check(rth_caps($win) === $held && rth_beat($retry, ['agent_version'=>$version, 'modules'=>[], 'rustdesk_version'=>'1.2.3'])['ok']
    && au_agent($win)['rustdesk_version'] === '1.2.3' && rth_caps($win) === ['token_rotated_v2'],
    'retry without modules_json releases the hold even without a capability list');
// Missing rustdesk_version forces both full writes to fail. Only the legacy write omits the reported list.
$legacy = rth_enroll($uid, $version)['token'];
$p->exec('ALTER TABLE agents RENAME COLUMN rustdesk_version TO legacy_rustdesk_version');
au_check(rth_caps($win) === $held && rth_beat($legacy, ['modules'=>[], 'last_user'=>'synthetic-legacy'] + $report)['ok']
    && au_agent($win)['last_user'] === 'synthetic-legacy' && rth_caps($win) === ['token_rotated_v2'],
    'the legacy heartbeat update releases the hold while retaining only the rotation marker');
echo "PASS key change job hold ($checks checks)\n";
