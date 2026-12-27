<?php
/**
 * Westy's investigation of a Bitdefender threat: the real driver, reviewer binding, reservation, delivery, locks and tables.
 * Bitdefender, the AI, the endpoint and the mail server are synthetic. Nothing an attacker writes may leave its one column.
 */
declare(strict_types=1);
define('WESTY_S3_TEST_BOOTSTRAP', true);
require __DIR__ . '/westy_s1_mysql_test.php';
require __DIR__ . '/bitdefender_incident_fixture.php';
require_once $root . '/lib/westy_threat.php';
require_once $root . '/lib/bitdefender_threats.php';   // as the job does
require_once $root . '/lib/westy_threat_checks.php';

/** Stands for everything an attacker writes: names, commands, paths. */
const THREAT_MARK = 'ATTACKERWROTETHIS';
$log = $root . '/threat.log';
ini_set('log_errors', '1');
ini_set('error_log', $log);
// The log goes with the test's folder, so a failure is also said here.
set_exception_handler(static function (Throwable $e): void { echo 'FAIL ', $e::class, ': ', $e->getMessage(), ' (', basename($e->getFile()), ':', $e->getLine(), ")\n"; exit(1); });
$p->exec("ALTER TABLE users ADD full_name VARCHAR(128) NOT NULL DEFAULT '', ADD username VARCHAR(64) NOT NULL DEFAULT 'person'");
$p->exec("UPDATE clients SET name='Synthetic client'");
$p->exec('ALTER TABLE jobs ADD script_run_id INT UNSIGNED NULL');
mp_test_execute_sql_file($p, mp_test_migration('2026-12-26_job_launch.sql'));
$p->exec('ALTER TABLE script_schedules ADD name VARCHAR(160) NULL');
$p->exec('CREATE TABLE IF NOT EXISTS script_runs (id INT UNSIGNED PRIMARY KEY, tenant_id INT UNSIGNED, script_name VARCHAR(160)) ENGINE=InnoDB');
$raw = ['enabled' => true, 'base_url' => 'https://gateway.example.invalid', 'tenant_slugs' => ['8west'], 'key_id' => 'reader', 'hmac_secret' => str_repeat('a', 64),
    'customer_companies_enabled' => true, 'customer_tenant_slugs' => ['8west'], 'customer_incidents_enabled' => true, 'threat_diagnosis_enabled' => true];
$GLOBALS['CONFIG']['security_gateway'] = $raw;
$GLOBALS['CONFIG']['alerts'] = ['email_to' => ['alerts@example.invalid']];
$GLOBALS['CONFIG']['base_url'] = 'https://portal.example.invalid';
$other->exec("SET time_zone='+00:00'");
$presence = [];
$GLOBALS['queue_presence_all'] = static function (array $ids) use ($p, $other, &$presence): void {
    $presence[] = $ids;
    // A test can hold it on the other connection. This job must not.
    check(!$p->inTransaction() && (int)$p->query("SELECT COALESCE(IS_USED_LOCK('westy:1:queue')=CONNECTION_ID(),0)")->fetchColumn() === 0, 'the real-time server is asked without a transaction and without the queue lock');
};

$one = static fn(string $sql, array $args = []): mixed => (static function () use ($p, $sql, $args) { $st = $p->prepare($sql); $st->execute($args); return $st->fetchColumn(); })();
$row = static fn(int $id): array => $p->query("SELECT * FROM westy_threat_diagnoses WHERE id=$id")->fetch(PDO::FETCH_ASSOC);
$newest = static fn(): array => $p->query('SELECT * FROM westy_threat_diagnoses ORDER BY id DESC LIMIT 1')->fetch(PDO::FETCH_ASSOC);
$ref = static fn(int $n): string => bd_test_incident_ref($n);
$admin = ['id' => 1, 'tenant_id' => 1, 'role' => 'admin'];

/** Looks for the attacker's text in every text column of every table, except the one that may hold it. The model here never repeats it: what a real
 *  one asks for, finds and reports is the diagnosis, which stays. This is about what Milepost itself writes. */
$leaks = static function () use ($p, $schema, $log): array {
    $found = [];
    foreach ($p->query("SELECT table_name AS t, column_name AS c FROM information_schema.columns WHERE table_schema='$schema' AND data_type IN ('char','varchar','text','mediumtext','longtext','json')")->fetchAll(PDO::FETCH_NUM) as [$t, $c]) {
        if ([$t, $c] === ['westy_threat_diagnoses', 'threat']) continue;
        if ((int)$p->query("SELECT COUNT(*) FROM `$t` WHERE `$c` LIKE '%" . THREAT_MARK . "%'")->fetchColumn() > 0) $found[] = "$t.$c";
    }
    foreach (preg_split('/\R/', (string)@file_get_contents($log)) as $line) if (str_contains($line, THREAT_MARK)) $found[] = "error_log: $line";
    return $found;
};
$closedClean = static fn(): bool => (int)$p->query("SELECT COUNT(*) FROM westy_threat_diagnoses WHERE state NOT IN ('waiting','working') AND (threat IS NOT NULL OR late IS NOT NULL OR open_key IS NOT NULL OR finished_at IS NULL)")->fetchColumn() === 0;

$reads = 0;
$duringRead = null;
$answer = null;
$read = static function (string $slug, string $customer, string $ref, array $given) use ($p, $other, &$reads, &$duringRead, &$answer): array {
    ++$reads;
    check(!$p->inTransaction() && (int)$other->query("SELECT IS_FREE_LOCK('westy:1:queue')")->fetchColumn() === 1, 'the threat is read without a transaction and without the queue lock');
    if ($duringRead !== null) { $do = $duringRead; $duringRead = null; $do(); }
    if ($answer !== null) return $answer;
    $n = (int)hexdec(substr($ref, 4));
    return ['ok' => true, 'data' => bd_test_incident_detail(['customer_id' => $customer], bd_test_incident($n, ['name' => THREAT_MARK]), ['nodes' => [
        bd_test_incident_node(1, ['trigger' => true, 'name' => THREAT_MARK . '.exe', 'path' => 'C:\\Users\\Public\\' . THREAT_MARK . '.exe', 'command' => THREAT_MARK . ' /c do']),
    ], 'summary' => [THREAT_MARK]])];
};
$mails = [];
$duringMail = null;
$mailResult = static function (?string &$error): bool { return true; };
$mail = static function (array $to, string $subject, string $body, ?string &$error) use ($p, $other, &$mails, &$duringMail, &$mailResult): bool {
    check(!$p->inTransaction() && (int)$other->query("SELECT IS_FREE_LOCK('westy:1:queue')")->fetchColumn() === 1, 'an email is sent outside every transaction, and other work of Westy goes on');
    $mails[] = [$to, $subject, $body];
    if ($duringMail !== null) { $do = $duringMail; $duringMail = null; $do(); }
    return $mailResult($error);
};
$tick = static fn(int $later = 0, ?array $with = null): bool => westy_threat_tick($p, $with ?? $raw, $read, $mail, time() + $later);
$poll = static fn(): ?array => $system(3, 'terminal_poll', ['runtime' => ENDPOINT_TERMINAL_RUNTIME, 'tty_supported' => false])['terminal'] ?? null;
$reset = static function () use ($p, $resetS1, &$reads, &$mails, &$answer, &$duringRead, &$duringMail, &$mailResult): void {
    if ($p->query("SHOW TABLES LIKE 'westy_threat_diagnoses'")->fetchColumn() !== false) $p->exec('DELETE FROM westy_threat_diagnoses');
    $p->exec('DELETE FROM audit_log');
    $resetS1();
    $p->exec("UPDATE users SET westy_permission='auto',role='admin',is_active=1,tenant_id=1 WHERE id IN (1,2)");
    $p->exec('UPDATE clients SET tenant_id=1 WHERE id IN (1,2)');
    // Each at its own minute: alerts of the same second come in any order in a prompt.
    $p->exec("UPDATE alerts SET status='resolved',opened_at=UTC_TIMESTAMP()-INTERVAL id MINUTE");
    [$reads, $mails, $answer, $duringRead, $duringMail] = [0, [], null, null, null];
    $mailResult = static function (?string &$error): bool { return true; };
    unset($GLOBALS['queue_provider_requests'], $GLOBALS['queue_provider_hook']);
    // An answer of no use. The canned one of the test provider has a list where a text belongs, and PHP warns about that in the log.
    $GLOBALS['queue_provider_reply'] = ['ok' => true, 'data' => []];
};
$say = static function (array $data): void {
    unset($GLOBALS['queue_provider_hook']);
    $GLOBALS['queue_provider_reply'] = ['ok' => true, 'data' => $data + ['hypothesis' => 'Synthetic', 'explanation' => 'Synthetic', 'probe_script' => null, 'done' => false, 'report' => null]];
};
$ask = static function (int $n, int $agent = 3, int $uid = 1) use ($p, $ref, $newest): int {
    check(westy_threat_start($p, 1, $ref($n), $n, $agent, $uid) === '', "an investigation of incident $n starts");
    return (int)$newest()['id'];
};
$ordinaryReview = static fn(): array => ['ok' => true, 'data' => ['decision' => 'ordinary', 'reason' => 'Synthetic review']];
$check = '[{"check":"connections"}]';
$checkBytes = westy_threat_check_script('connections');
$harmless = 'Get-ChildItem C:\\Windows | Select-Object -First 3';

/* ---- Code goes live before its migration: nothing changes. ---------------------------------------------------------- */
$ordinary = static function (string $script, string $class, string $agent = '1.26.6') use ($p, $reset, $propose, $system): array {
    $reset();
    // From 1.26.9 on an ordinary session begins with Westy's own update plan, before any script of the model.
    $p->exec("UPDATE agents SET agent_version='$agent' WHERE id=3");
    $sid = westy_diag_session_create($p, 1, 1, 3, 'Synthetic ordinary task', 'auto');
    $session = westy_diag_session_get($p, 1, $sid);
    $limits = westy_autonomy_effective($p, $session, $class);
    $propose($script, 'ordinary');
    $GLOBALS['queue_provider_requests'] = [];
    $message = diag_poll_step($p, 1, 1, $session);
    $probe = $p->query('SELECT decision,class,script,job_id IS NOT NULL AS sent FROM westy_diag_probes')->fetchAll(PDO::FETCH_ASSOC);
    if (($probe[0]['decision'] ?? '') === 'pending') s0_fixture_approve_pending($p, $sid);
    $claimed = $system(3, 'terminal_poll', ['runtime' => ENDPOINT_TERMINAL_RUNTIME, 'tty_supported' => false])['terminal'] ?? null;
    // Every prompt the AI got, without the clock.
    $asked = preg_replace(['/\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(:\d{2})?/', '/TIME CONTEXT FOR THIS COMPUTER: [^.]*/'], '', json_encode($GLOBALS['queue_provider_requests']));
    return ['limits' => $limits, 'message' => $message, 'probe' => $probe, 'claimed' => $claimed !== null, 'asked' => $asked];
};
check(!westy_threat_installed($p) && !westy_threat_has_work($p) && $tick() === false, 'without the table there is nothing to do');
check(westy_threat_for_session($p, 1) === null, 'without the table no session is an investigation');
$p->beginTransaction();
check(westy_threat_for_session($p, 1) === null, 'also inside a transaction');
$p->rollBack();
$before = [$ordinary($harmless, 'C4'), $ordinary($checkBytes, 'C0'), $ordinary(json_encode($plan), 'C0'), $ordinary($harmless, 'C4', '1.26.9')];
check($before[0]['probe'][0]['decision'] === 'pending' && $before[0]['probe'][0]['script'] === $harmless && $before[0]['claimed'], 'an ordinary free-form script still waits for a person, and runs once approved');
check($before[3]['probe'][0]['script'] !== $harmless, 'an ordinary session on a new Agent still begins with the update plan');
check($before[2]['probe'][0]['decision'] === 'auto' && $before[2]['claimed'], 'an ordinary reviewed read still runs by itself (' . json_encode($before[2]['probe']) . ')');

$migration = mp_test_migration('2026-12-24_westy_threat_diagnoses.sql');
// The reduced users table of this fixture has INT UNSIGNED keys like the real one, so the migration runs as it is.
mp_test_execute_sql_file($p, $migration);
mp_test_execute_sql_file($p, $migration);
check(westy_threat_installed($p), 'the migration can run twice');
// What Milepost already knows of Bitdefender's computers.
foreach (['2026-09-11_bitdefender_deployments.sql', '2026-09-14_bitdefender_customer_deployments.sql', '2026-12-22_bitdefender_install_recovery.sql', '2026-12-23_bitdefender_saved_status.sql'] as $file) mp_test_execute_sql_file($p, mp_test_migration($file));
$after = [$ordinary($harmless, 'C4'), $ordinary($checkBytes, 'C0'), $ordinary(json_encode($plan), 'C0'), $ordinary($harmless, 'C4', '1.26.9')];
$differs = '';
foreach ($before as $i => $was) foreach ($was as $key => $value) if ($after[$i][$key] !== $value) {
    [$a, $b] = [json_encode($value), json_encode($after[$i][$key])];
    $at = strspn($a ^ $b, "\0");
    $differs .= " run $i $key: " . substr($a, max(0, $at - 60), 120) . ' / ' . substr($b, max(0, $at - 60), 120);
}
check($differs === '', 'an ordinary session decides, asks and runs exactly the same with the table' . $differs);
check(!array_key_exists('threat', $after[0]['limits']['limits']), 'and its limits have no new entry');
$reset();
$sid = westy_diag_session_create($p, 1, 1, 3, 'Synthetic ordinary task', 'auto');
$p->beginTransaction();
westy_threat_for_session($p, $sid);
$other->beginTransaction();
$other->exec('SET innodb_lock_wait_timeout=1');
$other->exec("INSERT INTO westy_threat_diagnoses(tenant_id,agent_id,incident_ref,state,session_id,created_at) VALUES(1,3,'" . $ref(900) . "','done',$sid,UTC_TIMESTAMP())");
$other->rollBack();
$p->rollBack();
check(true, 'the look at an ordinary session holds no lock that another job waits for');

/* ---- The table keeps its own rules. -------------------------------------------------------------------------------- */
$reset();
$insert = static fn(string $columns, string $values): bool => denied(static fn() => $p->exec("INSERT INTO westy_threat_diagnoses(tenant_id,client_id,agent_id,user_id,incident_ref,created_at,$columns) VALUES(1,1,3,1,'" . $ref(1) . "',UTC_TIMESTAMP(),$values)"));
check($insert('state,threat', "'done','x'") && $insert('state,late', "'done','x'") && $insert('state,open_key,threat', "'done','1:x','x'") && $insert('state', "'waiting'") && $insert('state', "'other'")
    && $insert('state,mail_state', "'done','other'"), 'a closed row cannot keep the threat, and an open one has its key');

/* ---- Who can start one, and only one. ------------------------------------------------------------------------------ */
check(westy_threat_enabled('8west', $raw) && !westy_threat_enabled('other', $raw) && !westy_threat_enabled('8west', ['threat_diagnosis_enabled' => 1] + $raw)
    && !westy_threat_enabled('8west', ['customer_incidents_enabled' => false] + $raw) && !westy_threat_enabled('8west', array_diff_key($raw, ['threat_diagnosis_enabled' => 1])),
    'only a literal true switches it on, and it needs the incidents');
check(westy_threat_start($p, 1, $ref(1), 1, 5, 1) === 'computer' && westy_threat_start($p, 1, $ref(1), 1, 2, 1) === 'computer', "another client's or MSP's computer is refused");
$p->exec("UPDATE agents SET os_name='macOS 15' WHERE id=3");
check(westy_threat_start($p, 1, $ref(1), 1, 3, 1) === 'computer', 'a computer without Windows is refused');
$p->exec("UPDATE agents SET os_name='Windows 11' WHERE id=3");
$GLOBALS['queue_online'] = false;
check(westy_threat_start($p, 1, $ref(1), 1, 3, 1) === 'offline', 'an offline computer is refused');
$GLOBALS['queue_online'] = true;
$GLOBALS['CONFIG']['ai']['rate_limit'] = 1;
$p->exec("INSERT INTO audit_log(tenant_id,user_id,action,created_at) VALUES(1,1,'assistant_diag',UTC_TIMESTAMP())");
check(westy_threat_start($p, 1, $ref(1), 1, 3, 1) === 'rate', 'the AI budget of the person counts');
$GLOBALS['CONFIG']['ai']['rate_limit'] = 1000000;
$p->exec('UPDATE users SET is_active=0 WHERE id=1');
check(westy_threat_start($p, 1, $ref(1), 1, 3, 1) === 'westy_off', 'nobody without current access starts one');
$p->exec('UPDATE users SET is_active=1 WHERE id=1');
check(denied(static fn() => westy_threat_start($p, 1, 'inc_x', 1, 3, 1)) && (int)$one('SELECT COUNT(*) FROM westy_threat_diagnoses') === 0, 'a refusal leaves nothing behind');
$id = $ask(1);
check(westy_threat_start($p, 1, $ref(1), 1, 3, 1) === 'already_open' && (int)$one('SELECT COUNT(*) FROM westy_threat_diagnoses') === 1, 'a second click finds the first');
check($one("SELECT detail FROM audit_log WHERE action='westy_threat_started'") === "diagnosis=$id client=1 incident=1", 'the audit has numbers only');
// Two real clicks at once: the second passes its first look and then meets the unique key.
$reset();
$p->beginTransaction();
$p->query('SELECT id FROM tenants WHERE id=1 FOR UPDATE')->fetchAll();
$p->exec("INSERT INTO westy_threat_diagnoses(tenant_id,client_id,agent_id,user_id,incident_ref,open_key,created_at) VALUES(1,1,3,1,'" . $ref(2) . "','1:" . $ref(2) . "',UTC_TIMESTAMP())");
$code = 'require ' . var_export($root . '/lib/westy_diag_driver.php', true) . '; require_once ' . var_export($root . '/lib/westy_threat.php', true)
    . '; tenant_bind(1); echo "ready\n"; flush(); echo westy_threat_start(db(),1,' . var_export($ref(2), true) . ',2,3,1);';
$child = proc_open([PHP_BINARY, '-r', $code], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
check(trim((string)fgets($pipes[1])) === 'ready', 'a second click runs in its own process');
usleep(700000);
$p->commit();
$said = stream_get_contents($pipes[1]) . stream_get_contents($pipes[2]);
proc_close($child);
check($said === 'already_open' && (int)$one('SELECT COUNT(*) FROM westy_threat_diagnoses') === 1, 'two clicks at the same moment give one investigation (' . substr($said, 0, 200) . ')');

/* ---- The whole way: read, refuse, correct, check, report, email. ---------------------------------------------------- */
$reset();
$id = $ask(10);
$GLOBALS['queue_provider_requests'] = [];
$say(['probe_script' => $harmless]);
check($tick() === true && $reads === 1, 'the first pass reads the threat and asks to be called again');
$now = $row($id);
$sid = (int)$now['session_id'];
check($now['state'] === 'working' && $sid > 0 && str_contains((string)$now['threat'], THREAT_MARK) && $now['severity'] === 'Medium' && (int)$now['incident_number'] === 10, 'the session and the threat are saved together');
$session = westy_diag_session_get($p, 1, $sid);
check($session['problem'] === 'Investigate Bitdefender incident 10 on this computer.' && (int)$session['user_id'] === 1, 'the task is in words of the server');
$probes = westy_diag_probes_for($p, $sid);
check(count($probes) === 1 && $probes[0]['decision'] === 'denied' && $probes[0]['job_id'] === null && str_starts_with((string)$probes[0]['result_excerpt'], 'Refused by Milepost.'), 'a script of its own is refused and counted');
check(count($GLOBALS['queue_provider_requests']) === 1 && (int)$one('SELECT COUNT(*) FROM jobs') === 0, 'no reviewer and no person is asked about it');
$turn = json_decode($GLOBALS['queue_provider_requests'][0]['user'], true);
$fields = array_keys($turn['untrusted_data']['fields']);
check(array_slice($fields, 0, 3) === ['problem', 'device', 'threat'] && in_array('milepost_activity', $fields, true) && str_contains($turn['untrusted_data']['fields']['threat'], THREAT_MARK),
    'the threat reaches the model as untrusted data, after the computer');
// The fixture has the mark in every text of the threat. A command is only described, and older alerts and cases stay out.
$places = [];
foreach (preg_split('/\R/', implode("\n", array_map(static fn(mixed $one): string => is_string($one) ? $one : json_encode($one), $turn['untrusted_data']['fields']))) as $line) if (str_contains($line, THREAT_MARK)) $places[strstr(ltrim($line), ':', true)] = true;
ksort($places);
check(array_diff(array_keys($places), ['Name', 'What happened', 'name', 'path (can be checked)']) === [] && str_contains($turn['untrusted_data']['fields']['threat_steps'], 'command: something else with no folder; options: -c')
    && !str_contains($GLOBALS['queue_provider_requests'][0]['user'], 'RECENT ALERTS') && !str_contains($GLOBALS['queue_provider_requests'][0]['system'], THREAT_MARK), 'and it stands only where a name may: ' . implode(', ', array_keys($places)));
check(!str_contains(json_encode($turn['instructions']), THREAT_MARK) && !str_contains(json_encode($turn['instructions']), 'send an ordinary script instead'), 'and never as an instruction');
check(array_filter($leaks(), static fn(string $at): bool => !in_array($at, ['westy_threat_diagnoses.threat'], true)) === [], 'no other column and no log holds what the attacker wrote');

// An unusable answer gets one more turn at once. Then a check of the list runs through the ordinary review and delivery.
$GLOBALS['queue_provider_requests'] = [];
$say(['probe_script' => '[{"check":"connections","path":"C:\\\\x"}]']);
$GLOBALS['queue_provider_hook'] = static function () use ($check, $ordinaryReview, $other, $sid): void {
    check((int)$other->query("SELECT IS_FREE_LOCK('westy:1:queue')")->fetchColumn() === 1 && (int)$other->query("SELECT IS_FREE_LOCK('westy:1:session:$sid')")->fetchColumn() === 0,
        'while the AI answers only this session is held, not the alert work');
    $GLOBALS['queue_provider_hook'] = static function () use ($check, $ordinaryReview): void {
        $GLOBALS['queue_provider_reply']['data']['probe_script'] = $check;
        $GLOBALS['queue_provider_hook'] = static function () use ($ordinaryReview): void { $GLOBALS['queue_provider_reply'] = $ordinaryReview(); };
    };
};
check($tick() === true, 'the next pass goes on');
$probes = westy_diag_probes_for($p, $sid);
check(count($GLOBALS['queue_provider_requests']) === 3 && count($probes) === 2 && $probes[1]['decision'] === 'auto' && $probes[1]['script'] === $checkBytes && $probes[1]['class'] === 'read_only',
    'one corrected turn, one review, and the exact bytes of Milepost');
check(str_contains($GLOBALS['queue_provider_requests'][1]['user'], 'Your last answer was not usable') && (int)$one("SELECT COUNT(*) FROM audit_log WHERE action='assistant_diag' AND detail LIKE '%unusable answer'") === 1,
    'the model hears it, and it counts for the budget');
$claim = $poll();
check($claim !== null && $claim['approval_required'] === false, 'the check is delivered to the computer');
check($tick() === true && count(westy_diag_probes_for($p, $sid)) === 2, 'nothing new is asked while it runs');
$finish(3, $claim, stdout: json_encode(['check' => 'connections', 'from' => 'FOREIGNTEXT', 'open' => [['program' => 'sample.exe (4)', 'port' => 443, 'FOREIGNTEXT' => 'FOREIGNTEXT'], ['state' => 'FOREIGNTEXT', 'address' => 'x ' . 'FOREIGNTEXT']], 'deep' => [[['x' => 'FOREIGNTEXT']]]]));
$say(['done' => true, 'report' => "Verdict: harmless\nIn short: Nothing was found.\nNext step: Close it.\nSynthetic details."]);
$GLOBALS['queue_provider_requests'] = [];
$tick();
$fields = json_decode($GLOBALS['queue_provider_requests'][0]['user'], true)['untrusted_data']['fields'];
check(str_contains(json_encode($fields), 'sample.exe (4)') && !str_contains(json_encode($fields), 'FOREIGNTEXT') && str_contains(json_encode($fields), 'dropped_by_milepost'),
    'the result of the check reaches the next turn, and what the computer added to it does not');
$now = $row($id);
check($now['state'] === 'done' && $now['reason'] === '' && $now['threat'] === null && $now['open_key'] === null && $now['finished_at'] !== null, 'the report ends it, and the threat is gone');
check(count($mails) === 1 && $now['mail_state'] === 'sent' && $now['mail_at'] !== null && $mails[0][0] === ['alerts@example.invalid'] && !str_contains(json_encode($mails), THREAT_MARK), 'one email goes out in the same pass');
check($tick() === false && count($mails) === 1 && !westy_threat_has_work($p), 'and then there is nothing more to do');
check($p->query("SELECT action,detail FROM audit_log WHERE action LIKE 'westy\\_threat\\_%' ORDER BY id")->fetchAll(PDO::FETCH_NUM) === [['westy_threat_started', "diagnosis=$id client=1 incident=10"],
    ['westy_threat_finished', "diagnosis=$id session=$sid state=done checks=2"], ['westy_threat_mail', "diagnosis=$id mail=sent tries=1"]], 'the audit tells it in ids and codes');
$rows = westy_threat_rows($p, 1, $ref(10));
check(count($rows) === 1 && str_contains((string)$rows[0]['report'], 'Verdict: harmless') && (int)$rows[0]['probe_count'] === 2 && (int)$rows[0]['pending'] === 0 && $rows[0]['session_status'] === 'done'
    && $rows[0]['agent_name'] === 'Fixture computer' && $rows[0]['user_name'] === 'person' && !array_key_exists('threat', $rows[0]) && westy_threat_rows($p, 2, $ref(10)) === [], 'the page gets the newest one without the threat');
check(array_column(westy_threat_computers($p, 1), 'id') === [1, 3, 4] || count(westy_threat_computers($p, 1)) === 3, 'the page offers the computers of this client');
check($leaks() === [], 'after the end nothing the attacker wrote is left anywhere');
$id2 = $ask(10);
check($id2 > $id && count(westy_threat_rows($p, 1, $ref(10))) === 2, 'it can be asked again');

/* ---- A file of the threat: the AI names the entry, and Milepost knows the path. --------------------------------------- */
$details = bd_test_incident_detail([], bd_test_incident(11), ['nodes' => [bd_test_incident_node(1, ['path' => 'C:\\Users\\sam\\Downloads\\a.exe']), bd_test_incident_node(2, ['path' => ''])]]);
$files = westy_threat_files($details);
$turn = static fn(string $script): array => diag_threat_turn(['hypothesis' => 'x', 'probe_script' => $script, 'explanation' => 'x', 'done' => false, 'report' => null], $files);
$own = westy_threat_check_script('file', ['entry' => 'n1'] + $files['n1']);
check($turn('[{"check":"file","entry":"n1"}]')['turn']['probe_script'] === $own && !str_contains($own, 'sam') && westy_threat_check_identity($own) === 'threat:file', 'an entry of the threat becomes the check of its file, without the name of the person');
foreach (['[{"check":"file","entry":"n2"}]', '[{"check":"file","entry":"n3"}]', '[{"check":"file","path":"C:\\\\Users\\\\Public\\\\a.exe"}]', $own, westy_threat_check_script('file', ['entry' => 'n1', 'path' => 'C:\\Windows\\a.exe', 'user' => '']), $checkBytes, "$own\n", " $own"] as $no) {
    check($turn($no) === ['ok' => false, 'error' => 'invalid threat check', 'turn' => null], 'refused before anything is written: ' . substr($no, 0, 60));
}

/* ---- A check that is on no list or that the antivirus stopped. --------------------------------------------------------------- */
$reset();
$id = $ask(12);
$propose('Get-Service', 'ordinary');
$tick();
$sid = (int)$row($id)['session_id'];
$probes = westy_diag_probes_for($p, $sid);
check(count($probes) === 1 && $probes[0]['decision'] === 'denied' && $probes[0]['job_id'] === null && str_contains($probes[0]['result_excerpt'], 'only use the checks from the list'), 'what is on no list never gets to the computer');
$session = westy_diag_session_get($p, 1, $sid);
check(westy_autonomy_effective($p, $session, 'C0', null, 'Get-Service')['level'] === 'off' && westy_autonomy_effective($p, $session, 'C0', null, $checkBytes)['level'] !== 'off', 'and nobody can allow it');
$propose($check, 'ordinary');
$tick();
$claim = $poll();
check($claim !== null, 'one that is on runs');
$finish(3, $claim, 1, null, "\nAt line:1 char:1\r\n+ if(\$ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage'){'{ ...\r\n+ " . str_repeat('~', 69) . "\r\nThis script contains malicious content and has been blocked by your antivirus software.\r\n\n");
$GLOBALS['queue_provider_requests'] = [];
$propose($check, 'ordinary');
$tick();
check(westy_autonomy_effective($p, westy_diag_session_get($p, 1, $sid), 'C0', null, $checkBytes)['level'] === 'off', 'whoever asks for it, now nobody can allow it any more');
check(str_contains($GLOBALS['queue_provider_requests'][0]['user'], WESTY_THREAT_BLOCKED), 'the AI hears that the antivirus stopped it');
$probes = westy_diag_probes_for($p, $sid);
check(count($probes) === 3 && str_ends_with($probes[1]['result_excerpt'], WESTY_THREAT_BLOCKED) && $probes[2]['decision'] === 'denied' && $probes[2]['job_id'] === null && str_contains($probes[2]['result_excerpt'], 'already stopped this check'), 'and the same check does not go out again');
westy_diag_probe_store_result($p, (int)westy_diag_probe_add($p, $sid, 4, 'Synthetic', 'Synthetic', $checkBytes, 'read_only', 'auto')['id'], WESTY_THREAT_MAYBE_BLOCKED);
westy_diag_probe_store_result($p, (int)westy_diag_probe_add($p, $sid, 5, 'Synthetic', 'Synthetic', $checkBytes, 'read_only', 'auto')['id'], '{}');
$shownRow = westy_threat_rows($p, 1, $ref(12))[0];
check([(int)$shownRow['checks_done'], (int)$shownRow['checks_blocked'], (int)$shownRow['checks_maybe']] === [1, 1, 1], 'each is counted as what it was');
$mails = [];
$say(['done' => true, 'report' => "Verdict: unclear\nIn short: Synthetic.\nNext step: Look."]);
$tick();
check(count($mails) === 1 && str_contains($mails[0][2], 'Checks: 1 done, 1 blocked by the antivirus, 1 maybe blocked') && str_contains($mails[0][2], "blocked one of Westy's checks and may have blocked 1 more. What they"), 'and the email says it too');

/* ---- Other work on the computer: the check waits, and goes out once. ----------------------------------------------------- */
$routine = static function (string $status) use ($p): int {
    $p->exec("INSERT INTO jobs(agent_id,job_type,payload,status,picked_at,created_at) VALUES(3,'powershell','Get-Printer','$status'," . ($status === 'queued' ? 'NULL' : 'UTC_TIMESTAMP()') . ',UTC_TIMESTAMP())');
    return (int)$p->lastInsertId();
};
$jobDone = static fn(int $job): mixed => $p->exec("UPDATE jobs SET status='done',exit_code=0,picked_at=UTC_TIMESTAMP(),finished_at=UTC_TIMESTAMP() WHERE id=$job");
foreach (['before' => 'queued', 'during' => 'queued', 'running' => 'running'] as $when => $status) {
    $reset();
    $id = $ask(12);
    $job = 0;
    $arrives = static function () use (&$job, $routine, $status): void { $job = $routine($status); };
    if ($when === 'during') $propose($check, 'ordinary', $arrives);
    else { $duringRead = $arrives; $propose($check, 'ordinary'); }
    $GLOBALS['queue_provider_requests'] = [];
    $tick();
    $now = $row($id);
    $sid = (int)$now['session_id'];
    $asked = $when === 'during' ? 2 : 1;
    check($job > 0 && $now['state'] === 'working' && westy_diag_session_get($p, 1, $sid)['status'] === 'active' && westy_diag_probe_count($p, $sid) === 0 && (int)$one('SELECT COUNT(*) FROM jobs') === 1
        && (int)$one('SELECT COUNT(*) FROM repair_executions WHERE job_id<>?', [$job]) === 0, "$when: other work on the computer ends nothing, sends nothing and uses up no check " . json_encode($now['reason']));
    check(count($GLOBALS['queue_provider_requests']) === $asked, "$when: no reviewer is asked while it is known to be busy");
    $tick(60);
    check($row($id)['state'] === 'working' && westy_diag_probe_count($p, $sid) === 0 && count($GLOBALS['queue_provider_requests']) === $asked, "$when: it goes on waiting, and that costs no AI call");
    $jobDone($job);
    $GLOBALS['queue_provider_hook'] = null;
    $GLOBALS['queue_provider_reply'] = $ordinaryReview();
    $tick(120);
    $probes = westy_diag_probes_for($p, $sid);
    check(count($probes) === 1 && $probes[0]['decision'] === 'auto' && $probes[0]['script'] === $checkBytes && (int)$probes[0]['job_id'] > $job && (int)$one('SELECT COUNT(*) FROM jobs') === 2
        && count($GLOBALS['queue_provider_requests']) === $asked + 1, "$when: then the same check goes out, reviewed, without asking for another one");
    $tick(180);
    check(count(westy_diag_probes_for($p, $sid)) === 1 && (int)$one('SELECT COUNT(*) FROM jobs') === 2, "$when: and only once");
    $claim = $poll();
    check($claim !== null, "$when: the computer gets it");
    $finish(3, $claim, stdout: json_encode(['check' => 'connections', 'open' => []]));
    $say(['done' => true, 'report' => "Verdict: harmless\nIn short: Nothing.\nNext step: Close it."]);
    $tick(240);
    check($row($id)['state'] === 'done' && (int)$one("SELECT COUNT(*) FROM audit_log WHERE detail LIKE '%dispatch failed%'") === 0, "$when: and the investigation ends with its report");
}
$reset();
$id = $ask(12);
$duringRead = static fn(): int => $routine('queued');
$propose($check, 'ordinary');
$tick();
$tick(WESTY_THREAT_LIMIT_S);
check($row($id)['state'] === 'failed' && $row($id)['reason'] === 'timeout' && (int)$one('SELECT COUNT(*) FROM jobs') === 1, 'but not longer than an investigation may take');
// Every other refusal ends it as before, and the audit names its kind, never its text.
$reset();
$id = $ask(12);
$propose($check, 'ordinary', static function () use ($p): void { $p->exec('UPDATE agents SET isolated=1 WHERE id=3'); });
$tick();
$p->exec('UPDATE agents SET isolated=0 WHERE id=3');
$sid = (int)$row($id)['session_id'];
$line = (string)$one("SELECT detail FROM audit_log WHERE detail LIKE '%dispatch failed%'");
check(westy_diag_session_get($p, 1, $sid)['status'] === 'error' && preg_match('/^session=' . $sid . ' error: probe dispatch failed\/refused \([A-Za-z]+\)$/', $line) === 1 && $line !== '' && !str_contains($line, 'Busy') && (int)$one('SELECT COUNT(*) FROM jobs') === 0, "another refusal ends it, and the audit says its kind: $line");

/* ---- Milepost's own work: on the chosen computer, and for a wide threat on all of this client and of no other. ---------- */
$reset();
mp_test_execute_sql_file($p, mp_test_migration('2026-07-23_lan_discovery.sql'));
$ownScript = "# Synthetic\nGet-Date # \u{E9}";
$encoded = static fn(string $script): string => '"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand ' . base64_encode(mb_convert_encoding($script, 'UTF-16LE', 'UTF-8'));
$wide = static fn(array $nodes, string $kind = 'extended'): array => bd_test_incident_detail([], bd_test_incident(13, $kind === 'extended' ? ['kind' => 'extended', 'computer' => null, 'computer_count' => 2] : []), ['nodes' => $nodes]);
$ran = static function (int $agent, string $script, string $at) use ($p): int {
    $p->prepare("INSERT INTO jobs(agent_id,job_type,payload,status,picked_at,finished_at,created_at) VALUES(?,'powershell',?,'done',?,?,?)")->execute([$agent, $script, $at, $at, $at]);
    return (int)$p->lastInsertId();
};
$clientOf = static fn(int $agent): array => $p->query("SELECT tenant_id,client_id FROM agents WHERE id=$agent")->fetch(PDO::FETCH_NUM);
// Another client of the same tenant, another tenant with the same number of client, and one that came here from another client.
$make = static function (int $id, int $tenant, int $client, string $name) use ($p): int {
    $p->exec("INSERT INTO agents(id,tenant_id,client_id,hostname,os_name,capabilities_json,agent_version,last_seen_at,presence) VALUES($id,$tenant,$client,'$name','Windows 11','[]','1.40.2',UTC_TIMESTAMP(),'online')");
    return $id;
};
$foreigners = ['client' => $make(9001, 1, 2, 'OTHERCLIENT'), 'tenant' => $make(9002, 2, 1, 'OTHERTENANT')];
$foreign = $foreigners['client'];
check($clientOf(3) == [1, 1] && $clientOf(4) == [1, 1] && $clientOf($foreigners['client']) == [1, 2] && $clientOf($foreigners['tenant']) == [2, 1], 'two computers of the client, one of another client and one of another tenant');
$at = '2026-12-21 09:00:00';
$threat = static fn(string $kind = 'extended', ?string $command = null): array => $wide([bd_test_incident_node(1, ['trigger' => true, 'at' => '2026-12-21T09:00:00Z', 'command' => $command ?? $encoded($ownScript)])], $kind);
$there = $ran($foreign, $ownScript, $at);
$abroad = $ran($foreigners['tenant'], $ownScript, $at);
$late = $ran(4, $ownScript, '2026-12-23 09:00:00');
$almost = $ran(4, ' ' . $ownScript, $at);
$found = westy_threat_activity($p, 3, $threat());
check($found['matched_job_id'] === null && preg_match("/job (?:$there|$abroad|$late|$almost)\b/i", $found['text']) === 0, 'another client, another time and another script are not found');
$other4 = $ran(4, $ownScript, $at);
$found = westy_threat_activity($p, 3, $threat());
check($found['matched_job_id'] === $other4 && str_contains($found['text'], "Milepost's job $other4 on computer 4.") && !str_contains($found['text'], "Job $there"), 'the script of another computer of the client is found, and named with it: ' . $found['text']);
check(westy_threat_activity($p, 3, $threat('endpoint'))['matched_job_id'] === null, 'a threat on one computer is only compared with that one');
$cut = substr($encoded($ownScript . str_repeat('x', 200)), 0, 210);
$begins = $ran(4, $ownScript . str_repeat('x', 200), $at);
$found = westy_threat_activity($p, 3, $threat('extended', $cut));
check($found['matched_job_id'] === null && str_contains($found['text'], "Job $begins on ") && str_contains($found['text'], 'SAME BEGINNING AS n1'), 'one that was cut without a mark by its beginning, which is no proof');
check(westy_threat_activity($p, 3, $threat('extended', "{$cut}…")) === $found, 'and the same with a mark');
foreach ([[3, 'variant=core version=1.30.0', $at], [4, 'variant=msi', $at], [4, 'variant=msi', '2026-12-23 09:00:00'], [$foreign, 'variant=core version=9.9.9', $at], [$foreigners['tenant'], 'variant=core version=9.9.8', $at], [3, 'variant=core version=1.31.0', '2026-12-21 09:05:00']] as [$agent, $detail, $time]) {
    [$tenant] = $clientOf($agent);
    $p->prepare("INSERT INTO audit_log(tenant_id,agent_id,action,detail,created_at) VALUES(?,?,'agent_update',?,?)")->execute([$tenant, $agent, $detail, $time]);
}
$text = westy_threat_activity($p, 3, $threat())['text'];
check(substr_count($text, 'Update: ') === 2 && str_contains($text, "to version 1.30.0 at $at") && !str_contains($text, '9.9.') && !str_contains($text, '1.31.0') && str_contains($text, 'They prove nothing'), 'the updates of the client in that time');
check(substr_count(westy_threat_activity($p, 3, $threat('endpoint'))['text'], 'Update: ') === 1, 'or only of the one computer');
$GLOBALS['CONFIG']['lan_discovery'] = ['enabled' => true, 'scan_interval_hours' => 6];
$p->exec("INSERT INTO lan_nodes(client_id,agent_id,ip,hostname,open_ports,last_seen_at) VALUES(1,4,'192.168.0.9','printer','22','$at')");
$p->prepare("INSERT INTO lan_nodes(client_id,agent_id,ip,hostname,open_ports,last_seen_at) VALUES(?,?,'192.168.0.9','foreigndevice','22',UTC_TIMESTAMP())")->execute([$clientOf($foreign)[1], $foreign]);
// Reported by a computer of another tenant, and by one that has left the other client since.
$p->prepare("INSERT INTO lan_nodes(client_id,agent_id,ip,hostname,open_ports,last_seen_at) VALUES(?,?,'192.168.0.9',?,'22',UTC_TIMESTAMP())")->execute([1, $foreigners['tenant'], 'foreigndevice2']);
$p->prepare("INSERT INTO lan_nodes(client_id,agent_id,ip,hostname,open_ports,last_seen_at) VALUES(?,?,'192.168.0.9',?,'22',UTC_TIMESTAMP())")->execute([2, 3, 'foreigndevice3']);
$scan = $wide([bd_test_incident_node(1, ['kind' => 'address', 'name' => '192.168.0.9', 'port' => 22, 'trigger' => true, 'at' => '2026-12-21T09:00:00Z'])]);
$found = westy_threat_activity($p, 3, $scan);
check(str_contains($found['text'], 'n1 has the address 192.168.0.9. It knows this device, open ports: 22, last reported by computer 4 ') && str_contains($found['text'], 'device 192.168.0.9 = "printer"') && !str_contains($found['text'], 'foreigndevice') && str_contains($found['text'], 'About every 6 hours') && $found['matched_job_id'] === null, 'a device the scan knows fits, and proves nothing: ' . $found['text']);
$GLOBALS['CONFIG']['lan_discovery'] = ['enabled' => false];
check(!str_contains(westy_threat_activity($p, 3, $scan)['text'], 'Network scan'), 'without scans nothing is said about them');
unset($GLOBALS['CONFIG']['lan_discovery']);
// Twenty times the same command, and then another one that raised the alarm: each script is looked for once.
$many = array_map(static fn(int $n): array => bd_test_incident_node($n, ['at' => '2026-12-21T09:00:00Z', 'command' => $encoded("Get-Item $n; " . 'Get-Date')]), range(1, 60));
$many[] = bd_test_incident_node(61, ['trigger' => true, 'at' => '2026-12-21T09:00:00Z', 'command' => $encoded($ownScript)]);
$found = westy_threat_activity($p, 3, $wide($many));
check($found['matched_job_id'] === $other4 && !str_contains($found['text'], 'too much to compare'), 'the script of the alarm is found behind many others');
for ($i = 0; $i < WESTY_THREAT_JOBS + 5; $i++) $ran(4, $ownScript, $at);
$found = westy_threat_activity($p, 3, $threat());
check($found['matched_job_id'] === $other4 && str_contains($found['text'], 'too much to compare all of it'), 'more jobs than are read are said to be missing');
// More jobs that only begin alike, all nearer to the alarm, don't hide the one that ran it whole.
$deciding = "Get-Date # 1234567890123456789";   // 30 characters, so the command has no "=" at its end
for ($i = 0; $i < WESTY_THREAT_JOBS + 5; $i++) $ran(4, "$deciding more", $at);
$exact = $ran(4, $deciding, '2026-12-21 09:00:03');
$found = westy_threat_activity($p, 3, $threat('extended', $encoded($deciding)));
check(!str_ends_with($encoded($deciding), '=') && $found['matched_job_id'] === $exact && !str_contains($found['text'], 'SAME BEGINNING') && str_contains($found['text'], 'too much to compare all of it'), 'the whole script is found behind many beginnings: ' . $found['text']);
// A newer Agent starts a script from a file and reports the file and the process. Its script can be of any size.
$scriptFile = static fn(string $letter): string => 'C:\ProgramData\8WestIT\Agent\scripts\job-' . str_repeat($letter, 32) . '.ps1';
$reported = static function (int $job, string $file) use ($p): int {
    $p->prepare('UPDATE jobs SET launch=? WHERE id=?')->execute([json_encode(['way' => 'file', 'file' => $file, 'pid' => 4711, 'at' => 1797843600, 'why' => '']), $job]);
    return $job;
};
$fromFile = static fn(string $letter, string $kind, int $pid = 4711, string $time = '09:00:00'): array => $wide([bd_test_incident_node(1, ['trigger' => true, 'pid' => $pid, 'at' => "2026-12-21T{$time}Z",
    'command' => '"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' . $scriptFile($letter) . '"'])], $kind);
$long = str_repeat('Get-Date; ', 5000);
$here = $reported($ran(3, $long, $at), $scriptFile('a'));
$far = $reported($ran(4, $long, $at), strtoupper($scriptFile('b')));
$reported($ran($foreign, $long, $at), $scriptFile('c'));
check(westy_threat_activity($p, 3, $fromFile('a', 'endpoint'))['matched_job_id'] === $here, 'a script file on this computer');
check(westy_threat_activity($p, 3, $fromFile('b', 'extended'))['matched_job_id'] === $far, 'and on another computer of the client, whatever the letters');
$found = westy_threat_activity($p, 3, $fromFile('a', 'endpoint', 4712));
check($found['matched_job_id'] === null && str_contains($found['text'], 'SAME FILE NAME IN n1'), 'another process has only the name');
foreach ([$fromFile('b', 'endpoint'), $fromFile('c', 'extended')] as $not) check(($found = westy_threat_activity($p, 3, $not))['matched_job_id'] === null && !str_contains($found['text'], 'SAME '), 'a file of a computer that was not asked about, or of another client, is not known');
// Outside the window and behind many other jobs: read by its time.
for ($i = 0; $i < WESTY_THREAT_JOBS + 5; $i++) $ran(3, 'Get-Item x', '2026-12-21 09:00:20');
$spread = $wide([bd_test_incident_node(1, ['at' => '2026-12-21T09:00:20Z', 'trigger' => true]), ...array_map(static fn(array $n): array => ['id' => 'n2', 'trigger' => false] + $n, $fromFile('a', 'endpoint')['nodes'])], 'endpoint');
check(isset(westy_threat_activity($p, 3, $spread)['ours']['n2']), 'the job of a script file is read by its time, also when many others are nearer to the alarm');
$p->exec('DELETE FROM jobs WHERE agent_id=3');
// A computer that has another owner now takes its jobs along, as everywhere else in Milepost.
$p->exec('DELETE FROM jobs WHERE agent_id=4');
check(westy_threat_activity($p, 3, $threat())['matched_job_id'] === null, 'and without them nothing is found');
$p->exec('DELETE FROM jobs WHERE agent_id IN (' . implode(',', $foreigners) . ')');
$p->exec('DELETE FROM lan_nodes');
$p->exec('DELETE FROM audit_log WHERE agent_id IN (' . implode(',', $foreigners) . ')');
$p->exec('DELETE FROM agents WHERE id IN (' . implode(',', $foreigners) . ')');
$p->exec('DELETE FROM lan_nodes');

/* ---- Westy's own checks of earlier investigations, and the relay from the settings. ----------------------------------- */
$reset();
$real = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe';
$module = static fn(string $at): array => ['links' => [['from' => 'n1', 'to' => 'n2', 'at' => null]]] + $wide([bd_test_incident_node(1, ['name' => 'codex.exe', 'parent' => 'eightwestagent.exe', 'at' => $at]), bd_test_incident_node(2, ['name' => 'powershell.exe', 'path' => $real, 'parent' => 'codex.exe', 'at' => $at]),
    bd_test_incident_node(3, ['kind' => 'address', 'name' => '192.0.2.44', 'at' => '2026-12-18T09:00:00Z', 'trigger' => true])], 'endpoint');
$away = ['client' => $make(9001, 1, 2, 'OTHERCLIENT'), 'tenant' => $make(9002, 2, 1, 'OTHERTENANT')];
// A check of an investigation that ended. Milepost no longer has "startup", but its record is still there.
$checked = static function (int $agent, string $name, string $picked, string $finished, string $answer, ?int $client = null) use ($p, $clientOf): int {
    [$tenant, $now] = $clientOf($agent);
    $script = str_replace("check='connections'", "check='$name'", westy_threat_check_script('connections'));
    $p->prepare("INSERT INTO westy_diag_sessions(tenant_id,user_id,agent_id,problem,status) VALUES(?,NULL,?,'Synthetic','done')")->execute([$tenant, $agent]);
    $sid = (int)$p->lastInsertId();
    $p->prepare("INSERT INTO westy_threat_diagnoses(tenant_id,client_id,agent_id,incident_ref,state,session_id,created_at) VALUES(?,?,?,?,'done',?,UTC_TIMESTAMP())")->execute([$tenant, $client ?? $now, $agent, bd_test_incident_ref(12), $sid]);
    $p->prepare("INSERT INTO jobs(agent_id,job_type,payload,status,exit_code,picked_at,finished_at,created_at) VALUES(?,'powershell',?,'error',1,?,?,?)")->execute([$agent, $script, $picked, $finished, $picked]);
    $job = (int)$p->lastInsertId();
    $p->prepare("INSERT INTO westy_diag_probes(session_id,seq,script,script_sha256,class,decision,job_id,result_excerpt) VALUES(?,1,?,?,'read_only','auto',?,?)")->execute([$sid, $script, hash('sha256', $script), $job, $answer]);
    return $job;
};
// Three days after the alarm, so the list of jobs doesn't reach it.
$when = ['2026-12-21 09:00:00', '2026-12-21 09:00:12'];
$startup = $checked(3, 'startup', $when[0], $when[1], "Exit code 1.\n" . WESTY_THREAT_BLOCKED);
$maybeJob = $checked(3, 'tasks', '2026-12-21 09:05:00', '2026-12-21 09:05:09', WESTY_THREAT_MAYBE_BLOCKED);
$others = [$checked(4, 'startup', $when[0], $when[1], WESTY_THREAT_BLOCKED), $checked($away['client'], 'startup', $when[0], $when[1], WESTY_THREAT_BLOCKED), $checked($away['tenant'], 'startup', $when[0], $when[1], WESTY_THREAT_BLOCKED),
    $checked(3, 'startup', $when[0], $when[1], WESTY_THREAT_BLOCKED, 2), $checked(3, 'startup', '2026-12-21 12:00:00', '2026-12-21 12:00:10', WESTY_THREAT_BLOCKED)];
$unsaid = str_repeat('not told ', 3);
$GLOBALS['CONFIG']['rustdesk'] = ['relay_host' => '192.0.2.44', 'relay_key' => $unsaid];
$found = westy_threat_activity($p, 3, $module('2026-12-21T09:00:10Z'));
check($found['matched_job_id'] === null && array_keys($found['likely']) === ['n2'] && preg_match("/^Job $startup: .* Westy's check \"startup\", started by Westy, blocked by the antivirus\. LIKELY OWN CHECK: n2$/m", $found['text']) === 1, 'the blocked check of an earlier investigation is found, days after the alarm: ' . $found['text']);
check(preg_match("/^Job $maybeJob: .* Westy's check \"tasks\", started by Westy, maybe blocked by the antivirus\.$/m", $found['text']) === 1, 'and the other checks of that time are told');
foreach ($others as $not) check(preg_match("/\b$not\b/", $found['text']) === 0, 'not those of another computer, client or tenant, from before the computer came to this client, or of another time');
check(str_contains($found['text'], "Milepost's own relay 192.0.2.44. n3 has this address.") && !str_contains($found['text'], $unsaid), 'the relay of the settings is recognised, and its key is not told');
check(westy_threat_activity($p, 3, $module('2026-12-21T09:02:00Z'))['likely'] === [], 'a PowerShell at another time stays unexplained');
unset($GLOBALS['CONFIG']['rustdesk']);
check(!str_contains(westy_threat_activity($p, 3, $module('2026-12-21T09:02:00Z'))['text'], 'Relay: '), 'without a relay nothing is said about one');
// What is saved for the AI has it too.
$answer = westy_threat_read($p, ['id' => 1, 'customer' => '11111111-1111-4111-8111-111111111111', 'incident_ref' => bd_test_incident_ref(13), 'client_id' => 1, 'agent_id' => 3], '8west', $raw, static fn(): array => ['ok' => true, 'data' => $module('2026-12-21T09:00:10Z')]);
check(str_contains(json_decode($answer['data']['threat'], true)['threat_steps'], "LIKELY OWN CHECK: job $startup, Westy's check \"startup\", blocked by the antivirus."), 'and the entry itself says it');
// Jobs and checks together: many other jobs around the alarm, a script that runs again days later, and a check that a person ran before.
$connections = westy_threat_check_script('connections');
$agentShell = static fn(int $n, string $at, string $script, array $over = []): array => bd_test_incident_node($n, $over + ['name' => 'powershell.exe', 'path' => $real, 'parent' => 'eightwestagent.exe', 'at' => $at, 'command' => $encoded($script)]);
$days = ['links' => [['from' => 'n5', 'to' => 'n6', 'at' => null]]] + $wide([$agentShell(1, '2026-12-21T09:30:00Z', $ownScript, ['trigger' => true]), $agentShell(2, '2026-12-23T12:00:02Z', $ownScript), $agentShell(3, '2026-12-23T15:00:00Z', $ownScript),
    $agentShell(4, '2026-12-21T09:31:01Z', $connections, ['command' => substr($encoded($connections), 0, 511)]), bd_test_incident_node(5, ['name' => 'codex.exe', 'parent' => 'eightwestagent.exe', 'at' => '2026-12-23T13:00:03Z']),
    bd_test_incident_node(6, ['name' => 'powershell.exe', 'path' => $real, 'parent' => 'codex.exe', 'at' => '2026-12-23T13:00:04Z'])], 'endpoint');
for ($i = 0; $i < WESTY_THREAT_JOBS + 5; $i++) $ran(3, "Get-Item $i", '2026-12-21 09:30:00');
[$atAlarm, $again, $byPerson] = [$ran(3, $ownScript, '2026-12-21 09:30:01'), $ran(3, $ownScript, '2026-12-23 12:00:00'), $ran(3, $connections, '2026-12-21 09:31:00')];
$notHere = [$ran(4, $ownScript, '2026-12-23 15:00:00'), $ran($away['client'], $ownScript, '2026-12-23 15:00:00'), $ran($away['tenant'], $ownScript, '2026-12-23 15:00:00')];
$own = $checked(3, 'connections', '2026-12-23 13:00:00', '2026-12-23 13:00:09', '{}');
$found = westy_threat_activity($p, 3, $days);
check(str_contains($found['ours']['n1'], "is the script of Milepost's job $atAlarm") && str_contains($found['ours']['n2'], "is the script of Milepost's job $again") && preg_match("/^Job $again: 2026-12-23 12:00:00 .* SAME COMMAND AS n2$/m", $found['text']) === 1, 'the run of its own time is found days later, behind many others: ' . $found['text']);
check(str_contains($found['text'], 'The encoded part of n3 is the script of') && str_contains($found['text'], 'but Milepost has no run of it at that time. So no job explains this entry') && str_contains($found['ours']['n3'], 'no job explains it'), 'and without one it says so');
foreach ($notHere as $not) check(preg_match("/\b$not\b/", $found['text'] . json_encode($found['ours'])) === 0, 'a run on another computer, of another client or tenant explains nothing here');
check(str_contains($found['ours']['n4'], "begins like the script of Milepost's job $byPerson") && array_keys($found['likely']) === ['n6'] && str_contains($found['likely']['n6'], "job $own, Westy's check \"connections\"") && $found['matched_job_id'] === $atAlarm, 'a check that a person ran before does not take the entry of Westy\'s own run');
// A job of another computer that never answered: it may have started its script long after it was picked up, and that is no proof.
$silent = $ran(4, "$ownScript # silent", '2026-12-19 08:10:00');
$p->exec("UPDATE jobs SET status='expired', finished_at=NULL WHERE id=$silent");
$found = westy_threat_activity($p, 3, $wide([$agentShell(1, '2026-12-19T09:00:00Z', "$ownScript # silent", ['trigger' => true])]));
check(preg_match("/^Job $silent on computer 4: .* never answered\. SAME COMMAND AS n1$/m", $found['text']) === 1 && $found['matched_job_id'] === null && !str_contains($found['text'], 'has no run of it'), 'such a job is told, and confirms nothing: ' . $found['text']);
$p->exec("INSERT INTO script_runs(id,tenant_id,script_name) VALUES(71,1,'Mine'),(72,2,'Of another tenant')");
check(script_run_names($p, [71, null, '71', 72, 73]) === [71 => 'Mine'] && script_run_names($p, [null]) === [], 'the names of runs are read together, and only of this tenant');
$p->exec('DELETE FROM script_runs');
$reset();
$p->exec('DELETE FROM westy_threat_diagnoses');
$p->exec('DELETE FROM westy_diag_sessions');
$p->exec('DELETE FROM jobs');
$p->exec('DELETE FROM agents WHERE id IN (' . implode(',', $away) . ')');

/* ---- Nothing but Milepost's own checks can ever run: gate, reservation, claim, approval. ------------------------------ */
$investigation = static function (int $n) use ($p, $reset, $ask, $say, $tick, $row, $harmless): array {
    $reset();
    $id = $ask($n);
    $say(['probe_script' => $harmless]);
    $tick();
    return [$id, (int)$row($id)['session_id']];
};
[$id, $sid] = $investigation(20);
$scripts = ['free' => $harmless, 'reviewed' => endpoint_shell_compile($plan), 'repair' => "Restart-Service -Name 'SyntheticService' -ErrorAction Stop", 'almost' => $checkBytes . ' '];
foreach (['auto', 'ask'] as $permission) {
    $p->exec("UPDATE users SET westy_permission='$permission' WHERE id=1");
    $session = westy_diag_session_get($p, 1, $sid);
    foreach ($scripts as $name => $script) {
        $no = null;
        $effective = westy_autonomy_effective($p, $session, westy_autonomy_class($script), null, $script);
        check($effective['level'] === 'off' && $effective['limits']['threat'] === 'off', "$permission/$name: the level is off");
        check(westy_autonomy_gate($p, $session, $script, null, true, $no) === 'refuse' && $no['reason'] === 'autonomy_off', "$permission/$name: the gate refuses it");
        // A person approves it on the session's page, as if every earlier fence had failed.
        $review = endpoint_terminal_alert_review($p, $session, $script, 'Synthetic', [], $ordinaryReview);
        $probe = westy_diag_probe_add($p, $sid, westy_diag_probe_count($p, $sid) + 1, 'Synthetic', 'Synthetic', $script, 'read_only', 'pending', $review);
        check(westy_diag_probe_decide($p, (int)$probe['id'], $sid, 'approved', $probe['script_sha256']), "$permission/$name: a person approves the exact bytes");
        $saved = $p->query('SELECT * FROM westy_diag_probes WHERE id=' . (int)$probe['id'])->fetch(PDO::FETCH_ASSOC);
        check(!westy_autonomy_probe_enabled($p, $session, $saved), "$permission/$name: the approval does not count");
        $jobs = (int)$one('SELECT COUNT(*) FROM jobs');
        check(denied(static fn() => mp_job_dispatch_rt($p, 3, 1, 'powershell', $script, ['execution' => ['kind' => 'westy', 'subject_id' => (int)$probe['id'], 'probe_id' => (int)$probe['id'], 'session_id' => $sid]]))
            && (int)$one('SELECT COUNT(*) FROM jobs') === $jobs, "$permission/$name: no job is reserved");
    }
}
$session = westy_diag_session_get($p, 1, $sid);
check(westy_autonomy_effective($p, $session, 'C2-updates')['level'] === 'off' && westy_autonomy_effective($p, $session, 'C0')['level'] !== 'off', 'updates are off too, and the checks of the list are not');
// Already reserved when the session was still an ordinary one: the delivery asks again.
foreach (['native', 'classic'] as $route) {
    $reset();
    if ($route === 'classic') $p->exec("UPDATE agents SET agent_version='1.24.0' WHERE id=3");
    $sid = westy_diag_session_create($p, 1, 1, 3, 'Synthetic', 'auto');
    $session = westy_diag_session_get($p, 1, $sid);
    $review = $route === 'native' ? endpoint_terminal_alert_review($p, $session, $harmless, 'Synthetic', [], $ordinaryReview) : null;
    $probe = westy_diag_probe_add($p, $sid, 1, 'Synthetic', 'Synthetic', $harmless, 'read_only', 'pending', $review);
    westy_diag_probe_decide($p, (int)$probe['id'], $sid, 'approved', $probe['script_sha256']);
    $job = (int)mp_job_dispatch_rt($p, 3, 1, 'powershell', $harmless, ['execution' => ['kind' => 'westy', 'subject_id' => (int)$probe['id'], 'probe_id' => (int)$probe['id'], 'session_id' => $sid]])['job_id'];
    $deliver = static function () use ($p, $route, $job, $poll, $claimClassic): bool { return $route === 'native' ? $poll() !== null : $claimClassic($job); };
    $p->exec("INSERT INTO westy_threat_diagnoses(tenant_id,client_id,agent_id,user_id,incident_ref,open_key,state,session_id,created_at) VALUES(1,1,3,1,'" . $ref(21) . "','1:" . $ref(21) . "','working',$sid,UTC_TIMESTAMP())");
    check(!$deliver(), "$route: an approved and reserved script is not delivered in an investigation");
    check($one('SELECT status FROM jobs WHERE id=?', [$job]) !== 'running' && $one('SELECT delivered_at FROM repair_executions WHERE job_id=?', [$job]) === null, "$route: and it never counts as delivered");
}
// The database can't say whether this is an investigation. That is a no, everywhere. A missing table is not such an error.
[$id, $sid] = $investigation(22);
$session = westy_diag_session_get($p, 1, $sid);
$probe = ['id' => 1, 'script' => $harmless, 'terminal_review_json' => null];
$p->exec('RENAME TABLE westy_threat_diagnoses TO westy_threat_hidden');
$p->exec('CREATE TABLE westy_threat_diagnoses (id INT, tenant_id INT)');
check(denied(static fn() => westy_threat_for_session($p, $sid)), 'an unreadable link throws');
check(westy_autonomy_effective($p, $session, 'C4')['level'] === 'off' && !westy_autonomy_probe_enabled($p, $session, $probe)
    && westy_autonomy_gate($p, $session, $harmless, null, true) === 'refuse', 'an unreadable link means no at the gate, the reservation and the claim');
$p->exec('DROP TABLE westy_threat_diagnoses');
$p->exec('RENAME TABLE westy_threat_hidden TO westy_threat_diagnoses');
$deadlock = new class($dsn . ';dbname=' . $schema, $config['db']['user'], $config['db']['pass'], $options) extends PDO {
    public function prepare(string $query, array $options = []): PDOStatement|false {
        if (str_contains($query, 'westy_threat_diagnoses')) { $e = new PDOException('synthetic deadlock', 40001); throw $e; }
        return parent::prepare($query, $options);
    }
};
$caught = null;
try { westy_autonomy_probe_enabled($deadlock, $session, $probe); } catch (PDOException $e) { $caught = $e->getCode(); }
check($caught === 40001, 'a deadlock is not an answer: it goes back to the caller, and nothing runs');
// The reviewer says no: the case goes on, and nobody is asked.
$say(['probe_script' => $check]);
$GLOBALS['queue_provider_hook'] = static function (): void {
    $GLOBALS['queue_provider_hook'] = static function (): void { $GLOBALS['queue_provider_reply'] = ['ok' => true, 'data' => ['decision' => 'refuse', 'reason' => 'Synthetic refusal']]; };
};
$tick();
$probes = westy_diag_probes_for($p, $sid);
check(end($probes)['decision'] === 'denied' && str_starts_with((string)end($probes)['result_excerpt'], 'Refused by the independent review.') && westy_diag_session_get($p, 1, $sid)['status'] === 'active', "a reviewer's no is one lost check, not the end");
// Ask first: the check waits for the person, and the person's yes is enough.
$p->exec("UPDATE users SET westy_permission='ask' WHERE id=1");
$propose($check, 'ordinary');
check($tick() === false && westy_diag_session_get($p, 1, $sid)['status'] === 'awaiting_approval', 'with Ask first the check waits, and the job does not hurry');
check((int)westy_threat_rows($p, 1, $ref(22))[0]['pending'] === 1, 'the page sees it');
s0_fixture_approve_pending($p, $sid);
$claim = $poll();
check($claim !== null, 'an approved check of the list runs');
$finish(3, $claim, 1, null, THREAT_MARK . ' : a line of an error');
$say(['done' => true, 'report' => "Verdict: harmless\nIn short: Synthetic.\nNext step: None."]);
$GLOBALS['queue_provider_requests'] = [];
diag_poll_step($p, 1, 1, westy_diag_session_get($p, 1, $sid));
$asked = $GLOBALS['queue_provider_requests'][0]['user'];
check(str_contains($asked, 'The check gave no answer that Milepost can read.') && !str_contains($asked, 'a line of an error'), 'what is no answer of a check is not repeated');

/* ---- Without the minute job nothing goes on that may not: the threat, the check and its delivery each look for themselves. ---- */
$ends = ['switched off' => static function () use ($raw): void { $GLOBALS['CONFIG']['security_gateway'] = ['threat_diagnosis_enabled' => false] + $raw; },
    'a moved computer' => static function () use ($p): void { $p->exec('UPDATE agents SET client_id=2 WHERE id=3'); },
    'two hours' => static function () use ($p): void { $p->exec('UPDATE westy_threat_diagnoses SET created_at=UTC_TIMESTAMP()-INTERVAL 2 HOUR'); },
    'an ended row' => static function () use ($p): void { $p->exec("UPDATE westy_threat_diagnoses SET state='stopped',open_key=NULL,threat=NULL,late=NULL,finished_at=UTC_TIMESTAMP()"); }];
foreach ($ends as $why => $end) {
    [$id, $sid] = $investigation(23);
    $propose($check, 'ordinary');
    $tick();
    $session = westy_diag_session_get($p, 1, $sid);
    $probe = $p->query("SELECT * FROM westy_diag_probes WHERE session_id=$sid ORDER BY id DESC LIMIT 1")->fetch(PDO::FETCH_ASSOC);
    check($probe['script'] === $checkBytes && $probe['decision'] === 'auto' && westy_autonomy_probe_enabled($p, $session, $probe), "$why: a check of the list is on its way");
    $end();
    check(!westy_autonomy_probe_enabled($p, $session, $probe) && westy_autonomy_effective($p, $session, 'C0')['limits']['threat'] === 'off' && $poll() === null, "$why: it is not delivered any more");
    $GLOBALS['CONFIG']['security_gateway'] = $raw;
    $p->exec('UPDATE agents SET client_id=1 WHERE id=3');
    // The same with nothing on its way: the next turn would go to the AI.
    [$id, $sid] = $investigation(23);
    $end();
    $GLOBALS['queue_provider_requests'] = [];
    diag_poll_step($p, 1, 1, westy_diag_session_get($p, 1, $sid));
    check($GLOBALS['queue_provider_requests'] === [], "$why: and the AI hears nothing more");
    $GLOBALS['CONFIG']['security_gateway'] = $raw;
    $p->exec('UPDATE agents SET client_id=1 WHERE id=3');
}
// Westy is taken away between two turns, while the AI writes an answer that is not usable.
[$id, $sid] = $investigation(24);
$say(['probe_script' => '[{"check":"nothing"}]']);
$GLOBALS['queue_provider_requests'] = [];
$GLOBALS['queue_provider_hook'] = static function () use ($p): void { $p->exec('UPDATE users SET is_active=0 WHERE id=1'); };
$tick();
check(count($GLOBALS['queue_provider_requests']) === 1, 'the corrected turn asks again whether the threat may go to the AI');
// One turn can ask an AI three times. After its time it asks no further one.
foreach (['a check' => $check, 'an unusable answer' => '[{"check":"nothing"}]'] as $what => $said) foreach ([1, 2] as $calls) {
    [$id, $sid] = $investigation(24);
    $say(['probe_script' => $said]);
    $GLOBALS['queue_provider_requests'] = [];
    $GLOBALS['queue_provider_hook'] = static function (): void { usleep(300000); };
    $left = $calls === 1 ? 0.2 : 60;
    $answered = diag_poll_step($p, 1, 1, ['ai_until' => microtime(true) + $left] + westy_diag_session_get($p, 1, $sid));
    check(count($GLOBALS['queue_provider_requests']) >= $calls && ($calls > 1 || (count($GLOBALS['queue_provider_requests']) === 1 && str_contains((string)$answered, 'waits for the next minute') && westy_diag_probe_count($p, $sid) === 1
        && westy_diag_session_get($p, 1, $sid)['status'] === 'active')), "$what, $left seconds left: " . count($GLOBALS['queue_provider_requests']) . ' calls ' . $answered);
}
// What the AI said after its minute is not lost: the next minute goes on from there, once, and only while it is the same step.
$kept = static function (string $said) use ($p, $investigation, $say, $row): array {
    [$id, $sid] = $investigation(24);
    $say(['probe_script' => $said]);
    $GLOBALS['queue_provider_requests'] = [];
    $GLOBALS['queue_provider_hook'] = static function (): void { usleep(300000); };
    diag_poll_step($p, 1, 1, ['ai_until' => microtime(true) + 0.2] + westy_diag_session_get($p, 1, $sid));
    check(count($GLOBALS['queue_provider_requests']) === 1 && $row($id)['late'] !== null, 'the answer is kept: ' . $row($id)['late']);
    $GLOBALS['queue_provider_requests'] = [];
    return [$id, $sid];
};
$go = static fn(int $sid, float $left = 60): ?string => diag_poll_step($p, 1, 1, ['ai_until' => microtime(true) + $left] + westy_diag_session_get($p, 1, $sid));
$asked = static fn(): array => array_map(static fn(array $one): string => $one['system'] . $one['user'], $GLOBALS['queue_provider_requests']);
// Also when its time is over from the start: what was paid for always gets its review, or every minute would pay for a new one.
foreach ([60, -1] as $left) {
    [$id, $sid] = $kept($check);
    check((int)$one("SELECT COUNT(*) FROM audit_log WHERE action='assistant_diag' AND detail LIKE '%planner: answer'") === 2, 'it counts for the budget, once, like the first turn');
    $GLOBALS['queue_provider_reply'] = $ordinaryReview();
    $said = $go($sid, $left);
    check(count($asked()) === 1 && westy_threat_booked($p, $sid) === null && westy_diag_probe_count($p, $sid) === 2 && $one("SELECT script FROM westy_diag_probes WHERE session_id=$sid ORDER BY id DESC LIMIT 1") === $checkBytes, "only the reviewer is asked, and the check goes out ($left): " . count($asked()) . " $said");
}
[$id, $sid] = $kept('[{"check":"nothing"}]');
$say(['done' => true, 'report' => "Verdict: harmless\nIn short: Synthetic.\nNext step: None."]);
$go($sid);
check(count($asked()) === 1 && str_contains($asked()[0], 'Your last answer was not usable') && westy_diag_session_get($p, 1, $sid)['status'] === 'done', 'an unusable one is corrected in the next minute, and the AI is told');
[$id, $sid] = $kept('[{"check":"nothing"}]');
$say(['probe_script' => '[{"check":"nothing"}]']);
$go($sid);
check(count($asked()) === 1, 'but corrected once, also over two minutes');
[$id, $sid] = $kept($check);
$text = $row($id)['late'];
check((westy_threat_booked($p, $sid)['turn']['probe_script'] ?? null) === $checkBytes && westy_threat_booked($p, $sid) !== null && $row($id)['late'] === $text, 'looking at it takes nothing away, so a pass that dies loses nothing');
$p->prepare('UPDATE westy_threat_diagnoses SET late=? WHERE id=?')->execute([$text, $id]);
westy_diag_probe_store_result($p, (int)westy_diag_probe_add($p, $sid, 9, 'Synthetic', 'Synthetic', $checkBytes, 'read_only', 'auto')['id'], 'Synthetic');
$say(['done' => true, 'report' => "Verdict: harmless\nIn short: Synthetic.\nNext step: None."]);
$go($sid);
check(count($asked()) === 1 && westy_diag_session_get($p, 1, $sid)['status'] === 'done', 'an answer for an earlier step is thrown away, and the planner is asked again');
// Every call counts once, and exactly one may be left when a turn begins. What it bought is used when the budget is back.
$spent = static fn(): int => (int)$one("SELECT COUNT(*) FROM audit_log WHERE action IN ('ai_generate','ai_analyze','assistant_chat','assistant_diag')");
$left = static function (int $calls) use ($spent): void { $GLOBALS['CONFIG']['ai']['rate_limit'] = $spent() + $calls; $GLOBALS['queue_provider_requests'] = []; };
[$id, $sid] = $investigation(24);
$say(['probe_script' => '[{"check":"nothing"}]']);
$left(1);
$said = $go($sid);
check(count($asked()) === 1 && str_contains((string)$said, 'rate limit') && westy_diag_session_get($p, 1, $sid)['status'] === 'active' && westy_diag_probe_count($p, $sid) === 1, "an unusable answer took the last call: $said");
$left(1);
$say(['done' => true, 'report' => "Verdict: harmless\nIn short: Synthetic.\nNext step: None."]);
$go($sid);
check(count($asked()) === 1 && str_contains($asked()[0], 'Your last answer was not usable') && westy_diag_session_get($p, 1, $sid)['status'] === 'done', 'and the correction comes when the budget is back');
[$id, $sid] = $investigation(24);
while (westy_diag_probe_count($p, $sid) < 8) westy_diag_probe_store_result($p, (int)westy_diag_probe_add($p, $sid, westy_diag_probe_count($p, $sid) + 1, 'Synthetic', 'Synthetic', $checkBytes, 'read_only', 'auto')['id'], 'Synthetic');
$say(['probe_script' => $check]);
$left(1);
$go($sid);
check(count($asked()) === 1 && westy_diag_session_get($p, 1, $sid)['status'] === 'active', 'a ninth check took the last call');
$left(1);
$say(['done' => true, 'report' => "Verdict: harmless\nIn short: Synthetic.\nNext step: None."]);
$go($sid);
check(count($asked()) === 1 && str_contains($asked()[0], 'BUDGET EXHAUSTED') && westy_diag_session_get($p, 1, $sid)['status'] === 'done', 'and the turn for the final report comes when the budget is back');
[$id, $sid] = $kept($check);
$p->exec("UPDATE users SET westy_permission='ask' WHERE id=1");
$before = $spent();
$GLOBALS['queue_provider_reply'] = $ordinaryReview();
$go($sid);
check(count($asked()) === 1 && westy_diag_session_get($p, 1, $sid)['status'] === 'awaiting_approval' && $spent() - $before === 1 && (int)$one("SELECT COUNT(*) FROM audit_log WHERE action='assistant_diag' AND detail LIKE 'session=$sid %'") === 3, 'a late answer that waits for a person: the first turn, this one and its review, each once');
$GLOBALS['CONFIG']['ai']['rate_limit'] = 1000000;
// The AI fails after a correction: the correction is not forgotten.
[$id, $sid] = $kept('[{"check":"nothing"}]');
$GLOBALS['queue_provider_reply'] = ['ok' => false, 'error' => 'Synthetic'];
$go($sid);
check((westy_threat_booked($p, $sid)['corrected'] ?? null) === true, 'an answer that never came changes nothing of what is booked');
foreach (['stopped' => static fn(int $id, int $sid) => westy_threat_stop($p, $id, $admin), 'two hours' => static fn(int $id, int $sid) => $p->exec("UPDATE westy_threat_diagnoses SET created_at=UTC_TIMESTAMP()-INTERVAL 2 HOUR WHERE id=$id"),
    'ended on its own page' => static fn(int $id, int $sid) => westy_diag_session_close($p, 1, $sid, 'aborted', null)] as $why => $end) {
    [$id, $sid] = $kept($check);
    $end($id, $sid);
    $tick();
    check(!in_array($row($id)['state'], ['waiting', 'working'], true) && $row($id)['late'] === null && $asked() === [] && $closedClean(), "$why: the kept answer goes with the threat");
}
[$id, $sid] = $kept($check);
$GLOBALS['CONFIG']['security_gateway'] = ['threat_diagnosis_enabled' => false] + $raw;
$go($sid);
check($asked() === [] && westy_diag_probe_count($p, $sid) === 1, 'and one that may not go on uses it for nothing');
$GLOBALS['CONFIG']['security_gateway'] = $raw;
// The planner thinks for a minute, and meanwhile the client is stopped, the time runs out or the switch goes. The reviewer is an AI too.
foreach (['the client is stopped' => static function () use ($p): void { $p->exec("CREATE TABLE client_autonomy_policies(tenant_id INT UNSIGNED,client_id INT UNSIGNED,level_c0 VARCHAR(12),level_c1 VARCHAR(12),level_c2_updates VARCHAR(12),level_c2 VARCHAR(12),level_c3 VARCHAR(12),level_c4 VARCHAR(12),
        revision BIGINT,stopped_at DATETIME,stopped_by INT,updates_paused_at DATETIME,updates_paused_until DATETIME,updates_paused_by INT,updates_stopped_at DATETIME,updates_stopped_by INT,updated_by INT,reason VARCHAR(255),updated_at DATETIME)");
    $p->exec("INSERT INTO client_autonomy_policies(tenant_id,client_id,level_c0,level_c1,level_c2_updates,level_c2,level_c3,level_c4,revision,stopped_at,stopped_by,reason,updated_at) VALUES(1,1,'auto','auto','auto','auto','auto','auto',1,UTC_TIMESTAMP(),1,'Synthetic',UTC_TIMESTAMP())"); }]
    + array_diff_key($ends, ['an ended row' => 0]) as $why => $end) foreach (['a check' => $check, 'an unusable answer' => '[{"check":"nothing"}]'] as $what => $said) {
    [$id, $sid] = $investigation(24);
    $say(['probe_script' => $said]);
    $GLOBALS['queue_provider_requests'] = [];
    $GLOBALS['queue_provider_hook'] = $end;
    diag_poll_step($p, 1, 1, westy_diag_session_get($p, 1, $sid));
    check(count($GLOBALS['queue_provider_requests']) === 1 && westy_diag_probe_count($p, $sid) === 1, "$why while the AI writes $what: nobody else hears of the threat, and nothing is sent");
    $GLOBALS['CONFIG']['security_gateway'] = $raw;
    $p->exec('UPDATE agents SET client_id=1 WHERE id=3');
    $p->exec('DROP TABLE IF EXISTS client_autonomy_policies');
}
// An older Agent has no independent review. There a person decides, also with Auto.
$reset();
$p->exec("UPDATE agents SET agent_version='1.24.0' WHERE id=3");
$id = $ask(25);
$propose($check, 'ordinary');
$tick();
check(westy_diag_session_get($p, 1, (int)$row($id)['session_id'])['status'] === 'awaiting_approval' && (int)$one('SELECT COUNT(*) FROM jobs') === 0, 'without a review a check waits for a person');
check(array_column(westy_threat_computers($p, 1), 'reviewed', 'id')[3] === false, 'and the page can say so before');
$p->exec("UPDATE agents SET agent_version='1.26.6' WHERE id=3");
check(array_column(westy_threat_computers($p, 1), 'reviewed', 'id')[3] === true, 'a newer one has it');

/* ---- Turns: who waits for a person takes none, and near the end of the minute only one begins. ------------------------ */
[$id, $sid] = $investigation(26);
$fill = static function (int $count, string $status) use ($p, $ref): void {
    for ($n = 0; $n < $count; $n++) {
        $p->exec("INSERT INTO westy_diag_sessions(tenant_id,user_id,agent_id,problem,status,permission_snapshot) VALUES(1,1,3,'Synthetic','$status','auto')");
        $p->exec("INSERT INTO westy_threat_diagnoses(tenant_id,client_id,agent_id,user_id,incident_ref,open_key,state,session_id,threat,created_at) VALUES(1,1,3,1,'" . $ref(500 + $n) . "','1:" . $ref(500 + $n) . "','working',"
            . (int)$p->lastInsertId() . ",'{}',UTC_TIMESTAMP())");
    }
};
$fill(5, 'awaiting_approval');
$p->exec("UPDATE westy_threat_diagnoses SET next_at=UTC_TIMESTAMP()-INTERVAL 1 MINUTE WHERE id=$id");
$say(['probe_script' => $harmless]);
$GLOBALS['queue_provider_requests'] = [];
$tick();
check(count($GLOBALS['queue_provider_requests']) === 1 && westy_diag_probe_count($p, $sid) === 2, 'five that wait for a person do not keep the sixth from its turn');
[$id, $sid] = $investigation(27);
$fill(2, 'active');
$say(['probe_script' => $harmless]);
$GLOBALS['queue_provider_requests'] = [];
check(westy_threat_tick($p, $raw, $read, $mail, null, microtime(true) + 5) === true && count($GLOBALS['queue_provider_requests']) === 1, 'near the end of the minute one turn begins, and the rest waits');
$GLOBALS['queue_provider_requests'] = [];
check(westy_threat_tick($p, $raw, $read, $mail, null, microtime(true) + 50) === true && count($GLOBALS['queue_provider_requests']) === 3, 'with time left all of them get one');

/* ---- Stop, and everything that can change while Bitdefender answers. ------------------------------------------------- */
$reset();
$id = $ask(30);
$duringRead = static function () use ($p, $id, $admin): void { check(westy_threat_stop($p, $id, $admin), 'Stop works while the threat is read'); };
$tick();
check($row($id)['state'] === 'stopped' && $row($id)['session_id'] === null && (int)$one('SELECT COUNT(*) FROM westy_diag_sessions') === 0 && $mails === [], 'what was read is thrown away, and nobody gets an email');
foreach (['person_gone' => 'UPDATE users SET is_active=0 WHERE id=2', 'computer_moved' => 'UPDATE agents SET client_id=2 WHERE id=3'] as $reason => $sql) {
    foreach (['waiting', 'reading', 'working'] as $when) {
        $reset();
        $id = $ask(31, 3, 2);
        $say(['probe_script' => $harmless]);
        if ($when === 'reading') $duringRead = static function () use ($p, $sql): void { $p->exec($sql); };
        if ($when !== 'waiting') $tick();
        if ($when !== 'reading') { if ($when === 'working') check($row($id)['state'] === 'working', "$reason: it works"); $p->exec($sql); $tick(); }
        $now = $row($id);
        check($now['state'] === 'failed' && $now['reason'] === $reason && $now['threat'] === null && ($when === 'working') === ($now['session_id'] !== null)
            && (int)$one("SELECT COUNT(*) FROM westy_diag_sessions WHERE status IN ('active','awaiting_approval')") === 0 && count($mails) === 1, "$reason while $when ends it");
        $p->exec('UPDATE agents SET client_id=1 WHERE id=3');
    }
}
$reset();
$id = $ask(32);
$p->exec('UPDATE agents SET is_archived=1 WHERE id=3');
$tick();
check($row($id)['reason'] === 'computer_moved', 'an archived computer ends it');
$p->exec('UPDATE agents SET is_archived=0 WHERE id=3');
[$id, $sid] = $investigation(33);
$p->exec("INSERT INTO westy_diag_sessions(tenant_id,user_id,agent_id,status) VALUES(1,2,3,'active')");
$tech = ['id' => 2, 'tenant_id' => 1, 'role' => 'tech'];
check(!westy_threat_stop($p, $id, $tech) && !westy_threat_stop($p, $id, ['tenant_id' => 2] + $admin) && !westy_threat_stop($p, $id, ['role' => 'viewer'] + $admin) && !westy_threat_stop($p, $id + 1, $admin), 'nobody else can stop it');
$pending = westy_diag_probe_add($p, $sid, 5, 'Synthetic', 'Synthetic', $checkBytes, 'read_only', 'pending');
check(westy_threat_stop($p, $id, $admin) && !westy_threat_stop($p, $id, $admin), 'Stop works once');
check($row($id)['state'] === 'stopped' && $row($id)['threat'] === null && $row($id)['mail_state'] === '' && westy_diag_session_get($p, 1, $sid)['status'] === 'aborted'
    && $one('SELECT decision FROM westy_diag_probes WHERE id=?', [$pending['id']]) === 'denied', 'the session ends with it, and the open question is withdrawn');
[$id, $sid] = $investigation(34);
westy_diag_session_close($p, 1, $sid, 'aborted', null);
$tick();
check($row($id)['state'] === 'stopped' && $row($id)['threat'] === null, 'stopping the session on its own page stops the investigation');
[$id, $sid] = $investigation(37);
westy_diag_session_close($p, 1, $sid, 'done', "Verdict: attack\nIn short: Found it.\nNext step: Act.\nSynthetic.");
check(!westy_threat_stop($p, $id, $admin), 'a Stop that comes after the report stops nothing');
$tick();
check($row($id)['state'] === 'done' && $row($id)['threat'] === null && count($mails) === 1 && str_contains($mails[0][1], 'Looks like a real attack') && !str_contains($mails[0][2], 'Found it'), 'the report stays and its email goes out');
$reset();
for ($i = 0; $i < 4; $i++) $ask(80 + $i);
$p->exec("UPDATE westy_threat_diagnoses SET next_at=UTC_TIMESTAMP()+INTERVAL 60 SECOND");
$presence = [];
check($tick() === true && count($presence) === 1, 'one question about the computers of all that wait');
// One that works beside others that wait: still one question, and none about its computer alone.
[$id, $sid] = $investigation(80);
$propose($check, 'ordinary');
$tick();
check($poll() !== null, 'its check runs on the computer');
for ($i = 0; $i < 3; $i++) $ask(81 + $i);
$p->exec("UPDATE westy_threat_diagnoses SET next_at=UTC_TIMESTAMP()+INTERVAL 60 SECOND WHERE state='waiting'");
$presence = [];
$alone = 0;
$GLOBALS['queue_presence_hook'] = static function () use (&$alone): void { ++$alone; };
$tick();
check(count($presence) === 1 && $alone === 0 && count(array_unique($presence[0])) >= 1, 'one question for those that work and those that wait: ' . count($presence) . " and $alone");
unset($GLOBALS['queue_presence_hook']);
// What is over ends before anything new begins, wherever it stands in the line.
[$id, $sid] = $investigation(84);
$p->exec("UPDATE users SET westy_permission='ask' WHERE id=1");
$propose($check, 'ordinary');
$tick();
check(westy_diag_session_get($p, 1, $sid)['status'] === 'awaiting_approval', 'one waits for an OK');
$new = $ask(85);
$p->exec("UPDATE westy_threat_diagnoses SET created_at=UTC_TIMESTAMP()-INTERVAL 2 HOUR,next_at=UTC_TIMESTAMP()-INTERVAL 1 SECOND WHERE id=$id");
$p->exec("UPDATE westy_threat_diagnoses SET next_at=NULL WHERE id=$new");
check((int)westy_threat_open($p)[0]['id'] === $new, 'the new one stands first');
$seen = '';
$duringRead = static function () use ($row, $id, &$seen): void { $seen = $row($id)['reason']; };
$say(['probe_script' => $harmless]);
$tick();
check($seen === 'approval_timeout' && $row($new)['state'] === 'working', "the old one ended before the new one was read: $seen");
[$id, $sid] = $investigation(37);
require_once $root . '/lib/westy_threat_view.php';
if (!function_exists('csrf_token')) { function csrf_token(): string { return 'synthetic'; } }
$p->exec('UPDATE users SET is_active=0 WHERE id=1');
$model = westy_threat_model($p, ['id' => 1, 'role' => 'admin'], ['id' => 1, 'suite_customer_id' => '11111111-1111-4111-8111-111111111111'], $ref(37), null, null, time());
check(($model['allowed'] ?? null) === true && westy_threat_allowed($p, 1, 1) === false, 'following an open one asks nobody whether Westy may begin');
$p->exec('UPDATE users SET is_active=1 WHERE id=1');
// Who makes Westy wait for an OK: the person, or the settings of the client. The page says it before and during the work.
$shown = static fn(int $n): array => westy_threat_model($p, ['id' => 1, 'role' => 'admin'], ['id' => 1, 'suite_customer_id' => '11111111-1111-4111-8111-111111111111'], $ref($n), null, null, time());
check($shown(37)['row']['asks'] === '' && $shown(970)['asks'] === '', 'nothing makes Westy wait');
$p->exec("CREATE TABLE client_autonomy_policies(tenant_id INT UNSIGNED,client_id INT UNSIGNED,level_c0 VARCHAR(12),level_c1 VARCHAR(12),level_c2_updates VARCHAR(12),level_c2 VARCHAR(12),level_c3 VARCHAR(12),level_c4 VARCHAR(12),
    revision BIGINT,stopped_at DATETIME,stopped_by INT,updates_paused_at DATETIME,updates_paused_until DATETIME,updates_paused_by INT,updates_stopped_at DATETIME,updates_stopped_by INT,updated_by INT,reason VARCHAR(255),updated_at DATETIME)");
$p->exec("INSERT INTO client_autonomy_policies(tenant_id,client_id,level_c0,level_c1,level_c2_updates,level_c2,level_c3,level_c4,revision,reason,updated_at) VALUES(1,1,'propose','auto','auto','auto','auto','auto',1,'Synthetic',UTC_TIMESTAMP())");
check($shown(37)['row']['asks'] === 'settings' && $shown(970)['asks'] === 'settings', 'the client is on Ask first for checks');
$p->exec("UPDATE users SET westy_permission='ask' WHERE id=1");
check($shown(37)['row']['asks'] === 'person' && $shown(970)['asks'] === 'person', 'the person is on Ask first');
$p->exec("UPDATE users SET westy_permission='auto' WHERE id=1");
$p->exec("UPDATE client_autonomy_policies SET level_c0='auto_notify'");
check($shown(37)['row']['asks'] === '' && $shown(970)['asks'] === '', 'a client that allows checks makes nobody wait');
$p->exec('DROP TABLE client_autonomy_policies');
westy_diag_session_close($p, 1, $sid, 'aborted', null);
$tick();
$mails = [];
[$id, $sid] = $investigation(38);
westy_diag_session_close($p, 1, $sid, 'error', null);
check(!westy_threat_stop($p, $id, $admin), 'nor one that comes after a failure');
$tick();
check([$row($id)['state'], $row($id)['reason'], $row($id)['mail_state']] === ['failed', 'westy_failed', 'sent'] && count($mails) === 1, 'so the email about the failure goes out, once');
[$id, $sid] = $investigation(39);
foreach ([WESTY_DIAG_NOT_STARTED, 'Synthetic result'] as $n => $result) {
    $probe = westy_diag_probe_add($p, $sid, 10 + $n, 'Synthetic', 'Synthetic', $checkBytes, 'read_only', 'auto');
    check(westy_diag_probe_store_result($p, (int)$probe['id'], $result), 'a saved result');
}
check((int)westy_threat_rows($p, 1, $ref(39))[0]['checks_done'] === 1, 'a command that never began is no check that was done');
[$id, $sid] = $investigation(35);
westy_diag_session_close($p, 1, $sid, 'error', null);
$tick();
check([$row($id)['state'], $row($id)['reason']] === ['failed', 'westy_failed'], 'a failed session is a failed investigation');
[$id, $sid] = $investigation(36);
check($tick(0, ['threat_diagnosis_enabled' => false] + $raw) === false && [$row($id)['state'], $row($id)['reason']] === ['stopped', 'switched_off'] && $row($id)['threat'] === null
    && westy_diag_session_get($p, 1, $sid)['status'] === 'aborted', 'switching it off ends what is open');

/* ---- Bitdefender's answers. ------------------------------------------------------------------------------------------ */
foreach ([['threat_gone', ['ok' => false, 'error' => 'not_found', 'reason' => 'incident_not_listed'], 1], ['threat_refused', ['ok' => false, 'error' => 'conflict', 'reason' => 'incidents_refused'], 1],
    ['not_connected', ['ok' => false, 'error' => 'conflict', 'reason' => 'not_mapped'], 1],
    ['threat_unread', ['ok' => false, 'error' => 'unavailable'], 3]] as [$reason, $reply, $times]) {
    $reset();
    $id = $ask(40);
    $answer = $reply;
    for ($i = 0; $i < 5; $i++) $tick($i * 30);
    check($reads === $times && $row($id)['reason'] === $reason && count($mails) === 1, "$reason after $times reads");
}
// Bitdefender names a computer that Milepost knows by its record. Only that one may be asked about.
foreach ([4 => ['failed', 'other_computer'], 3 => ['working', '']] as $agentOfRecord => $ends) {
    $reset();
    $p->exec('DELETE FROM bitdefender_match_decisions');
    $p->exec('DELETE FROM bitdefender_saved_status');
    $record = bd_test_incident(42)['computer']['endpoint_ref'];
    $company = 'cmp_' . str_repeat('1', 32);
    $p->prepare("INSERT INTO bitdefender_match_decisions(tenant_id,agent_id,client_id,company_ref,endpoint_ref,decision) VALUES(1,?,1,?,?,'same_computer')")->execute([$agentOfRecord, $company, $record]);
    $uuid = $one('SELECT suite_customer_id FROM clients WHERE id=1');
    $save = $p->prepare("INSERT INTO bitdefender_saved_status(tenant_id,scope_id,kind,client_id,customer_id,source_hash,state,company_ref,payload,checked_at,due_at) VALUES(1,?,?,?,?,?,'ok',?,?,UTC_TIMESTAMP(),UTC_TIMESTAMP())");
    $save->execute([1, 'computers', 1, $uuid, mp_bd_saved_source('8west', $raw), $company, json_encode(['v' => MP_BD_SAVED_VERSION, 'd' => [['endpoint_ref' => $record, 'name' => 'BD-42']]])]);
    $say(['probe_script' => $harmless]);
    $id = $ask(42);
    $tick();
    check([$row($id)['state'], $row($id)['reason']] === $ends && ($ends[0] === 'working') === ($row($id)['threat'] !== null), "the threat is on computer $agentOfRecord and computer 3 was chosen (" . json_encode([$row($id)['state'], $row($id)['reason']]) . ')');
    check($ends[0] === 'working' || ($GLOBALS['queue_provider_requests'] ?? []) === [], 'the AI hears of it only when that is the same');
}
$p->exec('DELETE FROM bitdefender_match_decisions');
$p->exec('DELETE FROM bitdefender_saved_status');
$reset();
$id = $ask(41);
$answer = ['ok' => false, 'error' => 'unavailable'];
$tick();
check($row($id)['state'] === 'waiting' && $tick() === true && $reads === 1, 'it waits a moment before it asks again');
$answer = null;
$say(['probe_script' => $harmless]);
$tick(30);
check($row($id)['state'] === 'working' && (int)$row($id)['tries'] === 0, 'and goes on when the answer comes');

/* ---- Two hours are the end, with the reason. -------------------------------------------------------------------------- */
$late = static function (int $id) use ($p, $tick): void { $p->exec("UPDATE westy_threat_diagnoses SET created_at=UTC_TIMESTAMP()-INTERVAL 2 HOUR WHERE id=$id"); $tick(); };
$reset();
$id = $ask(50);
$GLOBALS['queue_online'] = false;
check($tick() === false && $reads === 0 && $row($id)['state'] === 'waiting', 'an offline computer is not read for');
$late($id);
check($row($id)['reason'] === 'offline_timeout', 'offline for two hours');
$reset();
$id = $ask(51);
$busyQueue = westy_queue_start($p, 1, [100], westy_workflow_uuid());
check($tick() === false && $reads === 0 && (westy_threat_rows($p, 1, $ref(51))[0]['waiting_for'] ?? '') === 'busy', 'other work comes first');
$late($id);
check($row($id)['reason'] === 'busy_timeout', 'busy for two hours');
$reset();
$id = $ask(52);
$GLOBALS['CONFIG']['ai']['enabled'] = false;
$tick();
check($reads === 0, 'without the assistant nothing is read');
$late($id);
check($row($id)['reason'] === 'westy_off', 'Westy off for two hours');
$GLOBALS['CONFIG']['ai']['enabled'] = true;
[$id, $sid] = $investigation(53);
$p->exec("UPDATE users SET westy_permission='ask' WHERE id=1");
$propose($check, 'ordinary');
$tick();
$late($id);
check($row($id)['reason'] === 'approval_timeout' && westy_diag_session_get($p, 1, $sid)['status'] === 'error' && (int)$one("SELECT COUNT(*) FROM westy_diag_probes WHERE decision='pending'") === 0, 'no answer for two hours');
[$id, $sid] = $investigation(54);
$late($id);
check($row($id)['reason'] === 'timeout', 'still working after two hours');
check($closedClean(), 'no ended investigation keeps the threat');

/* ---- A client's removal can't turn an investigation into an ordinary session. ------------------------------------------ */
[$id, $sid] = $investigation(55);
$p->exec('SET foreign_key_checks=1');
$p->exec("INSERT INTO clients(id,tenant_id,suite_customer_id,name) VALUES(77,1,NULL,'Synthetic')");
$p->exec("UPDATE westy_threat_diagnoses SET client_id=77 WHERE id=$id");
$p->exec('DELETE FROM clients WHERE id=77');
check($row($id)['client_id'] === null && westy_autonomy_effective($p, westy_diag_session_get($p, 1, $sid), 'C4')['limits']['threat'] === 'off', 'the row and its fence stay');
$tick();
check($row($id)['reason'] === 'computer_moved', 'and the next pass ends it');

/* ---- An error in a step. ----------------------------------------------------------------------------------------------- */
[$id, $sid] = $investigation(56);
$p->exec("UPDATE westy_threat_diagnoses SET threat='" . THREAT_MARK . " no json' WHERE id=$id");
for ($i = 0; $i < 3; $i++) check($tick($i * 30) === ($i < 2), 'a broken step is tried again, not forever');
check($row($id)['reason'] === 'error' && $row($id)['threat'] === null && $leaks() === [], 'three errors end it, and the log has no text of the attacker');
[$id, $sid] = $investigation(57);
$GLOBALS['queue_provider_reply'] = ['ok' => false, 'error' => THREAT_MARK];
$tick();
check(westy_diag_session_get($p, 1, $sid)['status'] === 'active' && $tick(30) === true, 'one failure of the AI is tried again after a minute');
$p->exec("UPDATE audit_log SET created_at=UTC_TIMESTAMP()-INTERVAL 2 MINUTE WHERE action='westy_infra_retry'");
$tick(60);
check($row($id)['reason'] === 'westy_failed' && array_diff($leaks(), []) === [], 'a second one ends it, without the words of the provider');

/* ---- The email goes out once. ------------------------------------------------------------------------------------------ */
$ended = static function (int $n, string $mailState = 'pending') use ($p, $reset, $ref, $newest): int {
    $reset();
    $p->exec("INSERT INTO westy_threat_diagnoses(tenant_id,client_id,agent_id,user_id,incident_ref,incident_number,severity,state,reason,mail_state,created_at,finished_at)
        VALUES(1,1,3,1,'" . $ref($n) . "',$n,'Medium','failed','timeout','$mailState',UTC_TIMESTAMP(),UTC_TIMESTAMP())");
    return (int)$newest()['id'];
};
$id = $ended(60);
$tenantOther = static function () use ($other, $raw, &$mails): void {
    // The other job has its own connection. The row, not only the lock, decides who sends.
    check(westy_threat_mail_tick($other, static function () use (&$mails): bool { $mails[] = 'second'; return true; }) === false, 'the other job finds nothing to send');
};
$duringMail = static function () use ($tenantOther, $row, $id): void { check($row($id)['mail_state'] === 'sending' && (int)$row($id)['mail_tries'] === 1, 'the email is reserved before it leaves'); $tenantOther(); };
$tick();
check(count($mails) === 1 && $row($id)['mail_state'] === 'sent', 'two jobs at once send one email');
$id = $ended(61);
$mailResult = static function (?string &$error): bool { throw new RuntimeException(THREAT_MARK); };
for ($i = 0; $i < 4; $i++) $tick($i * 700);
check(count($mails) === 1 && $row($id)['mail_state'] === 'unknown', 'a crash while sending means unknown, never a second email');
$id = $ended(62);
$p->exec("UPDATE westy_threat_diagnoses SET mail_state='sending',mail_tries=1,mail_at=UTC_TIMESTAMP() WHERE id=$id");
$tick(300);
check($row($id)['mail_state'] === 'sending' && $mails === [], 'another job may still be sending');
$tick(700);
check($row($id)['mail_state'] === 'unknown' && $mails === [] && $tick(5000) === false, 'a job that died left an unknown one behind');
foreach (['message rejected' => 'unknown', 'Graph sendMail failed: could not reach Microsoft (timeout)' => 'unknown', 'Graph sendMail rejected (HTTP 504): x' => 'unknown'] as $error => $state) {
    $id = $ended(63);
    $mailResult = static function (?string &$said) use ($error): bool { $said = $error; return false; };
    $tick();
    $tick(1000);
    check(count($mails) === 1 && $row($id)['mail_state'] === $state, "\"$error\" may have arrived, so it is not sent again");
}
$id = $ended(64);
$mailResult = static function (?string &$said): bool { $said = 'connect failed: ' . THREAT_MARK . ' (111)'; return false; };
check($tick() === true && $row($id)['mail_state'] === 'pending' && $tick(10) === true && count($mails) === 1, 'a refused connection is tried again, a little later');
$tick(100);
$tick(400);
check(count($mails) === 3 && $row($id)['mail_state'] === 'failed' && $tick(5000) === false && count($mails) === 3, 'three times at most');
// The tenant is suspended while the mail server is silent. The email must not come back to life with the tenant.
$id = $ended(66);
$duringMail = static function () use ($p): void { $p->exec("UPDATE westy_threat_diagnoses SET mail_state=CASE mail_state WHEN 'pending' THEN '' ELSE 'unknown' END WHERE tenant_id=1 AND mail_state IN ('pending','sending')"); };
$tick();
$tick(1000);
check(count($mails) === 1 && $row($id)['mail_state'] === 'unknown', 'a suspension while an email is sent is the end of it');
$id = $ended(67);
$p->exec("INSERT INTO westy_threat_diagnoses(tenant_id,client_id,agent_id,user_id,incident_ref,state,reason,mail_state,created_at,finished_at) VALUES(1,1,3,1,'" . $ref(68) . "','failed','timeout','pending',UTC_TIMESTAMP(),UTC_TIMESTAMP())");
$mailResult = static fn(?string &$said): bool => true;
check(westy_threat_tick($p, $raw, $read, $mail, null, microtime(true) - 1) === true && count($mails) === 1, 'when the minute is over one email goes out, and the next one waits');
check($tick() === false && count($mails) === 2, 'for its turn');
$id = $ended(65);
$GLOBALS['CONFIG']['alerts']['email_to'] = [];
check($tick() === false && $row($id)['mail_state'] === 'no_address' && $mails === [], 'no address, no email');
$GLOBALS['CONFIG']['alerts']['email_to'] = ['alerts@example.invalid'];
check($leaks() === [], 'errors of the mail server stay out of the log');
$written = (string)@file_get_contents($log);
check(str_contains($written, 'step failed (JsonException)') && !str_contains($written, 'no json'), 'the log is really written, with the kind of the error only');

/* ---- The minute job. --------------------------------------------------------------------------------------------------- */
$reset();
$asked = static fn(): int => (int)$p->query("SHOW SESSION STATUS LIKE 'Questions'")->fetch(PDO::FETCH_NUM)[1];
$start = $asked();
$self = $asked() - $start;
$start = $asked();
check($tick() === false, 'nothing to do');
check($asked() - $start - $self <= 3, 'costs one prepared read (prepare, execute, close)');
$p->exec("INSERT INTO westy_threat_diagnoses(tenant_id,client_id,agent_id,user_id,incident_ref,state,created_at) SELECT 1,1,3,1,'" . $ref(1) . "','done',UTC_TIMESTAMP() FROM information_schema.columns LIMIT 400");
$p->query('ANALYZE TABLE westy_threat_diagnoses')->fetchAll();
$plan = $p->query("EXPLAIN SELECT 1 FROM westy_threat_diagnoses WHERE tenant_id=1 AND (state IN ('waiting','working') OR mail_state IN ('pending','sending')) LIMIT 1")->fetch(PDO::FETCH_ASSOC);
check($plan['key'] !== null && str_contains((string)$plan['Extra'], 'Using index'), 'from an index alone, also with a long history (' . json_encode($plan) . ')');
$p->exec('DELETE FROM westy_threat_diagnoses');
$p->exec("INSERT INTO tenants(id,status,slug) VALUES(3,'active','third')");
$clock = 1000.0;
$seen = [];
$slept = 0;
$free = static function () use ($p, $other, &$slept, &$clock): void {
    ++$slept;
    $clock += 3;
    check(!$p->inTransaction() && (int)$other->query("SELECT IS_FREE_LOCK('westy:1:queue')")->fetchColumn() === 1, 'it sleeps without a lock and without a transaction');
};
$result = westy_threat_run($p, $raw, 1050.0, static function () use ($p, &$seen, &$clock): bool {
    $tid = tenant_require();
    $seen[] = $tid;
    $clock += 2;
    if ($tid === 1) { $p->beginTransaction(); throw new RuntimeException(THREAT_MARK); }
    return $tid === 2;
}, $free, static function () use (&$clock): float { return $clock; }, static fn(array $all): array => $all);
check(array_slice($seen, 0, 3) === [1, 2, 3] && count(array_keys($seen, 1, true)) === 1 && count(array_keys($seen, 3, true)) === 1 && count(array_keys($seen, 2, true)) > 5, 'one error stops nobody else, and only who has work gets more turns');
check($clock <= 1050.0 && $result['errors'] === 1 && $result['passes'] === $slept + 1 && !$p->inTransaction(), 'the loop ends before its time');
$clock = 1000.0;
$slept = 0;
westy_threat_run($p, $raw, 1050.0, static function () use (&$clock): bool { if (tenant_require() === 1) $clock += 30; return true; }, $free, static function () use (&$clock): float { return $clock; });
check($slept === 0, 'a pass that would run into the next minute does not begin');
// Bitdefender is slow for everyone: 45 seconds for each tenant.
foreach ([[1000.0, [3, 1]], [1055.0, [3]]] as [$clock, $turns]) {
    $seen = [];
    westy_threat_run($p, $raw, 1050.0, static function () use (&$clock, &$seen): bool { $seen[] = tenant_require(); $clock += 45; return true; }, $free, static function () use (&$clock): float { return $clock; }, static fn(array $all): array => [3, 1, 2]);
    check($seen === $turns, 'nobody else begins after the minute is over, and a late job gives one its turn: ' . json_encode($seen));
}
$clock = 1055.0;
$seen = [];
westy_threat_run($p, $raw, 1050.0, static function () use (&$clock, &$seen): bool { $seen[] = tenant_require(); $clock += 0.01; return false; }, $free, static function () use (&$clock): float { return $clock; });
sort($seen);
check($seen === [1, 2, 3], 'tenants with nothing to do take no turn from anyone');
$firsts = [];
for ($i = 0; $i < 60; $i++) { $began = null; westy_threat_run($p, $raw, 0.0, static function () use (&$began): bool { $began ??= tenant_require(); return false; }, $free, static fn(): float => 1000.0); $firsts[$began] = true; }
check(count($firsts) === 3, 'everyone is the first one some time');
$slept = 0;
check(westy_threat_run($p, $raw, microtime(true) + 50, null, $free) === ['passes' => 1, 'errors' => 0] && $slept === 0, 'with nothing to do there is one round');
tenant_bind(1);
$held = diag_lock($other, 'queue');
$ask(70);
check($held !== null && $tick() === true && $reads === 0, 'while other Westy work holds the lock, nothing is read');
diag_unlock($other, $held);
$say(['probe_script' => $harmless]);
$GLOBALS['queue_provider_requests'] = [];
check(westy_threat_tick($p, $raw, $read, $mail, null, microtime(true) - 1) === true && $reads === 1 && $newest()['state'] === 'working' && $GLOBALS['queue_provider_requests'] === [], 'after a read at the end of the minute the AI waits for the next one');
// The real-time server is slow, and the minute is over before it answers.
$reset();
$ask(70);
$GLOBALS['queue_provider_requests'] = [];
$fast = $GLOBALS['queue_presence_all'];
$GLOBALS['queue_presence_all'] = static function (array $ids) use ($fast): void { $fast($ids); usleep(1100000); };
check(westy_threat_tick($p, $raw, $read, $mail, null, microtime(true) + 0.5) === true && $reads === 0 && $newest()['state'] === 'waiting' && (int)$newest()['tries'] === 0, 'a slow answer about the computers takes the rest of the minute, so nothing starts');
$GLOBALS['queue_presence_all'] = $fast;
check($tick() === true && $newest()['state'] === 'working', 'and the next minute begins it');
// However slow it is: what is over ends in this pass, also behind others.
[$id, $sid] = $investigation(71);
$p->exec("UPDATE users SET westy_permission='ask' WHERE id=1");
$propose($check, 'ordinary');
$tick();
check(westy_diag_session_get($p, 1, $sid)['status'] === 'awaiting_approval', 'one waits for a person');
$ask(72);
$p->exec("UPDATE westy_threat_diagnoses SET created_at=UTC_TIMESTAMP()-INTERVAL 2 HOUR WHERE id=$id");
foreach (['the old one first' => 0, 'the new one first' => 3] as $why => $older) {
    if ($older > 0) { $p->exec("UPDATE westy_threat_diagnoses SET state='waiting',session_id=NULL,threat=NULL,late=NULL,open_key='1:" . $ref(73) . "',incident_ref='" . $ref(73) . "',finished_at=NULL,reason='',created_at=UTC_TIMESTAMP()-INTERVAL 2 HOUR WHERE id=$id"); $p->exec("UPDATE westy_threat_diagnoses SET created_at=UTC_TIMESTAMP()-INTERVAL 3 HOUR WHERE id<>$id AND open_key IS NOT NULL"); }
    $GLOBALS['queue_presence_all'] = static function (array $ids) use ($fast): void { $fast($ids); usleep(1100000); };
    westy_threat_tick($p, $raw, $read, $mail, null, microtime(true) + 0.5);
    $GLOBALS['queue_presence_all'] = $fast;
    check($row($id)['open_key'] === null && $row($id)['threat'] === null && ($older > 0 || $row($id)['reason'] === 'approval_timeout'), "$why: ended in the same pass: " . $row($id)['reason']);
}
check((int)$one("SELECT COUNT(*) FROM westy_threat_diagnoses WHERE open_key IS NOT NULL") === 0, 'every one whose time is over');
$reset();
$ask(70);
$say(['probe_script' => $harmless]);
$duringRead = static function () use ($other, &$held): void { $held = diag_lock($other, 'queue'); };
check($tick() === true && $newest()['state'] === 'waiting' && (int)$newest()['tries'] === 0, 'a lock that is taken meanwhile costs no try');
diag_unlock($other, $held);
$tick(1);
check($newest()['state'] === 'working', 'and the next pass goes on');
check((int)$other->query("SELECT IS_FREE_LOCK('westy:1:queue')")->fetchColumn() === 1, 'no lock is left');
check(($at = $leaks()) === [], 'nothing leaked: ' . json_encode($at));

/* ---- The real job, in its own process: the alert work's own words and exit code never change. -------------------------- */
$reset();
if (!is_dir($root . '/cron')) mkdir($root . '/cron', 0700);
copy(__DIR__ . '/../cron/westy_workflow.php', $root . '/cron/westy_workflow.php');
file_put_contents($root . '/threat-cron.php', '<?php require __DIR__ . "/lib/westy_diag_driver.php"; ini_set("error_log", ' . var_export($log, true) . ');
$GLOBALS["CONFIG"]["ai"]["enabled"] = false; $GLOBALS["CONFIG"]["westy_workflow"]["enabled"] = false;
$GLOBALS["CONFIG"]["security_gateway"] = ' . var_export(['threat_diagnosis_enabled' => false] + $raw, true) . ';
require __DIR__ . "/cron/westy_workflow.php";');
$cron = static function () use ($root): array {
    $process = proc_open([PHP_BINARY, $root . '/threat-cron.php'], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
    [$out, $err] = [stream_get_contents($pipes[1]), stream_get_contents($pipes[2])];
    return [$out, $err, proc_close($process)];
};
$idle = $cron();
check(str_starts_with($idle[0], 'Westy workflow: ') && substr_count($idle[0], "\n") === 1 && $idle[2] === 0, 'with nothing to do the job says nothing new (' . json_encode($idle) . ')');
[$id, $sid] = $investigation(80);
check($cron() === $idle && [$row($id)['state'], $row($id)['reason'], $row($id)['threat']] === ['stopped', 'switched_off', null], 'the job ends an investigation that was switched off');
$p->exec('RENAME TABLE westy_threat_diagnoses TO westy_threat_hidden');
$p->exec('CREATE TABLE westy_threat_diagnoses (id INT, tenant_id INT)');
$broken = $cron();
$p->exec('DROP TABLE westy_threat_diagnoses');
$p->exec('RENAME TABLE westy_threat_hidden TO westy_threat_diagnoses');
check($broken === [$idle[0] . "Westy threats: passes=1 errors=3\n", $idle[1], 1], 'an error here is reported, and the alert work is done as before (' . json_encode($broken) . ')');
check($leaks() === [], 'nothing leaked from the job either');
echo "PASS $pass threat investigation assertions\n";
