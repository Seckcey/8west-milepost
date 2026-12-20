<?php
/** Real staff POST and authenticated job polls against a disposable two-tenant portal. */
declare(strict_types=1);
require_once __DIR__ . '/file_transfer_mysql_fixture.php';

[$db, $config] = ft_test_database();
$app = core_test_root();
foreach (glob(__DIR__ . '/../lib/*.php') as $file) {
    core_test_put("$app/lib/" . basename($file), file_get_contents($file));
}
foreach (['agent', 'api/jobs'] as $page) {
    core_test_put("$app/public/$page.php", file_get_contents(__DIR__ . "/../public/$page.php"));
}
$settings = ['db'=>$config, 'tenancy'=>['mode'=>'pool'], 'force_https'=>true,
    'app_secret'=>bin2hex(random_bytes(32)), 'base_url'=>'https://fixture.invalid'];
core_test_put("$app/config/config.php", '<?php return ' . var_export($settings, true) . ';');
ini_set('error_log', "$app/php-errors");
require_once "$app/lib/render.php";
require_once "$app/lib/jobs.php";
require_once "$app/lib/inventory.php";
require_once "$app/lib/computer_rename.php";

li_test_schema($db);
foreach (['2026-07-01_phase2_alerting.sql', '2026-07-03_phase4_scripts_automations.sql',
    '2026-07-29_phase6a_script_signal.sql', '2026-08-21_self_healing_v2.sql',
    '2026-11-16_cron_heartbeats.sql', '2026-12-10_file_transfers.sql', '2026-12-22_computer_rename.sql'] as $file) {
    mp_test_execute_sql_file($db, mp_test_migration($file));
}
foreach (['users','clients','automations','audit_log'] as $table) {
    $db->exec("ALTER TABLE $table ADD tenant_id INT UNSIGNED DEFAULT 1");
}
$db->exec("ALTER TABLE agents ADD tenant_id INT UNSIGNED NOT NULL DEFAULT 1, ADD capabilities_json JSON,
    ADD site_id INT UNSIGNED, ADD group_id INT UNSIGNED, ADD isolated TINYINT DEFAULT 0");
$db->exec("ALTER TABLE jobs ADD queued_at DATETIME, ADD delivered_via VARCHAR(16) NOT NULL DEFAULT 'poll',
    ADD tool_action_id VARCHAR(64)");
foreach (mp_test_sql_statements(file_get_contents(mp_test_migration('2026-08-10_phase7_t2_tenancy.sql'))) as $sql) {
    if (preg_match('/^INSERT IGNORE INTO tenants \(/im', $sql)) $db->exec($sql);
}
$db->exec("INSERT INTO tenants(id,slug,name) VALUES(2,'two','Two')");
$db->exec("INSERT INTO clients(id,tenant_id,name) VALUES(1,1,'One'),(2,2,'Two')");
$db->exec("INSERT INTO users(id,tenant_id,username,password_hash,role,full_name) VALUES
    (1,1,'one','','admin','Admin'),(3,1,'three','','tech','Tech')");
$insert = $db->prepare("INSERT INTO agents(id,tenant_id,client_id,agent_uid,auth_token_hash,hostname,display_name,
    os_name,agent_version,capabilities_json,last_seen_at) VALUES(?,?,?,UUID(),?,'OLD','OLD',
    'Windows 11','1.36.0','[\"computer_rename\"]',UTC_TIMESTAMP())");
$tokens = [];
foreach (range(1, 16) as $id) {
    $tenant = $id === 2 ? 2 : 1;
    $tokens[$id] = bin2hex(random_bytes(32));
    $insert->execute([$id, $tenant, $tenant, hash('sha256', $tokens[$id])]);
}
$db->exec("UPDATE agents SET last_seen_at=UTC_TIMESTAMP()-INTERVAL 1 DAY WHERE id IN (3,4)");
$db->exec("UPDATE agents SET agent_version='1.35.9' WHERE id=5");
$db->exec("UPDATE agents SET capabilities_json='[]' WHERE id=6");
$db->exec("UPDATE agents SET display_name='Front desk' WHERE id=14");
tenant_bind(1);
$address = ft_test_http_start($app, ['-d','session.serialize_handler=php']);
$marker = bin2hex(random_bytes(24));
$account = 'EXAMPLE\fixture';
$admin = ['id'=>1, 'role'=>'admin', 'tenant_id'=>1];
$pass = $fail = 0;

// Never print exception arguments, response bodies, session data, SQL parameters or logs.
function rename_case(string $label, callable $test): void
{
    global $pass, $fail;
    try {
        if ($test()) {
            $pass++;
            echo "ok   - $label\n";
            return;
        }
    } catch (Throwable $e) {
        if (db()->inTransaction()) db()->rollBack();
        $label .= ' (' . (preg_match('/^not implemented: (?:cr_\w+|mp_inventory_hostname_sync)$/D', $e->getMessage())
            ? $e->getMessage() : get_class($e)) . ')';
    }
    $fail++;
    echo "FAIL - $label\n";
}

function rename_agent(int $id): array
{
    return li_test_row(db(), 'SELECT * FROM agents WHERE id=?', [$id]);
}

function rename_job(int $agent): ?array
{
    return li_test_row(db(), "SELECT * FROM jobs WHERE agent_id=? AND job_type='computer_rename' ORDER BY id DESC LIMIT 1", [$agent]);
}

function rename_secret(int $job): bool
{
    return li_test_row(db(), 'SELECT job_id FROM computer_rename_secrets WHERE job_id=?', [$job]) !== null;
}

function rename_request(int $id, bool $domain = true): array
{
    global $admin, $account, $marker;
    return cr_request(db(), rename_agent($id), $admin, 'FRONT-2', $domain,
        $domain ? $account : null, $domain ? $marker : null, time());
}

function rename_queue(int $id): int
{
    [$state, , $job] = rename_request($id);
    ft_check($state === 'ok' && $job > 0 && rename_secret($job), 'domain request and secret');
    return $job;
}

function rename_post(int $id, int $uid): array
{
    global $app, $account, $marker;
    $sid = bin2hex(random_bytes(16));
    $csrf = bin2hex(random_bytes(32));
    $session = "$app/sess_$sid";
    core_test_put($session, 'uid|' . serialize($uid) . 'auth_origin|' . serialize('local') . 'csrf|' . serialize($csrf));
    $post = http_build_query(['csrf'=>$csrf, 'action'=>'computer_rename', 'new_name'=>'FRONT-2',
        'domain'=>'1', 'account'=>$account, 'password'=>$marker]);
    [$status, $body, $headers] = ft_test_request("agent.php?id=$id", 'POST', $post,
        ["Cookie: EIGHTWEST_RMM=$sid", 'Content-Type: application/x-www-form-urlencoded']);
    ft_check(in_array($status, [302,303], true) && str_contains($headers['location'] ?? '', "agent.php?id=$id"),
        'return to computer page');
    return [$body, $headers, file_get_contents($session)];
}

function rename_poll(int $agent): ?array
{
    [$code, $wire] = ft_test_http('jobs.php', $agent);
    $reply = json_decode($wire, true, 16, JSON_THROW_ON_ERROR);
    ft_check($code === 200 && ($reply['ok'] ?? false) && array_key_exists('job', $reply), 'poll response');
    return $reply['job'];
}

function rename_private(array $extra = []): bool
{
    global $marker, $app;
    $data = [$extra, db()->query('SELECT payload,output FROM jobs')->fetchAll(),
        db()->query('SELECT * FROM audit_log')->fetchAll(), $_SESSION ?? [], ft_test_errors($app)];
    foreach (glob("$app/sess_*") as $file) $data[] = file_get_contents($file);
    return !str_contains(serialize($data), $marker);
}

rename_case('technician POST queues a poll-only job without disclosing the password', function () use ($account) {
    $response = rename_post(1, 3);
    $job = rename_job(1);
    $audit = li_test_row(db(), "SELECT * FROM audit_log WHERE action='computer_rename' AND agent_id=?", [1]);
    return rename_private($response) && $job && $job['status'] === 'queued' && $job['delivered_via'] === 'poll'
        && (int)$job['created_by'] === 3 && rename_secret($job['id'])
        && json_decode($job['payload'], true) === ['new_name'=>'FRONT-2', 'domain'=>true]
        && ($audit['detail'] ?? '') === 'job#' . $job['id'] . ' from=OLD to=FRONT-2 domain=yes'
        && !str_contains(serialize($audit), $account);
});
foreach ([5=>'old agent', 6=>'missing capability'] as $id=>$label) {
    rename_case("$label refuses staff POST", function () use ($id) {
        $response = rename_post($id, 1);
        return rename_private($response) && str_contains($response[2], 'mp_flash|')
            && str_contains($response[2], '"err"') && rename_job($id) === null;
    });
}
rename_case('offline domain request refused with no job or secret', function () {
    $before = db()->query('SELECT COUNT(*) FROM computer_rename_secrets')->fetchColumn();
    [$state, $message, $job] = rename_request(3);
    return $state === 'err' && $job === null && rename_job(3) === null
        && $message === 'This computer is offline. A domain rename needs it online so the password is not kept waiting.'
        && db()->query('SELECT COUNT(*) FROM computer_rename_secrets')->fetchColumn() === $before;
});
rename_case('offline workgroup request queues without a secret or claim credential', function () {
    [$state, , $id] = rename_request(4, false);
    $queued = rename_job(4);
    $claim = rename_poll(4);
    return $state === 'ok' && $queued['status'] === 'queued' && !rename_secret($id)
        && json_decode($queued['payload'], true) === ['new_name'=>'FRONT-2', 'domain'=>false]
        && ($claim['id'] ?? null) == $id && !array_key_exists('credential', $claim);
});
rename_case('second queued rename refused', function () {
    $id = rename_queue(7);
    [$state, , $second] = rename_request(7);
    return $state === 'err' && $second === null && rename_job(7)['id'] == $id && rename_secret($id);
});
rename_case('foreign tenant cannot pick up a rename', function () {
    $id = rename_queue(8);
    [$status, $wire] = ft_test_http("jobs.php?job_id=$id", 2);
    $reply = json_decode($wire, true, 16, JSON_THROW_ON_ERROR);
    return $status === 200 && array_key_exists('job', $reply) && $reply['job'] === null
        && rename_poll(2) === null && rename_secret($id) && rename_job(8)['status'] === 'queued'
        && rename_private([$wire]);
});
rename_case('claim delivers once, deletes the row and rejects a second pickup', function () use ($account, $marker) {
    $id = rename_queue(9);
    $claim = rename_poll(9);
    if (($claim['id'] ?? null) != $id || ($claim['credential'] ?? null) !== ['account'=>$account, 'password'=>$marker]
        || str_contains($claim['payload'], $marker) || rename_secret($id)) return false;
    $job = rename_job(9);
    db()->beginTransaction();
    try {
        $again = cr_claim_secret(db(), $job, time());
    } finally {
        db()->rollBack();
    }
    if ($again['ok'] !== false || !array_key_exists('credential', $again) || $again['credential'] !== null
        || trim((string)$again['reason']) === '' || !rename_private([$again]) || rename_poll(9) !== null) return false;

    // A normal second GET skips running jobs. Exercise the actual retry path with the consumed row missing.
    db()->prepare("UPDATE jobs SET status='queued',picked_at=NULL WHERE id=? AND status='running'")->execute([$id]);
    $retry = rename_poll(9);
    $job = rename_job(9);
    return $retry === null && $job['status'] === 'error' && trim((string)$job['output']) !== ''
        && !rename_secret($id) && rename_private();
});
rename_case('claim at 15:01 expires and erases the credential', function () {
    $id = rename_queue(10);
    db()->prepare('UPDATE computer_rename_secrets SET created_at=UTC_TIMESTAMP()-INTERVAL 901 SECOND WHERE job_id=?')
        ->execute([$id]);
    $claim = rename_poll(10);
    $job = rename_job(10);
    return $claim === null && !rename_secret($id) && $job['status'] === 'expired'
        && $job['output'] === 'The computer did not pick this up within 15 minutes. The password was erased. Try again.'
        && rename_private();
});
rename_case('tampered secret is discarded without delivery', function () {
    $id = rename_queue(11);
    db()->prepare('UPDATE computer_rename_secrets SET secret_enc=? WHERE job_id=?')->execute([random_bytes(64), $id]);
    return rename_poll(11) === null && !rename_secret($id) && rename_job(11)['status'] === 'error' && rename_private();
});
rename_case('deleting a job cascades its secret', function () {
    $id = rename_queue(12);
    db()->prepare('DELETE FROM jobs WHERE id=?')->execute([$id]);
    return !rename_secret($id);
});
rename_case('sweep drops stale secrets, expires queued jobs only and preserves fresh credentials', function () {
    $queued = rename_queue(13);
    $running = rename_queue(15);
    $fresh = rename_queue(16);
    db()->prepare("UPDATE jobs SET status='running',picked_at=UTC_TIMESTAMP() WHERE id=?")->execute([$running]);
    db()->prepare('UPDATE computer_rename_secrets SET created_at=UTC_TIMESTAMP()-INTERVAL 901 SECOND WHERE job_id IN (?,?)')
        ->execute([$queued, $running]);
    return cr_sweep(db(), time()) === 2 && !rename_secret($queued) && !rename_secret($running) && rename_secret($fresh)
        && rename_job(13)['status'] === 'expired' && rename_job(15)['status'] === 'running'
        && rename_job(16)['status'] === 'queued' && cr_sweep(db(), time()) === 0;
});
foreach ([14=>'Front desk', 3=>'FRONT-2'] as $id=>$display) {
    rename_case("hostname sync preserves the correct display name ($display) and audits once", function () use ($id, $display) {
        $system = ['hostname'=>'FRONT-2'];
        if (!mp_inventory_hostname_sync(db(), rename_agent($id), $system)) return false;
        $agent = rename_agent($id);
        return $agent['hostname'] === 'FRONT-2' && $agent['display_name'] === $display
            && !mp_inventory_hostname_sync(db(), $agent, $system)
            && !mp_inventory_hostname_sync(db(), $agent, ['hostname'=>'bad.name'])
            && rename_agent($id)['hostname'] === 'FRONT-2'
            && (int)li_test_row(db(), "SELECT COUNT(*) AS n FROM audit_log WHERE action='computer_hostname_changed' AND agent_id=?", [$id])['n'] === 1;
    });
}
rename_case('no password in retained data, sessions or captured logs after claims and refusals', fn() => rename_private());
echo "\nComputer rename MySQL: $pass passed, $fail failed\n";
exit($fail === 0 ? 0 : 1);
