<?php
/** Real staff POST and authenticated job polls against a disposable two-tenant portal. */
declare(strict_types=1);
require_once __DIR__ . '/file_transfer_mysql_fixture.php';

[$db, $config] = ft_test_database();
$app = core_test_root();
foreach (glob(__DIR__ . '/../lib/*.php') as $file) {
    core_test_put("$app/lib/" . basename($file), file_get_contents($file));
}
foreach (['agent', 'api/jobs', 'api/inventory', 'api/svc/job_result'] as $page) {
    core_test_put("$app/public/$page.php", file_get_contents(__DIR__ . "/../public/$page.php"));
}
$settings = ['db'=>$config, 'tenancy'=>['mode'=>'pool'], 'force_https'=>true,
    'app_secret'=>bin2hex(random_bytes(32)), 'service_secret'=>bin2hex(random_bytes(32)), 'base_url'=>'https://fixture.invalid'];
core_test_put("$app/config/config.php", '<?php return ' . var_export($settings, true) . ';');
ini_set('error_log', "$app/php-errors");
require_once "$app/lib/render.php";
require_once "$app/lib/jobs.php";
require_once "$app/lib/inventory.php";
require_once "$app/lib/computer_rename.php";

li_test_schema($db);
foreach (['2026-07-01_phase2_alerting.sql', '2026-07-01_phase2_telemetry.sql', '2026-07-03_phase4_scripts_automations.sql',
    '2026-07-29_phase6a_script_signal.sql', '2026-08-21_self_healing_v2.sql',
    '2026-11-16_cron_heartbeats.sql', '2026-12-10_file_transfers.sql', '2026-12-22_computer_rename.sql'] as $file) {
    mp_test_execute_sql_file($db, mp_test_migration($file));
}
foreach (mp_test_sql_statements(file_get_contents(mp_test_migration('2026-06-30_phase1_realtime.sql'))) as $sql) {
    if (preg_match('/^CREATE TABLE IF NOT EXISTS (agent_metrics_latest|service_nonces)\b/im', $sql)) $db->exec($sql);
}
$db->exec('CREATE TABLE native_job_requests(job_id INT, agent_id INT, client_id INT, tenant_id INT)');
foreach (['users','clients','automations','audit_log','scripts'] as $table) {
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
    (1,1,'one','','admin','Admin'),(2,2,'two','','admin','Other'),(3,1,'three','','tech','Tech')");
$insert = $db->prepare("INSERT INTO agents(id,tenant_id,client_id,agent_uid,auth_token_hash,hostname,display_name,
    os_name,agent_version,capabilities_json,last_seen_at) VALUES(?,?,?,UUID(),?,'OLD','OLD',
    'Windows 11','1.36.0','[\"computer_rename\"]',UTC_TIMESTAMP())");
$tokens = [];
foreach (range(1, 48) as $id) {
    $tenant = $id === 2 ? 2 : 1;
    $tokens[$id] = bin2hex(random_bytes(32));
    $insert->execute([$id, $tenant, $tenant, hash('sha256', $tokens[$id])]);
}
$db->exec("UPDATE agents SET last_seen_at=UTC_TIMESTAMP()-INTERVAL 1 DAY WHERE id IN (3,4)");
$db->exec("UPDATE agents SET agent_version='1.35.9' WHERE id=5");
$db->exec("UPDATE agents SET capabilities_json='[]' WHERE id=6");
$db->exec("UPDATE agents SET display_name='Front desk' WHERE id IN (14,31)");
tenant_bind(1);
$address = ft_test_http_start($app, ['-d','session.serialize_handler=php']);
$marker = bin2hex(random_bytes(24));
$account = 'EXAMPLE\\' . bin2hex(random_bytes(16));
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

function rename_agent(int $id, bool $refresh = false): array
{
    if ($refresh && !in_array($id, [3,4], true)) {
        db()->prepare('UPDATE agents SET last_seen_at=UTC_TIMESTAMP() WHERE id=?')->execute([$id]);
    }
    return li_test_row(db(), 'SELECT * FROM agents WHERE id=?', [$id]);
}

function rename_job(int $agent): ?array
{
    return li_test_row(db(), "SELECT * FROM jobs WHERE agent_id=? AND job_type='computer_rename' ORDER BY id DESC LIMIT 1", [$agent]);
}

function rename_secret(int $job): bool
{
    return tenant_query(db(), 'SELECT job_id FROM computer_rename_secrets WHERE job_id=? AND tenant_id=?',
        [$job, tenant_require()])->fetchColumn() !== false;
}

function rename_secret_count(): int
{
    return (int)tenant_query(db(), 'SELECT COUNT(*) FROM computer_rename_secrets WHERE tenant_id=?',
        [tenant_require()])->fetchColumn();
}

function rename_age(int ...$ids): void
{
    foreach ($ids as $id) {
        tenant_query(db(), 'UPDATE computer_rename_secrets SET created_at=UTC_TIMESTAMP()-INTERVAL 901 SECOND
            WHERE tenant_id=? AND job_id=?', [tenant_require(), $id]);
    }
}

function rename_request(int $id, bool $domain = true): array
{
    global $admin, $account, $marker;
    return cr_request(db(), rename_agent($id, $domain), $admin, 'FRONT-2', $domain,
        $domain ? $account : null, $domain ? $marker : null, time());
}

function rename_queue(int $id): int
{
    [$state, , $job] = rename_request($id);
    ft_check($state === 'ok' && $job > 0 && rename_secret($job), 'domain request and secret');
    return $job;
}

function rename_post(int $id, int $uid, bool $foreign = false): array
{
    global $app, $account, $marker;
    rename_agent($id, true);
    $sid = bin2hex(random_bytes(16));
    $csrf = bin2hex(random_bytes(32));
    $session = "$app/sess_$sid";
    core_test_put($session, 'uid|' . serialize($uid) . 'auth_origin|' . serialize('local') . 'csrf|' . serialize($csrf));
    $post = http_build_query(['csrf'=>$csrf, 'action'=>'computer_rename', 'new_name'=>'FRONT-2',
        'domain'=>'1', 'account'=>$account, 'password'=>$marker]);
    [$status, $body, $headers] = ft_test_request("agent.php?id=$id", 'POST', $post,
        ["Cookie: EIGHTWEST_RMM=$sid", 'Content-Type: application/x-www-form-urlencoded']);
    if ($foreign) ft_check($status === 404, 'foreign computer is not found');
    else ft_check(in_array($status, [302,303], true) && str_contains($headers['location'] ?? '', "agent.php?id=$id"),
        'return to computer page');
    clearstatcache(true, $session);
    $response = [$body, $headers, is_file($session) ? file_get_contents($session) : '', "Cookie: EIGHTWEST_RMM=$sid"];
    ft_check(rename_clean($response), 'private POST response');
    return $response;
}

function rename_poll(int $agent): ?array
{
    [$code, $wire, $headers] = ft_test_http('jobs.php', $agent);
    $reply = json_decode($wire, true, 16, JSON_THROW_ON_ERROR);
    ft_check($code === 200 && ($reply['ok'] ?? false) && array_key_exists('job', $reply), 'poll response');
    $copy = $reply;
    unset($copy['job']['credential']);
    ft_check(rename_clean([$copy, $headers]), 'only claim credential contains secrets');
    return $reply['job'];
}

function rename_clean(array $data): bool
{
    global $marker, $account;
    $text = serialize($data);
    foreach ([$marker, $account, substr($account, 8)] as $needle) {
        if (str_contains($text, $needle) || str_contains($text, base64_encode($needle))) return false;
    }
    return true;
}

function rename_private(array $extra = []): bool
{
    global $app;
    $data = [$extra, db()->query('SELECT payload,output FROM jobs')->fetchAll(),
        db()->query('SELECT * FROM audit_log')->fetchAll(), $_SESSION ?? [], ft_test_errors($app)];
    foreach (glob("$app/sess_*") as $file) $data[] = file_get_contents($file);
    return rename_clean($data);
}

function rename_all_tables_private(): bool
{
    // Whole disposable schema, including any new event or notification tables.
    $tables = db()->query('SHOW TABLES')->fetchAll(PDO::FETCH_COLUMN);
    if (!in_array('computer_rename_secrets', $tables, true)) return false;
    foreach ($tables as $table) {
        if ($table === 'computer_rename_secrets') continue;
        if (!preg_match('/^[a-z0-9_]+$/iD', $table)) return false;
        foreach (db()->query("SELECT * FROM $table") as $row) {
            if (!rename_clean($row)) return false;
        }
    }
    $encrypted = 0;
    foreach ([1,2] as $tenant) {
        foreach (tenant_query(db(), 'SELECT * FROM computer_rename_secrets WHERE tenant_id=?', [$tenant], $tenant) as $row) {
            if (!rename_clean([$row['secret_enc']])) return false;
            unset($row['secret_enc']);
            if (!rename_clean($row)) return false;
            $encrypted++;
        }
    }
    return $encrypted > 0 && rename_private();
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
    $before = rename_secret_count();
    [$state, $message, $job] = rename_request(3);
    return $state === 'err' && $job === null && rename_job(3) === null
        && $message === 'This computer is offline. A domain rename needs it online so the password is not kept waiting.'
        && rename_secret_count() === $before;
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
    [$status, $wire, $headers] = ft_test_http("jobs.php?job_id=$id", 2);
    $reply = json_decode($wire, true, 16, JSON_THROW_ON_ERROR);
    return $status === 200 && array_key_exists('job', $reply) && $reply['job'] === null
        && rename_poll(2) === null && rename_secret($id) && rename_job(8)['status'] === 'queued'
        && rename_private([$wire, $headers]);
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
    rename_age($id);
    $claim = rename_poll(10);
    $job = rename_job(10);
    return $claim === null && !rename_secret($id) && $job['status'] === 'expired'
        && $job['output'] === 'The computer did not pick this up within 15 minutes. The password was erased. Try again.'
        && rename_private();
});
rename_case('tampered secret is discarded without delivery', function () {
    $id = rename_queue(11);
    tenant_query(db(), 'UPDATE computer_rename_secrets SET secret_enc=? WHERE job_id=? AND tenant_id=?',
        [random_bytes(64), $id, tenant_require()]);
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
    rename_age($queued, $running);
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
rename_case('maximum account and password survive storage and pickup', function () use ($admin) {
    $account = str_repeat("\u{1F600}", 256);
    $password = str_repeat('x', 256);
    [$state, , $id] = cr_request(db(), rename_agent(17, true), $admin, 'FRONT-2', true, $account, $password, time());
    if ($state !== 'ok' || !rename_secret($id)) return false;
    $claim = rename_poll(17);
    return $claim['id'] == $id && $claim['credential'] === compact('account', 'password') && !rename_secret($id);
});
foreach ([['', $marker], [str_repeat("\u{1F600}", 257), $marker], [$account, ''], [$account, str_repeat('x', 257)]] as $n=>[$userName, $passphrase]) {
    rename_case("invalid credential length $n rejected without writes", function () use ($admin, $userName, $passphrase, $n) {
        $before = rename_secret_count();
        [$state, , $job] = cr_request(db(), rename_agent(18 + $n, true), $admin, 'FRONT-2', true, $userName, $passphrase, time());
        return $state === 'err' && $job === null && rename_job(18 + $n) === null
            && rename_secret_count() === $before;
    });
}
function rename_claim(PDO $pdo, array $job, int $now): array
{
    $pdo->beginTransaction();
    try {
        $result = cr_claim_secret($pdo, $job, $now);
        $pdo->commit();
        return $result;
    } finally {
        if ($pdo->inTransaction()) $pdo->rollBack();
    }
}

function rename_denied(array $claim): bool
{
    return $claim['ok'] === false && array_key_exists('credential', $claim) && $claim['credential'] === null
        && trim((string)$claim['reason']) !== '' && rename_clean([$claim]);
}

rename_case('secret insert failure rolls back POST and does not refill the next page', function () {
    db()->prepare('INSERT INTO inventory (agent_id, data_json) VALUES (22, ?)')
        ->execute(['{"system":{"join":"hybrid"}}']);
    $before = rename_secret_count();
    db()->exec("CREATE TRIGGER refuse_rename BEFORE INSERT ON computer_rename_secrets
        FOR EACH ROW SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='injected insert failure'");
    try {
        $response = rename_post(22, 3);
    } finally {
        db()->exec('DROP TRIGGER refuse_rename');
    }
    [$status, $html, $headers] = ft_test_request('agent.php?id=22', 'GET', null, [$response[3]]);
    return rename_job(22) === null && rename_secret_count() === $before
        && str_contains($response[2], 'mp_flash|') && str_contains($response[2], '"err"')
        && str_contains($response[2], 'Could not queue the rename. Try again.')
        && $status === 200 && str_contains($html, 'Could not queue the rename. Try again.')
        && preg_match('/<input\b[^>]*\bname="domain"[^>]*>/i', $html, $domain)
        && preg_match('/\schecked\b/i', $domain[0])
        && preg_match('/<input\b[^>]*\bname="password"[^>]*>/i', $html, $field)
        && !preg_match('/\bvalue="[^"]+"/i', $field[0])
        && rename_private([$response, $headers, $html]);
});
foreach ([900=>23, 901=>24] as $age=>$agent) {
    rename_case("exact expiry boundary at $age seconds", function () use ($age, $agent, $account, $marker) {
        $id = rename_queue($agent);
        $created = tenant_query(db(), 'SELECT UNIX_TIMESTAMP(created_at) FROM computer_rename_secrets
            WHERE tenant_id=? AND job_id=?', [tenant_require(), $id])->fetchColumn();
        $claim = rename_claim(db(), rename_job($agent), (int)$created + $age);
        if (rename_secret($id)) return false;
        return $age === 900
            ? $claim['ok'] && $claim['credential'] === ['account'=>$account, 'password'=>$marker]
            : rename_denied($claim) && $claim['reason'] === 'The computer did not pick this up within 15 minutes. The password was erased. Try again.';
    });
}
rename_case('owner by-id wake cannot consume or start polling-only rename', function () use ($account, $marker) {
    $id = rename_queue(25);
    [$code, $wire, $headers] = ft_test_http("jobs.php?job_id=$id", 25);
    $reply = json_decode($wire, true, 16, JSON_THROW_ON_ERROR);
    return $code === 200 && array_key_exists('job', $reply) && $reply['job'] === null && $reply['reason'] === 'polling_required'
        && rename_clean([$wire, $headers])
        && rename_job(25)['status'] === 'queued' && rename_secret($id)
        && rename_poll(25)['credential'] === ['account'=>$account, 'password'=>$marker]
        && !rename_secret($id) && rename_poll(25) === null;
});
rename_case('a different tenant cannot consume or erase a known job credential', function () use ($marker, $account) {
    $id = rename_queue(26);
    $job = rename_job(26);
    $owner = (int)rename_agent(26)['tenant_id'];
    if ((int)tenant_query(db(), 'SELECT tenant_id FROM computer_rename_secrets WHERE job_id=? AND tenant_id=?',
        [$id, $owner])->fetchColumn() !== $owner) return false;
    tenant_unbind();
    try {
        $foreign = tenant_scope(2, fn() => rename_claim(db(), $job, time()));
    } finally {
        tenant_bind(1);
    }
    return rename_denied($foreign) && rename_secret($id)
        && rename_poll(26)['credential'] === ['account'=>$account, 'password'=>$marker];
});
rename_case('tenant mismatch in storage fails the owning poll', function () {
    $id = rename_queue(27);
    tenant_query(db(), 'UPDATE computer_rename_secrets SET tenant_id=2 WHERE job_id=? AND tenant_id=?', [$id, 1]);
    return rename_poll(27) === null && rename_job(27)['status'] === 'error';
});
foreach ([28,29] as $agent) {
    rename_case("simultaneous claim, first connection $agent", function () use ($agent, $db, $account, $marker) {
        $id = rename_queue($agent);
        $job = rename_job($agent);
        [$first, $second] = $agent === 28 ? [db(), $db] : [$db, db()];
        $second->exec('SET SESSION innodb_lock_wait_timeout=1');
        $first->beginTransaction();
        try {
            $won = cr_claim_secret($first, $job, time());
            if (!$won['ok'] || $won['credential'] !== ['account'=>$account, 'password'=>$marker]) return false;
            try {
                if (!rename_denied(rename_claim($second, $job, time()))) return false;
            } catch (PDOException $e) {
                if (($e->errorInfo[1] ?? 0) !== 1205) throw $e;
            }
            $first->commit();
        } finally {
            if ($first->inTransaction()) $first->rollBack();
            $second->exec('SET SESSION innodb_lock_wait_timeout=DEFAULT');
        }
        return !rename_secret($id) && rename_denied(rename_claim($second, $job, time()));
    });
}
rename_case('request sweeps stale queued rename before checking duplicates', function () {
    $old = rename_queue(30);
    rename_age($old);
    $new = rename_queue(30);
    return $old !== $new && !rename_secret($old) && rename_secret($new)
        && li_test_row(db(), 'SELECT status FROM jobs WHERE id=?', [$old])['status'] === 'expired';
});
rename_case('running blocks the next rename, done releases it', function () {
    $id = rename_queue(32);
    if (rename_poll(32)['id'] != $id) return false;
    [$state, , $second] = rename_request(32);
    if ($state !== 'err' || $second !== null || rename_job(32)['id'] != $id) return false;
    db()->prepare("UPDATE jobs SET status='done',finished_at=UTC_TIMESTAMP() WHERE id=?")->execute([$id]);
    return rename_queue(32) !== $id;
});
rename_case('inventory endpoint syncs once, preserves the display name and ignores bad names', function () {
    foreach (['FRONT-2','FRONT-2','bad.name'] as $name) {
        [$status, $body, $headers] = ft_test_http('inventory.php', 31, json_encode(['system'=>['hostname'=>$name]]),
            ['Content-Type: application/json']);
        $agent = rename_agent(31);
        if ($status !== 200 || !(json_decode($body, true)['ok'] ?? false) || !rename_clean([$body, $headers])
            || $agent['hostname'] !== 'FRONT-2'
            || $agent['display_name'] !== 'Front desk' || (int)db()->query("SELECT COUNT(*) FROM audit_log
                WHERE action='computer_hostname_changed' AND tenant_id=1 AND agent_id=31")->fetchColumn() !== 1) return false;
    }
    return true;
});
rename_case('non-staff role cannot request a rename', function () use ($admin, $account, $marker) {
    [$state, , $job] = cr_request(db(), rename_agent(33, true), ['role'=>'viewer'] + $admin, 'FRONT-2',
        true, $account, $marker, time());
    return $state === 'err' && $job === null && rename_job(33) === null;
});
function rename_both_counts(): array
{
    return array_map(static fn(int $owner) => (int)tenant_query(db(),
        'SELECT COUNT(*) FROM computer_rename_secrets WHERE tenant_id=?', [$owner], $owner)->fetchColumn(), [1,2]);
}
rename_case('foreign administrator receives 404 and no job', function () {
    $before = rename_both_counts();
    $response = rename_post(2, 1, true);
    return rename_job(2) === null && rename_both_counts() === $before && rename_private($response);
});
rename_case('direct foreign computer request is refused', function () {
    $before = rename_both_counts();
    [$state, , $id] = rename_request(2);
    return $state === 'err' && $id === null && rename_job(2) === null && rename_both_counts() === $before;
});
rename_case('invalid UTF-8 cannot enter a claim', function () use ($admin, $account) {
    $before = rename_both_counts();
    [$state, , $id] = cr_request(db(), rename_agent(34, true), $admin, 'FRONT-2', true, $account, "\xff", time());
    return $state === 'err' && $id === null && rename_job(34) === null && rename_both_counts() === $before;
});
rename_case('inventory does not wait on the shared enrollment key', function () use ($db) {
    $db->exec("INSERT INTO enrollment_keys(id,client_id,key_value,name_prefix) VALUES(1,1,REPEAT('a',64),'LAB-')");
    $db->exec("UPDATE agents SET enroll_key_id=1, display_name='LAB-OLD' WHERE id=37");
    $db->beginTransaction();
    try {
        $db->query('SELECT id FROM enrollment_keys WHERE id=1 FOR UPDATE')->fetch();
        db()->exec('SET SESSION innodb_lock_wait_timeout=1');
        foreach (['OLD','NEW'] as $name) {
            mp_inventory_store(db(), rename_agent(37), 1, ['system'=>['hostname'=>$name]]);
            if (rename_agent(37)['display_name'] !== 'LAB-' . $name) return false;
        }
        return true;
    } finally {
        $db->rollBack();
        db()->exec('SET SESSION innodb_lock_wait_timeout=DEFAULT');
    }
});
rename_case('realtime receipts and by-id claims never handle a rename', function () use ($settings, $account, $marker) {
    $id = rename_queue(38);
    $path = 'api/svc/job_result.php';
    $key = $settings['service_secret'];
    foreach (['queued','running','done','error','expired'] as $state) {
        if ($state !== 'queued') db()->prepare("UPDATE jobs SET status=?, delivered_via='realtime', picked_at=NOW() WHERE id=?")
            ->execute([$state, $id]);
        $before = rename_job(38);
        $secret = static fn() => tenant_query(db(), 'SELECT * FROM computer_rename_secrets WHERE tenant_id=? AND job_id=?',
            [1, $id])->fetch(PDO::FETCH_ASSOC);
        $row = $secret();
        [$code, $wire, $headers] = ft_test_http("jobs.php?job_id=$id", 38);
        $claim = json_decode($wire, true, 16, JSON_THROW_ON_ERROR);
        if ($code !== 200 || !array_key_exists('job', $claim) || $claim['job'] !== null
            || $claim['reason'] !== 'polling_required' || !rename_clean([$wire, $headers])
            || !$row || $secret() !== $row || rename_job(38) !== $before) return false;
        $body = json_encode(['agent_id'=>38, 'tenant_id'=>1, 'job_id'=>$id, 'status'=>'done',
            'exit_code'=>0, 'output'=>$account . ' ' . $marker], JSON_THROW_ON_ERROR);
        $now = time();
        $nonce = bin2hex(random_bytes(18));
        $sig = hash_hmac('sha256', "POST\n/$path\n$now\n$nonce\n" . hash('sha256', $body), $key);
        [$status, $reply, $headers] = ft_test_request($path, 'POST', $body, ['Content-Type: application/json',
            "X-Milepost-Service: $key", "X-Milepost-Timestamp: $now", "X-Milepost-Nonce: $nonce", "X-Milepost-Sign: $sig"]);
        if ($status !== 409 || (json_decode($reply, true)['error'] ?? '') !== 'Polling result required'
            || $secret() !== $row || rename_job(38) !== $before || !rename_private([$reply, $headers])) return false;
    }
    return true;
});
rename_case('withdrawn capability refuses the poll and erases the secret', function () {
    $id = rename_queue(35);
    db()->exec("UPDATE agents SET capabilities_json='[]' WHERE id=35");
    return rename_poll(35) === null && !rename_secret($id) && rename_job(35)['status'] === 'expired';
});
rename_case('a faulty agent cannot echo credentials into a rename receipt', function () use ($account, $marker) {
    $id = rename_queue(36);
    if (rename_poll(36)['id'] != $id) return false;
    [$code, $body, $headers] = ft_test_http('jobs.php', 36, json_encode([
        'job_id'=>$id, 'status'=>'error', 'exit_code'=>1326, 'output'=>$account . ' ' . $marker
    ], JSON_THROW_ON_ERROR), ['Content-Type: application/json']);
    $job = rename_job(36);
    return $code === 200 && (json_decode($body, true)['ok'] ?? false) && $job['status'] === 'error'
        && $job['output'] === 'The domain account or password was not accepted.'
        && rename_private([$body, $headers]);
});
foreach ([
    [0, 'Renamed to FRONT-2. It takes effect at the next restart.'],
    [5, 'Access was denied. The account may not be allowed to rename computers in this domain.'],
    [1326, 'The domain account or password was not accepted.'],
    [52, 'That computer name is already in use. Windows code 52.'],
    [2224, 'That computer name is already in use. Windows code 2224.'],
    [1355, 'The domain controller could not be reached. Windows code 1355.'],
    [98765, 'The computer could not be renamed. Windows code 98765.'],
    [0, 'The computer could not be renamed.'],
    [null, 'The computer could not be renamed.'],
    [0, null],
] as $index=>[$exit, $sentence]) {
    $agentId = 39 + $index;
    $status = $index === 0 || $sentence === null ? 'done' : 'error';
    rename_case("poll receipt $status " . ($exit ?? 'absent') . ($sentence === null ? ' malformed name' : ''),
        function () use ($agentId, $account, $marker, $status, $exit, $sentence) {
            $id = rename_queue($agentId);
            if (rename_poll($agentId)['id'] != $id) return false;
            if ($sentence === null) db()->prepare('UPDATE jobs SET payload=? WHERE id=?')
                ->execute(['{"new_name":"bad.name","domain":true}', $id]);
            $before = rename_job($agentId);
            $receipt = ['job_id'=>$id, 'status'=>$status, 'output'=>$marker . ' ' . $account];
            if ($exit !== null) $receipt['exit_code'] = $exit;
            [$code, $body, $headers] = ft_test_http('jobs.php', $agentId, json_encode($receipt, JSON_THROW_ON_ERROR),
                ['Content-Type: application/json']);
            $job = rename_job($agentId);
            if (!rename_private([$body,$headers])) return false;
            if ($sentence === null) return $code === 503 && $job === $before;
            return $code === 200 && (json_decode($body, true)['ok'] ?? false)
                && $job['status'] === $status && $job['output'] === $sentence;
        });
}
rename_case('no password in retained data, sessions or captured logs after claims and refusals', fn() => rename_private());
rename_case('no raw or base64 credential in any stored column', fn() => rename_all_tables_private());
echo "\nComputer rename MySQL: $pass passed, $fail failed\n";
exit($fail === 0 ? 0 : 1);
