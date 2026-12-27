<?php
/** CI-only PR 1 storage proof using real MySQL, actual SQL and synthetic rows. No job is executed. */
declare(strict_types=1);
require_once __DIR__ . '/sql_file.php';
require_once __DIR__ . '/../lib/script_runs.php';

$host = (string)getenv('MILEPOST_TEST_DB_HOST');
$base = (string)getenv('MILEPOST_TEST_DB_NAME');
if (PHP_SAPI !== 'cli' || getenv('CI') !== 'true' || !in_array($host, ['127.0.0.1', 'localhost'], true)
    || !preg_match('/^milepost_[a-z0-9_]*test[a-z0-9_]*$/D', $base)
    || getenv('MILEPOST_TEST_DB_ALLOW_DROP') !== 'YES') {
    fwrite(STDERR, "Run only in the existing CI MySQL job with its disposable test settings.\n");
    exit(2);
}
$suffix = bin2hex(random_bytes(6));
$upgradeName = 'milepost_script_run_upgrade_test_' . $suffix;
$freshName = 'milepost_script_run_fresh_test_' . $suffix;
$port = (int)(getenv('MILEPOST_TEST_DB_PORT') ?: 3306);
$user = (string)getenv('MILEPOST_TEST_DB_USER');
$pass = (string)getenv('MILEPOST_TEST_DB_PASS');
$opts = [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
    PDO::ATTR_EMULATE_PREPARES => false];
$admin = new PDO("mysql:host=$host;port=$port;charset=utf8mb4", $user, $pass, $opts);
$ownedSchemas = [];
$root = sys_get_temp_dir() . '/mp-script-run-test-' . $suffix;
if (!mkdir($root . '/lib', 0700, true) || !mkdir($root . '/config', 0700)) throw new RuntimeException('Fixture directory failed');
$checks = 0;
function sr_mysql_check(bool $ok, string $label): void
{
    global $checks;
    if (!$ok) throw new RuntimeException($label);
    $checks++;
}
function sr_mysql_refuses(callable $call, int $number, string $label): void
{
    try { $call(); } catch (PDOException $e) {
        sr_mysql_check((int)($e->errorInfo[1] ?? 0) === $number, $label . ' (expected driver error)');
        return;
    }
    throw new RuntimeException('Expected database refusal: ' . $label);
}
try {
    foreach ([$upgradeName, $freshName] as $name) {
        $admin->exec("CREATE DATABASE `$name` CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci");
        $ownedSchemas[] = $name;
    }
    $pdo = new PDO("mysql:host=$host;port=$port;dbname=$upgradeName;charset=utf8mb4", $user, $pass, $opts);
    $fresh = new PDO("mysql:host=$host;port=$port;dbname=$freshName;charset=utf8mb4", $user, $pass, $opts);
    foreach ([$pdo, $fresh] as $connection) $connection->exec("SET time_zone='+00:00'");
    $migration = mp_test_migration('2026-11-15_multi_computer_script_runs.sql');
    $schemaSource = file_get_contents(__DIR__ . '/../db/schema.sql');
    if (!is_string($schemaSource)) throw new RuntimeException('Missing schema');

    // Actual base schema, with only this slice's additions removed, represents an old install.
    // The prerequisite tenants/scripts CREATEs are the exact historical migration definitions.
    foreach (mp_test_sql_statements($schemaSource) as $statement) {
        if (preg_match('/CREATE TABLE IF NOT EXISTS script_run(?:s|_targets)\s*\(/', $statement)) continue;
        if (preg_match('/CREATE TABLE IF NOT EXISTS jobs\s*\(/', $statement)) {
            $statement = preg_replace('/^  (?:script_run_id INT UNSIGNED NULL,|UNIQUE KEY uq_jobs_script_run_agent .*|KEY idx_jobs_script_run_status .*|-- Multi-computer scripts:.*|launch       JSON NULL,|-- How the Agent started a PowerShell job:.*)\n/m', '', $statement);
        }
        $pdo->exec($statement);
    }
    $pdo->exec("INSERT INTO tenants (id,slug,name) VALUES (1,'synthetic-one','Synthetic one'), (2,'synthetic-two','Synthetic two')");
    $pdo->exec("INSERT INTO users (id,username,password_hash) VALUES (7,'synthetic-admin','fixture-only'), (8,'synthetic-other','fixture-only')");
    $pdo->exec("INSERT INTO clients (id,name) VALUES (2,'Synthetic client')");
    $pdo->exec("INSERT INTO agents (id,client_id,agent_uid,auth_token_hash) VALUES (1,2,'synthetic-device-one',REPEAT('c',64)), (2,2,'synthetic-device-two',REPEAT('d',64))");
    $pdo->exec("INSERT INTO scripts (id,name,body) VALUES (3,'Synthetic script','Write-Output fixture')");
    $pdo->exec("INSERT INTO jobs (agent_id,created_by,job_type,payload,status,exit_code,output) VALUES
        (1,7,'powershell',REPEAT('p',65536),'done',0,REPEAT('o',262144)),
        (1,7,'cmd','echo fixture','queued',NULL,NULL)");
    $before = $pdo->query('SELECT * FROM jobs ORDER BY id')->fetchAll();
    $enumBefore = $pdo->query("SHOW COLUMNS FROM jobs WHERE Field IN ('status','job_type')")->fetchAll();
    sr_mysql_check(count($before) === 2 && strlen($before[0]['output']) === 262144, 'populated legacy history including large output');
    sr_mysql_check((int)$pdo->query("SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='jobs' AND COLUMN_NAME='script_run_id'")->fetchColumn() === 0, 'pre-migration has no link column');
    sr_mysql_check(!defined('APP_ROOT') && (int)$pdo->query("SELECT COUNT(*) FROM jobs WHERE status='queued'")->fetchColumn() === 1, 'helper include before migration leaves legacy queries usable');
    $pdo->exec('SET SESSION lock_wait_timeout=17');
    mp_test_execute_sql_file($pdo, $migration);
    sr_mysql_check((int)$pdo->query('SELECT @@SESSION.lock_wait_timeout')->fetchColumn() === 17, 'migration restores timeout');
    $after = $pdo->query('SELECT * FROM jobs ORDER BY id')->fetchAll();
    foreach ($after as &$row) {
        sr_mysql_check($row['script_run_id'] === null, 'legacy association defaults NULL');
        unset($row['script_run_id']);
    }
    unset($row);
    sr_mysql_check($before === $after, 'existing payload/output/status/exit and timestamps preserved');
    sr_mysql_check($enumBefore === $pdo->query("SHOW COLUMNS FROM jobs WHERE Field IN ('status','job_type')")->fetchAll(), 'job enums unchanged');

    $definitions = static function (PDO $db): array {
        $result = [];
        foreach (['script_runs','script_run_targets','jobs'] as $table) {
            // Compare semantic definitions, not SHOW CREATE ordering: ALTER appends indexes,
            // while a fresh CREATE can list the same keys in a different order.
            $columns = $db->prepare('SELECT COLUMN_NAME,ORDINAL_POSITION,COLUMN_TYPE,IS_NULLABLE,COLUMN_DEFAULT,
                CHARACTER_SET_NAME,COLLATION_NAME,EXTRA,GENERATION_EXPRESSION FROM information_schema.COLUMNS
                WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=? ORDER BY ORDINAL_POSITION');
            $columns->execute([$table]);
            $indexes = $db->prepare('SELECT INDEX_NAME,NON_UNIQUE,SEQ_IN_INDEX,COLUMN_NAME,COLLATION,SUB_PART,
                INDEX_TYPE,IS_VISIBLE,EXPRESSION FROM information_schema.STATISTICS
                WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=? ORDER BY INDEX_NAME,SEQ_IN_INDEX');
            $indexes->execute([$table]);
            $fks = $db->prepare('SELECT k.CONSTRAINT_NAME,k.COLUMN_NAME,k.ORDINAL_POSITION,
                k.REFERENCED_TABLE_NAME,k.REFERENCED_COLUMN_NAME,r.UPDATE_RULE,r.DELETE_RULE
                FROM information_schema.KEY_COLUMN_USAGE k JOIN information_schema.REFERENTIAL_CONSTRAINTS r
                  ON r.CONSTRAINT_SCHEMA=k.CONSTRAINT_SCHEMA AND r.CONSTRAINT_NAME=k.CONSTRAINT_NAME
                WHERE k.TABLE_SCHEMA=DATABASE() AND k.TABLE_NAME=? ORDER BY k.CONSTRAINT_NAME,k.ORDINAL_POSITION');
            $fks->execute([$table]);
            $engine = $db->prepare('SELECT ENGINE,TABLE_COLLATION FROM information_schema.TABLES
                WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=?');
            $engine->execute([$table]);
            $result[$table] = [$columns->fetchAll(),$indexes->fetchAll(),$fks->fetchAll(),$engine->fetch()];
        }
        return $result;
    };
    mp_test_execute_sql_file($pdo, mp_test_migration('2026-12-26_job_launch.sql'));   // the later column of jobs
    $installed = $definitions($pdo);
    mp_test_execute_sql_file($pdo, $migration);
    sr_mysql_check($definitions($pdo) === $installed && $pdo->query('SELECT * FROM jobs ORDER BY id')->fetchAll() !== [], 'rerun preserves definitions and populated history');
    mp_test_execute_sql($fresh, $schemaSource);
    $freshBefore = $definitions($fresh);
    mp_test_execute_sql_file($fresh, $migration);
    sr_mysql_check($definitions($fresh) === $freshBefore, 'fresh schema needs no migration definition change');
    sr_mysql_check($definitions($fresh) === $installed, 'fresh and upgraded storage definitions match exactly');

    // Interrupted application after column append and after either index is resumable.
    $fresh->exec('ALTER TABLE jobs DROP INDEX uq_jobs_script_run_agent, DROP INDEX idx_jobs_script_run_status');
    mp_test_execute_sql_file($fresh, $migration);
    sr_mysql_check($definitions($fresh) === $freshBefore, 'column-only interruption resumes');
    foreach (['uq_jobs_script_run_agent','idx_jobs_script_run_status'] as $index) {
        $fresh->exec("ALTER TABLE jobs DROP INDEX `$index`");
        mp_test_execute_sql_file($fresh, $migration);
        sr_mysql_check($definitions($fresh) === $freshBefore, 'one-index interruption resumes');
    }
    $fresh->exec('ALTER TABLE jobs DROP INDEX uq_jobs_script_run_agent, ADD KEY uq_jobs_script_run_agent (agent_id)');
    $fresh->exec('SET SESSION lock_wait_timeout=19');
    sr_mysql_refuses(fn() => mp_test_execute_sql_file($fresh,$migration), 1644, 'mismatched existing index is refused');
    sr_mysql_check((int)$fresh->query('SELECT @@SESSION.lock_wait_timeout')->fetchColumn() === 19, 'timeout restored on migration error');
    $fresh->exec('ALTER TABLE jobs DROP INDEX uq_jobs_script_run_agent');
    mp_test_execute_sql_file($fresh,$migration);
    sr_mysql_check($definitions($fresh) === $freshBefore, 'repairing drift permits repeat apply');
    $fresh->exec('ALTER TABLE jobs DROP INDEX uq_jobs_script_run_agent, DROP INDEX idx_jobs_script_run_status, MODIFY script_run_id BIGINT UNSIGNED NULL');
    sr_mysql_refuses(fn() => mp_test_execute_sql_file($fresh,$migration), 1644, 'wrong link-column type refused');
    $fresh->exec('ALTER TABLE jobs MODIFY script_run_id INT UNSIGNED NULL');
    mp_test_execute_sql_file($fresh,$migration);
    sr_mysql_check($definitions($fresh) === $freshBefore, 'correcting column resumes index additions');

    $fkRows = $pdo->query("SELECT TABLE_NAME,COLUMN_NAME,REFERENCED_TABLE_NAME,REFERENCED_COLUMN_NAME
        FROM information_schema.KEY_COLUMN_USAGE WHERE TABLE_SCHEMA=DATABASE() AND REFERENCED_TABLE_NAME IS NOT NULL
        AND TABLE_NAME IN ('script_runs','script_run_targets','jobs')")->fetchAll();
    sr_mysql_check(count(array_filter($fkRows, static fn($r) => $r['TABLE_NAME']==='jobs' && $r['COLUMN_NAME']==='script_run_id')) === 0, 'no copying jobs-parent FK');
    $targetFks = array_values(array_filter($fkRows, static fn($r) => $r['TABLE_NAME']==='script_run_targets'));
    sr_mysql_check(count($targetFks) === 2 && array_unique(array_column($targetFks,'REFERENCED_TABLE_NAME')) === ['script_runs'], 'targets have only composite parent-tenant FK');
    $indexes = $pdo->query('SHOW INDEX FROM script_run_targets')->fetchAll();
    $indexNames = array_unique(array_column($indexes,'Key_name'));
    foreach (['PRIMARY','uq_script_run_targets_job','idx_script_run_targets_parent_tenant','idx_script_run_targets_agent_state',
        'idx_script_run_targets_tenant_slot','idx_script_run_targets_tenant_sent','idx_script_run_targets_run_state'] as $index) {
        sr_mysql_check(in_array($index,$indexNames,true), 'target access index installed');
    }

    // Load actual bootstrap/audit and tenancy code with only a synthetic private config.
    $fixtureLibs = ['bootstrap.php','tenancy.php','westy_recipe_allow.php','script_catalog_pins.php','automation_approval.php'];
    foreach ($fixtureLibs as $file) {
        if (!copy(__DIR__ . '/../lib/' . $file,$root . '/lib/' . $file)) throw new RuntimeException('Fixture source copy failed');
    }
    file_put_contents($root . '/config/config.php', '<?php return ' . var_export(['tenancy'=>['mode'=>'pool']], true) . ';');
    require_once $root . '/lib/bootstrap.php';
    require_once $root . '/lib/tenancy.php';
    $fresh->beginTransaction();
    try {
        tenant_scope(1,static fn() => script_run_audit($fresh,7,null,'created',['run_id'=>1]));
        throw new LogicException('Tenant-less audit accepted');
    } catch (RuntimeException $e) {
        sr_mysql_check($e->getMessage() === 'tenant-aware audit storage unavailable', 'missing audit tenant column refuses');
    } finally { $fresh->rollBack(); }
    $pdo->exec('ALTER TABLE audit_log ADD COLUMN tenant_id INT UNSIGNED NOT NULL');
    $actor = script_run_actor_snapshot(1,['id'=>7,'tenant_id'=>1,'is_active'=>1,'role'=>'admin','full_name'=>'Synthetic admin']);
    $fp = str_repeat('a',64);
    $script = script_run_script_snapshot(1,['id'=>3,'tenant_id'=>1,'name'=>'Synthetic script','description'=>'Fixture only',
        'version'=>1,'language'=>'powershell','platform'=>'windows','risk_level'=>'low','body'=>'Write-Output fixture'],
        ['id'=>9,'tenant_id'=>1,'subject_type'=>'script','subject_id'=>3,'decision'=>'approved','fingerprint'=>$fp,
            'decided_by'=>7,'decided_at'=>'2026-11-15 10:00:00','approver_name'=>'Synthetic approver'],$fp);
    $target = script_run_target_snapshot(1,['id'=>1,'tenant_id'=>1,'client_id'=>2,'agent_uid'=>'synthetic-device-one',
        'hostname'=>'Synthetic PC','auth_token_hash'=>str_repeat('c',64)],'Synthetic client');
    $requestHash = script_run_request_sha256($script,[$target],[]);
    $key = '01234567-89ab-4def-8123-456789abcdef';
    // Test-only insertion fixtures: PR 1 intentionally provides no production create service.
    $insertRun = static function (int $tenant, int $person, string $requestKey) use ($pdo,$actor,$script,$requestHash): int {
        $who = array_replace($actor,['tenant_id'=>$tenant,'id'=>$person]);
        $values = array_merge($script,['tenant_id'=>$tenant,'created_by'=>$person,'creator_snapshot_json'=>script_run_canonical_json($who),
            'request_key'=>$requestKey,'request_sha256'=>$requestHash,'selection_json'=>'{}','target_count'=>1,
            'offline_policy'=>'wait','phase'=>'all','expires_at'=>'2026-11-16 10:00:00',
            'admission_actor_id'=>$person,'admission_actor_json'=>script_run_canonical_json($who)]);
        $pdo->prepare('INSERT INTO script_runs (' . implode(',',array_keys($values)) . ') VALUES (' . implode(',',array_fill(0,count($values),'?')) . ')')->execute(array_values($values));
        return (int)$pdo->lastInsertId();
    };
    $insertTarget = static function (int $run, int $tenant, int $agent, ?int $job=null) use ($pdo,$target): void {
        $values = array_replace($target,['run_id'=>$run,'tenant_id'=>$tenant,'agent_id'=>$agent,'job_id'=>$job]);
        $pdo->prepare('INSERT INTO script_run_targets (' . implode(',',array_keys($values)) . ') VALUES (' . implode(',',array_fill(0,count($values),'?')) . ')')->execute(array_values($values));
    };
    $pdo->beginTransaction();
    $run1 = $insertRun(1,7,$key);
    $insertTarget($run1,1,1);
    tenant_scope(1,static fn() => script_run_audit($pdo,7,null,'created',['run_id'=>$run1,'selected'=>1]));
    $pdo->commit();
    $run2 = $insertRun(2,8,$key);
    $insertTarget($run2,2,2);
    sr_mysql_check($run1 !== $run2, 'same key is independent across tenants');
    sr_mysql_refuses(fn() => $insertRun(1,7,$key),1062,'duplicate tenant request key');
    sr_mysql_refuses(fn() => $insertTarget($run1,1,1),1062,'duplicate run/agent target');
    sr_mysql_refuses(fn() => $insertTarget($run1,2,2),1452,'cross-tenant target parent');
    $found = tenant_scope(1,static fn() => script_run_find_request($pdo,$key));
    sr_mysql_check((int)$found['id'] === $run1 && script_run_idempotency_matches($found,1,7,$key,$requestHash), 'scoped key lookup and accepted ownership');
    sr_mysql_check(!script_run_idempotency_matches($found,1,8,$key,$requestHash), 'same-key different actor cannot adopt');
    sr_mysql_check(!script_run_idempotency_matches($found,1,7,$key,str_repeat('b',64)), 'same-key different material cannot adopt');
    sr_mysql_check((int)tenant_scope(2,static fn() => script_run_find_request($pdo,$key))['id'] === $run2, 'second tenant sees its own key');
    sr_mysql_check(tenant_scope(2,static fn() => script_run_find_target($pdo,$run1,1)) === null, 'foreign target is not visible');
    sr_mysql_check((int)tenant_scope(1,static fn() => script_run_find_target($pdo,$run1,1))['agent_id'] === 1, 'own target read');
    try { script_run_find_request($pdo,$key); throw new RuntimeException('Missing tenant accepted'); }
    catch (TenantScopeMissing $e) { sr_mysql_check(true,'missing scope refuses read'); }
    sr_mysql_check((int)$pdo->query("SELECT COUNT(*) FROM audit_log WHERE tenant_id=1 AND action='script_run_created'")->fetchColumn() === 1, 'required audit committed on same connection');

    // A failed real audit must let the caller roll back parent and targets, without a global db().
    $pdo->exec("CREATE TRIGGER sr_test_audit_failure BEFORE INSERT ON audit_log FOR EACH ROW SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='synthetic audit failure'");
    $pdo->beginTransaction();
    $aborted = $insertRun(1,7,'11234567-89ab-4def-8123-456789abcdef');
    $insertTarget($aborted,1,1);
    sr_mysql_refuses(fn() => tenant_scope(1,static fn() => script_run_audit($pdo,7,null,'created',['run_id'=>$aborted])),1644,'audit failure propagates');
    $pdo->rollBack();
    sr_mysql_check((int)$pdo->query("SELECT COUNT(*) FROM script_runs WHERE id=$aborted")->fetchColumn() === 0
        && (int)$pdo->query("SELECT COUNT(*) FROM script_run_targets WHERE run_id=$aborted")->fetchColumn() === 0, 'failed audit rolls back all fixture state');
    $pdo->exec('DROP TRIGGER sr_test_audit_failure');
    $insertChild = $pdo->prepare("INSERT INTO jobs (agent_id,created_by,job_type,payload,script_run_id) VALUES (1,7,'powershell','fixture',?)");
    $insertChild->execute([$run1]); $jobId = (int)$pdo->lastInsertId();
    $pdo->prepare("UPDATE script_run_targets SET job_id=?,state='succeeded',job_status='done',exit_code=0 WHERE run_id=? AND agent_id=1")->execute([$jobId,$run1]);
    sr_mysql_refuses(fn() => $insertChild->execute([$run1]),1062,'unique child per run/agent');
    sr_mysql_refuses(fn() => $insertTarget($run1,1,2,$jobId),1062,'job cannot belong to two targets');
    $insertChild->execute([null]); $insertChild->execute([null]);
    sr_mysql_check((int)$pdo->query('SELECT COUNT(*) FROM jobs WHERE agent_id=1 AND script_run_id IS NULL')->fetchColumn() === 4, 'NULL-linked legacy jobs remain unrestricted');
    sr_mysql_refuses(fn() => $pdo->exec("DELETE FROM script_runs WHERE id=$run1"),1451,'parent with retained targets cannot be deleted');
    $pdo->exec('DELETE FROM users WHERE id=7');
    $pdo->exec('DELETE FROM scripts WHERE id=3');
    $preserved = $pdo->query("SELECT * FROM script_runs WHERE id=$run1")->fetch();
    sr_mysql_check($preserved['created_by'] === null && $preserved['admission_actor_id'] === null && $preserved['script_id'] === null
        && $preserved['script_body'] === 'Write-Output fixture'
        && json_decode($preserved['creator_snapshot_json'],true)['display_name'] === 'Synthetic admin', 'user/script deletion retains frozen evidence');
    $pdo->exec('DELETE FROM agents WHERE id=1');
    $retained = tenant_scope(1,static fn() => script_run_find_target($pdo,$run1,1));
    sr_mysql_check((int)$retained['job_id'] === $jobId && $retained['state'] === 'succeeded' && (int)$retained['exit_code'] === 0
        && (int)$pdo->query("SELECT COUNT(*) FROM jobs WHERE id=$jobId")->fetchColumn() === 0, 'agent/job cascade does not erase target summary');
    mp_test_execute_sql_file($pdo,$migration);
    sr_mysql_check(tenant_scope(1,static fn() => script_run_find_target($pdo,$run1,1)) === $retained, 'rerun retains historical evidence');
    echo "SCRIPT RUN MYSQL FOUNDATION TESTS PASSED ($checks checks)\n";
} finally {
    if (isset($pdo) && $pdo->inTransaction()) $pdo->rollBack();
    foreach ($ownedSchemas as $name) $admin->exec("DROP DATABASE `$name`");
    // Exact task-created files only; no recursive removal of a computed tree.
    foreach (['config/config.php', ...array_map(static fn($lib) => 'lib/'.$lib, $fixtureLibs ?? [])] as $file) {
        if (is_file($root . '/' . $file)) unlink($root . '/' . $file);
    }
    rmdir($root . '/lib'); rmdir($root . '/config'); rmdir($root);
}
