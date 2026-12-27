<?php
/**
 * MySQL 8 integration proof for the race-sensitive Self-Healing v2 runtime helpers.
 *
 * This test creates and drops only a derived throwaway schema. It never reads application config,
 * production rows, script bodies, job output, credentials, or secrets from the database under test.
 */
declare(strict_types=1);

if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }

/*
 * self_healing.php deliberately accepts the production tenancy seam by function contract. Loading
 * tenancy.php would load the application bootstrap/config, so this disposable test binds one explicit
 * tenant and executes the helper's real, tenant-predicated SQL against the throwaway MySQL schema.
 */
$GLOBALS['mpShv2RuntimeTenant'] = null;

function tenant_require(): int
{
    $tenantId = $GLOBALS['mpShv2RuntimeTenant'] ?? null;
    if (!is_int($tenantId) || $tenantId <= 0) throw new RuntimeException('runtime test tenant is not bound');
    return $tenantId;
}

function tenant_query(PDO $pdo, string $sql, array $params = [], ?int $tenantId = null): PDOStatement
{
    $bound = tenant_require();
    if ($tenantId !== null && $tenantId !== $bound) throw new RuntimeException('runtime test tenant mismatch');
    $statement = $pdo->prepare($sql);
    $statement->execute($params);
    return $statement;
}

function shv2_runtime_bind(int $tenantId): void
{
    if ($tenantId <= 0) throw new InvalidArgumentException('invalid runtime test tenant');
    $GLOBALS['mpShv2RuntimeTenant'] = $tenantId;
}

require_once __DIR__ . '/sql_file.php';

$host = (string)(getenv('MILEPOST_TEST_DB_HOST') ?: '');
$port = (int)(getenv('MILEPOST_TEST_DB_PORT') ?: 3306);
$user = (string)(getenv('MILEPOST_TEST_DB_USER') ?: '');
$password = (string)(getenv('MILEPOST_TEST_DB_PASS') ?: '');
$base = (string)(getenv('MILEPOST_TEST_DB_NAME') ?: '');
$allowDrop = (string)(getenv('MILEPOST_TEST_DB_ALLOW_DROP') ?: '');

if ($host === '' || $user === '' || $base === '' || $allowDrop !== 'YES'
    || preg_match('/^[a-zA-Z0-9_]*test[a-zA-Z0-9_]*$/i', $base) !== 1) {
    fwrite(STDERR, "Self-Healing v2 runtime DB test requires the explicit throwaway test DB environment\n");
    exit(2);
}

$schema = $base . '_self_healing_v2_runtime';
if (preg_match('/^[a-zA-Z0-9_]+$/D', $schema) !== 1 || strlen($schema) > 64) {
    fwrite(STDERR, "derived runtime test schema is unsafe\n");
    exit(2);
}

$quotedSchema = '`' . $schema . '`';
// The native receipt lookup loads the desktop library. Keep its tenancy include on the
// explicit test binding above, without loading application configuration.
$fixtureLib = sys_get_temp_dir() . '/mp-shv2-' . bin2hex(random_bytes(8));
if (!mkdir($fixtureLib, 0700)) throw new RuntimeException('Cannot stage self-healing fixture');
register_shutdown_function(static function () use ($fixtureLib): void {
    foreach (glob($fixtureLib . '/*.php') as $file) unlink($file);
    rmdir($fixtureLib);
});
foreach (glob(__DIR__ . '/../lib/*.php') as $file) {
    if (in_array(basename($file), ['tenancy.php', 'bootstrap.php'], true)) continue;
    if (!copy($file, $fixtureLib . '/' . basename($file))) throw new RuntimeException('Cannot stage fixture library');
}
file_put_contents($fixtureLib . '/tenancy.php', "<?php // Bound by the runtime fixture.\n");
file_put_contents($fixtureLib . '/bootstrap.php', "<?php // No application config in this fixture.\n");
require_once $fixtureLib . '/self_healing.php';
$serverDsn = "mysql:host=$host;port=$port;charset=utf8mb4";
$passCount = 0;
$failCount = 0;

function shv2_runtime_test(string $name, bool $ok): void
{
    global $passCount, $failCount;
    if ($ok) { $passCount++; echo "ok $name\n"; }
    else { $failCount++; echo "FAIL $name\n"; }
}

function shv2_runtime_rollback(PDO $pdo): void
{
    if ($pdo->inTransaction()) $pdo->rollBack();
}

/** Canonical exact-disk policy used by the synthetic chains. */
function shv2_runtime_policy(int $automationId, int $failureLimit = 2): array
{
    return [
        'automation_id' => $automationId,
        'match_rule_key' => 'disk_pct:C:',
        'match_metric_key' => 'disk_pct',
        'match_instance' => 'C:',
        'verification_timeout_min' => 5,
        'circuit_failure_limit' => $failureLimit,
        'circuit_window_min' => 60,
        'tenant_hourly_cap' => 10,
        'eligible_seen_within_min' => 10,
    ];
}

/** One complete, initially eligible automation/agent/alert/job/run lineage. */
function shv2_runtime_seed_chain(
    PDO $pdo,
    int $tenantId,
    int $automationId,
    int $agentId,
    int $alertId,
    int $jobId,
    int $runId,
    string $matchSeverity = 'any',
    string $alertSeverity = 'warning',
    int $failureLimit = 2
): void {
    $createdAt = self_healing_v2_utc(time() - 600);
    $pdo->prepare('INSERT INTO agents
        (id,tenant_id,client_id,site_id,group_id,is_archived,isolated) VALUES (?,?,NULL,NULL,NULL,0,0)')
        ->execute([$agentId, $tenantId]);
    $pdo->prepare('INSERT INTO automations (id,tenant_id,match_severity,is_enabled) VALUES (?,?,?,1)')
        ->execute([$automationId, $tenantId, $matchSeverity]);
    $policy = shv2_runtime_policy($automationId, $failureLimit);
    $pdo->prepare('INSERT INTO automation_v2_policies
        (automation_id,match_rule_key,match_metric_key,match_instance,verification_timeout_min,
         circuit_failure_limit,circuit_window_min,tenant_hourly_cap,eligible_seen_within_min)
        VALUES (?,?,?,?,?,?,?,?,?)')->execute([
            $automationId, $policy['match_rule_key'], $policy['match_metric_key'], $policy['match_instance'],
            $policy['verification_timeout_min'], $policy['circuit_failure_limit'], $policy['circuit_window_min'],
            $policy['tenant_hourly_cap'], $policy['eligible_seen_within_min'],
        ]);
    $pdo->prepare("INSERT INTO jobs
        (id,agent_id,job_type,status,exit_code,created_at,picked_at,finished_at)
        VALUES (?,?,'powershell','queued',NULL,?,NULL,NULL)")->execute([$jobId, $agentId, $createdAt]);
    $pdo->prepare("INSERT INTO alerts
        (id,agent_id,rule_key,metric_key,instance,severity,status,opened_at,resolved_at)
        VALUES (?,?,'disk_pct:C:','disk_pct','C:',?,'open',?,NULL)")
        ->execute([$alertId, $agentId, $alertSeverity, $createdAt]);
    $pdo->prepare('INSERT INTO automation_runs
        (id,automation_id,alert_id,agent_id,job_id,created_at) VALUES (?,?,?,?,?,?)')
        ->execute([$runId, $automationId, $alertId, $agentId, $jobId, $createdAt]);
}

/** Add another attempt to an existing automation/agent. */
function shv2_runtime_add_attempt(
    PDO $pdo,
    int $automationId,
    int $agentId,
    int $alertId,
    int $jobId,
    int $runId,
    string $severity = 'warning'
): void {
    $createdAt = self_healing_v2_utc(time() - 600);
    $pdo->prepare("INSERT INTO jobs
        (id,agent_id,job_type,status,exit_code,created_at,picked_at,finished_at)
        VALUES (?,?,'powershell','queued',NULL,?,NULL,NULL)")->execute([$jobId, $agentId, $createdAt]);
    $pdo->prepare("INSERT INTO alerts
        (id,agent_id,rule_key,metric_key,instance,severity,status,opened_at,resolved_at)
        VALUES (?,?,'disk_pct:C:','disk_pct','C:',?,'open',?,NULL)")
        ->execute([$alertId, $agentId, $severity, $createdAt]);
    $pdo->prepare('INSERT INTO automation_runs
        (id,automation_id,alert_id,agent_id,job_id,created_at) VALUES (?,?,?,?,?,?)')
        ->execute([$runId, $automationId, $alertId, $agentId, $jobId, $createdAt]);
}

function shv2_runtime_insert_dispatched(PDO $pdo, int $runId, int $createdAt): void
{
    $at = self_healing_v2_utc($createdAt);
    $pdo->prepare("INSERT INTO automation_run_outcomes
        (automation_run_id,outcome_state,reason_code,approval_fingerprint,trigger_rule_key,
         trigger_metric_key,trigger_instance,verification_timeout_min,created_at,updated_at)
        VALUES (?,'dispatched','none',?,'disk_pct:C:','disk_pct','C:',5,?,?)")
        ->execute([$runId, hash('sha256', 'runtime-dispatched-' . $runId), $at, $at]);
}

function shv2_runtime_insert_failed(PDO $pdo, int $runId, int $createdAt, int $terminalAt): void
{
    $created = self_healing_v2_utc($createdAt);
    $terminal = self_healing_v2_utc($terminalAt);
    $pdo->prepare("INSERT INTO automation_run_outcomes
        (automation_run_id,outcome_state,reason_code,approval_fingerprint,trigger_rule_key,
         trigger_metric_key,trigger_instance,verification_timeout_min,job_terminal_at,terminal_at,
         created_at,updated_at)
        VALUES (?,'failed','job_error',?,'disk_pct:C:','disk_pct','C:',5,?,?,?,?)")
        ->execute([$runId, hash('sha256', 'runtime-failed-' . $runId), $terminal, $terminal, $created, $terminal]);
}

function shv2_runtime_insert_pending(
    PDO $pdo,
    int $runId,
    int $createdAt,
    int $jobTerminalAt,
    int $dueAt
): void {
    $created = self_healing_v2_utc($createdAt);
    $jobAt = self_healing_v2_utc($jobTerminalAt);
    $due = self_healing_v2_utc($dueAt);
    $pdo->prepare("INSERT INTO automation_run_outcomes
        (automation_run_id,outcome_state,reason_code,approval_fingerprint,trigger_rule_key,
         trigger_metric_key,trigger_instance,verification_timeout_min,job_terminal_at,
         verification_due_at,created_at,updated_at)
        VALUES (?,'verification_pending','none',?,'disk_pct:C:','disk_pct','C:',5,?,?,?,?)")
        ->execute([$runId, hash('sha256', 'runtime-pending-' . $runId), $jobAt, $due, $created, $created]);
}

/** Establish an old RR snapshot, commit a competing change, then ask reserve's locking read. */
function shv2_runtime_reserve_after_change(
    PDO $reader,
    PDO $writer,
    int $runId,
    string $snapshotSql,
    callable $change
): array {
    if (!$reader->beginTransaction()) throw new RuntimeException('reserve-race transaction unavailable');
    try {
        $before = $reader->query($snapshotSql)->fetchColumn();
        $change($writer);
        $reserved = self_healing_v2_outcome_reserve($reader, $runId, [
            'approval_fingerprint' => hash('sha256', 'runtime-reserve-' . $runId),
        ]);
        $reader->rollBack();
        return ['before' => $before, 'reserved' => $reserved];
    } catch (Throwable $e) {
        shv2_runtime_rollback($reader);
        throw $e;
    }
}

/** Seed one due, provably healed reconciliation candidate. */
function shv2_runtime_seed_pending_reconciliation(
    PDO $pdo,
    int $tenantId,
    int $automationId,
    int $agentId,
    int $alertId,
    int $jobId,
    int $runId,
    int $nowTs
): void {
    shv2_runtime_seed_chain($pdo, $tenantId, $automationId, $agentId, $alertId, $jobId, $runId);
    $jobAt = $nowTs - 300;
    $dueAt = $nowTs - 30;
    $resolvedAt = $nowTs - 180;
    $evaluatedAt = $nowTs - 120;
    $pdo->prepare("UPDATE jobs SET status='done',exit_code=0,picked_at=?,finished_at=? WHERE id=?")
        ->execute([self_healing_v2_utc($jobAt - 10), self_healing_v2_utc($jobAt), $jobId]);
    $pdo->prepare("UPDATE alerts SET status='resolved',resolved_at=? WHERE id=?")
        ->execute([self_healing_v2_utc($resolvedAt), $alertId]);
    $pdo->prepare("INSERT INTO alert_state (agent_id,rule_key,breach_level,last_eval_at)
        VALUES (?,'disk_pct:C:','none',?)")->execute([$agentId, self_healing_v2_utc($evaluatedAt)]);
    shv2_runtime_insert_pending($pdo, $runId, $nowTs - 400, $jobAt, $dueAt);
}

try {
    $options = [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_CASE => PDO::CASE_NATURAL,
        PDO::ATTR_EMULATE_PREPARES => false,
    ];
    $admin = new PDO($serverDsn, $user, $password, $options);
    $admin->exec("DROP DATABASE IF EXISTS $quotedSchema");
    $admin->exec("CREATE DATABASE $quotedSchema CHARACTER SET utf8mb4 COLLATE utf8mb4_bin");

    $schemaDsn = $serverDsn . ';dbname=' . $schema;
    $pdo = new PDO($schemaDsn, $user, $password, $options);
    $other = new PDO($schemaDsn, $user, $password, $options);
    foreach ([$pdo, $other] as $connection) {
        $connection->exec("SET time_zone = '+00:00'");
        $connection->exec("SET SESSION sql_mode = 'STRICT_ALL_TABLES,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION'");
        $connection->exec('SET SESSION TRANSACTION ISOLATION LEVEL REPEATABLE READ');
    }
    shv2_runtime_test('both MySQL sessions use REPEATABLE READ',
        strtoupper((string)$pdo->query('SELECT @@SESSION.transaction_isolation')->fetchColumn()) === 'REPEATABLE-READ'
        && strtoupper((string)$other->query('SELECT @@SESSION.transaction_isolation')->fetchColumn()) === 'REPEATABLE-READ');

    // Minimal production-shaped parents used by the real helper SQL.
    $pdo->exec("CREATE TABLE tenants (
        id INT UNSIGNED NOT NULL, status ENUM('active','suspended','closed') NOT NULL DEFAULT 'active',
        PRIMARY KEY(id)
      ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin");
    $pdo->exec('CREATE TABLE agents (
        id INT UNSIGNED NOT NULL, tenant_id INT UNSIGNED NOT NULL,
        client_id INT UNSIGNED NULL, site_id INT UNSIGNED NULL, group_id INT UNSIGNED NULL,
        is_archived TINYINT(1) NOT NULL DEFAULT 0, isolated TINYINT(1) NOT NULL DEFAULT 0,
        PRIMARY KEY(id), KEY idx_runtime_agent_tenant(tenant_id),
        CONSTRAINT fk_runtime_agent_tenant FOREIGN KEY(tenant_id) REFERENCES tenants(id)
      ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin');
    $pdo->exec("CREATE TABLE jobs (
        id INT UNSIGNED NOT NULL, agent_id INT UNSIGNED NOT NULL,
        job_type ENUM('powershell','cmd') NOT NULL DEFAULT 'powershell',
        status ENUM('queued','running','done','error','expired') NOT NULL DEFAULT 'queued',
        exit_code INT NULL, created_at DATETIME NOT NULL, picked_at DATETIME NULL, finished_at DATETIME NULL,
        PRIMARY KEY(id), KEY idx_runtime_job_agent_status(agent_id,status),
        CONSTRAINT fk_runtime_job_agent FOREIGN KEY(agent_id) REFERENCES agents(id)
      ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin");
    $pdo->exec("CREATE TABLE automations (
        id INT UNSIGNED NOT NULL, tenant_id INT UNSIGNED NOT NULL,
        match_severity ENUM('any','warning','critical') NOT NULL DEFAULT 'any',
        scope_type ENUM('global','client','site','group','device') NOT NULL DEFAULT 'global',
        scope_id INT UNSIGNED NULL,
        is_enabled TINYINT(1) NOT NULL DEFAULT 0,
        PRIMARY KEY(id), KEY idx_runtime_automation_tenant(tenant_id),
        CONSTRAINT fk_runtime_automation_tenant FOREIGN KEY(tenant_id) REFERENCES tenants(id)
      ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin");
    $pdo->exec("CREATE TABLE alerts (
        id BIGINT UNSIGNED NOT NULL, agent_id INT UNSIGNED NOT NULL,
        rule_key VARCHAR(80) NOT NULL, metric_key VARCHAR(40) NOT NULL,
        instance VARCHAR(64) NOT NULL, severity ENUM('info','warning','critical') NOT NULL,
        status ENUM('open','acked','resolved') NOT NULL,
        opened_at DATETIME NOT NULL, resolved_at DATETIME NULL,
        PRIMARY KEY(id), KEY idx_runtime_alert_agent_rule(agent_id,rule_key,status),
        CONSTRAINT fk_runtime_alert_agent FOREIGN KEY(agent_id) REFERENCES agents(id)
      ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin");
    $pdo->exec("CREATE TABLE alert_state (
        agent_id INT UNSIGNED NOT NULL, rule_key VARCHAR(80) NOT NULL,
        breach_level ENUM('none','warning','critical') NOT NULL DEFAULT 'none', last_eval_at DATETIME NULL,
        PRIMARY KEY(agent_id,rule_key),
        CONSTRAINT fk_runtime_state_agent FOREIGN KEY(agent_id) REFERENCES agents(id)
      ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin");
    $pdo->exec("CREATE TABLE maintenance_windows (
        id INT UNSIGNED NOT NULL, tenant_id INT UNSIGNED NOT NULL,
        scope_type ENUM('global','client','site','group','device') NOT NULL,
        scope_id INT UNSIGNED NULL, starts_at DATETIME NOT NULL, ends_at DATETIME NOT NULL,
        recurrence ENUM('none','daily','weekly') NOT NULL DEFAULT 'none', is_enabled TINYINT(1) NOT NULL DEFAULT 1,
        PRIMARY KEY(id), KEY idx_runtime_window_tenant(tenant_id,is_enabled),
        CONSTRAINT fk_runtime_window_tenant FOREIGN KEY(tenant_id) REFERENCES tenants(id)
      ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin");
    $pdo->exec('CREATE TABLE automation_runs (
        id INT UNSIGNED NOT NULL, automation_id INT UNSIGNED NOT NULL, alert_id BIGINT UNSIGNED NOT NULL,
        agent_id INT UNSIGNED NOT NULL, job_id INT UNSIGNED NULL, created_at DATETIME NOT NULL,
        PRIMARY KEY(id), UNIQUE KEY uq_runtime_automation_alert(automation_id,alert_id),
        KEY idx_runtime_run_job(job_id,agent_id),
        CONSTRAINT fk_runtime_run_automation FOREIGN KEY(automation_id) REFERENCES automations(id),
        CONSTRAINT fk_runtime_run_agent FOREIGN KEY(agent_id) REFERENCES agents(id)
      ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin');
    $pdo->exec("INSERT INTO tenants (id,status) VALUES (1,'active'),(2,'active')");

    mp_test_execute_sql_file($pdo, mp_test_migration('2026-08-21_self_healing_v2.sql'));
    mp_test_execute_sql_file($pdo, mp_test_migration('2026-11-25_maintenance_window_purpose.sql'));

    $now = time();
    shv2_runtime_bind(1);

    // Migration-first compatibility: the newly present empty v2 tables must not change the claim
    // semantics of today's manual or v1 automation queue. Exercise the real tenant-predicated joins
    // under MySQL locks; a pure decision fixture cannot prove an absent LEFT JOIN stays available.
    $legacyCreatedAt = self_healing_v2_utc($now - 60);
    $pdo->exec("INSERT INTO agents
        (id,tenant_id,client_id,site_id,group_id,is_archived,isolated)
        VALUES (10,1,NULL,NULL,NULL,0,0),(11,1,NULL,NULL,NULL,0,0)");
    $pdo->prepare("INSERT INTO jobs
        (id,agent_id,job_type,status,exit_code,created_at,picked_at,finished_at)
        VALUES (1000,10,'powershell','queued',NULL,?,NULL,NULL),
               (1001,11,'powershell','queued',NULL,?,NULL,NULL)")
        ->execute([$legacyCreatedAt, $legacyCreatedAt]);
    $pdo->exec("INSERT INTO automations
        (id,tenant_id,match_severity,scope_type,scope_id,is_enabled)
        VALUES (11,1,'any','global',NULL,1)");
    $pdo->prepare("INSERT INTO alerts
        (id,agent_id,rule_key,metric_key,instance,severity,status,opened_at,resolved_at)
        VALUES (1101,11,'legacy:test','legacy','test','warning','open',?,NULL)")
        ->execute([$legacyCreatedAt]);
    $pdo->prepare('INSERT INTO automation_runs
        (id,automation_id,alert_id,agent_id,job_id,created_at) VALUES (9001,11,1101,11,1001,?)')
        ->execute([$legacyCreatedAt]);

    $pdo->beginTransaction();
    $manualContext = self_healing_v2_claim_context_lock($pdo, 1000, 10);
    $manualDecision = self_healing_v2_claim_decision($manualContext, [], $now);
    $pdo->rollBack();
    shv2_runtime_test('exact empty migration preserves a manual queued PowerShell claim',
        ($manualContext['managed'] ?? null) === false
        && ($manualDecision['allow'] ?? null) === true
        && ($manualDecision['reason_code'] ?? null) === 'legacy_unmanaged'
        && $pdo->query('SELECT status FROM jobs WHERE id=1000')->fetchColumn() === 'queued');

    $pdo->beginTransaction();
    $legacyRunContext = self_healing_v2_claim_context_lock($pdo, 1001, 11);
    $legacyRunDecision = self_healing_v2_claim_decision($legacyRunContext, [], $now);
    $pdo->rollBack();
    shv2_runtime_test('exact empty migration preserves a legitimate v1 automation claim',
        ($legacyRunContext['managed'] ?? null) === false
        && ($legacyRunDecision['allow'] ?? null) === true
        && ($legacyRunDecision['reason_code'] ?? null) === 'legacy_unmanaged'
        && $pdo->query('SELECT status FROM jobs WHERE id=1001')->fetchColumn() === 'queued');

    // REPEATABLE READ: hourly count must use a current locking read, not the transaction snapshot.
    shv2_runtime_seed_chain($pdo, 1, 100, 100, 10001, 10001, 1001);
    $pdo->beginTransaction();
    $hourlySnapshot = (int)$pdo->query(
        'SELECT COUNT(*) FROM automation_run_outcomes WHERE automation_run_id=1001'
    )->fetchColumn();
    $other->beginTransaction();
    try {
        $hourlyReserved = self_healing_v2_outcome_reserve($other, 1001, [
            'approval_fingerprint' => hash('sha256', 'runtime-hourly-current-read'),
        ]);
        $other->commit();
    } catch (Throwable $e) {
        shv2_runtime_rollback($other);
        throw $e;
    }
    $hourlyCurrent = self_healing_v2_tenant_hourly_count($pdo, self_healing_v2_utc($now - 3600));
    $hourlySnapshotAfter = (int)$pdo->query(
        'SELECT COUNT(*) FROM automation_run_outcomes WHERE automation_run_id=1001'
    )->fetchColumn();
    $pdo->rollBack();
    shv2_runtime_test('baseline reserve commits one exact current outcome', $hourlyReserved);
    shv2_runtime_test('hourly locking count sees a post-snapshot commit under REPEATABLE READ',
        $hourlySnapshot === 0 && $hourlyCurrent === 1 && $hourlySnapshotAfter === 0);

    // REPEATABLE READ: circuit status must see terminal failures committed after its old snapshot.
    shv2_runtime_seed_chain($pdo, 1, 110, 110, 11001, 11001, 1101, 'any', 'warning', 2);
    shv2_runtime_add_attempt($pdo, 110, 110, 11002, 11002, 1102);
    $pdo->beginTransaction();
    $circuitSnapshot = (int)$pdo->query('SELECT COUNT(*) FROM automation_run_outcomes o
        JOIN automation_runs ar ON ar.id=o.automation_run_id WHERE ar.automation_id=110')->fetchColumn();
    shv2_runtime_insert_failed($other, 1101, $now - 400, $now - 200);
    shv2_runtime_insert_failed($other, 1102, $now - 400, $now - 100);
    $circuit = self_healing_v2_circuit_status($pdo, 110, shv2_runtime_policy(110, 2), $now);
    $circuitSnapshotAfter = (int)$pdo->query('SELECT COUNT(*) FROM automation_run_outcomes o
        JOIN automation_runs ar ON ar.id=o.automation_run_id WHERE ar.automation_id=110')->fetchColumn();
    $pdo->rollBack();
    shv2_runtime_test('circuit locking read opens on failures committed after an RR snapshot',
        $circuitSnapshot === 0 && $circuitSnapshotAfter === 0
        && ($circuit['open'] ?? null) === true
        && ($circuit['reason_code'] ?? null) === 'circuit_open'
        && ($circuit['consecutive_failures'] ?? null) === 2);

    // REPEATABLE READ: maintenance lookup must see a newly committed current window.
    shv2_runtime_seed_chain($pdo, 1, 120, 120, 12001, 12001, 1201);
    $pdo->beginTransaction();
    $windowSnapshot = (int)$pdo->query('SELECT COUNT(*) FROM maintenance_windows WHERE tenant_id=1')->fetchColumn();
    $other->prepare("INSERT INTO maintenance_windows
        (id,tenant_id,scope_type,scope_id,starts_at,ends_at,recurrence,is_enabled)
        VALUES (1,1,'global',NULL,?,?,'none',1)")
        ->execute([self_healing_v2_utc($now - 60), self_healing_v2_utc($now + 60)]);
    $windowCurrent = self_healing_v2_maintenance_active($pdo, 120, 120, $now);
    $windowSnapshotAfter = (int)$pdo->query('SELECT COUNT(*) FROM maintenance_windows WHERE tenant_id=1')->fetchColumn();
    $pdo->rollBack();
    shv2_runtime_test('maintenance locking lookup sees a post-snapshot current window under RR',
        $windowSnapshot === 0 && $windowSnapshotAfter === 0 && $windowCurrent === true);

    // Reserve must re-read every mutable lineage fact under locks and refuse stale eligibility.
    shv2_runtime_seed_chain($pdo, 1, 201, 201, 20101, 20101, 2011);
    $resolvedRace = shv2_runtime_reserve_after_change(
        $pdo, $other, 2011,
        "SELECT status FROM alerts WHERE id=20101",
        static function (PDO $writer) use ($now): void {
            $writer->prepare("UPDATE alerts SET status='resolved',resolved_at=? WHERE id=20101")
                ->execute([self_healing_v2_utc($now)]);
        }
    );
    shv2_runtime_test('reserve refuses an alert resolved after the transaction snapshot',
        $resolvedRace['before'] === 'open' && $resolvedRace['reserved'] === false);

    shv2_runtime_seed_chain($pdo, 1, 202, 202, 20201, 20201, 2021, 'critical', 'critical');
    $severityRace = shv2_runtime_reserve_after_change(
        $pdo, $other, 2021,
        "SELECT severity FROM alerts WHERE id=20201",
        static function (PDO $writer): void { $writer->exec("UPDATE alerts SET severity='warning' WHERE id=20201"); }
    );
    shv2_runtime_test('reserve refuses a severity changed after the transaction snapshot',
        $severityRace['before'] === 'critical' && $severityRace['reserved'] === false);

    shv2_runtime_seed_chain($pdo, 1, 203, 203, 20301, 20301, 2031);
    $tenantRace = shv2_runtime_reserve_after_change(
        $pdo, $other, 2031,
        'SELECT tenant_id FROM agents WHERE id=203',
        static function (PDO $writer): void { $writer->exec('UPDATE agents SET tenant_id=2 WHERE id=203'); }
    );
    shv2_runtime_test('reserve refuses an endpoint reassigned after the transaction snapshot',
        (int)$tenantRace['before'] === 1 && $tenantRace['reserved'] === false);

    shv2_runtime_seed_chain($pdo, 1, 204, 204, 20401, 20401, 2041);
    $archiveRace = shv2_runtime_reserve_after_change(
        $pdo, $other, 2041,
        'SELECT is_archived FROM agents WHERE id=204',
        static function (PDO $writer): void { $writer->exec('UPDATE agents SET is_archived=1 WHERE id=204'); }
    );
    shv2_runtime_test('reserve refuses an endpoint archived after the transaction snapshot',
        (int)$archiveRace['before'] === 0 && $archiveRace['reserved'] === false);

    shv2_runtime_seed_chain($pdo, 1, 205, 205, 20501, 20501, 2051);
    $isolationRace = shv2_runtime_reserve_after_change(
        $pdo, $other, 2051,
        'SELECT isolated FROM agents WHERE id=205',
        static function (PDO $writer): void { $writer->exec('UPDATE agents SET isolated=1 WHERE id=205'); }
    );
    shv2_runtime_test('reserve refuses an endpoint isolated after the transaction snapshot',
        (int)$isolationRace['before'] === 0 && $isolationRace['reserved'] === false);
    shv2_runtime_test('all five refused reserve races leave no outcome row',
        (int)$pdo->query('SELECT COUNT(*) FROM automation_run_outcomes
          WHERE automation_run_id IN (2011,2021,2031,2041,2051)')->fetchColumn() === 0);

    $pdo->exec("ALTER TABLE jobs ADD delivered_via VARCHAR(16) DEFAULT 'poll'");
    $pdo->exec('CREATE TABLE audit_log (tenant_id INT, agent_id INT, action VARCHAR(64), detail TEXT)');
    $pdo->exec('CREATE TABLE westy_diag_sessions (id INT PRIMARY KEY, tenant_id INT, agent_id INT, closed_at DATETIME NULL)');
    $pdo->exec('INSERT INTO westy_diag_sessions VALUES (700,1,300,NULL)');
    foreach (mp_test_sql_statements(file_get_contents(mp_test_migration('2026-09-17_repair_execution.sql'))) as $sql) {
        if (str_starts_with($sql, 'CREATE TABLE IF NOT EXISTS repair_executions (')) $pdo->exec($sql);
    }
    $reserve = $pdo->prepare("INSERT INTO repair_executions
        (tenant_id,agent_id,job_id,owner_kind,subject_id,session_id,owner_token,script_sha256,expires_at)
        SELECT 1,agent_id,job_id,'automation',automation_id,?,SHA2(job_id,256),SHA2('fixture',256),UTC_TIMESTAMP()+INTERVAL 1 HOUR
        FROM automation_runs WHERE id=?");
    // A five-minute claim lease refusal must expire job + terminalize outcome as one transaction.
    shv2_runtime_seed_chain($pdo, 1, 300, 300, 30001, 30001, 3001);
    $reserve->execute([700, 3001]);
    shv2_runtime_insert_dispatched($pdo, 3001, $now - MP_SELF_HEALING_V2_CLAIM_TTL_SECONDS - 1);
    $claimGates = [
        'master_enabled' => true,
        'contract_current' => true,
        'approval_current' => true,
        'maintenance_active' => false,
    ];
    $pdo->beginTransaction();
    $claimContext = self_healing_v2_claim_context_lock($pdo, 30001, 300);
    $claimDecision = self_healing_v2_claim_decision($claimContext, $claimGates, $now);
    $claimApplied = self_healing_v2_claim_refusal_apply($pdo, $claimContext, $claimDecision, $now);
    $insideJob = $pdo->query('SELECT status FROM jobs WHERE id=30001')->fetchColumn();
    $insideMark = $pdo->query('SELECT refused_at FROM repair_executions WHERE job_id=30001')->fetchColumn();
    $insideOutcome = $pdo->query(
        'SELECT CONCAT(outcome_state,\':\',reason_code) FROM automation_run_outcomes WHERE automation_run_id=3001'
    )->fetchColumn();
    $pdo->rollBack();
    $rolledBackJob = $other->query('SELECT status FROM jobs WHERE id=30001')->fetchColumn();
    shv2_runtime_test('live-session claim refusal rolls back with its job',
        is_string($insideMark) && $other->query('SELECT refused_at FROM repair_executions WHERE job_id=30001')->fetchColumn() === null);
    $rolledBackOutcome = $other->query(
        'SELECT CONCAT(outcome_state,\':\',reason_code) FROM automation_run_outcomes WHERE automation_run_id=3001'
    )->fetchColumn();
    shv2_runtime_test('TTL refusal decision authorizes only queued-job expiry and dispatched terminalization',
        ($claimContext['lineage_valid'] ?? null) === true
        && ($claimDecision['reason_code'] ?? null) === 'claim_ttl_expired'
        && ($claimDecision['expire_job'] ?? null) === true
        && ($claimDecision['terminalize_outcome'] ?? null) === true);
    shv2_runtime_test('claim refusal changes both rows inside one transaction and rollback restores both',
        ($claimApplied['job_expired'] ?? null) === true
        && ($claimApplied['outcome_terminalized'] ?? null) === true
        && $insideJob === 'expired' && $insideOutcome === 'failed:job_expired'
        && $rolledBackJob === 'queued' && $rolledBackOutcome === 'dispatched:none');

    $pdo->beginTransaction();
    $claimContext = self_healing_v2_claim_context_lock($pdo, 30001, 300);
    $claimDecision = self_healing_v2_claim_decision($claimContext, $claimGates, $now);
    $claimApplied = self_healing_v2_claim_refusal_apply($pdo, $claimContext, $claimDecision, $now);
    $pdo->commit();
    $committedClaim = $other->query('SELECT j.status,o.outcome_state,o.reason_code,j.finished_at,o.terminal_at
        FROM jobs j JOIN automation_runs ar ON ar.job_id=j.id
        JOIN automation_run_outcomes o ON o.automation_run_id=ar.id WHERE j.id=30001')->fetch();
    shv2_runtime_test('claim refusal commit persists the atomic expired/failed pair at one terminal time',
        ($claimApplied['applied'] ?? null) === true
        && ($committedClaim['status'] ?? null) === 'expired'
        && ($committedClaim['outcome_state'] ?? null) === 'failed'
        && ($committedClaim['reason_code'] ?? null) === 'job_expired'
        && ($committedClaim['finished_at'] ?? null) === self_healing_v2_utc($now)
        && ($committedClaim['terminal_at'] ?? null) === self_healing_v2_utc($now));

    shv2_runtime_test('claim refusal commits the undelivered receipt even while the case is open',
        (int)$other->query('SELECT COUNT(*) FROM repair_executions r JOIN westy_diag_sessions s
            ON s.id=r.session_id AND s.tenant_id=r.tenant_id AND s.agent_id=r.agent_id
            WHERE r.job_id=30001 AND r.refused_at IS NOT NULL AND r.delivered_at IS NULL AND s.closed_at IS NULL')->fetchColumn() === 1);

    foreach ([301 => 'queued', 302 => 'running'] as $device => $status) {
        $id = $device * 100;
        shv2_runtime_seed_chain($pdo, 1, $device, $device, $id, $id, $id);
        shv2_runtime_insert_dispatched($pdo, $id, $now - 3600);
        $reserve->execute([null, $id]);
        if ($status === 'running') {
            $pdo->prepare("UPDATE jobs SET status='running',picked_at=? WHERE id=?")->execute([self_healing_v2_utc($now - 3600), $id]);
        }
        $transition = self_healing_v2_outcome_reconcile_one($pdo, $id, $now);
        $row = $other->query("SELECT r.*,j.status,j.exit_code FROM repair_executions r JOIN jobs j ON j.id=r.job_id WHERE j.id=$id")->fetch();
        shv2_runtime_test("abandoned $status job retains the correct execution fence",
            $transition['updated'] && $transition['reason_code'] === 'job_expired' && $row['status'] === 'expired'
            && ($row['refused_at'] !== null) === ($status === 'queued')
            && repair_execution_unsettled($row) === ($status === 'running'));
    }

    // Tenant sweep and direct reconciliation must retain parent-lineage ownership.
    shv2_runtime_seed_pending_reconciliation($pdo, 1, 400, 400, 40001, 40001, 4001, $now);
    shv2_runtime_seed_pending_reconciliation($pdo, 2, 500, 500, 50001, 50001, 5001, $now);
    shv2_runtime_bind(1);
    $tenantOneSweep = self_healing_v2_outcomes_reconcile_tenant($pdo, 100, $now);
    $tenantStates = $pdo->query('SELECT automation_run_id,outcome_state FROM automation_run_outcomes
        WHERE automation_run_id IN (4001,5001) ORDER BY automation_run_id')->fetchAll();
    $tenantStates = array_map(static fn(array $row): array => [
        'automation_run_id' => (int)$row['automation_run_id'],
        'outcome_state' => (string)$row['outcome_state'],
    ], $tenantStates);
    $foreignDirect = self_healing_v2_outcome_reconcile_one($pdo, 5001, $now);
    $foreignState = $pdo->query(
        'SELECT outcome_state FROM automation_run_outcomes WHERE automation_run_id=5001'
    )->fetchColumn();
    shv2_runtime_test('tenant-one sweep heals only its own parent-lineage outcome',
        $tenantOneSweep === ['attempted' => 1, 'updated' => 1, 'unchanged' => 0, 'failed' => 0]
        && $tenantStates === [
            ['automation_run_id' => 4001, 'outcome_state' => 'healed'],
            ['automation_run_id' => 5001, 'outcome_state' => 'verification_pending'],
        ]);
    shv2_runtime_test('direct reconciliation cannot address a foreign tenant run id',
        ($foreignDirect['updated'] ?? null) === false
        && ($foreignDirect['reason_code'] ?? null) === 'no_outcome'
        && $foreignState === 'verification_pending');

    shv2_runtime_bind(2);
    $tenantTwoSweep = self_healing_v2_outcomes_reconcile_tenant($pdo, 100, $now);
    shv2_runtime_test('the owning tenant can independently reconcile its retained lineage',
        $tenantTwoSweep === ['attempted' => 1, 'updated' => 1, 'unchanged' => 0, 'failed' => 0]
        && $pdo->query('SELECT outcome_state FROM automation_run_outcomes WHERE automation_run_id=5001')->fetchColumn() === 'healed');

    // Reassignment after dispatch must not consume the endpoint's new-tenant telemetry.
    shv2_runtime_seed_pending_reconciliation($pdo, 1, 410, 410, 41001, 41001, 4101, $now);
    $pdo->exec('UPDATE agents SET tenant_id=2 WHERE id=410');
    shv2_runtime_bind(1);
    $reassigned = self_healing_v2_outcome_reconcile_one($pdo, 4101, $now);
    $reassignedRow = $pdo->query('SELECT outcome_state,reason_code,terminal_at
        FROM automation_run_outcomes WHERE automation_run_id=4101')->fetch();
    shv2_runtime_test('reconciliation terminally refuses a reassigned historical endpoint lineage',
        ($reassigned['updated'] ?? null) === true
        && ($reassigned['state'] ?? null) === 'failed'
        && ($reassigned['reason_code'] ?? null) === 'internal_error'
        && ($reassignedRow['outcome_state'] ?? null) === 'failed'
        && ($reassignedRow['reason_code'] ?? null) === 'internal_error'
        && ($reassignedRow['terminal_at'] ?? null) === self_healing_v2_utc($now));

    // The lists of fixes ask which ones have run before, because the database refuses to delete those.
    if (!function_exists('db')) { function db(): PDO { return $GLOBALS['pdo']; } }
    require_once $fixtureLib . '/automation.php';
    $pdo->exec("INSERT INTO automations (id,tenant_id,match_severity,scope_type,scope_id,is_enabled) VALUES (12,1,'any','global',NULL,0)");
    shv2_runtime_bind(2);
    $ranInTwo = automations_that_ran();
    shv2_runtime_bind(1);
    $ranInOne = automations_that_ran();
    shv2_runtime_test('the fixes that have run before are the workspace\'s own, without one that never ran',
        $ranInTwo === [500 => true] && isset($ranInOne[11], $ranInOne[400]) && !isset($ranInOne[12]) && !isset($ranInOne[500]));
    shv2_runtime_test('a fix that has run cannot be deleted, and one that never ran can',
        automation_delete_routed(400) === ['ok' => false, 'changed' => false,
            'error' => 'This alert-triggered fix cannot be deleted because self-healing run history must be retained. Turn it off instead.']
        && automation_delete_routed(12) === ['ok' => true, 'changed' => true, 'error' => null]);
} catch (Throwable $e) {
    fwrite(STDERR, 'Self-Healing v2 runtime DB test error: ' . $e->getMessage() . "\n");
    $failCount++;
} finally {
    foreach (['pdo', 'other'] as $connectionName) {
        if (isset($$connectionName) && $$connectionName instanceof PDO) {
            try { shv2_runtime_rollback($$connectionName); }
            catch (Throwable $e) { $failCount++; }
        }
    }
    if (isset($admin) && $admin instanceof PDO) {
        try { $admin->exec("DROP DATABASE IF EXISTS $quotedSchema"); }
        catch (Throwable $e) { $failCount++; }
    }
}

echo "ALL $passCount CHECKS PASSED; FAIL=$failCount\n";
exit($failCount === 0 ? 0 : 1);
