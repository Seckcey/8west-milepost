<?php
/**
 * Phase 7 / T-7 — TWO-TENANT EXECUTED ISOLATION SUITE. CLI only. Requires a REAL throwaway
 * MySQL/MariaDB — this is the suite that finally runs tenancy SQL against a database with TWO
 * tenants present, which no guard in this repository had ever done (T-SR pre-flight §5: five of
 * the six tenancy guards are text scanners; the sixth is deliberately DB-free).
 *
 *   php portal/tests/tenancy_db_test.php
 *
 * Connection comes from env (all optional): MILEPOST_TEST_DB_HOST (127.0.0.1),
 * MILEPOST_TEST_DB_PORT (3306), MILEPOST_TEST_DB_USER (root), MILEPOST_TEST_DB_PASS (''),
 * MILEPOST_TEST_DB_NAME (milepost_t7_test), and the mandatory destructive-test opt-in
 * MILEPOST_TEST_DB_ALLOW_DROP=YES. CI provides a digest-pinned mysql:8.0.46 service; locally, point
 * it only at a scratch server. The suite requires both the exact opt-in and a strict
 * `milepost_*test*` identifier before it DROPS AND RECREATES that database.
 *
 * AN UNREACHABLE DATABASE IS A FAILURE (exit 2), never a skip: a suite that silently doesn't run
 * protects nothing — the orphan-suite lesson this repository has now paid for three times.
 *
 * WHAT IS PROVEN HERE, per the §4 failure modes in docs/PHASE_7_TSR_PREFLIGHT_FINDINGS.md:
 * OR-precedence (including an EXECUTED demonstration that the naive unparenthesised append
 * leaks another tenant's rows with a clean 200-shaped result — the reason T-7 rejected central
 * rewriting), aliases, multiple scoped tables per statement, UNION branches, subqueries, clause
 * placement (GROUP BY / HAVING / ORDER BY / LIMIT / FOR UPDATE), positional-parameter sentinels,
 * UPDATE…JOIN, DELETE…FROM with a join, INSERT…SELECT, INSERT read-back of the tenant stamp, the
 * NOT NULL DEFAULT 1 fail-open write trap, cross-tenant write refusal, the runtime predicate
 * backstop executing before the driver, and the tenancy.php DB-backed helpers with two live
 * tenants. Exit 0 = all pass.
 */
declare(strict_types=1);

if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }

$dbHost = getenv('MILEPOST_TEST_DB_HOST') ?: '127.0.0.1';
$dbPort = getenv('MILEPOST_TEST_DB_PORT') ?: '3306';
$dbUser = getenv('MILEPOST_TEST_DB_USER') ?: 'root';
$dbPass = getenv('MILEPOST_TEST_DB_PASS');
$dbPass = $dbPass === false ? '' : $dbPass;
$dbName = getenv('MILEPOST_TEST_DB_NAME') ?: 'milepost_t7_test';
$dropOptIn = getenv('MILEPOST_TEST_DB_ALLOW_DROP');

if (preg_match('/^milepost_[a-z0-9_]*test[a-z0-9_]*$/', $dbName) !== 1 || $dropOptIn !== 'YES') {
    fwrite(STDERR, "REFUSING: destructive DB suite requires a safe milepost_*test* name and MILEPOST_TEST_DB_ALLOW_DROP=YES.\n");
    exit(2);
}

/* ── Private fixture tree (mirrors tenancy_test.php): the ACTUAL bootstrap.php + tenancy.php,
      with a test-only config.php pointing at the scratch database. The real portal/config is
      never touched. ─────────────────────────────────────────────────────────────────────────── */
$tmpParent = realpath(sys_get_temp_dir());
if ($tmpParent === false || $tmpParent === '') { fwrite(STDERR, "no usable temp dir\n"); exit(2); }
$FIXTURE_PREFIX = 'mp-tenancy-db-';
$root = $tmpParent . DIRECTORY_SEPARATOR . $FIXTURE_PREFIX . bin2hex(random_bytes(9));

$hermetic_rmtree = static function (string $dir) use ($tmpParent, $FIXTURE_PREFIX): void {
    if ($dir === '' || is_link($dir)) return;
    $real = realpath($dir);
    if ($real === false) return;
    $realN   = str_replace('\\', '/', $real);
    $parentN = str_replace('\\', '/', $tmpParent);
    if (strpos($realN, $parentN . '/') !== 0) return;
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
$portalDir = dirname(__DIR__);
foreach (['bootstrap.php', 'tenancy.php', 'script_runs.php', 'script_run_lifecycle.php', 'script_run_controls.php', 'tenancy_readiness.php', 'tenant_provisioning.php', 'svc_notify.php', 'policy.php', 'alerts.php', 'alert_rule_keys.php', 'feature_customer_scope.php'] as $f) {
    if (!@copy($portalDir . '/lib/' . $f, $root . '/portal/lib/' . $f)) { fwrite(STDERR, "copy failed: $f\n"); exit(2); }
}
$cfg = "<?php\nreturn ['db' => ['host' => " . var_export($dbHost, true) . ", 'port' => " . var_export($dbPort, true)
     . ", 'name' => " . var_export($dbName, true) . ", 'user' => " . var_export($dbUser, true)
     . ", 'pass' => " . var_export($dbPass, true) . ", 'charset' => 'utf8mb4'], "
     . "'svc' => ['enabled' => true], 'alerts' => ['enabled' => true]];\n";
if (file_put_contents($root . '/portal/config/config.php', $cfg) === false) {
    fwrite(STDERR, "could not write the fixture config\n"); exit(2);
}
if (!function_exists('mb_internal_encoding')) {
    function mb_internal_encoding($encoding = null) { return true; }
    function mb_substr($s, $start, $len = null, $enc = null) { return substr((string)$s, (int)$start, $len === null ? null : (int)$len); }
}

/* ── Create the scratch database BEFORE loading the app (db() needs it to exist). ─────────────── */
try {
    $admin = new PDO("mysql:host=$dbHost;port=$dbPort;charset=utf8mb4", $dbUser, $dbPass,
        [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
    $admin->exec("DROP DATABASE IF EXISTS `$dbName`");
    $admin->exec("CREATE DATABASE `$dbName` CHARACTER SET utf8mb4");
    $admin = null;
} catch (Throwable $e) {
    fwrite(STDERR, "FAIL: no test database server reachable at $dbHost:$dbPort ({$e->getMessage()})\n"
        . "This suite REQUIRES a throwaway MySQL/MariaDB (see the header). An unreachable database is a\n"
        . "test FAILURE, never a skip.\n");
    exit(2);
}

require_once $root . '/portal/lib/tenancy_readiness.php';
require_once $root . '/portal/lib/tenant_provisioning.php';
require_once $root . '/portal/lib/alerts.php';
require_once $root . '/portal/lib/feature_customer_scope.php';
require_once $portalDir . '/lib/script_catalog.php';
define('MP_ALERTS_DISPATCH_SEAM_ONLY', true);
require_once $portalDir . '/cron/alerts_dispatch.php';

$PASS = 0; $FAIL = 0;
function t(string $name, bool $cond): void
{
    global $PASS, $FAIL;
    if ($cond) { $PASS++; echo "  ok  $name\n"; }
    else { $FAIL++; echo "FAIL  $name\n"; }
}

/** Real connection with one narrowly injectable metadata failure for lifecycle rollback proof. */
final class TenancyLifecycleProbeFailurePdo extends PDO
{
    public bool $failLifecycleMetadataQuery = false;

    public function query(
        string $query,
        ?int $fetchMode = null,
        mixed ...$fetchModeArgs
    ): PDOStatement|false {
        if ($this->failLifecycleMetadataQuery
            && stripos($query, 'information_schema.tables') !== false) {
            throw new RuntimeException('injected lifecycle metadata failure');
        }
        return $fetchMode === null
            ? parent::query($query)
            : parent::query($query, $fetchMode, ...$fetchModeArgs);
    }
}

$pdo = db();
$comSelect = static function (PDO $connection): int {
    $row = $connection->query("SHOW SESSION STATUS LIKE 'Com_select'")->fetch(PDO::FETCH_NUM);
    if (!is_array($row) || !array_key_exists(1, $row)) throw new RuntimeException('Com_select unavailable');
    return (int)$row[1];
};

/* ── Runtime mode/schema invariant before T-2 exists. ──────────────────────────────────────────── */
t('mode/schema gate: legacy single is accepted before the tenant registry exists', tenant_mode($pdo) === 'single');
$CONFIG['tenancy'] = ['mode' => 'pool'];
$poolWithoutRegistryRefused = false;
try { tenant_mode($pdo); } catch (TenantModeSchemaMismatch $e) { $poolWithoutRegistryRefused = true; }
t('mode/schema gate: pool refuses before the tenant registry exists', $poolWithoutRegistryRefused);
$CONFIG['tenancy'] = ['mode' => 'single'];

/* ── Scratch schema: the scoped tables the shapes exercise + the inheriting parents. Minimal
      columns; tenant_id is NOT NULL DEFAULT 1 exactly like production (T-2 §10.2) so the
      fail-open INSERT trap can be demonstrated for real. ────────────────────────────────────── */
$ddl = [
    "CREATE TABLE tenants (id INT AUTO_INCREMENT PRIMARY KEY, slug VARCHAR(64) NOT NULL UNIQUE,
        name VARCHAR(128) NOT NULL, status VARCHAR(16) NOT NULL DEFAULT 'active') ENGINE=InnoDB",
    "CREATE TABLE clients (id INT AUTO_INCREMENT PRIMARY KEY, tenant_id INT NOT NULL DEFAULT 1,
        name VARCHAR(128) NOT NULL, notes TEXT NULL,
        suite_customer_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NULL, archived TINYINT NOT NULL DEFAULT 0,
        UNIQUE KEY uq_clients_tenant_name (tenant_id, name)) ENGINE=InnoDB",
    "CREATE TABLE managed_customer_outbox (id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        tenant_id INT NOT NULL DEFAULT 1) ENGINE=InnoDB",
    "CREATE TABLE managed_customer_identity_bindings (
        tenant_id INT NOT NULL DEFAULT 1, suite_customer_id CHAR(36) NOT NULL,
        PRIMARY KEY (tenant_id,suite_customer_id)) ENGINE=InnoDB",
    "CREATE TABLE managed_customer_identity_outbox (
        id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY, tenant_id INT NOT NULL DEFAULT 1,
        suite_customer_id CHAR(36) NOT NULL, source_version INT NOT NULL DEFAULT 1) ENGINE=InnoDB",
    "CREATE TABLE android_enterprise_mappings (id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        tenant_id INT NOT NULL DEFAULT 1) ENGINE=InnoDB",
    "CREATE TABLE android_devices (id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        tenant_id INT NOT NULL DEFAULT 1) ENGINE=InnoDB",
    // Android and native operation ledgers are tenant owners in the protected migrations.
    // Only tenant_id is needed by this preflight fixture; their exact shape is tested separately.
    "CREATE TABLE android_device_operations (id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        tenant_id INT NOT NULL DEFAULT 1) ENGINE=InnoDB",
    "CREATE TABLE android_enrollment_sessions (id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        tenant_id INT NOT NULL DEFAULT 1) ENGINE=InnoDB",
    "CREATE TABLE android_enterprise_signups (id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        tenant_id INT NOT NULL DEFAULT 1) ENGINE=InnoDB",
    "CREATE TABLE android_policy_revisions (id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        tenant_id INT NOT NULL DEFAULT 1) ENGINE=InnoDB",
    "CREATE TABLE android_security_alerts (id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        tenant_id INT NOT NULL DEFAULT 1) ENGINE=InnoDB",
    "CREATE TABLE native_job_requests (id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        tenant_id INT NOT NULL DEFAULT 1) ENGINE=InnoDB",
    "CREATE TABLE agent_auto_updates (id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        tenant_id INT NOT NULL DEFAULT 1) ENGINE=InnoDB",
    "CREATE TABLE native_telemetry_latest (agent_id INT UNSIGNED PRIMARY KEY,
        tenant_id INT NOT NULL DEFAULT 1) ENGINE=InnoDB",
    "CREATE TABLE unifi_connections (id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        tenant_id INT NOT NULL, is_enabled TINYINT NOT NULL DEFAULT 0,
        revision INT NOT NULL DEFAULT 1, next_sync_at DATETIME NULL) ENGINE=InnoDB",
    "CREATE TABLE computer_rename_secrets (job_id INT UNSIGNED PRIMARY KEY, tenant_id INT UNSIGNED NOT NULL,
        secret_enc VARBINARY(4096) NOT NULL, created_at DATETIME NOT NULL) ENGINE=InnoDB",
    // Automatic network maps: registered in tenant_scoped_tables(), so the owner-table sweep needs them.
    "CREATE TABLE network_maps (id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        tenant_id INT NOT NULL DEFAULT 1, client_id INT NOT NULL DEFAULT 1) ENGINE=InnoDB",
    "CREATE TABLE network_map_nodes (tenant_id INT NOT NULL DEFAULT 1, client_id INT NOT NULL DEFAULT 1,
        node_key VARCHAR(96) NOT NULL, PRIMARY KEY (tenant_id, client_id, node_key)) ENGINE=InnoDB",
    "CREATE TABLE network_map_edits (id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        tenant_id INT NOT NULL DEFAULT 1, client_id INT NOT NULL DEFAULT 1) ENGINE=InnoDB",
    // Network scanning consent: registered in tenant_scoped_tables(), so the owner-table sweep needs it.
    "CREATE TABLE network_scan_consents (id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        tenant_id INT NOT NULL DEFAULT 1, client_id INT NOT NULL DEFAULT 1, profile_id INT NOT NULL DEFAULT 1) ENGINE=InnoDB",
    "CREATE TABLE users (id INT AUTO_INCREMENT PRIMARY KEY, tenant_id INT NOT NULL DEFAULT 1,
        username VARCHAR(64) NOT NULL, email VARCHAR(190) NULL, is_active TINYINT NOT NULL DEFAULT 1) ENGINE=InnoDB",
    "CREATE TABLE scripts (id INT AUTO_INCREMENT PRIMARY KEY, tenant_id INT NULL,
        name VARCHAR(160) NOT NULL, language VARCHAR(20) NOT NULL DEFAULT 'powershell',
        description VARCHAR(500) NOT NULL DEFAULT '', platform VARCHAR(20) NOT NULL DEFAULT 'powershell',
        body TEXT NULL, risk_level VARCHAR(16) NOT NULL DEFAULT 'low', generated_by_ai TINYINT NOT NULL DEFAULT 0,
        ai_review_status VARCHAR(16) NOT NULL DEFAULT 'none', review_required TINYINT NOT NULL DEFAULT 0,
        catalog_key VARCHAR(64) NULL, catalog_revision CHAR(64) NULL, catalog_imported_at DATETIME NULL,
        version INT NOT NULL DEFAULT 1, run_count INT NOT NULL DEFAULT 0, created_by INT NULL,
        UNIQUE KEY uq_scripts_tenant_name (tenant_id, name),
        UNIQUE KEY uq_scripts_tenant_catalog_key (tenant_id, catalog_key)) ENGINE=InnoDB",
    "CREATE TABLE script_schedules (id INT AUTO_INCREMENT PRIMARY KEY, tenant_id INT NOT NULL DEFAULT 1,
        script_id INT NOT NULL, name VARCHAR(160) NOT NULL, is_enabled TINYINT NOT NULL DEFAULT 0,
        last_run_at DATETIME NULL) ENGINE=InnoDB",
    "CREATE TABLE automations (id INT AUTO_INCREMENT PRIMARY KEY, tenant_id INT NOT NULL DEFAULT 1,
        name VARCHAR(160) NOT NULL, script_id INT NOT NULL, is_enabled TINYINT NOT NULL DEFAULT 0) ENGINE=InnoDB",
    "CREATE TABLE automation_approval_decisions (id INT AUTO_INCREMENT PRIMARY KEY,
        tenant_id INT NOT NULL DEFAULT 1) ENGINE=InnoDB",
    "CREATE TABLE maintenance_windows (id INT AUTO_INCREMENT PRIMARY KEY, tenant_id INT NOT NULL DEFAULT 1,
        name VARCHAR(128) NOT NULL, is_enabled TINYINT NOT NULL DEFAULT 1) ENGINE=InnoDB",
    "CREATE TABLE policies (id INT AUTO_INCREMENT PRIMARY KEY, tenant_id INT NOT NULL DEFAULT 1,
        name VARCHAR(128) NOT NULL, doc_json TEXT NULL) ENGINE=InnoDB",
    "CREATE TABLE policy_assignments (id INT AUTO_INCREMENT PRIMARY KEY, tenant_id INT NOT NULL DEFAULT 1,
        policy_id INT NOT NULL, scope_type VARCHAR(16) NOT NULL, scope_id INT NULL,
        is_enabled TINYINT NOT NULL DEFAULT 1) ENGINE=InnoDB",
    "CREATE TABLE alert_deliveries (id INT AUTO_INCREMENT PRIMARY KEY, tenant_id INT NOT NULL DEFAULT 1,
        alert_id INT NOT NULL, status VARCHAR(16) NOT NULL DEFAULT 'pending', attempts INT NOT NULL DEFAULT 0,
        event VARCHAR(16) NOT NULL DEFAULT 'open', channel VARCHAR(16) NOT NULL DEFAULT 'email',
        target VARCHAR(255) NOT NULL DEFAULT '', next_try_at DATETIME NULL, sent_at DATETIME NULL,
        last_error TEXT NULL) ENGINE=InnoDB",
    "CREATE TABLE alert_workflows (tenant_id INT NOT NULL DEFAULT 1,
        source_type VARCHAR(24) NOT NULL, source_id BIGINT NOT NULL, assigned_user_id INT NULL,
        muted_until DATETIME NULL, mute_reason VARCHAR(255) NOT NULL DEFAULT '',
        created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
        PRIMARY KEY (tenant_id,source_type,source_id)) ENGINE=InnoDB",
    "CREATE TABLE svc_outbox (id INT AUTO_INCREMENT PRIMARY KEY, tenant_id INT NOT NULL DEFAULT 1,
        alert_id INT NOT NULL, event VARCHAR(16) NOT NULL DEFAULT 'opened', payload_json TEXT NULL,
        attempts INT NOT NULL DEFAULT 0,
        max_attempts INT NOT NULL DEFAULT 5, next_attempt_at DATETIME NULL,
        delivered_at DATETIME NULL, last_error TEXT NULL) ENGINE=InnoDB",
    "CREATE TABLE westy_provider_health (
        tenant_id INT NOT NULL DEFAULT 1, provider VARCHAR(32) NOT NULL, model VARCHAR(128) NOT NULL,
        surface VARCHAR(32) NOT NULL DEFAULT 'westy_chat', health_state VARCHAR(16) NOT NULL DEFAULT 'healthy',
        consecutive_failures INT NOT NULL DEFAULT 0, first_failure_at DATETIME NULL,
        last_failure_at DATETIME NULL, last_success_at DATETIME NULL, last_occurred_at DATETIME NULL,
        last_failure_event_id CHAR(36) NULL, updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        PRIMARY KEY (tenant_id,provider,model,surface)) ENGINE=InnoDB",
    "CREATE TABLE westy_failure_outbox (
        id BIGINT AUTO_INCREMENT PRIMARY KEY, tenant_id INT NOT NULL DEFAULT 1,
        event_id CHAR(36) NOT NULL, payload_json TEXT NOT NULL, payload_sha256 CHAR(64) NOT NULL,
        attempts INT NOT NULL DEFAULT 0, max_attempts INT NOT NULL DEFAULT 10,
        last_error VARCHAR(64) NOT NULL DEFAULT '', last_http_status SMALLINT NULL,
        next_attempt_at DATETIME NOT NULL, delivered_at DATETIME NULL, dead_lettered_at DATETIME NULL,
        created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        UNIQUE KEY uq_westy_failure_event (event_id)) ENGINE=InnoDB",
    "CREATE TABLE tool_actions (id VARCHAR(64) PRIMARY KEY, tenant_id INT NULL,
        display_name VARCHAR(128) NOT NULL, is_enabled TINYINT NOT NULL DEFAULT 1) ENGINE=InnoDB",
    "CREATE TABLE software_licenses (id INT AUTO_INCREMENT PRIMARY KEY, tenant_id INT NOT NULL DEFAULT 1,
        product VARCHAR(128) NOT NULL) ENGINE=InnoDB",
    "CREATE TABLE patch_rollouts (id INT AUTO_INCREMENT PRIMARY KEY,
        tenant_id INT NOT NULL DEFAULT 1, status VARCHAR(16) NOT NULL DEFAULT 'draft') ENGINE=InnoDB",
    "CREATE TABLE patch_rollout_schedules (id INT AUTO_INCREMENT PRIMARY KEY,
        tenant_id INT NOT NULL DEFAULT 1, is_enabled TINYINT NOT NULL DEFAULT 0) ENGINE=InnoDB",
    "CREATE TABLE network_credentials (id INT AUTO_INCREMENT PRIMARY KEY,
        tenant_id INT NOT NULL DEFAULT 1) ENGINE=InnoDB",
    "CREATE TABLE network_credential_receipts (id BIGINT AUTO_INCREMENT PRIMARY KEY,
        tenant_id INT NOT NULL DEFAULT 1) ENGINE=InnoDB",
    "CREATE TABLE network_credential_tests (id BIGINT AUTO_INCREMENT PRIMARY KEY,
        tenant_id INT NOT NULL DEFAULT 1) ENGINE=InnoDB",
    "CREATE TABLE network_scan_profiles (id INT AUTO_INCREMENT PRIMARY KEY,
        tenant_id INT NOT NULL DEFAULT 1, lease_owner_agent_id INT NULL,
        lease_token_hash CHAR(64) NULL, lease_acquired_at DATETIME NULL,
        lease_renewed_at DATETIME NULL, lease_expires_at DATETIME NULL) ENGINE=InnoDB",
    "CREATE TABLE network_collectors (id INT AUTO_INCREMENT PRIMARY KEY,
        tenant_id INT NOT NULL DEFAULT 1) ENGINE=InnoDB",
    "CREATE TABLE network_scan_runs (id INT AUTO_INCREMENT PRIMARY KEY,
        tenant_id INT NOT NULL DEFAULT 1, profile_id INT NOT NULL DEFAULT 0,
        collector_agent_id INT NULL, run_status VARCHAR(16) NOT NULL DEFAULT 'queued',
        failure_code VARCHAR(64) NOT NULL DEFAULT '', hosts_attempted INT NOT NULL DEFAULT 0,
        hosts_reachable INT NOT NULL DEFAULT 0, devices_identified INT NOT NULL DEFAULT 0,
        is_truncated TINYINT NOT NULL DEFAULT 0, queued_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        started_at DATETIME NULL, finished_at DATETIME NULL) ENGINE=InnoDB",
    "CREATE TABLE network_devices (id INT AUTO_INCREMENT PRIMARY KEY,
        tenant_id INT NOT NULL DEFAULT 1) ENGINE=InnoDB",
    "CREATE TABLE network_device_addresses (id INT AUTO_INCREMENT PRIMARY KEY,
        tenant_id INT NOT NULL DEFAULT 1) ENGINE=InnoDB",
    "CREATE TABLE network_poll_runs (id BIGINT AUTO_INCREMENT PRIMARY KEY,
        tenant_id INT NOT NULL DEFAULT 1, profile_id INT NOT NULL DEFAULT 0,
        collector_agent_id INT NOT NULL DEFAULT 0, lease_generation BIGINT NOT NULL DEFAULT 1,
        run_status VARCHAR(16) NOT NULL DEFAULT 'queued', failure_code VARCHAR(64) NOT NULL DEFAULT '',
        targets_attempted INT NOT NULL DEFAULT 0, targets_reachable INT NOT NULL DEFAULT 0,
        targets_failed INT NOT NULL DEFAULT 0, is_truncated TINYINT NOT NULL DEFAULT 0,
        scheduled_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP, started_at DATETIME NULL,
        finished_at DATETIME NULL) ENGINE=InnoDB",
    "CREATE TABLE network_poll_run_targets (id BIGINT AUTO_INCREMENT PRIMARY KEY,
        tenant_id INT NOT NULL DEFAULT 1) ENGINE=InnoDB",
    "CREATE TABLE network_device_poll_state (id BIGINT AUTO_INCREMENT PRIMARY KEY,
        tenant_id INT NOT NULL DEFAULT 1) ENGINE=InnoDB",
    "CREATE TABLE network_device_metric_samples (id BIGINT AUTO_INCREMENT PRIMARY KEY,
        tenant_id INT NOT NULL DEFAULT 1) ENGINE=InnoDB",
    "CREATE TABLE network_device_metric_rollups (id BIGINT AUTO_INCREMENT PRIMARY KEY,
        tenant_id INT NOT NULL DEFAULT 1) ENGINE=InnoDB",
    "CREATE TABLE network_interface_runs (id BIGINT AUTO_INCREMENT PRIMARY KEY,
        tenant_id INT NOT NULL DEFAULT 1, profile_id INT NOT NULL, device_id BIGINT NOT NULL,
        run_status VARCHAR(16) NOT NULL DEFAULT 'running', failure_code VARCHAR(32) NOT NULL DEFAULT '',
        interface_count INT NOT NULL DEFAULT 0, sys_uptime_ticks BIGINT NULL,
        report_hash CHAR(64) NOT NULL DEFAULT '', observed_at DATETIME NULL,
        started_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP, finished_at DATETIME NULL) ENGINE=InnoDB",
    "CREATE TABLE network_interfaces (tenant_id INT NOT NULL DEFAULT 1, device_id BIGINT NOT NULL,
        if_index INT NOT NULL, rate_state VARCHAR(16) NOT NULL DEFAULT 'learning',
        in_bps DECIMAL(30,4) NULL, out_bps DECIMAL(30,4) NULL,
        updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        PRIMARY KEY (tenant_id,device_id,if_index)) ENGINE=InnoDB",
    "CREATE TABLE network_interface_metric_samples (id BIGINT AUTO_INCREMENT PRIMARY KEY,
        tenant_id INT NOT NULL DEFAULT 1) ENGINE=InnoDB",
    "CREATE TABLE network_interface_metric_rollups (id BIGINT AUTO_INCREMENT PRIMARY KEY,
        tenant_id INT NOT NULL DEFAULT 1) ENGINE=InnoDB",
    "CREATE TABLE network_lldp_runs (id BIGINT AUTO_INCREMENT PRIMARY KEY,
        tenant_id INT NOT NULL DEFAULT 1, profile_id INT NOT NULL, device_id BIGINT NOT NULL,
        run_status VARCHAR(16) NOT NULL DEFAULT 'running', failure_code VARCHAR(32) NOT NULL DEFAULT '',
        neighbor_count INT NOT NULL DEFAULT 0, sys_uptime_ticks BIGINT NULL,
        remote_table_change_ticks BIGINT NULL, local_chassis_subtype INT NULL,
        local_chassis_id_hex VARCHAR(510) NOT NULL DEFAULT '', report_hash CHAR(64) NOT NULL DEFAULT '',
        observed_at DATETIME NULL, started_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        finished_at DATETIME NULL) ENGINE=InnoDB",
    "CREATE TABLE network_lldp_neighbors (tenant_id INT NOT NULL DEFAULT 1, device_id BIGINT NOT NULL,
        neighbor_key CHAR(64) NOT NULL, is_present TINYINT NOT NULL DEFAULT 1,
        PRIMARY KEY (tenant_id,device_id,neighbor_key)) ENGINE=InnoDB",
    "CREATE TABLE network_alert_policies (id BIGINT AUTO_INCREMENT PRIMARY KEY,
        tenant_id INT NOT NULL DEFAULT 1, device_id BIGINT NOT NULL,
        is_enabled TINYINT NOT NULL DEFAULT 0, notifications_enabled TINYINT NOT NULL DEFAULT 0) ENGINE=InnoDB",
    "CREATE TABLE network_alerts (id BIGINT AUTO_INCREMENT PRIMARY KEY,
        tenant_id INT NOT NULL DEFAULT 1, device_id BIGINT NOT NULL) ENGINE=InnoDB",
    "CREATE TABLE network_alert_deliveries (id BIGINT AUTO_INCREMENT PRIMARY KEY,
        tenant_id INT NOT NULL DEFAULT 1, network_alert_id BIGINT NOT NULL,
        status VARCHAR(16) NOT NULL DEFAULT 'pending', last_error TEXT NULL) ENGINE=InnoDB",
    "CREATE TABLE network_rule_policies (id BIGINT AUTO_INCREMENT PRIMARY KEY,
        tenant_id INT NOT NULL DEFAULT 1, device_id BIGINT NOT NULL,
        is_enabled TINYINT NOT NULL DEFAULT 0, notifications_enabled TINYINT NOT NULL DEFAULT 0) ENGINE=InnoDB",
    "CREATE TABLE network_rule_states (tenant_id INT NOT NULL, policy_id BIGINT NOT NULL,
        condition_state VARCHAR(16) NOT NULL DEFAULT 'unknown',breach_streak INT NOT NULL DEFAULT 0,
        clear_streak INT NOT NULL DEFAULT 0,observed_value DECIMAL(30,6) NULL,
        last_evaluated_at DATETIME NOT NULL,PRIMARY KEY(tenant_id,policy_id)) ENGINE=InnoDB",
    "CREATE TABLE network_rule_alerts (id BIGINT AUTO_INCREMENT PRIMARY KEY,
        tenant_id INT NOT NULL DEFAULT 1,device_id BIGINT NOT NULL,status VARCHAR(16) NOT NULL DEFAULT 'open',
        resolution_reason VARCHAR(32) NOT NULL DEFAULT '',opened_at DATETIME NOT NULL,
        last_observed_at DATETIME NOT NULL,acked_at DATETIME NULL,resolved_at DATETIME NULL) ENGINE=InnoDB",
    "CREATE TABLE network_rule_deliveries (id BIGINT AUTO_INCREMENT PRIMARY KEY,
        tenant_id INT NOT NULL DEFAULT 1,network_rule_alert_id BIGINT NOT NULL,
        status VARCHAR(16) NOT NULL DEFAULT 'pending',last_error TEXT NULL) ENGINE=InnoDB",
    "CREATE TABLE audit_log (id INT AUTO_INCREMENT PRIMARY KEY, tenant_id INT NULL,
        action VARCHAR(64) NOT NULL DEFAULT '') ENGINE=InnoDB",
    "CREATE TABLE tenant_settings (tenant_id INT PRIMARY KEY, alert_email_to TEXT NULL) ENGINE=InnoDB",
    "CREATE TABLE onboarding_tutorial_state (
        tenant_id INT UNSIGNED NOT NULL, user_id INT UNSIGNED NOT NULL,
        tutorial_key VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT 'first_endpoint',
        tutorial_version SMALLINT UNSIGNED NOT NULL DEFAULT 1,
        status ENUM('active','paused','skipped','completed') NOT NULL DEFAULT 'active',
        last_scene ENUM('welcome','add_client','create_deployment','connect_computer','complete') NOT NULL DEFAULT 'welcome',
        created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
        PRIMARY KEY (tenant_id, user_id, tutorial_key),
        KEY idx_onboarding_tutorial_user (user_id)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin",
    "CREATE TABLE tenant_provision_requests (correlation_id VARCHAR(64) COLLATE utf8mb4_bin PRIMARY KEY,
        request_hash CHAR(64) COLLATE utf8mb4_bin NOT NULL, tenant_id INT NOT NULL,
        slug VARCHAR(64) COLLATE utf8mb4_bin NOT NULL, name VARCHAR(128) COLLATE utf8mb4_bin NOT NULL,
        UNIQUE KEY uq_tenant_provision_tenant (tenant_id),
        UNIQUE KEY uq_tenant_provision_slug (slug)) ENGINE=InnoDB",
    /* Phase 6.3: registered in tenant_scoped_tables(), so the owner-table sweep requires it here.
       westy_diag_probes carries no tenant_id (it inherits tenancy through its session) and is
       deliberately NOT stubbed. */
    "CREATE TABLE westy_diag_sessions (id INT AUTO_INCREMENT PRIMARY KEY,
        tenant_id INT NOT NULL DEFAULT 1, status VARCHAR(20) NOT NULL DEFAULT 'done', closed_at DATETIME NULL) ENGINE=InnoDB",
    "CREATE TABLE westy_alert_workflows (id CHAR(36) PRIMARY KEY,
        tenant_id INT NOT NULL) ENGINE=InnoDB",
    "CREATE TABLE agents (id INT AUTO_INCREMENT PRIMARY KEY, tenant_id INT NOT NULL DEFAULT 1,
        origin_tenant_id INT UNSIGNED NULL, origin_client_id INT UNSIGNED NULL,
        origin_client_name VARCHAR(128) NOT NULL DEFAULT '', reclaimed_at DATETIME NULL,
        client_id INT NULL, hostname VARCHAR(128) NOT NULL, display_name VARCHAR(128) NULL,
        site VARCHAR(128) NOT NULL DEFAULT '',
        site_id INT NULL, group_id INT NULL, policy_etag VARCHAR(64) NULL, target_version VARCHAR(64) NULL,
        is_archived TINYINT NOT NULL DEFAULT 0) ENGINE=InnoDB",
    "CREATE TABLE jobs (id INT AUTO_INCREMENT PRIMARY KEY, agent_id INT NOT NULL,
        status VARCHAR(16) NOT NULL DEFAULT 'queued', finished_at DATETIME NULL) ENGINE=InnoDB",
    "CREATE TABLE tool_invocations (id INT AUTO_INCREMENT PRIMARY KEY, agent_id INT NOT NULL,
        status VARCHAR(20) NOT NULL DEFAULT 'pending', reason TEXT NULL, decided_at DATETIME NULL) ENGINE=InnoDB",
    "CREATE TABLE patch_rollout_targets (id INT AUTO_INCREMENT PRIMARY KEY, rollout_id INT NOT NULL,
        agent_id INT NOT NULL, state VARCHAR(20) NOT NULL DEFAULT 'pending', last_error TEXT NULL) ENGINE=InnoDB",
    "CREATE TABLE alerts (id INT AUTO_INCREMENT PRIMARY KEY, agent_id INT NOT NULL,
        rule_key VARCHAR(128) NOT NULL DEFAULT 'race', metric_key VARCHAR(128) NOT NULL DEFAULT 'cpu',
        instance VARCHAR(128) NOT NULL DEFAULT '', severity VARCHAR(16) NOT NULL DEFAULT 'warning',
        message VARCHAR(255) NOT NULL DEFAULT 'race alert', opened_at DATETIME NULL,
        status VARCHAR(16) NOT NULL DEFAULT 'open', acked_at DATETIME NULL, acked_by INT NULL,
        resolved_at DATETIME NULL) ENGINE=InnoDB",
    "CREATE TABLE enrollment_keys (id INT AUTO_INCREMENT PRIMARY KEY, client_id INT NULL,
        label VARCHAR(128) NOT NULL DEFAULT '', key_value VARCHAR(64) NOT NULL,
        is_active TINYINT NOT NULL DEFAULT 1) ENGINE=InnoDB",
    "CREATE TABLE device_groups (id INT AUTO_INCREMENT PRIMARY KEY, client_id INT NOT NULL,
        name VARCHAR(128) NOT NULL) ENGINE=InnoDB",
    "CREATE TABLE agent_patch_status (agent_id INT PRIMARY KEY, pending_count INT NOT NULL DEFAULT 0,
        critical_count INT NOT NULL DEFAULT 0) ENGINE=InnoDB",
    "CREATE TABLE inventory (agent_id INT PRIMARY KEY, data_json TEXT NULL) ENGINE=InnoDB",
    "CREATE TABLE lan_nodes (id INT AUTO_INCREMENT PRIMARY KEY, client_id INT NULL,
        ip VARCHAR(15) NOT NULL, mac VARCHAR(17) NULL, is_online TINYINT NOT NULL DEFAULT 0) ENGINE=InnoDB",
    "CREATE TABLE lan_deploy_creds (id INT AUTO_INCREMENT PRIMARY KEY, client_id INT NOT NULL,
        label VARCHAR(64) NOT NULL, username VARCHAR(64) NOT NULL) ENGINE=InnoDB",
    "CREATE TABLE sites (id INT AUTO_INCREMENT PRIMARY KEY, client_id INT NOT NULL,
        name VARCHAR(128) NOT NULL) ENGINE=InnoDB",
    // Phase 2D deployment ledger. The preflight derives its owner-table list from
    // tenant_scoped_tables(), so a scoped table missing from this fixture makes the audit
    // incomplete and every house-safety assertion below a NO-GO. Only tenant_id is load-bearing
    // here; the real shape is pinned by the protected-migration contract.
    "CREATE TABLE bitdefender_deployments (id BIGINT AUTO_INCREMENT PRIMARY KEY,
        tenant_id INT NOT NULL DEFAULT 1, agent_id INT NOT NULL DEFAULT 1,
        state VARCHAR(32) NOT NULL DEFAULT 'requested') ENGINE=InnoDB",
    "CREATE TABLE bitdefender_deployment_events (id BIGINT AUTO_INCREMENT PRIMARY KEY,
        tenant_id INT NOT NULL DEFAULT 1, deployment_id BIGINT NOT NULL DEFAULT 1) ENGINE=InnoDB",
    // Script-run storage has its own exact-schema MySQL contract; include both owners here.
    "CREATE TABLE script_runs (id INT PRIMARY KEY,tenant_id INT NOT NULL) ENGINE=InnoDB",
    "CREATE TABLE script_run_targets (run_id INT PRIMARY KEY,tenant_id INT NOT NULL) ENGINE=InnoDB",
    "CREATE TABLE file_transfers (id INT PRIMARY KEY,tenant_id INT NOT NULL) ENGINE=InnoDB",
    // Full owner-table catalog: queue schema is verified by its dedicated MySQL contract.
    "CREATE TABLE westy_alert_queues (id CHAR(36) PRIMARY KEY,tenant_id INT NOT NULL) ENGINE=InnoDB",
    "CREATE TABLE westy_alert_queue_items (id INT PRIMARY KEY,tenant_id INT NOT NULL) ENGINE=InnoDB",
    "CREATE TABLE westy_queue_approvals (id INT PRIMARY KEY,tenant_id INT NOT NULL) ENGINE=InnoDB",
    // These Westy settings have dedicated migration tests. The owner sweep needs their tenant IDs.
    "CREATE TABLE westy_tenant_policies (tenant_id INT PRIMARY KEY) ENGINE=InnoDB",
    "CREATE TABLE westy_tenant_sponsors (tenant_id INT PRIMARY KEY) ENGINE=InnoDB",
    "CREATE TABLE westy_threat_diagnoses (id INT AUTO_INCREMENT PRIMARY KEY, tenant_id INT NOT NULL DEFAULT 1, state VARCHAR(10) NOT NULL DEFAULT 'done',
        reason VARCHAR(20) NOT NULL DEFAULT '', session_id INT NULL, open_key VARCHAR(64) NULL, threat TEXT NULL, late TEXT NULL, mail_state VARCHAR(12) NOT NULL DEFAULT '',
        next_at DATETIME NULL, finished_at DATETIME NULL) ENGINE=InnoDB",
    "CREATE TABLE westy_recipe_overrides (tenant_id INT PRIMARY KEY) ENGINE=InnoDB",
    "CREATE TABLE automation_standing_policy (tenant_id INT PRIMARY KEY) ENGINE=InnoDB",
    "CREATE TABLE automation_standing_policy_history (tenant_id INT PRIMARY KEY) ENGINE=InnoDB",
    "CREATE TABLE westy_case_log_entries (id INT PRIMARY KEY,tenant_id INT NOT NULL) ENGINE=InnoDB",
    "CREATE TABLE westy_case_log_outbox (id INT PRIMARY KEY,tenant_id INT NOT NULL) ENGINE=InnoDB",
    "CREATE TABLE westy_memory_tests (id INT AUTO_INCREMENT PRIMARY KEY, tenant_id INT NOT NULL DEFAULT 1, step VARCHAR(12) NOT NULL DEFAULT 'ended', outcome VARCHAR(16) NOT NULL DEFAULT '',
        open_key VARCHAR(12) NULL, next_at DATETIME NULL, told_at DATETIME NULL, ended_at DATETIME NULL, mail_state VARCHAR(12) NOT NULL DEFAULT '') ENGINE=InnoDB",
    "CREATE TABLE westy_lessons (tenant_id INT PRIMARY KEY) ENGINE=InnoDB",
    "CREATE TABLE westy_lesson_case_marks (tenant_id INT PRIMARY KEY) ENGINE=InnoDB",
    "CREATE TABLE westy_runbooks (tenant_id INT PRIMARY KEY) ENGINE=InnoDB",
    "CREATE TABLE westy_runbook_sources (tenant_id INT PRIMARY KEY) ENGINE=InnoDB",
    "CREATE TABLE westy_runbook_recalls (tenant_id INT PRIMARY KEY) ENGINE=InnoDB",
    "CREATE TABLE westy_recipe_requests (tenant_id INT PRIMARY KEY) ENGINE=InnoDB",
    "CREATE TABLE client_autonomy_policies (tenant_id INT PRIMARY KEY) ENGINE=InnoDB",
    "CREATE TABLE client_autonomy_consents (tenant_id INT PRIMARY KEY) ENGINE=InnoDB",
    "CREATE TABLE ai_staff_members (id INT PRIMARY KEY,tenant_id INT NOT NULL) ENGINE=InnoDB",
    "CREATE TABLE ai_staff_member_events (id INT PRIMARY KEY,tenant_id INT NOT NULL) ENGINE=InnoDB",
    "CREATE TABLE ai_staff_caps (tenant_id INT PRIMARY KEY) ENGINE=InnoDB",
    "CREATE TABLE ai_actions (id INT PRIMARY KEY,tenant_id INT NOT NULL) ENGINE=InnoDB",
    "CREATE TABLE ai_spend_ledger (id INT PRIMARY KEY,tenant_id INT NOT NULL) ENGINE=InnoDB",
    "CREATE TABLE ai_supervisor_reviews (tenant_id INT PRIMARY KEY) ENGINE=InnoDB",
    "CREATE TABLE ai_supervisor_samples (tenant_id INT PRIMARY KEY) ENGINE=InnoDB",
    "CREATE TABLE ai_supervisor_actions (tenant_id INT PRIMARY KEY) ENGINE=InnoDB",
    "CREATE TABLE ai_supervisor_digests (tenant_id INT PRIMARY KEY) ENGINE=InnoDB",
    // The rollback preflight reads the tenant stamp. The routing suite tests the full migration.
    "CREATE TABLE assistant_approval_routing (decision_id BIGINT UNSIGNED PRIMARY KEY, tenant_id INT UNSIGNED NOT NULL) ENGINE=InnoDB",
    // The owner sweep needs only the tenant stamp. help_votes_mysql_test.php exercises the full migration.
    "CREATE TABLE help_article_votes (tenant_id INT UNSIGNED PRIMARY KEY) ENGINE=InnoDB",
    "CREATE TABLE help_gap_questions (tenant_id INT UNSIGNED PRIMARY KEY) ENGINE=InnoDB",
    "CREATE TABLE help_health_marks (tenant_id INT UNSIGNED PRIMARY KEY) ENGINE=InnoDB",
    "CREATE TABLE westy_device_cleanup_stops (id INT PRIMARY KEY,tenant_id INT NOT NULL) ENGINE=InnoDB",
    "CREATE TABLE westy_device_contacts (id INT PRIMARY KEY,tenant_id INT NOT NULL) ENGINE=InnoDB",
    "CREATE TABLE westy_hardware_findings (id INT PRIMARY KEY,tenant_id INT NOT NULL) ENGINE=InnoDB",
    "CREATE TABLE westy_hardware_deliveries (id INT PRIMARY KEY,tenant_id INT NOT NULL) ENGINE=InnoDB",
    "CREATE TABLE westy_hardware_issues (id INT PRIMARY KEY,tenant_id INT NOT NULL) ENGINE=InnoDB",
    "CREATE TABLE westy_automatic_intake (tenant_id INT PRIMARY KEY) ENGINE=InnoDB",
    "CREATE TABLE westy_automatic_queue_origins (tenant_id INT PRIMARY KEY) ENGINE=InnoDB",
    "CREATE TABLE desktop_interactive_actions (tenant_id INT PRIMARY KEY) ENGINE=InnoDB",
    "CREATE TABLE desktop_interactive_events (tenant_id INT PRIMARY KEY) ENGINE=InnoDB",
    "CREATE TABLE desktop_interactive_sessions (tenant_id INT PRIMARY KEY) ENGINE=InnoDB",
    "CREATE TABLE endpoint_shell_actions (tenant_id INT PRIMARY KEY) ENGINE=InnoDB",
    "CREATE TABLE endpoint_shell_preferences (tenant_id INT PRIMARY KEY) ENGINE=InnoDB",
    "CREATE TABLE endpoint_shell_presence (tenant_id INT PRIMARY KEY) ENGINE=InnoDB",
    // New repair tables remain tenant-owned in the preflight's full-schema fixture.
    "CREATE TABLE repair_reconciliations (job_id INT PRIMARY KEY, tenant_id INT NOT NULL) ENGINE=InnoDB",
    "CREATE TABLE repair_executions (generation BIGINT PRIMARY KEY,
        tenant_id INT NOT NULL) ENGINE=InnoDB",
    "CREATE TABLE westy_repair_attempts (workflow_id CHAR(36) PRIMARY KEY,
        tenant_id INT NOT NULL) ENGINE=InnoDB",
    "CREATE TABLE bitdefender_client_protection (tenant_id INT UNSIGNED NOT NULL, client_id INT UNSIGNED NOT NULL,
        PRIMARY KEY (tenant_id, client_id)) ENGINE=InnoDB",
    "CREATE TABLE bitdefender_customer_deployments (deployment_id BIGINT PRIMARY KEY,
        tenant_id INT NOT NULL DEFAULT 1) ENGINE=InnoDB",
    "CREATE TABLE bitdefender_install_exchanges (deployment_id BIGINT PRIMARY KEY,
        tenant_id INT NOT NULL DEFAULT 1) ENGINE=InnoDB",
    "CREATE TABLE bitdefender_match_decisions (id BIGINT AUTO_INCREMENT PRIMARY KEY,
        tenant_id INT NOT NULL DEFAULT 1) ENGINE=InnoDB",
    "CREATE TABLE bitdefender_match_reviews (tenant_id INT NOT NULL DEFAULT 1, review_key VARCHAR(80) NOT NULL,
        PRIMARY KEY (tenant_id, review_key)) ENGINE=InnoDB",
    "CREATE TABLE bitdefender_saved_software (tenant_id INT NOT NULL DEFAULT 1, agent_id INT NOT NULL,
        PRIMARY KEY (tenant_id, agent_id)) ENGINE=InnoDB",
    "CREATE TABLE bitdefender_actions (id BIGINT AUTO_INCREMENT PRIMARY KEY, tenant_id INT NOT NULL DEFAULT 1) ENGINE=InnoDB",
    "CREATE TABLE bitdefender_agent_work (id INT AUTO_INCREMENT PRIMARY KEY, tenant_id INT NOT NULL DEFAULT 1) ENGINE=InnoDB",
    "CREATE TABLE bitdefender_saved_status (tenant_id INT NOT NULL DEFAULT 1, scope_id INT NOT NULL, kind VARCHAR(20) NOT NULL,
        PRIMARY KEY (tenant_id, scope_id, kind)) ENGINE=InnoDB",
    "CREATE TABLE suite_managed_providers (tenant_id INT PRIMARY KEY) ENGINE=InnoDB",
    // Verified signup provenance participates in the same complete owner-table sweep.
    "CREATE TABLE business_customer_signups (signup_id CHAR(64) PRIMARY KEY,tenant_id INT NOT NULL) ENGINE=InnoDB",
    "CREATE TABLE central_device_accounts (account_ref CHAR(36) PRIMARY KEY,
        tenant_id INT NOT NULL) ENGINE=InnoDB",
    // Full grant shape is verified separately against the protected migration.
    "CREATE TABLE customer_portal_enrollments (id BIGINT PRIMARY KEY,
        tenant_id INT NOT NULL) ENGINE=InnoDB",
    "CREATE TABLE customer_device_operations (id BIGINT PRIMARY KEY,
        tenant_id INT NOT NULL) ENGINE=InnoDB",
    "CREATE TABLE customer_device_access (id BIGINT PRIMARY KEY,
        tenant_id INT NOT NULL) ENGINE=InnoDB",
    // Customer security receipts and installation fences participate in the complete owner
    // sweep. Their full schema is exercised by customer_security_orders_mysql_test.php.
    "CREATE TABLE customer_security_orders (id BIGINT PRIMARY KEY,
        tenant_id INT NOT NULL) ENGINE=InnoDB",
    "CREATE TABLE customer_security_installations (id BIGINT PRIMARY KEY,
        tenant_id INT NOT NULL) ENGINE=InnoDB",
    "CREATE TABLE customer_security_agent_locks (id BIGINT PRIMARY KEY,
        tenant_id INT NOT NULL) ENGINE=InnoDB",
    // Benefit-protection and order-association owners join the same sweep. Their full schemas are
    // exercised by their protected appliers in customer_security_orders_mysql_test.php.
    "CREATE TABLE customer_benefit_owner_requests (id BIGINT PRIMARY KEY,
        tenant_id INT NOT NULL) ENGINE=InnoDB",
    "CREATE TABLE customer_benefit_protection_events (id BIGINT PRIMARY KEY,
        tenant_id INT NOT NULL) ENGINE=InnoDB",
    "CREATE TABLE customer_benefit_protection_intents (id BIGINT PRIMARY KEY,
        tenant_id INT NOT NULL) ENGINE=InnoDB",
    "CREATE TABLE customer_physical_binding_aliases (id BIGINT PRIMARY KEY,
        tenant_id INT NOT NULL) ENGINE=InnoDB",
    "CREATE TABLE customer_physical_bindings (id BIGINT PRIMARY KEY,
        tenant_id INT NOT NULL) ENGINE=InnoDB",
    "CREATE TABLE customer_physical_observations (id BIGINT PRIMARY KEY,
        tenant_id INT NOT NULL) ENGINE=InnoDB",
    "CREATE TABLE customer_security_order_association_assertions (id BIGINT PRIMARY KEY,
        tenant_id INT NOT NULL) ENGINE=InnoDB",
    "CREATE TABLE customer_security_order_associations (id BIGINT PRIMARY KEY,
        tenant_id INT NOT NULL) ENGINE=InnoDB",
    // Original-unit replacement relationships and their history join the same sweep. Their full
    // schema is exercised by its protected applier in customer_protection_replacements_mysql_test.php.
    "CREATE TABLE customer_protection_replacement_events (id BIGINT PRIMARY KEY,
        tenant_id INT NOT NULL) ENGINE=InnoDB",
    "CREATE TABLE customer_protection_replacements (id BIGINT PRIMARY KEY,
        tenant_id INT NOT NULL) ENGINE=InnoDB",
    // Conserved-unit replacement steps, head revisions and step history join the same sweep. Their full
    // schema is exercised by its protected applier in customer_protection_replacement_prepare_mysql_test.php.
    "CREATE TABLE customer_protection_replacement_steps (id BIGINT PRIMARY KEY,
        tenant_id INT NOT NULL) ENGINE=InnoDB",
    "CREATE TABLE customer_protection_replacement_heads (id BIGINT PRIMARY KEY,
        tenant_id INT NOT NULL) ENGINE=InnoDB",
    "CREATE TABLE customer_protection_replacement_step_events (id BIGINT PRIMARY KEY,
        tenant_id INT NOT NULL) ENGINE=InnoDB",
    // SBE employee attributions join the same sweep. Their full schema is exercised by its protected
    // applier in customer_benefit_employee_attribution_mysql_test.php.
    "CREATE TABLE customer_benefit_employee_attributions (id BIGINT PRIMARY KEY,
        tenant_id INT NOT NULL) ENGINE=InnoDB",
    // Memberships and immutable access history retain independent tenant ownership.
    // Their exact columns and guards are verified by the access migration suite.
    "CREATE TABLE customer_subject_access (id BIGINT PRIMARY KEY,
        tenant_id INT NOT NULL) ENGINE=InnoDB",
    "CREATE TABLE customer_subject_access_events (id BIGINT PRIMARY KEY,
        tenant_id INT NOT NULL) ENGINE=InnoDB",
    // Account-wide UniFi discovery and explicit maps are tenant-stamped owner tables.
    // Their full production shape is checked by the protected migration test.
    "CREATE TABLE unifi_accounts (tenant_id INT PRIMARY KEY) ENGINE=InnoDB",
    "CREATE TABLE unifi_account_site_maps (tenant_id INT NOT NULL,
        site_id VARCHAR(64) PRIMARY KEY) ENGINE=InnoDB",
    "CREATE TABLE alert_ignores (id BIGINT PRIMARY KEY,tenant_id INT NOT NULL,
        scope VARCHAR(12),agent_id INT,client_id INT,alert_id INT,rule_key VARCHAR(190),
        restored_at DATETIME) ENGINE=InnoDB",
];
foreach ($ddl as $stmt) $pdo->exec($stmt);
foreach (['frontera_attempts','frontera_health','frontera_offer_stops','frontera_offers','frontera_switches'] as $table) {
    $pdo->exec("CREATE TABLE $table (id INT PRIMARY KEY, tenant_id INT UNSIGNED NOT NULL) ENGINE=InnoDB");
}

/* ── Seed: tenant 1 (house) and tenant 2 (drill), with DISTINGUISHABLE sentinel rows. ─────────── */
$pdo->exec("INSERT INTO tenants (id, slug, name, status) VALUES (1,'8west','8 West','active')");
foreach (['westy_alert_queues','westy_alert_queue_items','westy_queue_approvals'] as $queueTable) {
    $pdo->exec("INSERT INTO $queueTable (id,tenant_id) VALUES (1,2)");
    $queueOwners=mp_pool_preflight_snapshot($pdo);
    t('pool preflight SQL: retained foreign queue evidence prevents house rollback: '.$queueTable,
        mp_pool_preflight_decide($queueOwners,'single')['ok']===false && $queueOwners['foreign_owner_rows']>0);
    $pdo->exec("DELETE FROM $queueTable");
}
$houseSnapshot = mp_pool_preflight_snapshot($pdo);
foreach (['westy_tenant_policies','westy_tenant_sponsors','westy_recipe_overrides','westy_automatic_intake',
    'automation_standing_policy','automation_standing_policy_history',
    'westy_automatic_queue_origins','client_autonomy_policies','client_autonomy_consents'] as $policyTable) {
    $pdo->exec("INSERT INTO $policyTable (tenant_id) VALUES (2)");
    $policyOwners=mp_pool_preflight_snapshot($pdo);
    t('pool preflight SQL: foreign Westy capability authority prevents house rollback: '.$policyTable,
        mp_pool_preflight_decide($policyOwners,'single')['ok']===false && $policyOwners['foreign_owner_rows']>0);
    $pdo->exec("DELETE FROM $policyTable");
}
foreach (['ai_supervisor_reviews', 'ai_supervisor_samples', 'ai_supervisor_actions', 'ai_supervisor_digests'] as $supervisorTable) {
    $pdo->exec("INSERT INTO $supervisorTable (tenant_id) VALUES (2)");
    $decision = mp_pool_preflight_decide(mp_pool_preflight_snapshot($pdo), 'single');
    t('pool preflight SQL: foreign Supervisor history prevents house rollback: ' . $supervisorTable,
        $decision['ok'] === false && $decision['checks']['owner_table_set_complete']
        && $decision['counts']['foreign_owner_rows'] === 1);
    $pdo->exec("DELETE FROM $supervisorTable");
}
$pdo->exec('INSERT INTO help_article_votes (tenant_id) VALUES (2)');
$voteDecision = mp_pool_preflight_decide(mp_pool_preflight_snapshot($pdo), 'single');
t('pool preflight SQL: a foreign help vote prevents house rollback',
    $voteDecision['ok'] === false && $voteDecision['checks']['owner_table_set_complete']
    && $voteDecision['counts']['foreign_owner_rows'] === 1);
$pdo->exec('DELETE FROM help_article_votes WHERE tenant_id = 2');
t('pool preflight SQL: removing the foreign help vote restores the house baseline',
    mp_pool_preflight_snapshot($pdo) === $houseSnapshot);
$pdo->exec('INSERT INTO assistant_approval_routing (decision_id,tenant_id) VALUES (1,2)');
$routingDecision = mp_pool_preflight_decide(mp_pool_preflight_snapshot($pdo), 'single');
t('pool preflight SQL: a foreign Assistant approval snapshot prevents house rollback',
    !$routingDecision['ok'] && $routingDecision['checks']['owner_table_set_complete']
    && $routingDecision['counts']['foreign_owner_rows'] === 1);
$pdo->exec('DELETE FROM assistant_approval_routing WHERE decision_id=1 AND tenant_id=2');
t('pool preflight SQL: removing the foreign Assistant approval snapshot restores the house baseline',
    mp_pool_preflight_snapshot($pdo) === $houseSnapshot);
foreach (['help_gap_questions','help_health_marks'] as $healthTable) {
    $pdo->exec("INSERT INTO $healthTable (tenant_id) VALUES (2)");
    $decision = mp_pool_preflight_decide(mp_pool_preflight_snapshot($pdo), 'single');
    t('pool preflight SQL: foreign Help health data prevents house rollback: '.$healthTable,
        !$decision['ok'] && $decision['checks']['owner_table_set_complete'] && $decision['counts']['foreign_owner_rows'] === 1);
    $pdo->exec("DELETE FROM $healthTable WHERE tenant_id=2");
}
foreach (['westy_lessons','westy_lesson_case_marks','westy_runbooks','westy_runbook_sources','westy_runbook_recalls','westy_recipe_requests'] as $lessonTable) {
    $pdo->exec("INSERT INTO $lessonTable (tenant_id) VALUES (2)");
    $decision = mp_pool_preflight_decide(mp_pool_preflight_snapshot($pdo), 'single');
    t('pool preflight SQL: foreign lesson or runbook data prevents house rollback: '.$lessonTable,
        $decision['ok'] === false && $decision['checks']['owner_table_set_complete'] && $decision['counts']['foreign_owner_rows'] === 1);
    $pdo->exec("DELETE FROM $lessonTable");
}
foreach(['westy_device_cleanup_stops','westy_device_contacts','westy_hardware_deliveries','westy_hardware_findings','westy_hardware_issues'] as $hardwareTable){
    $pdo->exec("INSERT INTO $hardwareTable(id,tenant_id) VALUES(1,2)");
    $hardwareOwners=mp_pool_preflight_snapshot($pdo);
    t('pool preflight SQL: retained foreign hardware/contact/Stop evidence prevents house rollback: '.$hardwareTable,
        mp_pool_preflight_decide($hardwareOwners,'single')['ok']===false&&$hardwareOwners['foreign_owner_rows']>0);
    $pdo->exec("DELETE FROM $hardwareTable");
}
foreach (['desktop_interactive_actions','desktop_interactive_events','desktop_interactive_sessions','endpoint_shell_actions','endpoint_shell_preferences','endpoint_shell_presence'] as $desktopTable) {
    $pdo->exec("INSERT INTO $desktopTable (tenant_id) VALUES (2)");
    $desktopOwners=mp_pool_preflight_snapshot($pdo);
    t('pool preflight SQL: foreign desktop authority/evidence prevents house rollback: '.$desktopTable,
        mp_pool_preflight_decide($desktopOwners,'single')['ok']===false && $desktopOwners['foreign_owner_rows']>0);
    $pdo->exec("DELETE FROM $desktopTable");
}
$pdo->exec('INSERT INTO customer_portal_enrollments (id,tenant_id) VALUES (1,2)');
$grantOwners=mp_pool_preflight_snapshot($pdo);
t('pool preflight SQL: foreign customer enrollment authority prevents house rollback',
    mp_pool_preflight_decide($grantOwners,'single')['ok']===false && $grantOwners['foreign_owner_rows']>0);
$pdo->exec('DELETE FROM customer_portal_enrollments');
$pdo->exec('INSERT INTO customer_device_operations (id,tenant_id) VALUES (1,2)');
$operationOwners=mp_pool_preflight_snapshot($pdo);
t('pool preflight SQL: foreign customer operation authority prevents house rollback',
    mp_pool_preflight_decide($operationOwners,'single')['ok']===false && $operationOwners['foreign_owner_rows']>0);
$pdo->exec('DELETE FROM customer_device_operations');
$pdo->exec('INSERT INTO bitdefender_client_protection (tenant_id, client_id) VALUES (2, 21)');
$edrDecision = mp_pool_preflight_decide(mp_pool_preflight_snapshot($pdo), 'single');
t('pool preflight SQL: a foreign client EDR choice prevents house rollback',
    $edrDecision['ok'] === false && $edrDecision['checks']['owner_table_set_complete']
    && $edrDecision['counts']['foreign_owner_rows'] === 1);
$pdo->exec('DELETE FROM bitdefender_client_protection WHERE tenant_id = 2 AND client_id = 21');
t('pool preflight SQL: removing the foreign EDR choice restores the house baseline',
    mp_pool_preflight_snapshot($pdo) === $houseSnapshot);
foreach (['customer_security_orders', 'customer_security_installations', 'customer_security_agent_locks',
    'customer_benefit_owner_requests', 'customer_benefit_protection_events', 'customer_benefit_protection_intents',
    'customer_physical_binding_aliases', 'customer_physical_bindings', 'customer_physical_observations',
    'customer_security_order_association_assertions', 'customer_security_order_associations',
    'customer_protection_replacement_events', 'customer_protection_replacements', 'customer_benefit_employee_attributions',
    'customer_protection_replacement_steps', 'customer_protection_replacement_heads', 'customer_protection_replacement_step_events'] as $securityTable) {
    $pdo->exec("INSERT INTO $securityTable (id,tenant_id) VALUES (1,2)");
    $securityOwners = mp_pool_preflight_snapshot($pdo);
    t('pool preflight SQL: retained foreign security authority prevents house rollback: ' . $securityTable,
        mp_pool_preflight_decide($securityOwners, 'single')['ok'] === false
        && $securityOwners['foreign_owner_rows'] > 0);
    $pdo->exec("DELETE FROM $securityTable");
    t('pool preflight SQL: removing the foreign security row restores the house baseline: ' . $securityTable,
        mp_pool_preflight_snapshot($pdo) === $houseSnapshot);
}
foreach (['customer_subject_access', 'customer_subject_access_events', 'agent_auto_updates', 'customer_device_access'] as $accessTable) {
    $pdo->exec("INSERT INTO $accessTable (id,tenant_id) VALUES (1,2)");
    $accessOwners = mp_pool_preflight_snapshot($pdo);
    t('pool preflight SQL: retained foreign membership or audit prevents house rollback: ' . $accessTable,
        mp_pool_preflight_decide($accessOwners, 'single')['ok'] === false
        && $accessOwners['foreign_owner_rows'] > 0);
    $pdo->exec("DELETE FROM $accessTable");
}
t('pool preflight SQL: an empty house-only schema is GO before activation',
    mp_pool_preflight_decide($houseSnapshot, 'single')['ok'] === true);
$pdo->exec('DROP TABLE network_device_metric_rollups');
$partialOwnerSnapshot = mp_pool_house_snapshot($pdo);
t('pool preflight SQL: a code-first additive migration prefix is a safe NO-GO, not a fatal',
    mp_pool_house_decide($partialOwnerSnapshot)['ok'] === false
    && $partialOwnerSnapshot['owner_tables_checked'] === count(mp_pool_preflight_owner_tables()) - 1);
$pdo->exec("CREATE TABLE network_device_metric_rollups (id BIGINT AUTO_INCREMENT PRIMARY KEY,
    tenant_id INT NOT NULL DEFAULT 1) ENGINE=InnoDB");
$CONFIG['tenancy'] = ['mode' => 'definitely-invalid'];
$malformedModeRefused = false;
try { tenant_mode($pdo); } catch (TenantModeInvalid $e) { $malformedModeRefused = true; }
t('rollback recovery: normal runtime resolution refuses a malformed explicit mode', $malformedModeRefused);
$rollbackSnapshot = mp_pool_house_snapshot($pdo);
$rollbackDecision = mp_pool_house_decide($rollbackSnapshot);
t('rollback recovery: mode-independent house proof is safe GO and closes its transaction',
    $rollbackDecision['ok'] === true
    && !array_key_exists('runtime_mode', $rollbackSnapshot)
    && $rollbackSnapshot['safety_recheck_stable'] === true
    && !$pdo->inTransaction());
$CONFIG['tenancy'] = ['mode' => 'single'];
$pdo->exec("INSERT INTO agents (id, tenant_id, client_id, hostname, origin_tenant_id, origin_client_id, origin_client_name, reclaimed_at, is_archived)
    VALUES (99, 1, NULL, 'RECLAIMED-HISTORY', 2, 21, 'Former tenant client', NOW(), 1)");
$reclaimedSnapshot = mp_pool_house_snapshot($pdo);
$reclaimedDecision = mp_pool_house_decide($reclaimedSnapshot);
t('rollback recovery: a house-stamped device with non-house reclaim history is NO-GO',
    $reclaimedDecision['ok'] === false
    && $reclaimedSnapshot['reclaimed_nonhouse_agents'] === 1
    && array_keys(array_filter($reclaimedDecision['checks'], static fn($ok): bool => $ok === false))
        === ['no_reclaimed_tenant_history']
    && !$pdo->inTransaction());
$pdo->exec('DELETE FROM agents WHERE id=99');
$pdo->exec("INSERT INTO audit_log (id, tenant_id, action) VALUES (99, 1, 'tenant_create')");
$admissionSnapshot = mp_pool_house_snapshot($pdo);
$admissionDecision = mp_pool_house_decide($admissionSnapshot);
t('rollback recovery: historical tenant admission remains NO-GO after current rows are house-only',
    $admissionDecision['ok'] === false
    && $admissionSnapshot['tenant_count'] === 1
    && $admissionSnapshot['foreign_owner_rows'] === 0
    && $admissionSnapshot['tenant_admission_events'] === 1
    && array_keys(array_filter($admissionDecision['checks'], static fn($ok): bool => $ok === false))
        === ['no_prior_tenant_admission']
    && !$pdo->inTransaction());
$pdo->exec("DELETE FROM audit_log WHERE id=99 AND tenant_id=1 AND action='tenant_create'");
$pdo->exec("INSERT INTO tenants (id, slug, name, status) VALUES (2,'drill','Drill MSP','active')");
$pdo->exec("INSERT INTO clients (id, tenant_id, name, archived) VALUES
    (11, 1, 'Zed Corp T1', 0), (12, 1, 'alpha T1', 1),
    (21, 2, 'Bravo T2', 0),   (22, 2, 'atlas T2', 1)");
$pdo->exec("INSERT INTO users (id, tenant_id, username) VALUES (1,1,'frank'), (2,2,'mallory')");
$pdo->exec("INSERT INTO scripts (id, tenant_id, name, created_by) VALUES
    (1, NULL, 'builtin-audit', NULL), (2, 1, 'one-fix', 1), (3, 2, 'two-fix', 2)");
$pdo->exec("INSERT INTO script_schedules (id, tenant_id, script_id, name, is_enabled) VALUES
    (1, 1, 2, 'sched-one', 1), (2, 2, 3, 'sched-two', 1), (3, 2, 1, 'sched-two-builtin', 1)");
$pdo->exec("INSERT INTO agents (id, tenant_id, client_id, hostname, site_id, group_id) VALUES
    (101, 1, 11, 'PC-ONE', 1, 1), (201, 2, 21, 'PC-TWO', 2, 2)");
$pdo->exec("INSERT INTO alerts (id, agent_id, status) VALUES (1, 101, 'open'), (2, 201, 'open'), (3, 201, 'open')");
$pdo->exec("INSERT INTO enrollment_keys (id, client_id, label, key_value, is_active) VALUES
    (1, 11, 'key-one', REPEAT('1',64), 1), (2, 21, 'key-two', REPEAT('2',64), 1),
    (3, NULL, 'orphan', REPEAT('9',64), 1)");
$pdo->exec("INSERT INTO device_groups (id, client_id, name) VALUES (1, 11, 'grp-one'), (2, 21, 'grp-two')");
$pdo->exec("INSERT INTO agent_patch_status (agent_id, pending_count, critical_count) VALUES (101, 3, 1), (201, 99, 9)");
$pdo->exec("INSERT INTO inventory (agent_id, data_json) VALUES (101, '{\"software\":[{\"name\":\"T1-App\"}]}'), (201, '{\"software\":[{\"name\":\"T2-App\"}]}')");
$pdo->exec("INSERT INTO lan_nodes (id, client_id, ip, mac, is_online) VALUES
    (1, 11, '10.0.1.5', '00:11:22:33:44:55', 1),
    (2, 21, '10.0.2.5', '00:11:22:33:44:66', 1)");
$pdo->exec("INSERT INTO lan_deploy_creds (id, client_id, label, username) VALUES (1, 11, 'cred-one', 'admin1'), (2, 21, 'cred-two', 'admin2')");
$pdo->exec("INSERT INTO sites (id, client_id, name) VALUES (1, 11, 'site-one'), (2, 21, 'site-two')");
$pdo->exec("INSERT INTO svc_outbox (id, tenant_id, alert_id) VALUES (1, 1, 1), (2, 2, 2)");
$pdo->exec("INSERT INTO tenant_settings (tenant_id, alert_email_to) VALUES (2, '[\"drill@t2.example\"]')");
$pdo->exec("INSERT INTO managed_customer_identity_bindings (tenant_id,suite_customer_id) VALUES
    (1,'11111111-1111-4111-8111-111111111111'),
    (2,'22222222-2222-4222-8222-222222222222')");
$pdo->exec("INSERT INTO managed_customer_identity_outbox
    (tenant_id,suite_customer_id,source_version) VALUES
    (1,'11111111-1111-4111-8111-111111111111',1),
    (2,'22222222-2222-4222-8222-222222222222',1)");
$identityRows = tenant_query(
    $pdo,
    'SELECT b.suite_customer_id FROM managed_customer_identity_bindings b
      JOIN managed_customer_identity_outbox o
        ON o.suite_customer_id=b.suite_customer_id AND o.tenant_id=?
     WHERE b.tenant_id=?',
    [1, 1],
    1
)->fetchAll(PDO::FETCH_COLUMN);
t('identity binding/outbox join is explicitly tenant-bounded on both tables',
    $identityRows === ['11111111-1111-4111-8111-111111111111']);

/* ── Runtime mode/schema invariant after two tenants exist. ────────────────────────────────────── */
$singleWithTwoRefused = false;
try { tenant_mode($pdo); } catch (TenantModeSchemaMismatch $e) { $singleWithTwoRefused = true; }
t('mode/schema gate: single refuses once a second tenant exists (unsafe rollback is blocked)', $singleWithTwoRefused);
$CONFIG['tenancy'] = ['mode' => 'pool'];
t('mode/schema gate: pool accepts the valid two-tenant registry', tenant_mode($pdo) === 'pool');
$cachedBefore = $comSelect($pdo);
tenant_mode();
tenant_mode();
$cachedAfter = $comSelect($pdo);
t('mode/schema gate: repeated normal resolution performs one registry assertion per request',
    $cachedAfter - $cachedBefore === 1);
$explicitBefore = $comSelect($pdo);
tenant_mode($pdo);
tenant_mode($pdo);
$explicitAfter = $comSelect($pdo);
t('mode/schema gate: explicit-PDO preflight/test calls deliberately bypass the request cache',
    $explicitAfter - $explicitBefore === 2);
$twoTenantSnapshot = mp_pool_preflight_snapshot($pdo);
t('pool preflight SQL: a populated two-tenant schema is NO-GO for the house-only stage',
    mp_pool_preflight_decide($twoTenantSnapshot, 'pool')['ok'] === false
    && $twoTenantSnapshot['tenant_count'] === 2
    && $twoTenantSnapshot['foreign_owner_rows'] > 0);
$pdo->exec('DELETE FROM tenants WHERE id = 2');
$CONFIG['tenancy'] = ['mode' => 'single'];
t('mode/schema gate: single accepts exactly the active 8 West house row', tenant_mode($pdo) === 'single');
$pdo->exec("INSERT INTO tenants (id, slug, name, status) VALUES (2,'drill','Drill MSP','active')");
$pdo->exec("UPDATE tenants SET status='suspended' WHERE id=1");
$houseInactiveRefused = false;
try { tenant_mode($pdo); } catch (TenantModeSchemaMismatch $e) { $houseInactiveRefused = true; }
t('mode/schema gate: an inactive house anchor refuses even in single mode', $houseInactiveRefused);
$pdo->exec("UPDATE tenants SET status='active' WHERE id=1");
$CONFIG['tenancy'] = ['mode' => 'pool'];

echo "tenancy T-7: executed two-tenant isolation against " . $pdo->getAttribute(PDO::ATTR_SERVER_VERSION) . "\n";

/* ── 1) OR precedence — the single most important case (§4). ──────────────────────────────────── */
$good = tenant_prepare($pdo, "SELECT name FROM clients WHERE (archived=0 OR name LIKE 'a%') AND tenant_id = ?", 1);
$good->execute([1]);
$names = array_column($good->fetchAll(), 'name');
sort($names);
t('OR precedence, parenthesised: tenant 1 sees exactly its two rows', $names === ['Zed Corp T1', 'alpha T1']);

$good2 = tenant_prepare($pdo, "SELECT name FROM clients WHERE (archived=0 OR name LIKE 'a%') AND tenant_id = ?", 2);
$good2->execute([2]);
$names2 = array_column($good2->fetchAll(), 'name');
sort($names2);
t('OR precedence, parenthesised: tenant 2 sees exactly its two rows', $names2 === ['Bravo T2', 'atlas T2']);

// THE TRAP, EXECUTED: the naive append carries a tenant_id token (so no textual checker can refuse
// it) yet AND binds tighter than OR — the first branch escapes the scope and returns another
// tenant's row with a perfectly normal result. This is the measured reason T-7 rejected central
// rewriting: a rewriter wrong about THIS fails open, silently.
$naive = tenant_prepare($pdo, "SELECT name FROM clients WHERE archived=0 OR name LIKE 'a%' AND tenant_id = ?", 1);
$naive->execute([1]);
$leak = array_column($naive->fetchAll(), 'name');
t('OR precedence, naive append: EXECUTED PROOF it leaks the other tenant\'s row',
    in_array('Bravo T2', $leak, true) && count($leak) > 2);

/* ── 2) Aliases. ──────────────────────────────────────────────────────────────────────────────── */
$al = tenant_prepare($pdo, 'SELECT c.name FROM clients c WHERE c.tenant_id = ? ORDER BY c.id', 2);
$al->execute([2]);
t('alias-qualified predicate scopes correctly', array_column($al->fetchAll(), 'name') === ['Bravo T2', 'atlas T2']);

/* ── 3) Several scoped tables in one JOIN — every one scoped. ─────────────────────────────────── */
$mj = tenant_prepare($pdo,
    'SELECT ss.name FROM script_schedules ss JOIN scripts s ON s.id = ss.script_id AND (s.tenant_id IS NULL OR s.tenant_id = ?)
      WHERE ss.tenant_id = ? ORDER BY ss.id', 2);
$mj->execute([2, 2]);
t('multi-table join: tenant 2 sees only its schedules (own + builtin scripts)',
    array_column($mj->fetchAll(), 'name') === ['sched-two', 'sched-two-builtin']);

/* ── 4) UNION — each branch predicated; a one-token version is REFUSED before the driver. ─────── */
$un = tenant_prepare($pdo,
    'SELECT name FROM clients c WHERE c.tenant_id = ? AND archived = 0
     UNION SELECT name FROM clients c WHERE c.tenant_id = ? AND archived = 1', 1);
$un->execute([1, 1]);
$unNames = array_column($un->fetchAll(), 'name');
sort($unNames);
t('UNION with a predicate per branch stays scoped', $unNames === ['Zed Corp T1', 'alpha T1']);

$refused = false;
try {
    tenant_prepare($pdo, "SELECT name FROM clients c WHERE c.tenant_id = ? UNION SELECT name FROM clients c WHERE archived = 0", 1);
} catch (TenantPredicateMissing $e) { $refused = true; }
t('UNION with one token for two branches is refused BEFORE the driver', $refused === true);

/* ── 5) Subquery re-opening a scoped table. ───────────────────────────────────────────────────── */
$sq = tenant_prepare($pdo,
    'SELECT u.username FROM users u WHERE u.tenant_id = ? AND u.id IN (SELECT s.created_by FROM scripts s WHERE s.tenant_id = ?)', 2);
$sq->execute([2, 2]);
t('subquery: tenant 2 resolves only its own author', array_column($sq->fetchAll(), 'username') === ['mallory']);

/* ── 6) Clause placement: GROUP BY / HAVING / ORDER BY / LIMIT, and FOR UPDATE in a txn. ──────── */
$gp = tenant_prepare($pdo,
    'SELECT archived, COUNT(*) AS n FROM clients WHERE tenant_id = ? GROUP BY archived HAVING COUNT(*) >= 1 ORDER BY archived LIMIT 10', 1);
$gp->execute([1]);
$agg = $gp->fetchAll();
t('GROUP BY / HAVING / ORDER BY / LIMIT survive with the predicate in place',
    count($agg) === 2 && (int)$agg[0]['n'] === 1 && (int)$agg[1]['n'] === 1);

$pdo->beginTransaction();
$fu = tenant_prepare($pdo, 'SELECT id FROM scripts WHERE id = ? AND (tenant_id IS NULL OR tenant_id = ?) FOR UPDATE', 1);
$fu->execute([2, 1]);
t('FOR UPDATE lock read works with the catalogue predicate', (int)$fu->fetchColumn() === 2);
$pdo->rollBack();

/* ── 7) Positional sentinels: every value lands in the slot intended. ─────────────────────────── */
$ps = tenant_prepare($pdo, 'SELECT name FROM clients WHERE name = ? AND tenant_id = ? LIMIT ?', 1);
$ps->execute(['Zed Corp T1', 1, 1]);
t('sentinels: (name, tenant, limit) each land in their own slot', $ps->fetchColumn() === 'Zed Corp T1');

// JOIN-ON tenant parameter binds BEFORE the WHERE parameter (SQL text order), never after.
$po = tenant_prepare($pdo,
    'SELECT k.label FROM enrollment_keys k JOIN clients c ON c.id = k.client_id AND c.tenant_id = ? WHERE k.id = ?', 2);
$po->execute([2, 2]);
t('sentinels: a JOIN-ON tenant param precedes the WHERE param', $po->fetchColumn() === 'key-two');
$po->execute([1, 2]);   // swap the tenant: same key id now resolves to nothing
t('sentinels: swapping the tenant value alone empties the result', $po->fetch() === false);

/* ── 8) UPDATE … JOIN (the deploy.php toggle shape). ──────────────────────────────────────────── */
$up = tenant_prepare($pdo, 'UPDATE enrollment_keys k JOIN clients c ON c.id = k.client_id AND c.tenant_id = ? SET k.is_active = 0 WHERE k.id = ?', 1);
$up->execute([1, 2]);   // tenant 1 attempts to deactivate tenant 2's key
t('UPDATE…JOIN: tenant 1 cannot touch tenant 2\'s key', $up->rowCount() === 0
    && (int)$pdo->query('SELECT is_active FROM enrollment_keys WHERE id = 2')->fetchColumn() === 1);
$up->execute([2, 2]);   // its owner can
t('UPDATE…JOIN: the owning tenant\'s same statement lands', (int)$pdo->query('SELECT is_active FROM enrollment_keys WHERE id = 2')->fetchColumn() === 0);

/* ── 9) DELETE … FROM with a join (the policies.php group-delete shape). ──────────────────────── */
$dg = tenant_prepare($pdo, 'DELETE g FROM device_groups g JOIN clients c ON c.id = g.client_id AND c.tenant_id = ? WHERE g.id = ?', 1);
$dg->execute([1, 2]);   // tenant 1 attempts tenant 2's group
t('DELETE…FROM: tenant 1 cannot delete tenant 2\'s group',
    (int)$pdo->query('SELECT COUNT(*) FROM device_groups WHERE id = 2')->fetchColumn() === 1);
$dg->execute([1, 1]);
t('DELETE…FROM: the owner\'s delete lands', (int)$pdo->query('SELECT COUNT(*) FROM device_groups WHERE id = 1')->fetchColumn() === 0);

/* ── 10) INSERT … SELECT with the stamp carried from the source rows. ─────────────────────────── */
tenant_query($pdo,
    'INSERT INTO alert_deliveries (alert_id, tenant_id) SELECT o.alert_id, o.tenant_id FROM svc_outbox o WHERE o.tenant_id = ?',
    [2], 2);
$ins = $pdo->query('SELECT alert_id, tenant_id FROM alert_deliveries')->fetchAll();
t('INSERT…SELECT: only the bound tenant\'s outbox rows copied, stamp preserved',
    count($ins) === 1 && (int)$ins[0]['tenant_id'] === 2 && (int)$ins[0]['alert_id'] === 2);

/* ── 11) INSERT read-back + the DEFAULT-1 fail-open trap, demonstrated for real. ──────────────── */
tenant_query($pdo, 'INSERT INTO clients (tenant_id, name) VALUES (?, ?)', [2, 'Readback T2'], 2);
$rb = $pdo->query("SELECT tenant_id FROM clients WHERE name = 'Readback T2'")->fetchColumn();
t('INSERT read-back: the stamped row records the bound tenant', (int)$rb === 2);

$pdo->exec("INSERT INTO clients (name) VALUES ('Unstamped Row')");   // raw, omitting tenant_id
$trap = $pdo->query("SELECT tenant_id FROM clients WHERE name = 'Unstamped Row'")->fetchColumn();
t('the DEFAULT trap is real: an unstamped INSERT lands in tenant 1 with no error', (int)$trap === 1);
$refusedIns = false;
try { tenant_prepare($pdo, 'INSERT INTO clients (name) VALUES (?)', 2); }
catch (TenantPredicateMissing $e) { $refusedIns = true; }
t('…which is why the seam refuses an INSERT that does not name tenant_id', $refusedIns === true);

/* ── 12) Fail-closed shape: the wrong tenant gets an EMPTY result, never an error, never rows. ── */
$fc = tenant_prepare($pdo, 'SELECT id FROM software_licenses WHERE tenant_id = ?', 2);
$fc->execute([2]);
t('a tenant with no rows reads an empty set, not an error', $fc->fetchAll() === []);

/* ── 13) Catalogue reads: NULL means "ships with the product", visible to every tenant. ───────── */
$cat = tenant_prepare($pdo, 'SELECT name FROM scripts WHERE tenant_id IS NULL OR tenant_id = ? ORDER BY id', 2);
$cat->execute([2]);
t('catalogue: tenant 2 sees the built-in plus its own, never tenant 1\'s',
    array_column($cat->fetchAll(), 'name') === ['builtin-audit', 'two-fix']);

/* The import page may see the same NULL-or-mine catalogue read, but only owned rows are targets.
   Canonical bytes still come from the reviewed code catalogue. */
$pdo->exec("INSERT INTO scripts (tenant_id, name, description, language, platform, body)
    VALUES (NULL, 'Maintenance — MySQL shared source', 'global bytes', 'powershell', 'powershell', 'global body')");
$mysqlEntry = [
    'key' => 'mysql_shared_source', 'category' => 'maintenance',
    'name' => 'Maintenance — MySQL shared source', 'description' => 'tenant copy',
    'language' => 'powershell', 'risk_level' => 'low', 'body' => 'tenant body',
];
$mysqlImportForTenant = static function (int $tenantId, array $entry) use ($pdo): array {
    return tenant_scope($tenantId, static function () use ($pdo, $entry): array {
        $tid = tenant_require();
        $rows = tenant_query($pdo,
            'SELECT id, tenant_id, name, description, language, platform, body, risk_level, generated_by_ai,
                    ai_review_status, review_required, version, catalog_key, catalog_revision, catalog_imported_at
             FROM scripts WHERE tenant_id IS NULL OR tenant_id = ?',
            [$tid]);
        $targets = mp_catalog_owned_rows_index($rows, $tid);
        return mp_catalog_import($pdo,
            mp_catalog_import_plan([$entry], [$entry['key']], $targets), $tid, $tid);
    });
};
$mysqlImportT2 = $mysqlImportForTenant(2, $mysqlEntry);
$mysqlImportT1 = $mysqlImportForTenant(1, $mysqlEntry);
$mysqlCopies = $pdo->query("SELECT id, tenant_id, body, version, catalog_key, catalog_revision, catalog_imported_at FROM scripts
    WHERE name='Maintenance — MySQL shared source'
    ORDER BY tenant_id IS NULL DESC, tenant_id")->fetchAll();
t('catalogue import: both tenants independently copy one MySQL NULL catalogue name',
    $mysqlImportT1['ok'] && $mysqlImportT1['created'] === 1 && $mysqlImportT1['updated'] === 0
    && $mysqlImportT1['claimed'] === 0
    && $mysqlImportT2['ok'] && $mysqlImportT2['created'] === 1 && $mysqlImportT2['updated'] === 0
    && $mysqlImportT2['claimed'] === 0
    && count($mysqlCopies) === 3 && $mysqlCopies[0]['tenant_id'] === null
    && $mysqlCopies[0]['body'] === 'global body' && $mysqlCopies[0]['catalog_key'] === null
    && (int)$mysqlCopies[1]['tenant_id'] === 1 && $mysqlCopies[1]['body'] === 'tenant body'
    && $mysqlCopies[1]['catalog_key'] === $mysqlEntry['key']
    && $mysqlCopies[1]['catalog_revision'] === mp_catalog_revision($mysqlEntry)
    && mp_catalog_imported_at_valid($mysqlCopies[1]['catalog_imported_at'])
    && (int)$mysqlCopies[2]['tenant_id'] === 2 && $mysqlCopies[2]['body'] === 'tenant body'
    && $mysqlCopies[2]['catalog_key'] === $mysqlEntry['key']
    && $mysqlCopies[2]['catalog_revision'] === mp_catalog_revision($mysqlEntry)
    && mp_catalog_imported_at_valid($mysqlCopies[2]['catalog_imported_at']));

$mysqlEntryV2 = $mysqlEntry;
$mysqlEntryV2['body'] = 'tenant 2 refreshed body';
$mysqlUpdateT2 = $mysqlImportForTenant(2, $mysqlEntryV2);
$mysqlAfterT2 = $pdo->query("SELECT tenant_id, body, catalog_revision FROM scripts
    WHERE name='Maintenance — MySQL shared source'
    ORDER BY tenant_id IS NULL DESC, tenant_id")->fetchAll();
t('catalogue import: tenant 2 reimport leaves NULL and tenant 1 bytes unchanged',
    $mysqlUpdateT2['ok'] && $mysqlUpdateT2['created'] === 0 && $mysqlUpdateT2['updated'] === 1
    && $mysqlUpdateT2['claimed'] === 0
    && $mysqlAfterT2[0]['tenant_id'] === null && $mysqlAfterT2[0]['body'] === 'global body'
    && (int)$mysqlAfterT2[1]['tenant_id'] === 1 && $mysqlAfterT2[1]['body'] === 'tenant body'
    && $mysqlAfterT2[1]['catalog_revision'] === mp_catalog_revision($mysqlEntry)
    && (int)$mysqlAfterT2[2]['tenant_id'] === 2 && $mysqlAfterT2[2]['body'] === 'tenant 2 refreshed body'
    && $mysqlAfterT2[2]['catalog_revision'] === mp_catalog_revision($mysqlEntryV2));

// Same-revision reimport is still transactionally evidenced: mp_catalog_import executes its exact
// tenant/key/version SELECT ... FOR UPDATE verifier on this real MySQL connection before reporting the skip.
$mysqlVerifyT2 = $mysqlImportForTenant(2, $mysqlEntryV2);
t('catalogue import: unchanged same-revision reimport verifies under lock and writes nothing',
    $mysqlVerifyT2['ok'] && $mysqlVerifyT2['created'] === 0 && $mysqlVerifyT2['updated'] === 0
    && $mysqlVerifyT2['claimed'] === 0 && count($mysqlVerifyT2['skipped']) === 1
    && $mysqlVerifyT2['skipped'][0] === ['mysql_shared_source', 'up_to_date']);

$mysqlBeforeAtomic = (int)$pdo->query('SELECT COUNT(*) FROM scripts')->fetchColumn();
$mysqlAtomicEntry = $mysqlEntry;
$mysqlAtomicEntry['key'] = 'mysql_atomic_create';
$mysqlAtomicEntry['name'] = 'Maintenance — MySQL atomic create';
$mysqlTenant1Target = $pdo->query("SELECT id, version, catalog_key FROM scripts
    WHERE tenant_id=1 AND name='Maintenance — MySQL shared source'")->fetch();
$mysqlAtomic = tenant_scope(2, static fn(): array => mp_catalog_import($pdo, [
    'create' => [$mysqlAtomicEntry],
    'update' => [[$mysqlEntryV2, (int)$mysqlTenant1Target['id'], (int)$mysqlTenant1Target['version']]],
    'claim' => [], 'verify' => [],
    'skip' => [],
], 2, 2));
t('catalogue import: MySQL wrong-tenant update fails and rolls back the whole batch',
    !$mysqlAtomic['ok'] && $mysqlAtomic['created'] === 0 && $mysqlAtomic['updated'] === 0
    && $mysqlAtomic['claimed'] === 0
    && (int)$pdo->query('SELECT COUNT(*) FROM scripts')->fetchColumn() === $mysqlBeforeAtomic
    && $pdo->query("SELECT body FROM scripts WHERE tenant_id=1
        AND name='Maintenance — MySQL shared source'")->fetchColumn() === 'tenant body');

/* ── 14) Cross-tenant write refusal on the plain UPDATE shape. ────────────────────────────────── */
$xw = tenant_prepare($pdo, 'UPDATE users SET username = ? WHERE id = ? AND tenant_id = ?', 2);
$xw->execute(['stolen', 1, 2]);   // tenant 2 attempts tenant 1's user row
t('cross-tenant UPDATE matches nothing', $xw->rowCount() === 0
    && $pdo->query('SELECT username FROM users WHERE id = 1')->fetchColumn() === 'frank');

/* ── 15) The runtime backstop executes here too: unpredicated SQL never reaches MySQL. ────────── */
$refusedSel = false;
try { tenant_query($pdo, 'SELECT * FROM policies WHERE id = ?', [1], 1); }
catch (TenantPredicateMissing $e) { $refusedSel = true; }
t('an unpredicated scoped statement is refused before the driver, on a real connection', $refusedSel === true);

/* ── 16) The tenancy.php DB-backed helpers, with two live tenants. ────────────────────────────── */
t('mp_active_tenants sees both active tenants', mp_active_tenants($pdo) === [1, 2]);
$pdo->exec("UPDATE tenants SET status = 'suspended' WHERE id = 2");
t('a suspended tenant leaves the cron fan-out list', mp_active_tenants($pdo) === [1]);
$pdo->exec("UPDATE tenants SET status = 'active' WHERE id = 2");

$reg = tenant_registry_lookup('drill', $pdo);
t('tenant_registry_lookup resolves the slug to its row', is_array($reg) && (int)$reg['id'] === 2);

$rcp = mp_alert_recipients($pdo, 2);
t('mp_alert_recipients: tenant 2 reads only its own stored address', $rcp['email_to'] === ['drill@t2.example'] && $rcp['webhooks'] === []);

$GLOBALS['CONFIG']['tenancy'] = ['mode' => 'pool'];
t('mp_agent_tenant_lineage (pool): a device resolves to its own tenant', mp_agent_tenant_lineage($pdo, 201) === 2);
t('mp_agent_tenant_lineage (pool): an unknown device resolves to null', mp_agent_tenant_lineage($pdo, 999) === null);
$GLOBALS['CONFIG']['tenancy'] = null;

/* ── 17) tenant_scope drives the ambient tenant end-to-end against the database. ──────────────── */
$scoped = tenant_scope(2, static function () use ($pdo): array {
    $st = tenant_query($pdo, 'SELECT name FROM clients WHERE tenant_id = ? AND archived = 0 ORDER BY id', [tenant_require()]);
    return array_column($st->fetchAll(), 'name');
});
t('tenant_scope + tenant_require read only the bound tenant\'s rows', $scoped === ['Bravo T2', 'Readback T2']);

/* ── 18) T-SR: inheriting-table read surfaces must not leak across tenants. ─────────────────────── */
// The exact SQL shapes from the T-SR fixes. patch/software touch ONLY inheriting tables
// (agent_patch_status, inventory, agents) — none is in tenant_scoped_tables() — so they scope with an
// explicit join predicate on a RAW db()->prepare(), exactly as the production code does. Routing an
// inheriting-only statement through the seam is refused (TenantNotScoped) by design, which is why these
// three cases use db()->prepare() while the clients-joined reads below use tenant_prepare().

$patchNull = db()->prepare(
    'SELECT aps.agent_id, aps.pending_count FROM agent_patch_status aps
     JOIN agents a ON a.id = aps.agent_id AND a.tenant_id = ?');
$patchNull->execute([1]);
t('T-SR patch_fleet(null): tenant 1 sees only its own patch rows',
    array_column($patchNull->fetchAll(), 'pending_count') === [3]);

$patchClient = db()->prepare(
    'SELECT aps.agent_id, aps.pending_count FROM agent_patch_status aps
     JOIN agents a ON a.id = aps.agent_id
     WHERE a.client_id = ? AND a.tenant_id = ? AND a.is_archived = 0');
$patchClient->execute([21, 1]);   // tenant 1 asks for tenant 2's client
$patchClient2 = db()->prepare(
    'SELECT aps.agent_id, aps.pending_count FROM agent_patch_status aps
     JOIN agents a ON a.id = aps.agent_id
     WHERE a.client_id = ? AND a.tenant_id = ? AND a.is_archived = 0');
$patchClient2->execute([21, 2]);  // tenant 2 asks for its own client
t('T-SR patch_fleet(clientId): wrong tenant returns nothing, owner sees its row',
    $patchClient->fetchAll() === [] && array_column($patchClient2->fetchAll(), 'pending_count') === [99]);

$sw = db()->prepare(
    'SELECT i.agent_id, i.data_json FROM inventory i
     JOIN agents a ON a.id = i.agent_id AND a.tenant_id = ? AND a.is_archived = 0');
$sw->execute([2]);
$swRows = $sw->fetchAll();
t('T-SR software_device_lists(): tenant 2 reads only its own inventory',
    count($swRows) === 1 && strpos((string)$swRows[0]['data_json'], 'T2-App') !== false);

$lnSingle = tenant_prepare($pdo,
    'SELECT n.ip FROM lan_nodes n
     JOIN clients c ON c.id = n.client_id AND c.tenant_id = ?
     WHERE n.id = ?', 1);   // acting tenant 1 satisfies the seam scope gate; the ? binds the same value
$lnSingle->execute([1, 2]);   // tenant 1 asks for tenant 2's node
t('T-SR lan_nodes single-node read: foreign node is invisible',
    $lnSingle->fetchAll() === []);

$lnMulti = tenant_prepare($pdo,
    'SELECT n.ip FROM lan_nodes n
     JOIN clients c ON c.id = n.client_id AND c.tenant_id = ?
     WHERE n.client_id <=> ? AND n.ip LIKE ? AND n.is_online = 1', 1);
$lnMulti->execute([1, 11, '10.0.%.%']);   // tenant 1 targeting its own client 11 (mirrors the deploy read)
t('T-SR lan_nodes multi-node read: only this tenant\'s nodes (tenant 2\'s node excluded despite matching ip)',
    array_column($lnMulti->fetchAll(), 'ip') === ['10.0.1.5']);

$lcr = tenant_prepare($pdo,
    'SELECT cr.id, cr.label FROM lan_deploy_creds cr
     JOIN clients c ON c.id = cr.client_id AND c.tenant_id = ?
     ORDER BY cr.label', 2);
$lcr->execute([2]);
t('T-SR ld_creds_all(): tenant 2 sees only its own deploy credential metadata',
    array_column($lcr->fetchAll(), 'label') === ['cred-two']);

$siteExist = tenant_prepare($pdo,
    'SELECT s.name AS n FROM sites s JOIN clients c ON c.id = s.client_id AND c.tenant_id = ? WHERE s.id = ?', 1);
$siteExist->execute([1, 2]);   // tenant 1 asks for tenant 2's site
t('T-SR Westy site scope: foreign site resolves as absent',
    $siteExist->fetchColumn() === false);

$grpExist = tenant_prepare($pdo,
    'SELECT g.name AS n FROM device_groups g JOIN clients c ON c.id = g.client_id AND c.tenant_id = ? WHERE g.id = ?', 2);
$grpExist->execute([2, 1]);   // tenant 2 asks for tenant 1's group
t('T-SR Westy group scope: foreign group resolves as absent',
    $grpExist->fetchColumn() === false);

$devExist = db()->prepare('SELECT display_name, hostname FROM agents WHERE id = ? AND is_archived = 0 AND tenant_id = ?');
$devExist->execute([101, 2]);   // tenant 2 asks for tenant 1's device
t('T-SR Westy device scope: foreign device resolves as absent',
    $devExist->fetchAll() === []);

/* ── 19) T-SR remediation: the two EXECUTED drill leaks (2026-08-10 NO-GO), pinned red-green. ──── */
// Leak #1 (cross-tenant MUTATION): alert ack/resolve carried no lineage predicate. The fixed shapes
// are the EXACT production SQL from lib/alerts.php alert_ack()/alert_manual_resolve(): the UPDATE
// proves alert → agents.tenant_id ownership in an EXISTS. `alerts` is inheriting-only, so these are
// raw db()->prepare() — the seam cannot see them, which is exactly how the leak shipped.
$ack = db()->prepare("UPDATE alerts SET status='acked', acked_at=?, acked_by=? WHERE id=? AND status='open'
                        AND EXISTS (SELECT 1 FROM agents g WHERE g.id = alerts.agent_id AND g.tenant_id = ?)");
$ack->execute([gmdate('Y-m-d H:i:s'), 2, 1, 2]);   // tenant 2's admin acks tenant 1's alert 1
t('T-SR remediation: cross-tenant alert ack transitions ZERO rows',
    $ack->rowCount() === 0
    && $pdo->query('SELECT status FROM alerts WHERE id = 1')->fetchColumn() === 'open');

// Non-vacuous: the PRE-remediation shape (no lineage predicate) DID ack the foreign alert — the
// drill's executed proof, reproduced so this suite fails if the predicate is ever dropped.
$ackNaive = db()->prepare("UPDATE alerts SET status='acked', acked_at=?, acked_by=? WHERE id=? AND status='open'");
$ackNaive->execute([gmdate('Y-m-d H:i:s'), 2, 1]);
t('T-SR remediation: EXECUTED PROOF the pre-fix ack shape leaked (the predicate is load-bearing)',
    $ackNaive->rowCount() === 1);
$pdo->exec("UPDATE alerts SET status='open', acked_at=NULL, acked_by=NULL WHERE id=1");   // restore

$ack->execute([gmdate('Y-m-d H:i:s'), 1, 1, 1]);   // the owner's ack still lands
t('T-SR remediation: the owning tenant\'s ack lands unchanged', $ack->rowCount() === 1);
$pdo->exec("UPDATE alerts SET status='open', acked_at=NULL, acked_by=NULL WHERE id=1");

$res = db()->prepare("UPDATE alerts SET status='resolved', resolved_at=? WHERE id=? AND status IN('open','acked')
                        AND EXISTS (SELECT 1 FROM agents g WHERE g.id = alerts.agent_id AND g.tenant_id = ?)");
$res->execute([gmdate('Y-m-d H:i:s'), 1, 2]);   // tenant 2 resolves tenant 1's alert
t('T-SR remediation: cross-tenant alert resolve transitions ZERO rows',
    $res->rowCount() === 0 && $pdo->query('SELECT status FROM alerts WHERE id = 1')->fetchColumn() === 'open');
$res->execute([gmdate('Y-m-d H:i:s'), 1, 1]);
t('T-SR remediation: the owning tenant\'s resolve lands unchanged',
    $res->rowCount() === 1 && $pdo->query('SELECT status FROM alerts WHERE id = 1')->fetchColumn() === 'resolved');
$pdo->exec("UPDATE alerts SET status='open', resolved_at=NULL WHERE id=1");

// Leak #2 (cross-tenant READ): the automation.php scope-picker tree disclosed every tenant's
// sites/groups/agents. The fixed shapes are the exact production SQL. Case 9 deliberately deleted
// tenant 1's group to exercise DELETE...JOIN; restore it before this proof so ALL THREE selector
// branches have a foreign row that an omitted predicate would reveal.
$pdo->exec("INSERT INTO device_groups (id, client_id, name) VALUES (1, 11, 'grp-one-restored')");
$treeSites = tenant_prepare($pdo, 'SELECT s.id, s.name FROM sites s JOIN clients c ON c.id = s.client_id AND c.tenant_id = ? ORDER BY s.name', 2);
$treeSites->execute([2]);
$treeGroups = tenant_prepare($pdo, 'SELECT g.id, g.name FROM device_groups g JOIN clients c ON c.id = g.client_id AND c.tenant_id = ? ORDER BY g.name', 2);
$treeGroups->execute([2]);
$treeAgents = db()->prepare("SELECT id, COALESCE(NULLIF(display_name,''), hostname) AS name FROM agents WHERE is_archived=0 AND tenant_id=? ORDER BY name");
$treeAgents->execute([2]);
t('T-SR remediation: the scope-picker tree is tenant-bounded (sites/groups/agents)',
    array_column($treeSites->fetchAll(), 'name') === ['site-two']
    && array_column($treeGroups->fetchAll(), 'name') === ['grp-two']
    && array_column($treeAgents->fetchAll(), 'name') === ['PC-TWO']);

// Non-vacuous: every pre-fix raw branch disclosed both tenants in one page body.
$treeNaiveSites = array_column($pdo->query('SELECT name FROM sites ORDER BY name')->fetchAll(), 'name');
$treeNaiveGroups = array_column($pdo->query('SELECT name FROM device_groups ORDER BY name')->fetchAll(), 'name');
$treeNaiveAgents = array_column($pdo->query("SELECT COALESCE(NULLIF(display_name,''), hostname) AS name FROM agents WHERE is_archived=0 ORDER BY name")->fetchAll(), 'name');
t('T-SR remediation: EXECUTED PROOF the pre-fix picker read leaked every tenant\'s sites/groups/agents',
    $treeNaiveSites === ['site-one', 'site-two']
    && $treeNaiveGroups === ['grp-one-restored', 'grp-two']
    && $treeNaiveAgents === ['PC-ONE', 'PC-TWO']);

// §10.4 leads, same class: the mw_save scope-existence checks and the member_set group read now
// answer OWNERSHIP — a foreign id reads as absent, killing the existence oracle.
$mwSite = tenant_prepare($pdo, 'SELECT s.id FROM sites s JOIN clients c ON c.id = s.client_id AND c.tenant_id = ? WHERE s.id = ?', 2);
$mwSite->execute([2, 1]);   // tenant 2 names tenant 1's site as a maintenance-window scope
$mwDev = db()->prepare('SELECT id FROM agents WHERE id=? AND tenant_id=?');
$mwDev->execute([101, 2]);  // tenant 2 names tenant 1's device
t('T-SR remediation: mw_save scope checks read foreign site/device ids as absent',
    $mwSite->fetch() === false && $mwDev->fetch() === false);

/* ── 20) T-SR remediation ROUND 2: the seven defects the post-fix adversarial sweep found. ────── */
// A five-lens sweep of the portal (25 candidates, each adversarially verified by an independent
// agent instructed to refute it) found seven MORE reachable cross-tenant defects on inheriting
// tables that round 1 did not touch. These pin the fixed SQL shapes.

// 20a — THE WORST ONE. policy_agents_for_scope('global') fanned out over EVERY tenant's devices,
// and its ids fed refresh_agent_policy_etag()'s equally unpredicated UPDATE. So one tenant
// assigning an ordinary "Everyone (global)" policy REWROTE agents.policy_etag across every other
// tenant's fleet — the RT "policy changed, refetch" signal. A routine action, no id guessing.
$globalScoped = db()->prepare('SELECT id FROM agents WHERE is_archived = 0 AND tenant_id = ?');
$globalScoped->execute([2]);
t('T-SR r2: the global policy fan-out returns ONLY the acting tenant\'s devices',
    array_map('intval', array_column($globalScoped->fetchAll(), 'id')) === [201]);

$globalNaive = $pdo->query('SELECT id FROM agents WHERE is_archived = 0')->fetchAll();
t('T-SR r2: EXECUTED PROOF the pre-fix global fan-out reached every tenant\'s devices',
    array_map('intval', array_column($globalNaive, 'id')) === [101, 201]);

foreach ([
    'client' => ['client_id', 21, 11],
    'site'   => ['site_id', 2, 1],
    'group'  => ['group_id', 2, 1],
    'device' => ['id', 201, 101],
] as $scope => [$column, $ownScopeId, $foreignScopeId]) {
    $ownScope = db()->prepare("SELECT id FROM agents WHERE is_archived = 0 AND $column = ? AND tenant_id = ?");
    $ownScope->execute([$ownScopeId, 2]);
    $foreignScope = db()->prepare("SELECT id FROM agents WHERE is_archived = 0 AND $column = ? AND tenant_id = ?");
    $foreignScope->execute([$foreignScopeId, 2]);
    $naiveScope = db()->prepare("SELECT id FROM agents WHERE is_archived = 0 AND $column = ?");
    $naiveScope->execute([$foreignScopeId]);
    t("T-SR r2 F1: the $scope fan-out keeps own scope working and rejects a real foreign scope",
        array_map('intval', array_column($ownScope->fetchAll(), 'id')) === [201]
        && $foreignScope->fetchAll() === []
        && array_map('intval', array_column($naiveScope->fetchAll(), 'id')) === [101]);
}

// The write it feeds must also refuse a foreign device, even if a bad id reaches it.
$etagW = db()->prepare('UPDATE agents SET policy_etag = ? WHERE id = ? AND tenant_id = ?');
$etagW->execute(['tenant2-etag', 101, 2]);   // tenant 2 tries to stamp tenant 1's device
t('T-SR r2: the policy_etag write cannot touch another tenant\'s device',
    $etagW->rowCount() === 0
    && $pdo->query('SELECT policy_etag FROM agents WHERE id = 101')->fetchColumn() === null);
$etagW->execute(['own-etag', 201, 2]);
t('T-SR r2: the owning tenant\'s policy_etag write lands (feature intact)', $etagW->rowCount() === 1);

// 20b — historical F2: group_delete. A foreign group must yield no members and neither delete nor
// etag-refresh anything; a disposable owned group still deletes (feature-intact control).
$groupNaive = $pdo->query('SELECT id FROM agents WHERE group_id = 1 AND is_archived = 0')->fetchAll();
t('T-SR r2 F2: EXECUTED PROOF the pre-fix foreign group lookup reached tenant 1 agent 101',
    array_map('intval', array_column($groupNaive, 'id')) === [101]);
$foreignMembers = db()->prepare('SELECT id FROM agents WHERE group_id = ? AND is_archived = 0 AND tenant_id = ?');
$foreignMembers->execute([1, 2]);
$foreignGroupDelete = tenant_prepare($pdo,
    'DELETE g FROM device_groups g JOIN clients c ON c.id = g.client_id AND c.tenant_id = ? WHERE g.id = ?', 2);
$foreignGroupDelete->execute([2, 1]);
t('T-SR r2 F2: foreign group resolves no members and survives tenant 2 deletion',
    $foreignMembers->fetchAll() === [] && $foreignGroupDelete->rowCount() === 0
    && (int)$pdo->query('SELECT COUNT(*) FROM device_groups WHERE id=1')->fetchColumn() === 1);
$pdo->exec("INSERT INTO device_groups (id, client_id, name) VALUES (3, 21, 'disposable-two')");
$ownGroupDelete = tenant_prepare($pdo,
    'DELETE g FROM device_groups g JOIN clients c ON c.id = g.client_id AND c.tenant_id = ? WHERE g.id = ?', 2);
$ownGroupDelete->execute([2, 3]);
t('T-SR r2 F2: an owned disposable group still deletes (feature intact)', $ownGroupDelete->rowCount() === 1);

// 20c — historical F3: alert_rule_save() scope ownership, all four non-global shapes.
$scopeChecks = [
    'client' => ['SELECT id FROM clients WHERE id=? AND tenant_id=?', [11, 2], [21, 2]],
    'site'   => ['SELECT s.id FROM sites s JOIN clients c ON c.id=s.client_id AND c.tenant_id=? WHERE s.id=?', [2, 1], [2, 2]],
    'group'  => ['SELECT g.id FROM device_groups g JOIN clients c ON c.id=g.client_id AND c.tenant_id=? WHERE g.id=?', [2, 1], [2, 2]],
    'device' => ['SELECT id FROM agents WHERE id=? AND tenant_id=?', [101, 2], [201, 2]],
];
$allForeignAbsent = true; $allOwnPresent = true;
foreach ($scopeChecks as $shape => [$sql, $foreignParams, $ownParams]) {
    $foreign = $pdo->prepare($sql); $foreign->execute($foreignParams);
    $own = $pdo->prepare($sql); $own->execute($ownParams);
    $allForeignAbsent = $allForeignAbsent && $foreign->fetch() === false;
    $allOwnPresent = $allOwnPresent && $own->fetch() !== false;
}
t('T-SR r2 F3: every foreign client/site/group/device scope is absent', $allForeignAbsent);
t('T-SR r2 F3: every owned client/site/group/device scope still resolves', $allOwnPresent);
$naiveScopeHits = 0;
foreach ([['clients', 11], ['sites', 1], ['device_groups', 1], ['agents', 101]] as [$table, $id]) {
    $st = $pdo->prepare("SELECT id FROM $table WHERE id=?"); $st->execute([$id]);
    if ($st->fetch()) $naiveScopeHits++;
}
t('T-SR r2 F3: EXECUTED PROOF all four pre-fix existence-only lookups reveal foreign ids', $naiveScopeHits === 4);

// 20d — historical F4: ld_cred_add(). The posted client_id was never proven owned, so a tenant could plant a
// deploy credential under another tenant's client, where the owner would see it as their own.
$credOwn = tenant_prepare($pdo, 'SELECT id FROM clients WHERE id = ? AND tenant_id = ?', 2);
$credOwn->execute([11, 2]);                                  // tenant 2 targets tenant 1's client
$credOwn2 = tenant_prepare($pdo, 'SELECT id FROM clients WHERE id = ? AND tenant_id = ?', 2);
$credOwn2->execute([21, 2]);                                 // its own client
t('T-SR r2 F4: a deploy credential cannot be created under another tenant\'s client',
    $credOwn->fetch() === false && (int)$credOwn2->fetchColumn() === 21);
$pdo->exec("INSERT INTO lan_deploy_creds (client_id,label,username) VALUES (11,'pre-fix-plant','evil')");
t('T-SR r2 F4: EXECUTED PROOF the pre-fix raw INSERT plants under a foreign client',
    (int)$pdo->query("SELECT COUNT(*) FROM lan_deploy_creds WHERE client_id=11 AND label='pre-fix-plant'")->fetchColumn() === 1);
$pdo->exec("DELETE FROM lan_deploy_creds WHERE label='pre-fix-plant'");
$pdo->exec("INSERT INTO lan_deploy_creds (client_id,label,username) VALUES (21,'owned-add','admin2')");
t('T-SR r2 F4: an owned client still accepts a deploy credential (feature intact)',
    (int)$pdo->query("SELECT COUNT(*) FROM lan_deploy_creds WHERE client_id=21 AND label='owned-add'")->fetchColumn() === 1);

// 20e — historical F5: lan_deploy_queue() must reject the posted foreign client at the root,
// before it can feed the node, enrollment-key, credential, or sender reads.
$deployForeign = tenant_prepare($pdo, 'SELECT id FROM clients WHERE id = ? AND tenant_id = ?', 2);
$deployForeign->execute([11, 2]);
$deployOwn = tenant_prepare($pdo, 'SELECT id FROM clients WHERE id = ? AND tenant_id = ?', 2);
$deployOwn->execute([21, 2]);
$deployNaive = $pdo->prepare('SELECT id FROM clients WHERE id = ?');
$deployNaive->execute([11]);
t('T-SR r2 F5: a foreign posted client refuses while the own client advances',
    $deployForeign->fetch() === false && (int)$deployOwn->fetchColumn() === 21);
t('T-SR r2 F5: EXECUTED PROOF the pre-fix id-only client lookup accepts the foreign client',
    (int)$deployNaive->fetchColumn() === 11);

// 20f — historical F6: agent.php update_agent. A raw reassignment to a FOREIGN client leaves
// agents.tenant_id and agents.client_id disagreeing (the two-sources-of-truth split).
$reassignNaive = db()->prepare('UPDATE agents SET client_id=? WHERE id=? AND tenant_id=?');
$reassignNaive->execute([11, 201, 2]);
t('T-SR r2 F6: EXECUTED PROOF the old tenant-predicated write still creates split lineage',
    (int)$pdo->query('SELECT COUNT(*) FROM agents a JOIN clients c ON c.id=a.client_id WHERE a.tenant_id<>c.tenant_id')->fetchColumn() === 1);
$pdo->exec("UPDATE agents SET client_id=21 WHERE id=201");
$clientGuard = tenant_prepare($pdo, 'SELECT id FROM clients WHERE id = ? AND tenant_id = ?', 2);
$clientGuard->execute([11, 2]);
if ($clientGuard->fetch()) {
    db()->prepare('UPDATE agents SET client_id=? WHERE id=? AND tenant_id=?')->execute([11, 201, 2]);
}
t('T-SR r2 F6: the guarded foreign reassignment leaves client lineage intact',
    (int)$pdo->query('SELECT client_id FROM agents WHERE id=201')->fetchColumn() === 21
    && (int)$pdo->query('SELECT COUNT(*) FROM agents a JOIN clients c ON c.id=a.client_id WHERE a.tenant_id<>c.tenant_id')->fetchColumn() === 0);
$ownEdit = db()->prepare('UPDATE agents SET display_name=?, client_id=? WHERE id=? AND tenant_id=?');
$ownEdit->execute(['own-edit', 21, 201, 2]);
t('T-SR r2 F6: an owned same-client edit still succeeds',
    $ownEdit->rowCount() === 1 && $pdo->query('SELECT display_name FROM agents WHERE id=201')->fetchColumn() === 'own-edit');
$pdo->exec("UPDATE agents SET display_name=NULL, client_id=21, policy_etag=NULL WHERE id=201");

$foreignDev = db()->prepare('UPDATE agents SET display_name=? WHERE id=? AND tenant_id=?');
$foreignDev->execute(['pwned', 101, 2]);     // tenant 2 renames tenant 1's device
t('T-SR r2: a device write cannot rename another tenant\'s device',
    $foreignDev->rowCount() === 0
    && $pdo->query('SELECT display_name FROM agents WHERE id = 101')->fetchColumn() === null);

// 20g — historical F7: enrollment-key ORPHAN visibility is house-tenant-only. `SELECT k.*` carries key_value,
// so showing every tenant every client-less key disclosed an enrollment secret. Key 3 is the orphan.
$orphT2 = tenant_prepare($pdo,
    'SELECT k.id, k.key_value FROM enrollment_keys k LEFT JOIN clients c ON c.id = k.client_id
      WHERE (c.tenant_id = ? OR (k.client_id IS NULL AND ? = ?)) ORDER BY k.id', 2);
$orphT2->execute([2, 2, MP_SINGLE_TENANT_ID]);
$orphT2Rows = $orphT2->fetchAll();
t('T-SR r2 F7: a non-house tenant sees its OWN key only — never the orphan secret',
    array_map('intval', array_column($orphT2Rows, 'id')) === [2]
    && !in_array(str_repeat('9', 64), array_column($orphT2Rows, 'key_value'), true));

$orphT1 = tenant_prepare($pdo,
    'SELECT k.id, k.key_value FROM enrollment_keys k LEFT JOIN clients c ON c.id = k.client_id
      WHERE (c.tenant_id = ? OR (k.client_id IS NULL AND ? = ?)) ORDER BY k.id', 1);
$orphT1->execute([1, 1, MP_SINGLE_TENANT_ID]);
$orphT1Rows = $orphT1->fetchAll();
t('T-SR r2 F7: the HOUSE tenant still sees the orphan secret for containment',
    array_map('intval', array_column($orphT1Rows, 'id')) === [1, 3]
    && in_array(str_repeat('9', 64), array_column($orphT1Rows, 'key_value'), true));

$orphanDeactivate = tenant_prepare($pdo,
    'UPDATE enrollment_keys k LEFT JOIN clients c ON c.id = k.client_id
        SET k.is_active = 0 WHERE k.id = ? AND (c.tenant_id = ? OR k.client_id IS NULL)', 1);
$orphanDeactivate->execute([3, 1]);
t('T-SR r2 F7: the HOUSE tenant can deactivate the orphan for containment',
    $orphanDeactivate->rowCount() === 1
    && (int)$pdo->query('SELECT is_active FROM enrollment_keys WHERE id=3')->fetchColumn() === 0);
$pdo->exec('UPDATE enrollment_keys SET is_active=1 WHERE id=3');

$orphNaive = $pdo->query('SELECT k.id FROM enrollment_keys k LEFT JOIN clients c ON c.id = k.client_id
      WHERE (c.tenant_id = 2 OR k.client_id IS NULL) ORDER BY k.id')->fetchAll();
t('T-SR r2: EXECUTED PROOF the pre-fix disjunct showed a non-house tenant the orphan key',
    array_map('intval', array_column($orphNaive, 'id')) === [2, 3]);

/* -- 21) Tenant lifecycle: collision, atomic reclaim, cancellation, reactivation, rollback. -- */
t('lifecycle reserved name: case variants are protected like the case-insensitive DB key',
    mp_house_reclaim_client_name_reserved(1, '8 WEST RECLAIMED DEVICES')
    && !mp_house_reclaim_client_name_reserved(2, '8 West Reclaimed Devices'));
t('lifecycle reserved row: a house row claiming the name is protected even with a forged note',
    mp_house_reclaim_client_row_reserved([
        'tenant_id' => 1,
        'name' => '8 west reclaimed devices',
        'notes' => 'ordinary note',
    ]));

// Full tenant-3 fixture. Agent 302 deliberately carries older reclaim provenance: this transition
// must preserve that first owner rather than overwrite it with the current tenant/client.
$pdo->exec("INSERT INTO tenants (id, slug, name, status) VALUES (3,'lifecycle','Lifecycle MSP','active')");
$pdo->exec("INSERT INTO clients (id, tenant_id, name, notes, archived) VALUES
    (31,3,'Lifecycle Alpha','alpha note',0), (32,3,'Lifecycle Beta','beta note',0)");
$pdo->exec("INSERT INTO agents
    (id,tenant_id,client_id,hostname,site,site_id,group_id,origin_tenant_id,origin_client_id,origin_client_name,reclaimed_at,is_archived)
    VALUES
    (301,3,31,'LIFE-NEW','Branch A',301,401,NULL,NULL,'',NULL,0),
    (302,3,32,'LIFE-OLD','Branch B',302,402,9,99,'First Owner','2025-01-02 03:04:05',0),
    (303,3,31,'LIFE-ARCHIVED','Archive Site',303,403,NULL,NULL,'',NULL,1)");
$pdo->exec("INSERT INTO enrollment_keys (id,client_id,label,key_value,is_active) VALUES
    (31,31,'life-active-a',REPEAT('a',64),1),
    (32,31,'life-inactive',REPEAT('b',64),0),
    (33,32,'life-active-b',REPEAT('c',64),1)");
$pdo->exec("INSERT INTO alert_deliveries (id,tenant_id,alert_id,status,last_error) VALUES
    (31,3,301,'pending',NULL),(32,3,302,'pending',NULL),(33,3,303,'sent',NULL)");
$pdo->exec("INSERT INTO network_alert_policies
    (id,tenant_id,device_id,is_enabled,notifications_enabled) VALUES
    (31,3,3001,1,1),(32,3,3002,0,0)");
$pdo->exec("INSERT INTO network_alerts (id,tenant_id,device_id) VALUES (31,3,3001)");
$pdo->exec("INSERT INTO network_alert_deliveries
    (id,tenant_id,network_alert_id,status,last_error) VALUES
    (31,3,31,'pending',NULL),(32,3,31,'sent',NULL)");
$pdo->exec("INSERT INTO network_rule_policies
    (id,tenant_id,device_id,is_enabled,notifications_enabled) VALUES
    (31,3,3001,1,1),(32,3,3002,0,0)");
$pdo->exec("INSERT INTO network_rule_states
    (tenant_id,policy_id,condition_state,breach_streak,clear_streak,observed_value,last_evaluated_at) VALUES
    (3,31,'breach',2,0,80.000000,'2026-08-14 08:55:00')");
$pdo->exec("INSERT INTO network_rule_alerts
    (id,tenant_id,device_id,status,resolution_reason,opened_at,last_observed_at,acked_at,resolved_at) VALUES
    (31,3,3001,'acked','','2026-08-14 08:50:00','2099-01-01 00:00:00','2099-01-01 00:00:00',NULL)");
$pdo->exec("INSERT INTO network_rule_deliveries
    (id,tenant_id,network_rule_alert_id,status,last_error) VALUES
    (31,3,31,'pending',NULL),(32,3,31,'sent',NULL)");
$pdo->exec("INSERT INTO network_scan_profiles
    (id,tenant_id,lease_owner_agent_id,lease_token_hash,lease_acquired_at,lease_renewed_at,lease_expires_at) VALUES
    (31,3,301,REPEAT('e',64),'2026-08-14 09:00:00','2026-08-14 09:01:00','2026-08-14 09:04:00'),
    (32,3,NULL,NULL,NULL,NULL,NULL)");
$pdo->exec("INSERT INTO network_poll_runs
    (id,tenant_id,profile_id,collector_agent_id,lease_generation,run_status,failure_code,
     targets_attempted,targets_reachable,targets_failed,is_truncated,scheduled_at,started_at,finished_at) VALUES
    (31,3,31,301,1,'completed','',1,1,0,0,'2026-08-14 08:30:00','2026-08-14 08:30:01','2026-08-14 08:30:02'),
    (32,3,31,301,2,'queued','',0,0,0,0,'2099-01-01 00:00:00',NULL,NULL),
    (33,3,31,301,3,'running','',0,0,0,0,'2099-01-01 00:00:00','2099-01-01 00:01:00',NULL),
    (34,2,21,201,1,'running','',0,0,0,0,'2099-01-01 00:00:00','2099-01-01 00:01:00',NULL)");
$pdo->exec("INSERT INTO network_scan_runs
    (id,tenant_id,profile_id,collector_agent_id,run_status,failure_code,hosts_attempted,
     hosts_reachable,devices_identified,is_truncated,queued_at,started_at,finished_at) VALUES
    (31,3,31,301,'completed','',1,1,1,0,'2026-08-14 08:15:00','2026-08-14 08:15:01','2026-08-14 08:15:02'),
    (32,3,31,301,'queued','',0,0,0,0,'2099-01-01 00:00:00',NULL,NULL),
    (33,3,31,301,'running','',0,0,0,0,'2099-01-01 00:00:00','2099-01-01 00:01:00',NULL),
    (34,2,21,201,'running','',0,0,0,0,'2099-01-01 00:00:00','2099-01-01 00:01:00',NULL)");
$pdo->exec("INSERT INTO network_interface_runs (id,tenant_id,profile_id,device_id,run_status,interface_count,
    sys_uptime_ticks,report_hash,observed_at,started_at,finished_at) VALUES
    (31,3,31,3001,'completed',1,9000,REPEAT('a',64),'2026-08-14 08:45:00','2026-08-14 08:45:00','2026-08-14 08:45:01'),
    (32,3,31,3001,'running',0,NULL,'',NULL,'2099-01-01 00:01:00',NULL)");
$pdo->exec("INSERT INTO network_interfaces (tenant_id,device_id,if_index,rate_state,in_bps,out_bps)
    VALUES (3,3001,1,'current',12.0000,34.0000)");
$pdo->exec("INSERT INTO network_lldp_runs (id,tenant_id,profile_id,device_id,run_status,started_at)
    VALUES (32,3,31,3001,'running','2099-01-01 00:01:00')");
$pdo->exec("INSERT INTO svc_outbox
    (id,tenant_id,alert_id,attempts,max_attempts,next_attempt_at,delivered_at,last_error) VALUES
    (31,3,301,0,3,NULL,NULL,NULL),
    (32,3,302,3,3,NULL,NULL,NULL),
    (33,3,303,0,3,NULL,'2025-01-01 00:00:00',NULL)");
$pdo->exec("INSERT INTO westy_diag_sessions (id,tenant_id,status) VALUES (3101,3,'awaiting_approval'),(3102,3,'active'),(3103,1,'active')");
$pdo->exec("INSERT INTO westy_threat_diagnoses (id,tenant_id,state,session_id,open_key,threat,mail_state) VALUES
    (3101,3,'working',3101,'3:a','what an attacker wrote',''),(3102,3,'waiting',NULL,'3:b',NULL,''),(3103,1,'working',3103,'1:a','of another tenant',''),
    (3104,3,'done',NULL,NULL,NULL,'pending'),(3105,3,'done',NULL,NULL,NULL,'sent'),(3106,1,'done',NULL,NULL,NULL,'pending'),(3107,3,'done',NULL,NULL,NULL,'sending')");
$pdo->exec("UPDATE westy_threat_diagnoses SET late='a late answer' WHERE id IN (3101,3103)");
$pdo->exec("INSERT INTO westy_memory_tests (id,tenant_id,step,outcome,open_key,next_at,mail_state) VALUES
    (3201,3,'waiting','','31','2026-12-28 00:00:00',''),(3202,1,'waiting','','11','2026-12-28 00:00:00',''),(3203,3,'ended','errors',NULL,'2026-12-28 00:00:00','pending'),(3204,3,'ended','errors',NULL,NULL,'sending')");
$pdo->exec("INSERT INTO westy_provider_health
    (tenant_id,provider,model,surface,health_state,consecutive_failures,first_failure_at,
     last_failure_at,last_occurred_at,last_failure_event_id) VALUES
    (3,'openai','gpt-test','westy_chat','failing',1,'2026-08-14 08:00:00',
     '2026-08-14 08:00:00','2026-08-14 08:00:00','30000000-0000-4000-8000-000000000031')");
$pdo->exec("INSERT INTO westy_failure_outbox
    (id,tenant_id,event_id,payload_json,payload_sha256,attempts,max_attempts,last_error,
     next_attempt_at,delivered_at,dead_lettered_at) VALUES
    (31,3,'30000000-0000-4000-8000-000000000031','{}',REPEAT('a',64),0,3,'',
     '2026-08-14 08:00:00',NULL,NULL),
    (32,3,'30000000-0000-4000-8000-000000000032','{}',REPEAT('b',64),3,3,'old_dead',
     '2026-08-14 08:00:00',NULL,'2026-08-14 08:05:00'),
    (33,3,'30000000-0000-4000-8000-000000000033','{}',REPEAT('c',64),0,3,'',
     '2026-08-14 08:00:00','2026-08-14 08:01:00',NULL),
    (34,2,'20000000-0000-4000-8000-000000000034','{}',REPEAT('d',64),0,3,'',
     '2026-08-14 08:00:00',NULL,NULL)");
$pdo->exec("INSERT INTO jobs (id,agent_id,status,finished_at) VALUES
    (31,301,'queued',NULL),(32,301,'running',NULL),(33,301,'done','2025-01-01 00:00:00'),
    (34,302,'queued',NULL),(35,303,'queued',NULL)");
$pdo->exec("INSERT INTO tool_invocations (id,agent_id,status,reason,decided_at) VALUES
    (31,301,'pending',NULL,NULL),(32,301,'approved',NULL,NULL),
    (33,301,'dispatched',NULL,NULL),(34,301,'done','complete','2025-01-01 00:00:00'),
    (35,303,'pending',NULL,NULL)");
$pdo->exec("INSERT INTO patch_rollouts (id,tenant_id,status) VALUES
    (31,3,'running'),(32,3,'paused'),(33,3,'draft')");
$pdo->exec("INSERT INTO patch_rollout_schedules (id,tenant_id,is_enabled) VALUES
    (31,3,1),(32,3,1),(33,3,0)");
$pdo->exec("INSERT INTO patch_rollout_targets (id,rollout_id,agent_id,state,last_error) VALUES
    (31,31,301,'pending',NULL),(32,31,301,'installing',NULL),(33,31,301,'installed',NULL),
    (34,31,301,'verified',NULL),(35,31,301,'failed','old failure'),
    (36,31,303,'pending',NULL)");

// The DB name key is case-insensitive. A case-variant ordinary row with the wrong system note
// must be detected and must roll the entire lifecycle attempt back.
$pdo->exec("INSERT INTO clients (id,tenant_id,name,notes,archived)
    VALUES (900,1,'8 west reclaimed devices','ordinary collision',0)");
$collisionMessage = '';
try {
    mp_tenant_lifecycle_atomic(
        $pdo,
        3,
        'suspend',
        static function (array $tenant, string $action, array $counts, PDO $transactionPdo): void {
            $transactionPdo->prepare('INSERT INTO audit_log (tenant_id,action) VALUES (?,?)')
                ->execute([(int)$tenant['id'], 'tenant_' . $action]);
        }
    );
} catch (TenantLifecycleInvalid $e) {
    $collisionMessage = $e->getMessage();
}
t('lifecycle collision: case-variant reserved name with wrong note refuses explicitly',
    $collisionMessage === 'reserved house client name is already in ordinary use');
t('lifecycle collision: refusal rolls back status, ownership, hierarchy, key, work, and audit',
    $pdo->query("SELECT status FROM tenants WHERE id=3")->fetchColumn() === 'active'
    && (int)$pdo->query("SELECT tenant_id FROM agents WHERE id=301")->fetchColumn() === 3
    && (int)$pdo->query("SELECT client_id FROM agents WHERE id=301")->fetchColumn() === 31
    && $pdo->query("SELECT site FROM agents WHERE id=301")->fetchColumn() === 'Branch A'
    && (int)$pdo->query("SELECT is_active FROM enrollment_keys WHERE id=31")->fetchColumn() === 1
    && $pdo->query("SELECT status FROM jobs WHERE id=31")->fetchColumn() === 'queued'
    && $pdo->query("SELECT status FROM tool_invocations WHERE id=31")->fetchColumn() === 'pending'
    && $pdo->query("SELECT state FROM patch_rollout_targets WHERE id=31")->fetchColumn() === 'pending'
    && $pdo->query("SELECT status FROM alert_deliveries WHERE id=31")->fetchColumn() === 'pending'
    && $pdo->query("SELECT status FROM network_alert_deliveries WHERE id=31")->fetchColumn() === 'pending'
    && (int)$pdo->query("SELECT is_enabled FROM network_alert_policies WHERE id=31")->fetchColumn() === 1
    && $pdo->query("SELECT status FROM network_rule_deliveries WHERE id=31")->fetchColumn() === 'pending'
    && $pdo->query("SELECT status FROM network_rule_alerts WHERE id=31")->fetchColumn() === 'acked'
    && $pdo->query("SELECT condition_state FROM network_rule_states WHERE policy_id=31")->fetchColumn() === 'breach'
    && (int)$pdo->query("SELECT is_enabled FROM network_rule_policies WHERE id=31")->fetchColumn() === 1
    && $pdo->query("SELECT run_status FROM network_poll_runs WHERE id=32")->fetchColumn() === 'queued'
    && $pdo->query("SELECT run_status FROM network_poll_runs WHERE id=33")->fetchColumn() === 'running'
    && $pdo->query("SELECT run_status FROM network_scan_runs WHERE id=32")->fetchColumn() === 'queued'
    && $pdo->query("SELECT run_status FROM network_scan_runs WHERE id=33")->fetchColumn() === 'running'
    && $pdo->query("SELECT rate_state FROM network_interfaces
        WHERE tenant_id=3 AND device_id=3001 AND if_index=1")->fetchColumn() === 'current'
    && $pdo->query("SELECT run_status FROM network_interface_runs WHERE id=32")->fetchColumn() === 'running'
    && $pdo->query("SELECT run_status FROM network_lldp_runs WHERE id=32")->fetchColumn() === 'running'
    && (int)$pdo->query("SELECT lease_owner_agent_id FROM network_scan_profiles WHERE id=31")->fetchColumn() === 301
    && (int)$pdo->query("SELECT attempts FROM svc_outbox WHERE id=31")->fetchColumn() === 0
    && (int)$pdo->query("SELECT attempts FROM westy_failure_outbox WHERE id=31")->fetchColumn() === 0
    && $pdo->query("SELECT dead_lettered_at FROM westy_failure_outbox WHERE id=31")->fetchColumn() === null
    && (int)$pdo->query("SELECT COUNT(*) FROM audit_log WHERE tenant_id=3 AND action='tenant_suspend'")->fetchColumn() === 0
    && !$pdo->inTransaction());
$pdo->exec('DELETE FROM clients WHERE id=900');

$successAudit = null;
$pdo->exec("INSERT INTO unifi_connections (id,tenant_id,is_enabled,next_sync_at)
    VALUES (31,3,1,NOW()),(21,2,1,NOW())");
$suspendResult = mp_tenant_lifecycle_atomic(
    $pdo,
    3,
    'suspend',
    static function (array $tenant, string $action, array $counts, PDO $transactionPdo) use (&$successAudit): void {
        $successAudit = ['tenant' => (int)$tenant['id'], 'action' => $action, 'counts' => $counts];
        $transactionPdo->prepare('INSERT INTO audit_log (tenant_id,action) VALUES (?,?)')
            ->execute([(int)$tenant['id'], 'tenant_' . $action]);
    }
);
t('lifecycle suspend: every changed surface reports an exact nonzero count',
    $suspendResult['agents_reclaimed'] === 2
    && $suspendResult['enrollment_keys_disabled'] === 2
    && $suspendResult['alert_deliveries_skipped'] === 2
    && $suspendResult['network_alert_deliveries_skipped'] === 1
    && $suspendResult['network_alert_policies_disabled'] === 1
    && $suspendResult['network_rule_deliveries_skipped'] === 1
    && $suspendResult['network_rule_alerts_resolved'] === 1
    && $suspendResult['network_rule_policies_disabled'] === 1
    && $suspendResult['network_poll_runs_cancelled'] === 2
    && $suspendResult['network_scan_runs_cancelled'] === 2
    && $suspendResult['network_interface_runs_cancelled'] === 1
    && $suspendResult['network_lldp_runs_cancelled'] === 1
    && $suspendResult['network_profile_leases_cleared'] === 1
    && $suspendResult['svc_outbox_dead_lettered'] === 1
    && $suspendResult['westy_failure_outbox_dead_lettered'] === 1
    && $suspendResult['westy_threats_stopped'] === 2
    && $suspendResult['jobs_expired'] === 3
    && $suspendResult['tool_invocations_expired'] === 3
    && $suspendResult['patch_targets_failed'] === 3
    && $suspendResult['patch_rollouts_halted'] === 2
    && $suspendResult['patch_schedules_disabled'] === 2
    && $suspendResult['status'] === 'suspended'
    && $successAudit !== null
    && $successAudit['tenant'] === 3
    && $successAudit['action'] === 'suspend'
    && $successAudit['counts']['jobs_expired'] === 3
    && !$pdo->inTransaction());

t('lifecycle suspend: UniFi stops with a new revision while another tenant stays enabled',
    $suspendResult['unifi_connections_disabled'] === 1
    && (int)$pdo->query('SELECT is_enabled FROM unifi_connections WHERE id=31')->fetchColumn() === 0
    && (int)$pdo->query('SELECT revision FROM unifi_connections WHERE id=31')->fetchColumn() === 2
    && $pdo->query('SELECT next_sync_at FROM unifi_connections WHERE id=31')->fetchColumn() === null
    && (int)$pdo->query('SELECT is_enabled FROM unifi_connections WHERE id=21')->fetchColumn() === 1);

$houseClient = $pdo->query("SELECT id,tenant_id,name,notes FROM clients
    WHERE tenant_id=1 AND name='8 West Reclaimed Devices'")->fetch();
t('lifecycle suspend: exactly one correctly marked house reclaim client was created',
    is_array($houseClient)
    && (int)$houseClient['tenant_id'] === 1
    && $houseClient['name'] === MP_HOUSE_RECLAIM_CLIENT_NAME
    && $houseClient['notes'] === MP_HOUSE_RECLAIM_CLIENT_NOTE
    && (int)$pdo->query("SELECT COUNT(*) FROM clients WHERE tenant_id=1 AND name='8 West Reclaimed Devices'")->fetchColumn() === 1);
$houseClientId = (int)$houseClient['id'];

$newOrigin = $pdo->query("SELECT tenant_id,client_id,site,site_id,group_id,origin_tenant_id,
    origin_client_id,origin_client_name,reclaimed_at FROM agents WHERE id=301")->fetch();
$oldOrigin = $pdo->query("SELECT tenant_id,client_id,site,site_id,group_id,origin_tenant_id,
    origin_client_id,origin_client_name,reclaimed_at FROM agents WHERE id=302")->fetch();
$archived = $pdo->query("SELECT tenant_id,client_id,site,site_id,group_id FROM agents WHERE id=303")->fetch();
t('lifecycle suspend: live agents move to house, preserve first origin, and clear hierarchy',
    (int)$newOrigin['tenant_id'] === 1 && (int)$newOrigin['client_id'] === $houseClientId
    && $newOrigin['site'] === '' && $newOrigin['site_id'] === null && $newOrigin['group_id'] === null
    && (int)$newOrigin['origin_tenant_id'] === 3 && (int)$newOrigin['origin_client_id'] === 31
    && $newOrigin['origin_client_name'] === 'Lifecycle Alpha' && $newOrigin['reclaimed_at'] !== null
    && (int)$oldOrigin['tenant_id'] === 1 && (int)$oldOrigin['client_id'] === $houseClientId
    && $oldOrigin['site'] === '' && $oldOrigin['site_id'] === null && $oldOrigin['group_id'] === null
    && (int)$oldOrigin['origin_tenant_id'] === 9 && (int)$oldOrigin['origin_client_id'] === 99
    && $oldOrigin['origin_client_name'] === 'First Owner'
    && $oldOrigin['reclaimed_at'] === '2025-01-02 03:04:05');
t('lifecycle suspend: archived agents are not reclaimed or stripped of hierarchy',
    (int)$archived['tenant_id'] === 3 && (int)$archived['client_id'] === 31
    && $archived['site'] === 'Archive Site' && (int)$archived['site_id'] === 303
    && (int)$archived['group_id'] === 403);

$keyStates = $pdo->query('SELECT id,is_active FROM enrollment_keys WHERE id IN (31,32,33) ORDER BY id')
    ->fetchAll(PDO::FETCH_KEY_PAIR);
t('lifecycle suspend: active keys are disabled and an already-disabled key stays disabled',
    array_map('intval', $keyStates) === [31 => 0, 32 => 0, 33 => 0]);
t('lifecycle suspend: queued/running jobs expire with completion time; terminal/archived work stays',
    (int)$pdo->query("SELECT COUNT(*) FROM jobs WHERE id IN (31,32,34) AND status='expired' AND finished_at IS NOT NULL")->fetchColumn() === 3
    && $pdo->query("SELECT status FROM jobs WHERE id=33")->fetchColumn() === 'done'
    && $pdo->query("SELECT status FROM jobs WHERE id=35")->fetchColumn() === 'queued');
t('lifecycle suspend: active tools expire while terminal and archived-device tools stay',
    (int)$pdo->query("SELECT COUNT(*) FROM tool_invocations WHERE id IN (31,32,33)
        AND status='expired' AND reason='Expired by tenant lifecycle transition' AND decided_at IS NOT NULL")->fetchColumn() === 3
    && $pdo->query("SELECT status FROM tool_invocations WHERE id=34")->fetchColumn() === 'done'
    && $pdo->query("SELECT status FROM tool_invocations WHERE id=35")->fetchColumn() === 'pending');
t('lifecycle suspend: patch targets fail and rollouts halt without changing terminal/draft rows',
    (int)$pdo->query("SELECT COUNT(*) FROM patch_rollout_targets WHERE id IN (31,32,33)
        AND state='failed' AND last_error='Stopped by tenant lifecycle transition'")->fetchColumn() === 3
    && $pdo->query("SELECT state FROM patch_rollout_targets WHERE id=34")->fetchColumn() === 'verified'
    && $pdo->query("SELECT last_error FROM patch_rollout_targets WHERE id=35")->fetchColumn() === 'old failure'
    && $pdo->query("SELECT state FROM patch_rollout_targets WHERE id=36")->fetchColumn() === 'pending'
    && (int)$pdo->query("SELECT COUNT(*) FROM patch_rollouts WHERE id IN (31,32) AND status='halted'")->fetchColumn() === 2
    && $pdo->query("SELECT status FROM patch_rollouts WHERE id=33")->fetchColumn() === 'draft');
t('lifecycle suspend: pending alert deliveries are skipped; sent delivery stays sent',
    (int)$pdo->query("SELECT COUNT(*) FROM alert_deliveries WHERE id IN (31,32)
        AND status='skipped' AND last_error='Stopped by tenant lifecycle transition'")->fetchColumn() === 2
    && $pdo->query("SELECT status FROM alert_deliveries WHERE id=33")->fetchColumn() === 'sent');
t('lifecycle suspend: network outbox is terminal and policy activation cannot silently return',
    $pdo->query("SELECT status FROM network_alert_deliveries WHERE id=31")->fetchColumn() === 'skipped'
    && $pdo->query("SELECT last_error FROM network_alert_deliveries WHERE id=31")->fetchColumn()
        === 'Stopped by tenant lifecycle transition'
    && $pdo->query("SELECT status FROM network_alert_deliveries WHERE id=32")->fetchColumn() === 'sent'
    && (int)$pdo->query("SELECT COUNT(*) FROM network_alert_policies
        WHERE tenant_id=3 AND (is_enabled<>0 OR notifications_enabled<>0)")->fetchColumn() === 0);
t('lifecycle suspend: interface-rule outbox, incident, streak and policy are terminalized atomically',
    $pdo->query("SELECT status FROM network_rule_deliveries WHERE id=31")->fetchColumn() === 'skipped'
    && $pdo->query("SELECT last_error FROM network_rule_deliveries WHERE id=31")->fetchColumn()
        === 'Stopped by tenant lifecycle transition'
    && $pdo->query("SELECT status FROM network_rule_deliveries WHERE id=32")->fetchColumn() === 'sent'
    && (int)$pdo->query("SELECT COUNT(*) FROM network_rule_alerts
        WHERE id=31 AND status='resolved' AND resolution_reason='policy_disabled'
          AND resolved_at=last_observed_at AND resolved_at>=acked_at")->fetchColumn() === 1
    && (int)$pdo->query("SELECT COUNT(*) FROM network_rule_states
        WHERE tenant_id=3 AND condition_state='unknown' AND breach_streak=0 AND clear_streak=0
          AND observed_value IS NULL")->fetchColumn() === 1
    && (int)$pdo->query("SELECT COUNT(*) FROM network_rule_policies
        WHERE tenant_id=3 AND (is_enabled<>0 OR notifications_enabled<>0)")->fetchColumn() === 0);
t('lifecycle suspend: queued/running health work is terminal, clock-safe, and tenant-bounded',
    (int)$pdo->query("SELECT COUNT(*) FROM network_poll_runs
        WHERE tenant_id=3 AND id IN (32,33) AND run_status='cancelled' AND failure_code=''
          AND targets_attempted=0 AND targets_reachable=0 AND targets_failed=0 AND is_truncated=0
          AND finished_at>=COALESCE(started_at,scheduled_at)")->fetchColumn() === 2
    && $pdo->query("SELECT run_status FROM network_poll_runs WHERE id=31")->fetchColumn() === 'completed'
    && $pdo->query("SELECT run_status FROM network_poll_runs WHERE id=34")->fetchColumn() === 'running');
t('lifecycle suspend: queued/running discovery work is terminal, clock-safe, and tenant-bounded',
    (int)$pdo->query("SELECT COUNT(*) FROM network_scan_runs
        WHERE tenant_id=3 AND id IN (32,33) AND run_status='cancelled' AND failure_code='lease_released'
          AND hosts_attempted=0 AND hosts_reachable=0 AND devices_identified=0 AND is_truncated=0
          AND finished_at>=COALESCE(started_at,queued_at)")->fetchColumn() === 2
    && $pdo->query("SELECT run_status FROM network_scan_runs WHERE id=31")->fetchColumn() === 'completed'
    && $pdo->query("SELECT run_status FROM network_scan_runs WHERE id=34")->fetchColumn() === 'running');
t('lifecycle suspend: retained completed interface evidence stays owned but interrupted rates become unavailable',
    (int)$pdo->query("SELECT COUNT(*) FROM network_interface_runs
        WHERE id=31 AND tenant_id=3 AND device_id=3001 AND run_status='completed'")->fetchColumn() === 1
    && (int)$pdo->query("SELECT COUNT(*) FROM network_interfaces
        WHERE tenant_id=3 AND device_id=3001 AND if_index=1 AND rate_state='unavailable'
          AND in_bps IS NULL AND out_bps IS NULL")->fetchColumn() === 1);
t('lifecycle suspend: running interface work is cancelled before every tenant profile lease is cleared',
    (int)$pdo->query("SELECT COUNT(*) FROM network_interface_runs
        WHERE id=32 AND tenant_id=3 AND run_status='cancelled' AND finished_at>=started_at")->fetchColumn() === 1
    && (int)$pdo->query("SELECT COUNT(*) FROM network_scan_profiles
        WHERE tenant_id=3 AND lease_owner_agent_id IS NULL AND lease_token_hash IS NULL
          AND lease_acquired_at IS NULL AND lease_renewed_at IS NULL AND lease_expires_at IS NULL")->fetchColumn() === 2);
$svc31 = $pdo->query('SELECT attempts,max_attempts,next_attempt_at,delivered_at,last_error FROM svc_outbox WHERE id=31')->fetch();
$svc32 = $pdo->query('SELECT attempts,max_attempts,next_attempt_at,delivered_at,last_error FROM svc_outbox WHERE id=32')->fetch();
$svc33 = $pdo->query('SELECT attempts,max_attempts,next_attempt_at,delivered_at,last_error FROM svc_outbox WHERE id=33')->fetch();
t('lifecycle suspend: only retryable undelivered svc rows are dead-lettered',
    (int)$svc31['attempts'] === 3 && (int)$svc31['max_attempts'] === 3
    && $svc31['next_attempt_at'] !== null
    && $svc31['last_error'] === 'Stopped by tenant lifecycle transition'
    && (int)$svc32['attempts'] === 3 && $svc32['next_attempt_at'] === null && $svc32['last_error'] === null
    && $svc33['delivered_at'] === '2025-01-01 00:00:00' && (int)$svc33['attempts'] === 0
    && $svc33['last_error'] === null);
$westy31 = $pdo->query('SELECT attempts,max_attempts,next_attempt_at,delivered_at,dead_lettered_at,last_error
    FROM westy_failure_outbox WHERE id=31')->fetch();
$westy32 = $pdo->query('SELECT attempts,max_attempts,next_attempt_at,delivered_at,dead_lettered_at,last_error
    FROM westy_failure_outbox WHERE id=32')->fetch();
$westy33 = $pdo->query('SELECT attempts,max_attempts,next_attempt_at,delivered_at,dead_lettered_at,last_error
    FROM westy_failure_outbox WHERE id=33')->fetch();
$westy34 = $pdo->query('SELECT attempts,max_attempts,next_attempt_at,delivered_at,dead_lettered_at,last_error
    FROM westy_failure_outbox WHERE id=34')->fetch();
t('lifecycle suspend: only this tenant\'s unsent Westy failures are dead-lettered',
    (int)$westy31['attempts'] === 3 && (int)$westy31['max_attempts'] === 3
    && $westy31['next_attempt_at'] !== null && $westy31['delivered_at'] === null
    && $westy31['dead_lettered_at'] !== null && $westy31['last_error'] === 'tenant_lifecycle'
    && (int)$westy32['attempts'] === 3 && $westy32['dead_lettered_at'] === '2026-08-14 08:05:00'
    && $westy32['last_error'] === 'old_dead'
    && $westy33['delivered_at'] === '2026-08-14 08:01:00' && $westy33['dead_lettered_at'] === null
    && (int)$westy33['attempts'] === 0 && $westy33['last_error'] === ''
    && (int)$westy34['attempts'] === 0 && $westy34['dead_lettered_at'] === null
    && $westy34['last_error'] === '');
$threats = $pdo->query("SELECT CONCAT_WS('|',id,state,reason,IFNULL(open_key,'-'),IFNULL(threat,'-'),IFNULL(late,'-'),mail_state,finished_at IS NOT NULL) FROM westy_threat_diagnoses WHERE id BETWEEN 3101 AND 3107 ORDER BY id")->fetchAll(PDO::FETCH_COLUMN);
t('lifecycle suspend: open investigations of threats end, their copy is deleted and no late email goes out, for this tenant only',
    $threats === ['3101|stopped|stopped|-|-|-||1', '3102|stopped|stopped|-|-|-||1', '3103|working||1:a|of another tenant|a late answer||0', '3104|done||-|-|-||0', '3105|done||-|-|-|sent|0', '3106|done||-|-|-|pending|0', '3107|done||-|-|-|unknown|0']
    && $pdo->query('SELECT GROUP_CONCAT(status ORDER BY id) FROM westy_diag_sessions WHERE id BETWEEN 3101 AND 3103')->fetchColumn() === 'aborted,active,active');
$memory = $pdo->query("SELECT CONCAT_WS('|',id,step,outcome,IFNULL(open_key,'-'),next_at IS NOT NULL,told_at IS NOT NULL,mail_state) FROM westy_memory_tests WHERE id BETWEEN 3201 AND 3204 ORDER BY id")->fetchAll(PDO::FETCH_COLUMN);
t('lifecycle suspend: memory tests are no longer followed and no late email goes out, for this tenant only',
    $memory === ['3201|ended|left|-|0|1|', '3202|waiting||11|1|0|', '3203|ended|errors|-|0|0|', '3204|ended|errors|-|0|0|unknown']);
t('lifecycle suspend: status and audit committed with the reclaim',
    $pdo->query("SELECT status FROM tenants WHERE id=3")->fetchColumn() === 'suspended'
    && (int)$pdo->query("SELECT COUNT(*) FROM audit_log WHERE tenant_id=3 AND action='tenant_suspend'")->fetchColumn() === 1);

$suspendedActivationRefused = false;
try { mp_enrollment_key_activate_atomic($pdo, 3, 31); }
catch (TenantLifecycleInvalid $e) { $suspendedActivationRefused = true; }
t('lifecycle key gate: a suspended tenant cannot reactivate an enrollment key',
    $suspendedActivationRefused
    && (int)$pdo->query('SELECT is_active FROM enrollment_keys WHERE id=31')->fetchColumn() === 0
    && !$pdo->inTransaction());

// A key placed beneath the reserved destination is invalid even for the active house tenant.
$pdo->prepare('INSERT INTO enrollment_keys (id,client_id,label,key_value,is_active) VALUES (?,?,?,?,0)')
    ->execute([99, $houseClientId, 'reserved-key', str_repeat('f', 64)]);
$reservedActivationRefused = false;
try { mp_enrollment_key_activate_atomic($pdo, 1, 99); }
catch (TenantLifecycleInvalid $e) { $reservedActivationRefused = true; }
t('lifecycle key gate: the reserved holding client can never issue/reactivate a key',
    $reservedActivationRefused
    && (int)$pdo->query('SELECT is_active FROM enrollment_keys WHERE id=99')->fetchColumn() === 0
    && !$pdo->inTransaction());

$reactivateResult = mp_tenant_lifecycle_atomic(
    $pdo,
    3,
    'reactivate',
    static function (array $tenant, string $action, array $counts, PDO $transactionPdo): void {
        $transactionPdo->prepare('INSERT INTO audit_log (tenant_id,action) VALUES (?,?)')
            ->execute([(int)$tenant['id'], 'tenant_' . $action]);
    }
);
$zeroReactivationCounts = true;
foreach (['agents_reclaimed','enrollment_keys_disabled','alert_deliveries_skipped',
          'network_alert_deliveries_skipped','network_alert_policies_disabled',
          'network_rule_deliveries_skipped','network_rule_alerts_resolved','network_rule_policies_disabled',
          'svc_outbox_dead_lettered','westy_failure_outbox_dead_lettered','westy_threats_stopped',
          'network_poll_runs_cancelled','network_scan_runs_cancelled',
          'network_interface_runs_cancelled','network_lldp_runs_cancelled','network_profile_leases_cleared',
          'jobs_expired','tool_invocations_expired','patch_targets_failed','patch_rollouts_halted','patch_schedules_disabled'] as $countKey) {
    $zeroReactivationCounts = $zeroReactivationCounts && $reactivateResult[$countKey] === 0;
}
t('lifecycle reactivate: only status changes; no device, key, or old work is restored',
    $reactivateResult['status'] === 'active' && $zeroReactivationCounts
    && $pdo->query("SELECT status FROM tenants WHERE id=3")->fetchColumn() === 'active'
    && (int)$pdo->query("SELECT client_id FROM agents WHERE id=301")->fetchColumn() === $houseClientId
    && (int)$pdo->query("SELECT is_active FROM enrollment_keys WHERE id=31")->fetchColumn() === 0
    && $pdo->query("SELECT status FROM jobs WHERE id=31")->fetchColumn() === 'expired'
    && $pdo->query("SELECT status FROM alert_deliveries WHERE id=31")->fetchColumn() === 'skipped'
    && $pdo->query("SELECT status FROM network_alert_deliveries WHERE id=31")->fetchColumn() === 'skipped'
    && (int)$pdo->query("SELECT is_enabled FROM network_alert_policies WHERE id=31")->fetchColumn() === 0
    && (int)$pdo->query("SELECT attempts=max_attempts FROM westy_failure_outbox WHERE id=31")->fetchColumn() === 1
    && $pdo->query("SELECT last_error FROM westy_failure_outbox WHERE id=31")->fetchColumn() === 'tenant_lifecycle'
    && $pdo->query("SELECT run_status FROM network_poll_runs WHERE id=32")->fetchColumn() === 'cancelled'
    && $pdo->query("SELECT run_status FROM network_scan_runs WHERE id=32")->fetchColumn() === 'cancelled'
    && (int)$pdo->query("SELECT COUNT(*) FROM network_interfaces
        WHERE tenant_id=3 AND device_id=3001 AND rate_state='unavailable'
          AND in_bps IS NULL AND out_bps IS NULL")->fetchColumn() === 1
    && $pdo->query("SELECT run_status FROM network_interface_runs WHERE id=32")->fetchColumn() === 'cancelled'
    && $pdo->query("SELECT run_status FROM network_lldp_runs WHERE id=32")->fetchColumn() === 'cancelled'
    && $pdo->query("SELECT lease_owner_agent_id FROM network_scan_profiles WHERE id=31")->fetchColumn() === null
    && (int)$pdo->query("SELECT COUNT(*) FROM clients WHERE tenant_id=1 AND name='8 West Reclaimed Devices'")->fetchColumn() === 1
    && (int)$pdo->query("SELECT COUNT(*) FROM audit_log WHERE tenant_id=3 AND action='tenant_reactivate'")->fetchColumn() === 1
    && !$pdo->inTransaction());

t('lifecycle reactivate: UniFi requires deliberate activation again',
    $reactivateResult['unifi_connections_disabled'] === 0
    && (int)$pdo->query('SELECT is_enabled FROM unifi_connections WHERE id=31')->fetchColumn() === 0);
mp_enrollment_key_activate_atomic($pdo, 3, 31);
t('lifecycle reactivate: an operator may deliberately re-enable one old key afterward',
    (int)$pdo->query('SELECT is_active FROM enrollment_keys WHERE id=31')->fetchColumn() === 1
    && (int)$pdo->query('SELECT is_active FROM enrollment_keys WHERE id=33')->fetchColumn() === 0);

// Force failure after every mutation and after writing the audit row. Nothing in the transaction
// may survive, including the audit marker itself.
$pdo->exec("INSERT INTO tenants (id,slug,name,status) VALUES (4,'rollback','Rollback MSP','active')");
$pdo->exec("INSERT INTO clients (id,tenant_id,name,notes) VALUES (41,4,'Rollback Client','rollback note')");
$pdo->exec("INSERT INTO agents (id,tenant_id,client_id,hostname,site,site_id,group_id)
    VALUES (401,4,41,'ROLLBACK-PC','Rollback Site',41,41)");
$pdo->exec("INSERT INTO enrollment_keys (id,client_id,label,key_value,is_active)
    VALUES (41,41,'rollback-key',REPEAT('d',64),1)");
$pdo->exec("INSERT INTO alert_deliveries (id,tenant_id,alert_id,status) VALUES (41,4,401,'pending')");
$pdo->exec("INSERT INTO network_scan_profiles
    (id,tenant_id,lease_owner_agent_id,lease_token_hash,lease_acquired_at,lease_renewed_at,lease_expires_at)
    VALUES (41,4,401,REPEAT('f',64),'2026-08-14 10:00:00','2026-08-14 10:01:00','2026-08-14 10:04:00')");
$pdo->exec("INSERT INTO network_poll_runs
    (id,tenant_id,profile_id,collector_agent_id,lease_generation,run_status,scheduled_at,started_at)
    VALUES (41,4,41,401,1,'running','2099-01-01 00:00:00','2099-01-01 00:01:00')");
$pdo->exec("INSERT INTO network_scan_runs
    (id,tenant_id,profile_id,collector_agent_id,run_status,queued_at,started_at)
    VALUES (41,4,41,401,'running','2099-01-01 00:00:00','2099-01-01 00:01:00')");
$pdo->exec("INSERT INTO network_interface_runs (id,tenant_id,profile_id,device_id,run_status)
    VALUES (41,4,41,4001,'running')");
$pdo->exec("INSERT INTO network_lldp_runs (id,tenant_id,profile_id,device_id,run_status)
    VALUES (41,4,41,4001,'running')");
$pdo->exec("INSERT INTO svc_outbox (id,tenant_id,alert_id,attempts,max_attempts) VALUES (41,4,401,1,4)");
$pdo->exec("INSERT INTO westy_failure_outbox
    (id,tenant_id,event_id,payload_json,payload_sha256,attempts,max_attempts,last_error,next_attempt_at)
    VALUES (41,4,'40000000-0000-4000-8000-000000000041','{}',REPEAT('e',64),1,4,'',
            '2026-08-14 10:00:00')");
$pdo->exec("INSERT INTO jobs (id,agent_id,status) VALUES (41,401,'running')");
$pdo->exec("INSERT INTO tool_invocations (id,agent_id,status) VALUES (41,401,'approved')");
$pdo->exec("INSERT INTO patch_rollouts (id,tenant_id,status) VALUES (41,4,'running')");
$pdo->exec("INSERT INTO patch_rollout_targets (id,rollout_id,agent_id,state) VALUES (41,41,401,'installing')");
$forcedFailure = '';
try {
    mp_tenant_lifecycle_atomic(
        $pdo,
        4,
        'suspend',
        static function (array $tenant, string $action, array $counts, PDO $transactionPdo): void {
            $transactionPdo->prepare('INSERT INTO audit_log (tenant_id,action) VALUES (?,?)')
                ->execute([(int)$tenant['id'], 'tenant_' . $action]);
            throw new RuntimeException('forced lifecycle audit failure');
        }
    );
} catch (RuntimeException $e) {
    $forcedFailure = $e->getMessage();
}
$rollbackAgent = $pdo->query('SELECT tenant_id,client_id,site,site_id,group_id,origin_tenant_id,reclaimed_at
    FROM agents WHERE id=401')->fetch();
t('lifecycle rollback: an audit failure is surfaced and closes the transaction',
    $forcedFailure === 'forced lifecycle audit failure' && !$pdo->inTransaction());
t('lifecycle rollback: status, audit, ownership, provenance, hierarchy, and key all revert',
    $pdo->query("SELECT status FROM tenants WHERE id=4")->fetchColumn() === 'active'
    && (int)$pdo->query("SELECT COUNT(*) FROM audit_log WHERE tenant_id=4 AND action='tenant_suspend'")->fetchColumn() === 0
    && (int)$rollbackAgent['tenant_id'] === 4 && (int)$rollbackAgent['client_id'] === 41
    && $rollbackAgent['site'] === 'Rollback Site' && (int)$rollbackAgent['site_id'] === 41
    && (int)$rollbackAgent['group_id'] === 41 && $rollbackAgent['origin_tenant_id'] === null
    && $rollbackAgent['reclaimed_at'] === null
    && (int)$pdo->query('SELECT is_active FROM enrollment_keys WHERE id=41')->fetchColumn() === 1);
t('lifecycle rollback: job, tool, patch, alert, and svc cancellation all revert',
    $pdo->query("SELECT status FROM jobs WHERE id=41")->fetchColumn() === 'running'
    && $pdo->query("SELECT finished_at FROM jobs WHERE id=41")->fetchColumn() === null
    && $pdo->query("SELECT status FROM tool_invocations WHERE id=41")->fetchColumn() === 'approved'
    && $pdo->query("SELECT state FROM patch_rollout_targets WHERE id=41")->fetchColumn() === 'installing'
    && $pdo->query("SELECT status FROM patch_rollouts WHERE id=41")->fetchColumn() === 'running'
    && $pdo->query("SELECT status FROM alert_deliveries WHERE id=41")->fetchColumn() === 'pending'
    && $pdo->query("SELECT last_error FROM alert_deliveries WHERE id=41")->fetchColumn() === null
    && $pdo->query("SELECT run_status FROM network_poll_runs WHERE id=41")->fetchColumn() === 'running'
    && $pdo->query("SELECT finished_at FROM network_poll_runs WHERE id=41")->fetchColumn() === null
    && $pdo->query("SELECT run_status FROM network_scan_runs WHERE id=41")->fetchColumn() === 'running'
    && $pdo->query("SELECT finished_at FROM network_scan_runs WHERE id=41")->fetchColumn() === null
    && $pdo->query("SELECT run_status FROM network_interface_runs WHERE id=41")->fetchColumn() === 'running'
    && $pdo->query("SELECT run_status FROM network_lldp_runs WHERE id=41")->fetchColumn() === 'running'
    && (int)$pdo->query("SELECT lease_owner_agent_id FROM network_scan_profiles WHERE id=41")->fetchColumn() === 401
    && (int)$pdo->query("SELECT attempts FROM svc_outbox WHERE id=41")->fetchColumn() === 1
    && $pdo->query("SELECT next_attempt_at FROM svc_outbox WHERE id=41")->fetchColumn() === null
    && $pdo->query("SELECT last_error FROM svc_outbox WHERE id=41")->fetchColumn() === null
    && (int)$pdo->query("SELECT attempts FROM westy_failure_outbox WHERE id=41")->fetchColumn() === 1
    && $pdo->query("SELECT dead_lettered_at FROM westy_failure_outbox WHERE id=41")->fetchColumn() === null
    && $pdo->query("SELECT last_error FROM westy_failure_outbox WHERE id=41")->fetchColumn() === '');

// Close is the same containment operation with a terminal registry state.
$pdo->exec("INSERT INTO tenants (id,slug,name,status) VALUES (5,'closeme','Close MSP','active')");
$pdo->exec("INSERT INTO clients (id,tenant_id,name,notes) VALUES (51,5,'Close Client','close note')");
$pdo->exec("INSERT INTO agents (id,tenant_id,client_id,hostname,site,site_id,group_id)
    VALUES (501,5,51,'CLOSE-PC','Close Site',51,51)");
$closeResult = mp_tenant_lifecycle_atomic(
    $pdo,
    5,
    'close',
    static function (array $tenant, string $action, array $counts, PDO $transactionPdo): void {
        $transactionPdo->prepare('INSERT INTO audit_log (tenant_id,action) VALUES (?,?)')
            ->execute([(int)$tenant['id'], 'tenant_' . $action]);
    }
);
$closedAgent = $pdo->query('SELECT tenant_id,client_id,site,site_id,group_id,origin_tenant_id,origin_client_id
    FROM agents WHERE id=501')->fetch();
t('lifecycle close: endpoint reclaim and terminal status commit atomically',
    $closeResult['status'] === 'closed' && $closeResult['agents_reclaimed'] === 1
    && $pdo->query("SELECT status FROM tenants WHERE id=5")->fetchColumn() === 'closed'
    && (int)$closedAgent['tenant_id'] === 1 && (int)$closedAgent['client_id'] === $houseClientId
    && $closedAgent['site'] === '' && $closedAgent['site_id'] === null && $closedAgent['group_id'] === null
    && (int)$closedAgent['origin_tenant_id'] === 5 && (int)$closedAgent['origin_client_id'] === 51
    && (int)$pdo->query("SELECT COUNT(*) FROM audit_log WHERE tenant_id=5 AND action='tenant_close'")->fetchColumn() === 1
    && (int)$pdo->query("SELECT COUNT(*) FROM clients WHERE tenant_id=1 AND name='8 West Reclaimed Devices'")->fetchColumn() === 1);

// Corrupt pre-existing lineage must fail before any key/work/status mutation.
$pdo->exec("INSERT INTO tenants (id,slug,name,status) VALUES (6,'badlineage','Bad Lineage MSP','active')");
$pdo->exec("INSERT INTO agents (id,tenant_id,client_id,hostname,site,site_id,group_id)
    VALUES (601,6,NULL,'NO-CLIENT','Bad Site',61,61)");
$badLineageAuditRan = false;
$badLineageRefused = false;
try {
    mp_tenant_lifecycle_atomic(
        $pdo,
        6,
        'suspend',
        static function () use (&$badLineageAuditRan): void { $badLineageAuditRan = true; }
    );
} catch (TenantLifecycleInvalid $e) {
    $badLineageRefused = $e->getMessage() === 'tenant has an endpoint without valid client lineage';
}
t('lifecycle invalid lineage: a clientless live device fails before audit or status change',
    $badLineageRefused && !$badLineageAuditRan
    && $pdo->query("SELECT status FROM tenants WHERE id=6")->fetchColumn() === 'active'
    && (int)$pdo->query("SELECT tenant_id FROM agents WHERE id=601")->fetchColumn() === 6
    && $pdo->query("SELECT client_id FROM agents WHERE id=601")->fetchColumn() === null
    && $pdo->query("SELECT site FROM agents WHERE id=601")->fetchColumn() === 'Bad Site'
    && !$pdo->inTransaction());

// A live optional family cannot be treated as absent when metadata access itself fails. Inject the
// failure after the classic lifecycle mutations have run, then prove the outer transaction restores
// every row and never writes its audit marker.
$pdo->exec("INSERT INTO tenants (id,slug,name,status) VALUES (10,'probe-failure','Probe Failure MSP','active')");
$pdo->exec("INSERT INTO clients (id,tenant_id,name,notes) VALUES (101,10,'Probe Failure Client','probe')");
$pdo->exec("INSERT INTO agents (id,tenant_id,client_id,hostname,site,site_id,group_id)
    VALUES (1001,10,101,'PROBE-FAIL','Probe Site',101,101)");
$pdo->exec("INSERT INTO enrollment_keys (id,client_id,label,key_value,is_active)
    VALUES (101,101,'probe-key',REPEAT('9',64),1)");
$pdo->exec("INSERT INTO alert_deliveries (id,tenant_id,alert_id,status,last_error)
    VALUES (1001,10,10001,'pending',NULL)");
$probePdo = new TenancyLifecycleProbeFailurePdo(
    "mysql:host=$dbHost;port=$dbPort;dbname=$dbName;charset=utf8mb4",
    $dbUser,
    $dbPass,
    [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES => false,
    ]
);
$probePdo->exec("SET time_zone = '+00:00'");
$probePdo->failLifecycleMetadataQuery = true;
$probeAuditRan = false;
$probeFailure = '';
$probeFailureCause = '';
try {
    mp_tenant_lifecycle_atomic(
        $probePdo,
        10,
        'suspend',
        static function (array $tenant, string $action, array $counts, PDO $transactionPdo) use (&$probeAuditRan): void {
            $probeAuditRan = true;
            $transactionPdo->prepare('INSERT INTO audit_log (tenant_id,action) VALUES (?,?)')
                ->execute([(int)$tenant['id'], 'tenant_' . $action]);
        }
    );
} catch (TenantLifecycleInvalid $e) {
    $probeFailure = $e->getMessage();
    $probeFailureCause = $e->getPrevious()?->getMessage() ?? '';
}
$probeRollbackAgent = $pdo->query('SELECT tenant_id,client_id,site,site_id,group_id,origin_tenant_id,reclaimed_at
    FROM agents WHERE id=1001')->fetch();
t('lifecycle metadata failure: optional-schema probe fails closed and closes its transaction',
    $probeFailure === 'tenant lifecycle schema probe failed'
    && $probeFailureCause === 'injected lifecycle metadata failure'
    && !$probeAuditRan && !$probePdo->inTransaction());
t('lifecycle metadata failure: prior ownership, key, delivery, and status mutations roll back',
    $pdo->query("SELECT status FROM tenants WHERE id=10")->fetchColumn() === 'active'
    && (int)$probeRollbackAgent['tenant_id'] === 10 && (int)$probeRollbackAgent['client_id'] === 101
    && $probeRollbackAgent['site'] === 'Probe Site' && (int)$probeRollbackAgent['site_id'] === 101
    && (int)$probeRollbackAgent['group_id'] === 101 && $probeRollbackAgent['origin_tenant_id'] === null
    && $probeRollbackAgent['reclaimed_at'] === null
    && (int)$pdo->query('SELECT is_active FROM enrollment_keys WHERE id=101')->fetchColumn() === 1
    && $pdo->query("SELECT status FROM alert_deliveries WHERE id=1001")->fetchColumn() === 'pending'
    && $pdo->query("SELECT last_error FROM alert_deliveries WHERE id=1001")->fetchColumn() === null
    && (int)$pdo->query("SELECT COUNT(*) FROM audit_log WHERE tenant_id=10 AND action='tenant_suspend'")->fetchColumn() === 0);
$probePdo = null;

/* -- 22) Real InnoDB ordering: lifecycle versus outbox producers and drains. ------------------- */
$racePdo = new PDO(
    "mysql:host=$dbHost;port=$dbPort;dbname=$dbName;charset=utf8mb4",
    $dbUser,
    $dbPass,
    [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES => false,
    ]
);
$racePdo->exec("SET time_zone = '+00:00'");
$racePdo->exec('SET SESSION innodb_lock_wait_timeout = 1');
$expectLockWait = static function (callable $operation) use ($racePdo): bool {
    try {
        $operation();
        return false;
    } catch (Throwable $e) {
        return $e instanceof PDOException && (int)($e->errorInfo[1] ?? 0) === 1205;
    } finally {
        if ($racePdo->inTransaction()) $racePdo->rollBack();
    }
};
$noopLifecycleAudit = static function (): void {};
$raceNow = gmdate('Y-m-d H:i:s');
$racePast = gmdate('Y-m-d H:i:s', time() - 60);

// Lifecycle first: the stale producer reads begin while the old tenant lineage is still visible,
// but both real producers and both real drains stop at the tenant row lock. After commit, the stale
// calls cannot create house-stamped work and neither prefetched candidate can send.
$pdo->exec("INSERT INTO tenants (id,slug,name,status) VALUES (7,'race-life-first','Race Lifecycle First','active')");
$pdo->exec("INSERT INTO clients (id,tenant_id,name,notes) VALUES (71,7,'Race Life Client','race')");
$pdo->exec("INSERT INTO agents (id,tenant_id,client_id,hostname,display_name)
    VALUES (701,7,71,'RACE-LIFE','Race Life')");
$pdo->prepare("INSERT INTO alerts
    (id,agent_id,rule_key,metric_key,severity,message,opened_at) VALUES (7001,701,'race','cpu','warning','race life',?)")
    ->execute([$racePast]);
$pdo->prepare('INSERT INTO tenant_settings (tenant_id,alert_email_to) VALUES (7,?)')
    ->execute([json_encode(['life@example.test'])]);
$pdo->prepare("INSERT INTO alert_deliveries
    (id,tenant_id,alert_id,event,channel,target,status,attempts,next_try_at)
    VALUES (701,7,7001,'open','email','life@example.test','pending',0,?)")
    ->execute([$racePast]);
$pdo->prepare("INSERT INTO svc_outbox
    (id,tenant_id,alert_id,event,payload_json,attempts,max_attempts,next_attempt_at)
    VALUES (701,7,7001,'opened',?,0,5,?)")
    ->execute(['{"race":"lifecycle-first"}', $racePast]);
$lifeCandidate = [
    'id' => 701, 'alert_id' => 7001, 'event' => 'open', 'channel' => 'email',
    'target' => 'life@example.test', 'attempts' => 0, 'agent_id' => 701,
    'severity' => 'warning', 'message' => 'race life', 'opened_at' => $racePast,
    'resolved_at' => null, 'hostname' => 'RACE-LIFE', 'display_name' => 'Race Life',
];
$lifeAlertProducerWait = false;
$lifeSvcProducerWait = false;
$lifeAlertDrainWait = false;
$lifeSvcDrainWait = false;
$lifeAlertSends = 0;
$lifeSvcSends = 0;
$lifeResult = mp_tenant_lifecycle_atomic(
    $pdo,
    7,
    'suspend',
    static function () use (
        $racePdo,
        $expectLockWait,
        $raceNow,
        $lifeCandidate,
        &$lifeAlertProducerWait,
        &$lifeSvcProducerWait,
        &$lifeAlertDrainWait,
        &$lifeSvcDrainWait,
        &$lifeAlertSends,
        &$lifeSvcSends
    ): void {
        $lifeAlertProducerWait = $expectLockWait(static function () use ($racePdo): void {
            tenant_scope(7, static function () use ($racePdo): void {
                alert_enqueue($racePdo, 7001, 'open');
            });
        });
        // svc_notify deliberately swallows transport/storage exceptions, including MySQL's 1205,
        // so prove its wait by the one-second session timeout plus the no-row assertion below.
        $svcWaitStarted = microtime(true);
        tenant_scope(7, static function () use ($racePdo): void {
            svc_notify_alert_event($racePdo, 7001, 'opened');
        });
        $lifeSvcProducerWait = (microtime(true) - $svcWaitStarted) >= 0.8;
        $lifeAlertDrainWait = $expectLockWait(static function () use (
            $racePdo,
            $raceNow,
            $lifeCandidate,
            &$lifeAlertSends
        ): void {
            tenant_scope(7, static function () use ($racePdo, $raceNow, $lifeCandidate, &$lifeAlertSends): void {
                mp_alert_dispatch_candidate(
                    $racePdo,
                    7,
                    $lifeCandidate,
                    $raceNow,
                    strtotime($raceNow . ' UTC'),
                    5,
                    '',
                    static function (string $target, string $subject, string $body, ?string &$err): bool {
                        return true;
                    },
                    static function (array $to, string $subject, string $body, ?string &$err) use (&$lifeAlertSends): bool {
                        $lifeAlertSends++;
                        return true;
                    }
                );
            });
        });
        $lifeSvcDrainWait = $expectLockWait(static function () use ($racePdo, &$lifeSvcSends): void {
            tenant_scope(7, static function () use ($racePdo, &$lifeSvcSends): void {
                svc_dispatch_due(
                    $racePdo,
                    10,
                    static function (string $rawBody, ?string &$err) use (&$lifeSvcSends): bool {
                        $lifeSvcSends++;
                        return true;
                    }
                );
            });
        });
    }
);
t('lifecycle race: lifecycle-first makes both real producers wait before either INSERT can run',
    $lifeAlertProducerWait && $lifeSvcProducerWait
    && (int)$pdo->query('SELECT COUNT(*) FROM alert_deliveries WHERE alert_id=7001')->fetchColumn() === 1
    && (int)$pdo->query('SELECT COUNT(*) FROM svc_outbox WHERE alert_id=7001')->fetchColumn() === 1);
t('lifecycle race: lifecycle-first makes both real drain senders wait',
    $lifeAlertDrainWait && $lifeSvcDrainWait && $lifeAlertSends === 0 && $lifeSvcSends === 0);

$postLifeAlertProducerRefused = false;
try {
    tenant_scope(7, static function () use ($racePdo): void {
        alert_enqueue($racePdo, 7001, 'open');
    });
} catch (TenantLifecycleInvalid $e) {
    $postLifeAlertProducerRefused = true;
}
$postLifeSvcProducerReturned = false;
tenant_scope(7, static function () use ($racePdo, &$postLifeSvcProducerReturned): void {
    svc_notify_alert_event($racePdo, 7001, 'opened');
    $postLifeSvcProducerReturned = true;
});
$postLifeAlertDrainRefused = false;
try {
    tenant_scope(7, static function () use ($racePdo, $raceNow, $lifeCandidate, &$lifeAlertSends): void {
        mp_alert_dispatch_candidate(
            $racePdo,
            7,
            $lifeCandidate,
            $raceNow,
            strtotime($raceNow . ' UTC'),
            5,
            '',
            static function (string $target, string $subject, string $body, ?string &$err): bool {
                return true;
            },
            static function (array $to, string $subject, string $body, ?string &$err) use (&$lifeAlertSends): bool {
                $lifeAlertSends++;
                return true;
            }
        );
    });
} catch (TenantLifecycleInvalid $e) {
    $postLifeAlertDrainRefused = true;
}
$postLifeSvc = tenant_scope(7, static function () use ($racePdo, &$lifeSvcSends): array {
    return svc_dispatch_due(
        $racePdo,
        10,
        static function (string $rawBody, ?string &$err) use (&$lifeSvcSends): bool {
            $lifeSvcSends++;
            return true;
        }
    );
});
t('lifecycle race: after lifecycle-first commits, producers/drains refuse and rows are terminal',
    $lifeResult['alert_deliveries_skipped'] === 1
    && $lifeResult['svc_outbox_dead_lettered'] === 1
    && $lifeResult['agents_reclaimed'] === 1
    && $postLifeAlertProducerRefused && $postLifeSvcProducerReturned && $postLifeAlertDrainRefused
    && $postLifeSvc['due'] === 0 && $lifeAlertSends === 0 && $lifeSvcSends === 0
    && $pdo->query('SELECT status FROM alert_deliveries WHERE id=701')->fetchColumn() === 'skipped'
    && (int)$pdo->query('SELECT attempts=max_attempts FROM svc_outbox WHERE id=701')->fetchColumn() === 1
    && (int)$pdo->query('SELECT COUNT(*) FROM alert_deliveries WHERE alert_id=7001 AND tenant_id IN (1,7)')->fetchColumn() === 1
    && (int)$pdo->query('SELECT COUNT(*) FROM svc_outbox WHERE alert_id=7001 AND tenant_id IN (1,7)')->fetchColumn() === 1
    && !$racePdo->inTransaction());

// Producers first: one active-tenant transaction commits both outbox rows while a concurrent
// lifecycle attempt waits. Its retry then sees and terminalizes both committed rows.
$pdo->exec("INSERT INTO tenants (id,slug,name,status) VALUES (8,'race-producer-first','Race Producer First','active')");
$pdo->exec("INSERT INTO clients (id,tenant_id,name,notes) VALUES (81,8,'Race Producer Client','race')");
$pdo->exec("INSERT INTO agents (id,tenant_id,client_id,hostname,display_name)
    VALUES (801,8,81,'RACE-PRODUCER','Race Producer')");
$pdo->prepare("INSERT INTO alerts
    (id,agent_id,rule_key,metric_key,severity,message,opened_at) VALUES (8001,801,'race','cpu','warning','race producer',?)")
    ->execute([$racePast]);
$pdo->prepare('INSERT INTO tenant_settings (tenant_id,alert_email_to) VALUES (8,?)')
    ->execute([json_encode(['producer@example.test'])]);
$producerLifecycleWait = false;
mp_active_tenant_write($pdo, 8, static function (PDO $transactionPdo) use (
    $racePdo,
    $expectLockWait,
    $noopLifecycleAudit,
    &$producerLifecycleWait
): void {
    tenant_scope(8, static function () use ($transactionPdo): void {
        alert_enqueue($transactionPdo, 8001, 'open');
        svc_notify_alert_event($transactionPdo, 8001, 'opened');
    });
    $producerLifecycleWait = $expectLockWait(static function () use ($racePdo, $noopLifecycleAudit): void {
        mp_tenant_lifecycle_atomic($racePdo, 8, 'suspend', $noopLifecycleAudit);
    });
});
t('lifecycle race: producer-first commits both pending rows while lifecycle waits',
    $producerLifecycleWait
    && $pdo->query('SELECT status FROM tenants WHERE id=8')->fetchColumn() === 'active'
    && (int)$pdo->query("SELECT COUNT(*) FROM alert_deliveries
        WHERE tenant_id=8 AND alert_id=8001 AND status='pending'")->fetchColumn() === 1
    && (int)$pdo->query("SELECT COUNT(*) FROM svc_outbox
        WHERE tenant_id=8 AND alert_id=8001 AND attempts=0 AND delivered_at IS NULL")->fetchColumn() === 1
    && !$racePdo->inTransaction());
$producerLifecycle = mp_tenant_lifecycle_atomic($racePdo, 8, 'suspend', $noopLifecycleAudit);
t('lifecycle race: producer-first retry terminalizes both rows with the suspension',
    $producerLifecycle['alert_deliveries_skipped'] === 1
    && $producerLifecycle['svc_outbox_dead_lettered'] === 1
    && $producerLifecycle['agents_reclaimed'] === 1
    && (int)$pdo->query("SELECT COUNT(*) FROM alert_deliveries
        WHERE tenant_id=8 AND alert_id=8001 AND status='skipped'")->fetchColumn() === 1
    && (int)$pdo->query("SELECT COUNT(*) FROM svc_outbox
        WHERE tenant_id=8 AND alert_id=8001 AND attempts=max_attempts")->fetchColumn() === 1
    && $pdo->query('SELECT status FROM tenants WHERE id=8')->fetchColumn() === 'suspended');

// Drains first: the real alert per-row seam owns the tenant lock, and nests the real svc drain in
// the same transaction. Both injected send effects happen once; lifecycle waits until both terminal
// updates commit, then leaves the already-sent/delivered rows untouched.
$pdo->exec("INSERT INTO tenants (id,slug,name,status) VALUES (9,'race-drain-first','Race Drain First','active')");
$pdo->exec("INSERT INTO clients (id,tenant_id,name,notes) VALUES (91,9,'Race Drain Client','race')");
$pdo->exec("INSERT INTO agents (id,tenant_id,client_id,hostname,display_name)
    VALUES (901,9,91,'RACE-DRAIN','Race Drain')");
$pdo->prepare("INSERT INTO alerts
    (id,agent_id,rule_key,metric_key,severity,message,opened_at) VALUES (9001,901,'race','cpu','warning','race drain',?)")
    ->execute([$racePast]);
$pdo->prepare("INSERT INTO alert_deliveries
    (id,tenant_id,alert_id,event,channel,target,status,attempts,next_try_at)
    VALUES (901,9,9001,'open','email','drain@example.test','pending',0,?)")
    ->execute([$racePast]);
$pdo->prepare("INSERT INTO svc_outbox
    (id,tenant_id,alert_id,event,payload_json,attempts,max_attempts,next_attempt_at)
    VALUES (901,9,9001,'opened',?,0,5,?)")
    ->execute(['{"race":"drain-first"}', $racePast]);
$drainCandidate = [
    'id' => 901, 'alert_id' => 9001, 'event' => 'open', 'channel' => 'email',
    'target' => 'drain@example.test', 'attempts' => 0, 'agent_id' => 901,
    'severity' => 'warning', 'message' => 'race drain', 'opened_at' => $racePast,
    'resolved_at' => null, 'hostname' => 'RACE-DRAIN', 'display_name' => 'Race Drain',
];
$drainAlertEffects = 0;
$drainSvcEffects = 0;
$drainLifecycleWait = false;
$nestedSvcResult = null;
$alertOutcome = tenant_scope(9, static function () use (
    $pdo,
    $racePdo,
    $expectLockWait,
    $noopLifecycleAudit,
    $raceNow,
    $drainCandidate,
    &$drainAlertEffects,
    &$drainSvcEffects,
    &$drainLifecycleWait,
    &$nestedSvcResult
): ?string {
    return mp_alert_dispatch_candidate(
        $pdo,
        9,
        $drainCandidate,
        $raceNow,
        strtotime($raceNow . ' UTC'),
        5,
        '',
        static function (string $target, string $subject, string $body, ?string &$err): bool {
            return true;
        },
        static function (array $to, string $subject, string $body, ?string &$err) use (
            $pdo,
            $racePdo,
            $expectLockWait,
            $noopLifecycleAudit,
        &$drainAlertEffects,
        &$drainSvcEffects,
            &$drainLifecycleWait,
            &$nestedSvcResult
        ): bool {
            $drainAlertEffects++;
            $nestedSvcResult = svc_dispatch_due(
                $pdo,
                10,
                static function (string $rawBody, ?string &$err) use (
                    $racePdo,
                    $expectLockWait,
                    $noopLifecycleAudit,
                    &$drainSvcEffects,
                    &$drainLifecycleWait
                ): bool {
                    $drainSvcEffects++;
                    $drainLifecycleWait = $expectLockWait(static function () use (
                        $racePdo,
                        $noopLifecycleAudit
                    ): void {
                        mp_tenant_lifecycle_atomic($racePdo, 9, 'suspend', $noopLifecycleAudit);
                    });
                    return true;
                }
            );
            return true;
        }
    );
});
t('lifecycle race: drain-first runs each send once while lifecycle waits for their transaction',
    $alertOutcome === 'sent' && $drainAlertEffects === 1 && $drainSvcEffects === 1
    && $drainLifecycleWait && is_array($nestedSvcResult)
    && $nestedSvcResult['due'] === 1 && $nestedSvcResult['sent'] === 1
    && $pdo->query('SELECT status FROM tenants WHERE id=9')->fetchColumn() === 'active'
    && $pdo->query('SELECT status FROM alert_deliveries WHERE id=901')->fetchColumn() === 'sent'
    && $pdo->query('SELECT delivered_at FROM svc_outbox WHERE id=901')->fetchColumn() !== null
    && !$racePdo->inTransaction());
$drainLifecycle = mp_tenant_lifecycle_atomic($racePdo, 9, 'suspend', $noopLifecycleAudit);
t('lifecycle race: drain-first terminal rows survive the later lifecycle transition unchanged',
    $drainLifecycle['alert_deliveries_skipped'] === 0
    && $drainLifecycle['svc_outbox_dead_lettered'] === 0
    && $drainLifecycle['agents_reclaimed'] === 1
    && $pdo->query('SELECT status FROM alert_deliveries WHERE id=901')->fetchColumn() === 'sent'
    && $pdo->query('SELECT delivered_at FROM svc_outbox WHERE id=901')->fetchColumn() !== null
    && $pdo->query('SELECT status FROM tenants WHERE id=9')->fetchColumn() === 'suspended'
    && $drainAlertEffects === 1 && $drainSvcEffects === 1);

// Two real MySQL connections: the exact same provision request arrives while the winner still owns
// its uncommitted tenant + receipt unique keys. The contender must wait (proved by 1205), and its retry
// after the winner commits must return the one frozen receipt rather than create a second tenant/audit.
$provisionCorrelation = 'ewid:tenant:concurrent:g1';
$provisionSlug = 'concurrent-msp';
$provisionName = 'Concurrent MSP';
$plainProvisionAudit = static function (int $tenantId, PDO $transactionPdo): void {
    $st = $transactionPdo->prepare("INSERT INTO audit_log (tenant_id, action) VALUES (?, 'tenant_create')");
    $st->execute([$tenantId]);
};
$concurrentProvisionWait = false;
$winner = mp_tenant_provision(
    $pdo,
    $provisionCorrelation,
    $provisionSlug,
    $provisionName,
    static function (int $tenantId, PDO $transactionPdo) use (
        $racePdo,
        $expectLockWait,
        $plainProvisionAudit,
        $provisionCorrelation,
        $provisionSlug,
        $provisionName,
        &$concurrentProvisionWait
    ): void {
        $concurrentProvisionWait = $expectLockWait(static function () use (
            $racePdo,
            $plainProvisionAudit,
            $provisionCorrelation,
            $provisionSlug,
            $provisionName
        ): void {
            mp_tenant_provision($racePdo, $provisionCorrelation, $provisionSlug, $provisionName, $plainProvisionAudit);
        });
        $plainProvisionAudit($tenantId, $transactionPdo);
    }
);
$retry = mp_tenant_provision($racePdo, $provisionCorrelation, $provisionSlug, $provisionName, $plainProvisionAudit);
t('provision race: concurrent exact replay serializes to one tenant, receipt, and audit',
    $concurrentProvisionWait
    && $winner['outcome'] === 'created' && $retry['outcome'] === 'existing'
    && (int)$pdo->query("SELECT COUNT(*) FROM tenants WHERE slug='concurrent-msp'")->fetchColumn() === 1
    && (int)$pdo->query("SELECT COUNT(*) FROM tenant_provision_requests WHERE correlation_id='ewid:tenant:concurrent:g1'")->fetchColumn() === 1
    && (int)$pdo->query("SELECT COUNT(*) FROM audit_log WHERE action='tenant_create' AND tenant_id=(SELECT id FROM tenants WHERE slug='concurrent-msp')")->fetchColumn() === 1
    && !$pdo->inTransaction() && !$racePdo->inTransaction());
$racePdo = null;

// Code-first mixed deployment: a partially present optional family is drift and rolls back, while
// a genuinely pre-SNMP schema remains operable and reports zero optional cleanup counts.
$pdo->exec("INSERT INTO tenants (slug,name,status) VALUES ('legacy-schema','Legacy Schema MSP','active')");
$legacyTenantId = (int)$pdo->lastInsertId();
if ($legacyTenantId <= 0) throw new RuntimeException('legacy mixed-deploy tenant insert failed');
$pdo->prepare("INSERT INTO clients (id,tenant_id,name,notes) VALUES (111,?,'Legacy Client','legacy')")
    ->execute([$legacyTenantId]);
$pdo->prepare("INSERT INTO agents (id,tenant_id,client_id,hostname,site,site_id,group_id)
    VALUES (1101,?,111,'LEGACY-PC','Legacy Site',111,111)")->execute([$legacyTenantId]);
$pdo->exec("INSERT INTO enrollment_keys (id,client_id,label,key_value,is_active)
    VALUES (111,111,'legacy-key',REPEAT('8',64),1)");
$pdo->prepare("INSERT INTO alert_deliveries (id,tenant_id,alert_id,status,last_error)
    VALUES (1101,?,11001,'pending',NULL)")->execute([$legacyTenantId]);
$legacyDeliverySeed = $pdo->query('SELECT tenant_id,status FROM alert_deliveries WHERE id=1101')->fetch();
t('lifecycle mixed deploy: legacy alert fixture is non-vacuously tenant-owned',
    is_array($legacyDeliverySeed)
    && (int)$legacyDeliverySeed['tenant_id'] === $legacyTenantId
    && $legacyDeliverySeed['status'] === 'pending');
$pdo->exec('DROP TABLE network_interfaces');
$partialFamilyFailure = '';
try {
    mp_tenant_lifecycle_atomic($pdo, $legacyTenantId, 'suspend', static function (): void {});
} catch (TenantLifecycleInvalid $e) {
    $partialFamilyFailure = $e->getMessage();
}
t('lifecycle mixed deploy: a partially present optional family fails closed and rolls back',
    $partialFamilyFailure === 'tenant lifecycle schema family is incomplete'
    && $pdo->query("SELECT status FROM tenants WHERE id=$legacyTenantId")->fetchColumn() === 'active'
    && (int)$pdo->query("SELECT tenant_id FROM agents WHERE id=1101")->fetchColumn() === $legacyTenantId
    && (int)$pdo->query("SELECT client_id FROM agents WHERE id=1101")->fetchColumn() === 111
    && (int)$pdo->query("SELECT is_active FROM enrollment_keys WHERE id=111")->fetchColumn() === 1
    && $pdo->query("SELECT status FROM alert_deliveries WHERE id=1101")->fetchColumn() === 'pending'
    && !$pdo->inTransaction());

// A separately deployed LLDP family must follow the same strict absent-vs-partial rule.
$pdo->exec('DROP TABLE network_interface_runs');
$pdo->exec('DROP TABLE network_lldp_neighbors');
$partialLldpFamilyFailure = '';
try {
    mp_tenant_lifecycle_atomic($pdo, $legacyTenantId, 'suspend', static function (): void {});
} catch (TenantLifecycleInvalid $e) {
    $partialLldpFamilyFailure = $e->getMessage();
}
t('lifecycle mixed deploy: a partially present LLDP family fails closed and rolls back',
    $partialLldpFamilyFailure === 'tenant lifecycle schema family is incomplete'
    && $pdo->query("SELECT status FROM tenants WHERE id=$legacyTenantId")->fetchColumn() === 'active'
    && (int)$pdo->query("SELECT tenant_id FROM agents WHERE id=1101")->fetchColumn() === $legacyTenantId
    && (int)$pdo->query("SELECT is_active FROM enrollment_keys WHERE id=111")->fetchColumn() === 1
    && $pdo->query("SELECT status FROM alert_deliveries WHERE id=1101")->fetchColumn() === 'pending'
    && !$pdo->inTransaction());

$pdo->exec('DROP TABLE network_lldp_runs');
$pdo->exec('DROP TABLE network_rule_deliveries');
$partialRuleFamilyFailure = '';
try {
    mp_tenant_lifecycle_atomic($pdo, $legacyTenantId, 'suspend', static function (): void {});
} catch (TenantLifecycleInvalid $e) {
    $partialRuleFamilyFailure = $e->getMessage();
}
t('lifecycle mixed deploy: a partially present network-rule family fails closed and rolls back',
    $partialRuleFamilyFailure === 'tenant lifecycle schema family is incomplete'
    && $pdo->query("SELECT status FROM tenants WHERE id=$legacyTenantId")->fetchColumn() === 'active'
    && (int)$pdo->query("SELECT tenant_id FROM agents WHERE id=1101")->fetchColumn() === $legacyTenantId
    && (int)$pdo->query("SELECT is_active FROM enrollment_keys WHERE id=111")->fetchColumn() === 1
    && $pdo->query("SELECT status FROM alert_deliveries WHERE id=1101")->fetchColumn() === 'pending'
    && !$pdo->inTransaction());

$legacyAbsentNetworkTables = [
    'network_alert_deliveries', 'network_alerts', 'network_alert_policies',
    'network_rule_deliveries', 'network_rule_alerts', 'network_rule_states', 'network_rule_policies',
    'network_interface_metric_rollups', 'network_interface_metric_samples',
    'network_interface_runs', 'network_interfaces',
    'network_lldp_neighbors', 'network_lldp_runs',
    'network_device_metric_rollups', 'network_device_metric_samples', 'network_device_poll_state',
    'network_poll_run_targets', 'network_poll_runs', 'network_device_addresses', 'network_devices',
    'network_scan_runs', 'network_scan_consents', 'network_collectors', 'network_scan_profiles',
    'network_credential_tests', 'network_credential_receipts', 'network_credentials',
];
foreach ($legacyAbsentNetworkTables as $networkTable) {
    $pdo->exec("DROP TABLE IF EXISTS `$networkTable`");
}
$pdo->exec('DROP TABLE westy_failure_outbox');
$partialWestyFamilyFailure = '';
try {
    mp_tenant_lifecycle_atomic($pdo, $legacyTenantId, 'suspend', static function (): void {});
} catch (TenantLifecycleInvalid $e) {
    $partialWestyFamilyFailure = $e->getMessage();
}
t('lifecycle mixed deploy: a partially present Westy failure family fails closed and rolls back',
    $partialWestyFamilyFailure === 'tenant lifecycle schema family is incomplete'
    && $pdo->query("SELECT status FROM tenants WHERE id=$legacyTenantId")->fetchColumn() === 'active'
    && (int)$pdo->query("SELECT tenant_id FROM agents WHERE id=1101")->fetchColumn() === $legacyTenantId
    && (int)$pdo->query("SELECT is_active FROM enrollment_keys WHERE id=111")->fetchColumn() === 1
    && $pdo->query("SELECT status FROM alert_deliveries WHERE id=1101")->fetchColumn() === 'pending'
    && !$pdo->inTransaction());
$pdo->exec('DROP TABLE westy_provider_health');
$legacyNetworkTablePlaceholders = implode(',', array_fill(0, count($legacyAbsentNetworkTables), '?'));
$legacyNetworkTablesPresent = $pdo->prepare("SELECT COUNT(*) FROM information_schema.tables
    WHERE table_schema=DATABASE() AND table_name IN ($legacyNetworkTablePlaceholders)");
$legacyNetworkTablesPresent->execute($legacyAbsentNetworkTables);
t('lifecycle mixed deploy: pre-SNMP schema has no optional network tables',
    (int)$legacyNetworkTablesPresent->fetchColumn() === 0);
$legacyResult = mp_tenant_lifecycle_atomic(
    $pdo,
    $legacyTenantId,
    'suspend',
    static function (array $tenant, string $action, array $counts, PDO $transactionPdo): void {
        $transactionPdo->prepare('INSERT INTO audit_log (tenant_id,action) VALUES (?,?)')
            ->execute([(int)$tenant['id'], 'tenant_' . $action]);
    }
);
$legacyOptionalCountsZero = true;
foreach ([
    'network_alert_deliveries_skipped', 'network_alert_policies_disabled',
    'network_rule_deliveries_skipped', 'network_rule_alerts_resolved', 'network_rule_policies_disabled',
    'westy_failure_outbox_dead_lettered', 'westy_threats_stopped',
    'network_poll_runs_cancelled', 'network_scan_runs_cancelled',
    'network_interface_runs_cancelled', 'network_lldp_runs_cancelled','network_profile_leases_cleared',
] as $countKey) {
    $legacyOptionalCountsZero = $legacyOptionalCountsZero && $legacyResult[$countKey] === 0;
}
t('lifecycle mixed deploy: a genuinely pre-SNMP schema suspends with zero optional counts',
    $legacyOptionalCountsZero && $legacyResult['status'] === 'suspended'
    && $legacyResult['agents_reclaimed'] === 1 && $legacyResult['enrollment_keys_disabled'] === 1
    && $legacyResult['alert_deliveries_skipped'] === 1
    && $pdo->query("SELECT status FROM tenants WHERE id=$legacyTenantId")->fetchColumn() === 'suspended'
    && (int)$pdo->query("SELECT tenant_id FROM agents WHERE id=1101")->fetchColumn() === 1
    && (int)$pdo->query("SELECT is_active FROM enrollment_keys WHERE id=111")->fetchColumn() === 0
    && $pdo->query("SELECT status FROM alert_deliveries WHERE id=1101")->fetchColumn() === 'skipped'
    && (int)$pdo->query("SELECT COUNT(*) FROM audit_log
        WHERE tenant_id=$legacyTenantId AND action='tenant_suspend'")->fetchColumn() === 1
    && !$pdo->inTransaction());

// This suite shares its pre-migration fixture with the migration tests that follow in CI. The
// placeholder proves the expanded tenant-owner vocabulary above, then leaves the exact S0 schema
// those tests are responsible for advancing.
$pdo->exec('DROP TABLE managed_customer_identity_outbox');
$pdo->exec('DROP TABLE managed_customer_identity_bindings');
$pdo->exec('DROP TABLE managed_customer_outbox');

echo "\n$PASS passed, $FAIL failed\n";
exit($FAIL === 0 ? 0 : 1);
