'use strict';

/**
 * Phase 7.3 SNMP foundation + bounded health/interface/availability repository guard. Files only:
 * no DB, network, deployment, or runtime action. It pins default-off gates and closed resources.
 */
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { REPO_ROOT } = require('./_helpers');

const read = (rel) => fs.readFileSync(path.join(REPO_ROOT, rel), 'utf8').replace(/\r\n/g, '\n');
const migration = read('portal/db/migrations/2026-08-13_phase7_3_snmp_foundation.sql');
const healthMigration = read('portal/db/migrations/2026-08-14_phase7_3_snmp_health_monitoring.sql');
const helper = read('portal/lib/snmp_foundation.php');
const collector = read('portal/lib/snmp_collector_contract.php');
const polling = read('portal/lib/snmp_polling.php');
const health = read('portal/lib/snmp_health_monitoring.php');
const healthAssignment = read('portal/lib/snmp_health_assignment.php');
const healthPilot = read('portal/lib/snmp_health_pilot.php');
const healthPilotStop = read('portal/lib/snmp_health_pilot_stop.php');
const healthPilotCli = read('portal/cron/snmp_health_pilot.php');
const healthRollup = read('portal/cron/snmp_health_rollup.php');
const provisioning = read('portal/lib/snmp_provisioning.php');
const provisionCli = read('portal/cron/snmp_pilot_provision.php');
const collectorEndpoint = read('portal/public/api/snmp_collector.php');
const reportEndpoint = read('portal/public/api/snmp_report.php');
const heartbeatEndpoint = read('portal/public/api/heartbeat.php');
const config = read('portal/config/config.sample.php');
const capabilities = read('portal/lib/capabilities.php');
const tenancy = read('portal/lib/tenancy.php');
const worker = read('agent/EightWestAgent/Worker.cs');
const agentProject = read('agent/EightWestAgent/EightWestAgent.csproj');
const agentCollector = read('agent/EightWestAgent/SnmpCollector.cs');
const installer = read('agent/installer/Product.wxs');
const collectorDbTest = read('portal/tests/snmp_collector_contract_db_test.php');
const clientSecretsDbTest = read('portal/tests/snmp_client_secrets_db_test.php');

const tables = [
  'network_credentials',
  'network_scan_profiles',
  'network_collectors',
  'network_scan_runs',
  'network_devices',
  'network_device_addresses',
];
const healthTables = [
  'network_poll_runs',
  'network_poll_run_targets',
  'network_device_poll_state',
  'network_device_metric_samples',
  'network_device_metric_rollups',
];
const alertTables = [
  'network_alert_policies',
  'network_alerts',
  'network_alert_deliveries',
];
const interfaceTables = ['network_interface_runs', 'network_interfaces'];

test('migration is additive, empty, directly tenant-owned, and default-disabled', () => {
  const created = [...migration.matchAll(/CREATE TABLE IF NOT EXISTS\s+([a-z_]+)/gi)].map((m) => m[1]);
  const executable = migration.replace(/\/\*[\s\S]*?\*\//g, '');
  assert.deepStrictEqual(created, tables);
  assert.doesNotMatch(executable, /(?:^|;)\s*(?:INSERT|REPLACE|UPDATE|DELETE)\b/i);

  for (const name of tables) {
    const start = migration.indexOf(`CREATE TABLE IF NOT EXISTS ${name}`);
    assert.notStrictEqual(start, -1, `${name} exists`);
    const end = migration.indexOf(';', start);
    const block = migration.slice(start, end);
    assert.match(block, /\btenant_id\s+INT UNSIGNED NOT NULL\b/, `${name} has direct required tenant ownership`);
    assert.match(block, new RegExp(`CONSTRAINT\\s+fk_[a-z_]+_tenant\\s+FOREIGN KEY \\(tenant_id\\) REFERENCES tenants\\(id\\)`, 'i'), `${name} tenant FK`);
    assert.match(block, /DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin/i, `${name} binary UTF-8 collation`);
  }

  assert.match(migration, /network_credentials[\s\S]*?is_active\s+TINYINT\(1\) NOT NULL DEFAULT 0/i);
  assert.match(migration, /network_scan_profiles[\s\S]*?is_enabled\s+TINYINT\(1\) NOT NULL DEFAULT 0/i);
  assert.match(migration, /network_collectors[\s\S]*?is_enabled\s+TINYINT\(1\) NOT NULL DEFAULT 0/i);
  assert.match(migration, /lease_token_hash\s+CHAR\(64\)[\s\S]*?ascii_bin\s+NULL/i);
  assert.match(migration, /lease_generation\s+BIGINT UNSIGNED NOT NULL DEFAULT 0/i);
  assert.match(migration, /CONSTRAINT ck_netprof_lease_state CHECK/i);
  assert.match(migration, /protocol_version\s+ENUM\('v3','v2c'\)/i);
  assert.doesNotMatch(migration, /\b(?:network_interfaces|network_neighbors|network_metrics|network_alerts|network_traps)\b/i);
});

test('health migration is additive, empty, tenant-owned, bounded, and activation-free', () => {
  const created = [...healthMigration.matchAll(/CREATE TABLE IF NOT EXISTS\s+([a-z_]+)/gi)].map((m) => m[1]);
  const executable = healthMigration.replace(/\/\*[\s\S]*?\*\//g, '');
  assert.deepStrictEqual(created, healthTables);
  assert.doesNotMatch(executable, /(?:^|;)\s*(?:INSERT|REPLACE|UPDATE|DELETE)\b/i);

  for (const name of healthTables) {
    const start = healthMigration.indexOf(`CREATE TABLE IF NOT EXISTS ${name}`);
    assert.notStrictEqual(start, -1, `${name} exists`);
    const end = healthMigration.indexOf(';', start);
    const block = healthMigration.slice(start, end);
    assert.match(block, /\btenant_id\s+INT UNSIGNED NOT NULL\b/, `${name} has direct tenant ownership`);
    assert.match(block, new RegExp(`CONSTRAINT\\s+fk_[a-z_]+_tenant\\s+FOREIGN KEY \\(tenant_id\\)\\s+REFERENCES tenants\\(id\\)`, 'i'), `${name} tenant FK`);
    assert.match(block, /DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin/i, `${name} binary UTF-8 collation`);
  }

  assert.match(healthMigration, /targets_attempted\s+<=\s+128/i);
  assert.match(healthMigration, /sys_uptime_ticks[^;]+4294967295/is);
  assert.match(healthMigration, /response_ms[^;]+60000/is);
  assert.match(healthMigration, /current_status\s*=\s*'unreachable'[^;]+consecutive_failures\s*>=\s*3/is);
  assert.match(healthMigration, /idx_netmetricsample_prune\s*\(tenant_id, observed_at, id\)/i);
  assert.match(healthMigration, /idx_netpollrun_retention\s*\(tenant_id, run_status, finished_at, id\)/i);
  assert.doesNotMatch(healthMigration, /\b(?:is_enabled|polling_enabled|discovery_enabled|allow_v2c)\b\s+(?:TINYINT|BOOLEAN)/i);
});

test('configuration has five strict gates and no credential value', () => {
  const start = config.indexOf("'network_snmp' => [");
  assert.notStrictEqual(start, -1);
  const block = config.slice(start, config.indexOf('],', start) + 2);
  assert.match(block, /'discovery_enabled'\s*=>\s*false/);
  assert.match(block, /'polling_enabled'\s*=>\s*false/);
  assert.match(block, /'interfaces_enabled'\s*=>\s*false/);
  assert.match(block, /'alerts_enabled'\s*=>\s*true/);
  assert.match(block, /'allow_v2c'\s*=>\s*false/);
  assert.match(block, /'max_profile_hosts'\s*=>\s*4096/);
  assert.match(block, /'collector_lease_sec'\s*=>\s*180/);
  assert.match(block, /'collector_stale_after_sec'\s*=>\s*180/);
  assert.match(block, /'health_raw_days'\s*=>\s*30/);
  assert.match(block, /'health_hour_days'\s*=>\s*180/);
  assert.match(block, /'health_day_days'\s*=>\s*730/);
  assert.match(block, /'credential_master_key_b64'\s*=>\s*''/);
  assert.doesNotMatch(block, /(?:community|auth_secret|privacy_secret)\s*=>/i);
});

test('collector contract is authenticated-agent-derived and lease fenced', () => {
  assert.match(collector, /function snmp_collector_claim\(\s*PDO \$pdo,\s*int \$authenticatedAgentId/);
  assert.match(collector, /function snmp_collector_renew\(/);
  assert.match(collector, /function snmp_collector_release\(/);
  assert.match(collector, /hash\('sha256', \$token\)/);
  assert.match(collector, /FOR UPDATE/);
  assert.match(collector, /lease_generation/);
  assert.match(collector, /MP_SNMP_COLLECTOR_CAPABILITY/);
  assert.doesNotMatch(collector, /\b(?:snmpget|snmpwalk|snmp2_|snmp3_|fsockopen|stream_socket_client|curl_exec|UdpClient|new\s+Socket)\b/i);
  assert.doesNotMatch(collector, /secret_enc\s*(?:=>|,)/i);
  assert.match(collector, /MP_SNMP_COLLECTOR_MIN_VERSION\s*=\s*'1\.17\.0'/);
});

test('foundation helper is pure and enforces closed security vocabulary', () => {
  assert.match(helper, /\['v3','v2c'\]/);
  assert.match(helper, /\['auth_priv','auth_no_priv'\]/);
  assert.match(helper, /\['sha256','sha1'\]/);
  assert.match(helper, /\$privacy\s*!==\s*'aes128'/);
  assert.match(helper, /\$privacy\s*!==\s*'none'/);
  assert.match(helper, /aes-256-gcm/i);
  assert.match(helper, /milepost:snmp:v1\|tenant=/);
  assert.match(helper, /FILTER_FLAG_IPV4/);
  assert.doesNotMatch(helper, /\b(?:snmpget|snmpwalk|snmp2_|snmp3_|fsockopen|stream_socket_client|curl_exec|UdpClient|new\s+Socket)\b/i);
  assert.doesNotMatch(helper, /\b(?:db|tenant_query|tenant_prepare)\s*\(/);
});

test('combined agent 1.21.1 advertises the registered collector and pins the reviewed dependency', () => {
  assert.match(capabilities, /'snmp_collector'\s*=>[^\n]*'min_version'\s*=>\s*'1\.17\.0'/);
  const start = worker.indexOf('AdvertisedCapabilities');
  const advertised = worker.slice(start, worker.indexOf('};', start));
  assert.match(advertised, /snmp_collector/i);
  assert.match(agentProject, /Lextm\.SharpSnmpLib" Version="12\.5\.7"/i);
<<<<<<< HEAD
  assert.match(agentProject, /<Version>1\.36\.0<\/Version>/);
=======
  assert.match(agentProject, /<Version>1\.34\.0<\/Version>/);
>>>>>>> claude/frontera-140s-agent-78442df3
  assert.match(installer, /<File Id="SharpSnmpLibDll" Source="SharpSnmpLib\.dll" KeyPath="yes" \/>/);
});

test('agent 1.21.1 retains fixed non-sensitive SNMP diagnostic categories', () => {
  for (const code of ['timeout', 'auth_report_rejected', 'transport_error', 'protocol_error']) {
    assert.match(agentCollector, new RegExp(`Failure[A-Za-z]+\\s*=\\s*"${code}"`));
    assert.match(polling, new RegExp(`['"]${code}['"]`));
  }
  assert.match(agentCollector, /DetermineScanStatus\(deadlineHit, attempted, identified\)/);
  assert.match(agentCollector, /attempted\s*>\s*0\s*&&\s*identified\s*==\s*0\s*\?\s*"failed"/);
  assert.match(polling, /foreach\(array_keys\(\$raw\)as\$key\)/);
  assert.doesNotMatch(agentCollector, /FailureCode\s*=\s*ex\.(?:Message|ToString\(\))/);
});

test('health polling is exact-device, fixed-OID, bounded, and independently gated', () => {
  assert.match(healthAssignment, /'operation'=>'health_poll'/);
  assert.match(collector, /function snmp_collector_health_schema_available\(PDO \$pdo\):bool/);
  assert.match(healthAssignment, /snmp_collector_health_schema_available\(\$pdo\)/);
  assert.match(read('portal/public/network_integrations.php'), /monitoring_ready'\]=snmp_health_runtime_ready\(null,db\(\)\)/);
  assert.match(healthAssignment, /MP_SNMP_HEALTH_MAX_TARGETS/);
  assert.match(healthAssignment, /d\.device_status<>'retired'/);
  assert.match(healthAssignment, /d\.client_id=\? AND d\.discovery_profile_id=\?/);
  assert.doesNotMatch(healthAssignment, /ExpandCidrs|cidrs_json|caller[_-]?oid/i);

  assert.match(agentCollector, /HealthMaxTargets\s*=\s*128/);
  assert.match(agentCollector, /HealthMaxConcurrency\s*=\s*8/);
  assert.match(agentCollector, /HealthTimeoutMs\s*=\s*1500/);
  assert.match(agentCollector, /HealthRetries\s*=\s*1/);
  assert.match(agentCollector, /HealthDeadlineSec\s*=\s*60/);
  assert.match(agentCollector, /HealthUptimeOid\s*=\s*"1\.3\.6\.1\.2\.1\.1\.3\.0"/);
  assert.match(agentCollector, /HealthPollOids\s*=\s*\{\s*HealthUptimeOid\s*\}/);
  assert.match(agentCollector, /public long DeviceId/);
  assert.match(agentCollector, /public long ProfileId,RunId,Generation/);
  assert.match(agentCollector, /TryPositiveLong/);
  assert.match(agentCollector, /if\s*\(assignment\.Operation\s*==\s*OperationHealthPoll\)/);
  assert.match(agentCollector, /"response_ms"\]\s*=\s*validReachable[\s\S]+:\s*null/);

  assert.match(health, /MP_SNMP_HEALTH_UNREACHABLE_AFTER\s*=\s*3/);
  assert.match(health, /if\(!snmp_health_gates_exact\(\$settings\)\)return\['status'=>'disabled'/);
  assert.match(health, /snmp_health_pilot_window_contract/);
  assert.match(health, /snmp_health_pilot_runtime_contract_matches/);
  assert.match(health, /snmp_health_next_delay_seconds\(\$contract\['polling_interval_sec'\]/);
  assert.match(health, /snmp_health_pilot_agent_supported/);
  assert.match(health, /device_status<>'retired'/);
  assert.match(health, /already_reported/);
});

test('health maintenance is explicit, incremental, and batch bounded', () => {
  assert.match(healthRollup, /--dry-run/);
  assert.match(healthRollup, /--apply/);
  assert.match(healthRollup, /LIMIT 1000/);
  assert.match(healthRollup, /LIMIT 5000/);
  assert.match(healthRollup, /one complete UTC hour/i);
  assert.match(healthRollup, /one complete UTC day/i);
  assert.match(healthRollup, /more_work=/);
  assert.doesNotMatch(healthRollup, /polling_enabled\s*=|discovery_enabled\s*=|allow_v2c\s*=/i);
});

test('HTTP and agent polling surfaces are authenticated, bounded, GET-only, and default-off', () => {
  for (const endpoint of [collectorEndpoint, reportEndpoint]) {
    assert.match(endpoint, /require_agent\(\)/);
    assert.match(endpoint, /tenant_bind\(tenant_of_agent\(\$agent\)\)/);
  }
  assert.match(polling, /A256CBC-HS256-HKDF/);
  assert.match(polling, /MP_SNMP_MAX_REPORT_DEVICES\s*=\s*512/);
  assert.match(agentCollector, /HardMaxHosts\s*=\s*4096/);
  assert.match(agentCollector, /HardMaxConcurrency\s*=\s*32/);
  assert.match(agentCollector, /Messenger\.Get\(/);
  assert.match(agentCollector, /new GetRequestMessage\(/);
  assert.doesNotMatch(agentCollector, /SetRequestMessage|Messenger\.Set|SnmpType\.SetRequestPdu/);
  assert.match(worker, /SnmpCollector\.SetEnabled\(_snmpCollectorEnabled\)/);
});

test('new resource family is inside the tenancy closed world', () => {
  const start = tenancy.indexOf('function tenant_scoped_tables');
  const block = tenancy.slice(start, tenancy.indexOf('];', start));
  for (const name of [...tables, ...healthTables, ...alertTables, ...interfaceTables]) {
    assert.match(block, new RegExp(`'${name}'`), `${name} is tenant scoped`);
  }
});

test('owner provisioner is no-echo, exact-scope, encrypted, and disabled by construction', () => {
  assert.match(provisionCli, /stream_isatty\(STDIN\)/);
  assert.match(provisionCli, /stty -echo/);
  assert.match(provisionCli, /PROVISION_DISABLED_SNMPV3_PILOT/);
  assert.doesNotMatch(provisionCli, /--password|getenv\(/i);
  assert.match(provisioning, /snmp_profile_cidrs_sanitize\(\[\$raw\['cidr'\] \?\? null\], 1\)/);
  assert.match(provisioning, /'protocol_version' => 'v3'/);
  assert.match(provisioning, /'auth_protocol' => 'sha1'/);
  assert.match(provisioning, /'privacy_protocol' => 'aes128'/);
  assert.match(provisioning, /snmp_secret_encrypt\(/);
  assert.match(provisioning, /VALUES \(\?,\?,\?,\?,\?,\?,\?,\?,\?,1,0,'never',NULL\)/);
  assert.match(provisioning, /VALUES \(\?,\?,\?,\?,\?,\?,'v3_only',10080,86400,1,0,NULL\)/);
  assert.match(provisioning, /VALUES \(\?,\?,\?,'primary',1,0\)/);
});

test('isolated SNMP DB fixtures copy the complete health runtime dependency closure', () => {
  assert.match(collectorDbTest, /'snmp_network_alerts\.php'[\s\S]*'snmp_health_monitoring\.php'/);
  assert.match(collectorDbTest, /require_once \$root\.'\/portal\/lib\/snmp_health_assignment\.php'/);
  assert.match(clientSecretsDbTest, /'snmp_network_alerts\.php'[\s\S]*'snmp_health_monitoring\.php'/);
  assert.match(clientSecretsDbTest, /require_once \$root\.'\/portal\/lib\/snmp_client_secrets\.php'/);
});

test('bounded health pilot has a persistent hard deadline plus verified cleanup', () => {
  assert.match(healthPilot, /snmp-health-pilot-window\.json/);
  assert.match(healthPilot, /root:eightwest-milepost 0640 under root:eightwest-milepost 0755/);
  assert.match(healthPilot, /snmp_health_pilot_window_load/);
  assert.match(helper, /snmp_health_pilot_stop_marker_present\(\)/);
  assert.match(helper, /snmp_foundation_effective_gates\([\s\S]*\$stopRequested,\$windowReady/);
  assert.match(helper, /if\(!\$stopRequested&&\(\$discovery\|\|\$polling\)\)[\s\S]*snmp_health_pilot_window_load\(\)/);
  assert.match(healthAssignment, /snmp_health_pilot_window_contract/);
  assert.match(healthAssignment, /snmp_health_pilot_window_targets/);
  assert.match(healthAssignment, /snmp_health_poll_expiry/);
  assert.match(healthPilot, /return \$deadline<\$expiry\?\$deadline:\$expiry/);
  assert.match(healthPilot, /credential_id/);
  assert.match(healthPilot, /security_level/);
  assert.match(healthPilot, /polling_interval_sec/);
  assert.match(healthPilot, /NOT EXISTS\(SELECT 1 FROM network_device_addresses a2/);
  assert.match(healthPilot, /NOT EXISTS\(SELECT 1 FROM network_devices d2/);
  assert.match(healthPilotCli, /'targets'=>\$database\['contract_targets'\]/);
  assert.match(heartbeatEndpoint, /snmp_health_pilot_window_allows_agent\([\s\S]*\$heartbeatTenantId,[\s\S]*\$healthClientId,[\s\S]*\(int\)\$agent\['id'\]/);
  assert.match(healthAssignment, /function snmp_health_pilot_renew/);
  assert.match(collectorEndpoint, /snmp_health_pilot_renew/);
  assert.match(healthPilot, /\/usr\/bin\/systemd-run','--collect'/);
  assert.match(healthPilotCli, /Transient=yes/);
  assert.match(healthPilotCli, /Type=oneshot/);
  assert.match(healthPilotCli, /auto_stop_command_sha256/);
});

test('pilot controller is exact-scope, gate-first, compensating and secret-free', () => {
  assert.match(healthPilotCli, /START_BOUNDED_SNMPV3_HEALTH_PILOT/);
  assert.match(healthPilotCli, /START_ONGOING_SNMPV3_HEALTH_MONITORING/);
  assert.match(healthPilotCli, /\['audit','start','audit-monitoring','start-monitoring','stop'\]/);
  assert.match(healthPilotCli, /snmp_health_pilot_config_kill_polling/);
  assert.match(healthPilotCli, /Emergency stop is gate-first/);
  assert.ok(healthPilotCli.indexOf("if($parsed['mode']==='stop')") < healthPilotCli.lastIndexOf('snmp_health_pilot_schema_check()'));
  assert.ok(healthPilotCli.indexOf('snmp_health_pilot_fixed_json_write(MP_SNMP_HEALTH_PILOT_STATE_PATH')
    < healthPilotCli.indexOf('snmp_health_pilot_timer_arm($spec)'));
  assert.ok(healthPilotCli.indexOf('snmp_health_pilot_timer_arm($spec)')
    < healthPilotCli.indexOf('snmp_health_pilot_db_start($pdo'));
  assert.ok(healthPilotCli.indexOf('snmp_health_pilot_db_start($pdo')
    < healthPilotCli.indexOf('snmp_health_pilot_config_write(false,true,$operationToken,false,$lockedConfigSnapshot)'));
  const stopFlow = healthPilotCli.slice(healthPilotCli.indexOf("if($parsed['mode']==='stop')"),
    healthPilotCli.indexOf("$operationToken=snmp_health_pilot_operation_lock_acquire(0)"));
  assert.ok(stopFlow.indexOf('snmp_health_pilot_stop_marker_create()')
    < stopFlow.indexOf('snmp_health_pilot_operation_lock_acquire(30000)'));
  assert.ok(stopFlow.indexOf('snmp_health_pilot_operation_lock_acquire(30000)')
    < stopFlow.indexOf('snmp_health_pilot_stop_config_kill($otherGatesKnown,$otherGatesOff,$operationToken)'));
  assert.doesNotMatch(stopFlow, /snmp_health_pilot_stop_config_kill\(\$otherGatesKnown,\$otherGatesOff\);/);
  assert.match(healthPilotStop, /snmp-health-pilot-stop-requested/);
  assert.match(healthPilotStop, /deploy-state\/\.snmp-health-pilot-operation\.lock/);
  assert.match(healthPilotCli, /if\(\$stateCreationStarted\)[\s\S]*snmp_health_pilot_stop_marker_create\(\)[\s\S]*if\(\$configAttempted\)/);
  assert.match(healthPilotCli, /catch\(Throwable\$e\)\{[\s\S]*\$receipt\['ok'\]=false;\$receipt\['error'\]='pilot_refused'/);
  assert.doesNotMatch(healthPilotCli, /--(?:password|community|secret)|getenv\(/i);
  assert.doesNotMatch(healthPilot, /SELECT[^;]*secret_enc/i);
});


test('a refused health gate is visible to admins and in the controller audit, without changing the gate', () => {
  const notice = read('portal/lib/snmp_monitoring_gate_notice.php');
  assert.match(healthPilot, /function snmp_health_monitoring_gate_status\(array\$raw,\?array\$window,bool\$stopRequested,\?array\$refusedState=null\):array/);
  /* The status replays the real gate, including scanning admitted beside health by opt-in. */
  assert.match(healthPilot, /snmp_foundation_effective_gates\(\$discovery,\$polling,\$v2c,true,false,!\$ongoing\|\|\$preflight\['ok'\],true,\$optedIn\)/);
  assert.match(helper, /snmp_health_pilot_runtime_preflight\(\$raw,true,true,\$window\)\['ok'\]/);
  assert.match(notice, /\(\$user\['role'\]\?\?''\)==='admin'/);
  assert.match(notice, /\(\$status\['tenant_id'\]\?\?null\)===\$tenantId/);
  assert.doesNotMatch(notice, /\b(?:db|tenant_query|tenant_prepare|file_put_contents|snmp_health_pilot_config_write)\s*\(/);
  assert.match(read('portal/public/noc.php'), /render_snmp_monitoring_gate_notice\(snmp_monitoring_gate_notice\(\$user, tenant_require\(\)\)\)/);
  assert.match(read('portal/public/network.php'), /render_snmp_monitoring_gate_notice\(snmp_monitoring_gate_notice\(\$user, tenant_require\(\),/);
  assert.match(read('portal/public/network_integrations.php'), /\$data\['monitoring_gate_notice'\]=snmp_monitoring_gate_notice\(\$user,tenant_require\(\),\$clientId\)/);
  assert.match(read('portal/lib/snmp_client_presentation.php'), /render_snmp_monitoring_gate_notice\(/);
  const auditFlow = healthPilotCli.slice(healthPilotCli.indexOf('if($audit){'), healthPilotCli.indexOf('if($start){'));
  assert.match(auditFlow, /\$receipt\['monitoring_gate'\]=snmp_health_monitoring_gate_status\(/);
  assert.match(auditFlow, /fwrite\(STDERR,\$receipt\['monitoring_gate'\]\['line'\]\.PHP_EOL\)/);
  assert.doesNotMatch(auditFlow.slice(auditFlow.indexOf("$receipt['monitoring_gate']")), /\$receipt\['ok'\]=[^;]*monitoring_gate/);
});

test('port listing runs beside ongoing health only behind a per-device admission opt-in and its own step', () => {
  const interfaces = read('portal/lib/snmp_interfaces.php');
  const ci = read('.github/workflows/ci.yml');
  assert.match(healthPilot, /const MP_SNMP_HEALTH_OPT_INS=\['interfaces_enabled'=>'interfaces_device_ids'/);
  assert.match(healthPilot, /\$interfacesOk=\$interfaces\|\|\(\(\$raw\['interfaces_enabled'\]\?\?null\)===true&&\$interfaceDevices>0\)/);
  assert.match(healthPilot, /\$interfaceDevices=\$ongoing\?count\(snmp_health_admission_opt_in\(\$window,'interfaces_enabled'\)\):0/);
  assert.match(healthPilot, /snmp_health_admission_core\(\$current\)===snmp_health_admission_core\(\$wanted\)/);
  assert.match(healthAssignment, /snmp_health_pilot_runtime_preflight\(\$configured,true,true,\$window\)\['ok'\]/);
  // start-monitoring and its verification stay strict: no admission is passed, so extras must be off.
  assert.match(healthPilotCli, /\$runtime=snmp_health_pilot_runtime_preflight\(\$raw,false,\$ongoing\);if\(!\$configTransitionReady/);
  assert.match(healthPilotCli, /if\(!snmp_health_pilot_runtime_preflight\(\$freshRaw,true,\$ongoing\)\['ok'\]/);
  assert.match(healthPilotCli, /'confirm'=>'ENABLE_SNMP_INTERFACES_FOR_ADMITTED_DEVICES','audit'=>'snmp_interfaces_enabled'/);
  assert.match(healthPilotCli, /'confirm'=>'DISABLE_SNMP_INTERFACES_FOR_ADMITTED_DEVICES','audit'=>'snmp_interfaces_disabled'/);
  assert.match(healthPilotCli, /mp_audit_write\(\$pdo,\$spec\['tenant_id'\],null,null,\$extraMode\['audit'\]/);
  const enable = healthPilotCli.slice(healthPilotCli.indexOf('if($extraMode[\'enable\']){'), healthPilotCli.indexOf('}else{\n        /* Off is always allowed'));
  assert.ok(enable.indexOf("$io['state']($newAdmission)")
    < enable.indexOf("$io['config']($switch,false,true"), 'the opt-in is recorded before the switch opens');
  const disable = healthPilotCli.slice(healthPilotCli.indexOf('/* Off is always allowed'), healthPilotCli.indexOf('snmp_health_pilot_start_finalize($operationToken,$receipt);\n        snmp_health_pilot_emit($receipt,0);\n    }\n'));
  assert.ok(disable.indexOf("$io['config']($switch,true,false")
    < disable.indexOf('snmp_health_extra_db_disable($pdo,$spec,$switch)'), 'off closes the switch before cancelling work');
  assert.match(interfaces, /const MP_SNMP_INTERFACE_MAX_LEASE_SEC = 300;/);
  assert.match(interfaces, /snmp_health_extra_lease_expiry\(\$window,\$now,\$acquiredAt,\$leaseSec,MP_SNMP_INTERFACE_MAX_LEASE_SEC\)/);
  assert.match(healthPilot, /\$cap=\$acquiredAt->modify\('\+'\.\$maxSec\.' seconds'\);\s*if\(\$cap<\$expiry\)\$expiry=\$cap;/);
  assert.match(interfaces, /SELECT id,lease_generation,lease_acquired_at,lease_expires_at FROM network_scan_profiles/);
  assert.match(interfaces, /snmp_interface_lease_expiry\(\$window,\$clock,\$acquiredAt,\$settings\['collector_lease_sec'\]\)/);
  for (const fn of ['snmp_interface_claim(', 'snmp_interface_materialize_assignment(', 'snmp_interface_ingest_report(', 'snmp_interface_renew(']) {
    const start = interfaces.indexOf('function ' + fn);
    const block = interfaces.slice(start, interfaces.indexOf('\nfunction ', start + 10));
    assert.match(block, /snmp_interface_window_admits\(/, `${fn} checks the per-device admission`);
  }
  assert.match(ci, /sudo groupadd -f eightwest-milepost/);
  assert.match(ci, /sudo --preserve-env=[A-Z_,]+ php portal\/tests\/snmp_ongoing_extras_db_test\.php/);
  assert.match(read('portal/tests/snmp_ongoing_extras_db_test.php'), /\$GLOBALS\['CONFIG'\]=require \$configPath;/);
  assert.doesNotMatch(read('portal/tests/snmp_ongoing_extras_db_test.php'), /snmp_interface_claim\(\$pdo,10,[^)]*,\s*\$(?:health|on|config)/);
});

test('link mapping runs beside ongoing health behind its own opt-in, never through port listing', () => {
  const lldp = read('portal/lib/snmp_lldp_topology.php');
  assert.match(healthPilot, /const MP_SNMP_HEALTH_OPT_INS=\['interfaces_enabled'=>'interfaces_device_ids','lldp_topology_enabled'=>'lldp_device_ids',/);
  assert.match(healthPilot, /\$lldpOk=\$lldp\|\|\(\(\$raw\['lldp_topology_enabled'\]\?\?null\)===true&&\$lldpDevices>0\)/);
  assert.match(healthPilot, /\$lldpDevices=\$ongoing\?count\(snmp_health_admission_opt_in\(\$window,'lldp_topology_enabled'\)\):0/);
  assert.match(healthPilotCli, /'confirm'=>'ENABLE_SNMP_LLDP_FOR_ADMITTED_DEVICES','audit'=>'snmp_lldp_enabled'/);
  assert.match(healthPilotCli, /'confirm'=>'DISABLE_SNMP_LLDP_FOR_ADMITTED_DEVICES','audit'=>'snmp_lldp_disabled'/);
  assert.match(lldp, /const MP_SNMP_LLDP_MAX_LEASE_SEC = 300;/);
  assert.match(lldp, /snmp_health_extra_window_admits\(\$window, 'lldp_topology_enabled', \$deviceId, \$now\)/);
  assert.match(lldp, /SELECT id,lease_generation,lease_acquired_at,lease_expires_at FROM network_scan_profiles/);
  assert.doesNotMatch(lldp, /snmp_interface_window_admits|'interfaces_enabled'/, 'LLDP admission never consults port listing');
  for (const fn of ['snmp_lldp_claim(', 'snmp_lldp_materialize_assignment(', 'snmp_lldp_ingest_report(', 'snmp_lldp_renew(', 'snmp_lldp_client_runtime_device_ids(']) {
    const start = lldp.indexOf('function ' + fn);
    const block = lldp.slice(start, lldp.indexOf('\nfunction ', start + 10));
    assert.match(block, /snmp_lldp_window_admits\(/, `${fn} checks the per-device LLDP admission`);
  }
  const disable = healthPilot.slice(healthPilot.indexOf('function snmp_health_extra_db_disable'), healthPilot.indexOf('function snmp_health_pilot_db_stop'));
  assert.match(disable, /UPDATE network_lldp_runs/);
  assert.doesNotMatch(disable, /network_poll_runs|is_enabled=0/, 'turning an extra off never touches health runs or rows');
});

test('a present but refused admission file is reported, never read as no admission', () => {
  const notice = read('portal/lib/snmp_monitoring_gate_notice.php');
  const docs = read('docs/SNMP_HEALTH_PILOT_CONTROLLER.md');
  assert.match(healthPilot, /\$refused=!\$stop&&\$window===null\?snmp_health_pilot_refused_state_peek\(\):null;/);
  assert.match(healthPilot, /\$reason\('admission_unreadable','unreadable'\)/);
  assert.match(healthPilotCli, /!\$gateStop&&\$gateWindow===null\?snmp_health_pilot_refused_state_peek\(\):null/);
  assert.match(notice, /\(\$status\['admission_unreadable'\]\?\?false\)===true/);
  assert.match(docs, /Before rollback to code older than these opt-ins, disable rules, alerts, interfaces and LLDP\s+\(in that order\), then Stop/);
  assert.match(docs, /`enable-lldp` also refuses\s+while `lldp_topology_enabled` is already `true`/);
  assert.match(docs, /It refuses while `interfaces_enabled` is already `true`\./);
  assert.doesNotMatch(docs, /deploy\.lock {3}\/usr\/bin\/php/, 'command blocks keep their line continuations');
});
