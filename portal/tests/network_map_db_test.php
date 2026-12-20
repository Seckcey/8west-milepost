<?php
/**
 * Executed MySQL 8 proof for automatic network maps: the migration, tenant and client scoping of
 * every source (including the inheriting agents, inventory and lan_nodes tables), saving, versioning,
 * presence, "not seen", the per-client lock, and that a rebuild never touches an administrator's edit.
 * Synthetic data only; requires the explicit throwaway test database environment.
 */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }

$host = (string)(getenv('MILEPOST_TEST_DB_HOST') ?: ''); $port = (int)(getenv('MILEPOST_TEST_DB_PORT') ?: 3306);
$user = (string)(getenv('MILEPOST_TEST_DB_USER') ?: ''); $pass = (string)(getenv('MILEPOST_TEST_DB_PASS') ?: '');
$base = (string)(getenv('MILEPOST_TEST_DB_NAME') ?: ''); $allowDrop = (string)(getenv('MILEPOST_TEST_DB_ALLOW_DROP') ?: '');
if ($host === '' || $user === '' || $base === '' || $allowDrop !== 'YES' || preg_match('/^[a-zA-Z0-9_]*test[a-zA-Z0-9_]*$/i', $base) !== 1) {
    fwrite(STDERR, "Network map DB test requires the explicit throwaway test DB environment\n"); exit(2);
}
$schema = $base . '_network_map'; if (preg_match('/^[a-zA-Z0-9_]+$/', $schema) !== 1 || strlen($schema) > 64) exit(2);
$quoted = '`' . $schema . '`'; $dsn = "mysql:host=$host;port=$port;charset=utf8mb4"; $passes = 0; $fails = 0;
function nmdb_t(string $name, bool $ok): void { global $passes, $fails; if ($ok) { $passes++; echo "ok $name\n"; } else { $fails++; echo "FAIL $name\n"; } }
function nmdb_throws(callable $fn): bool { try { $fn(); } catch (Throwable $e) { return true; } return false; }

$tmpParent = realpath(sys_get_temp_dir()); $prefix = 'mp-network-map-db-'; if ($tmpParent === false) exit(2);
$root = $tmpParent . DIRECTORY_SEPARATOR . $prefix . bin2hex(random_bytes(9));
register_shutdown_function(static function () use ($root, $tmpParent, $prefix): void {
    $real = realpath($root);
    if ($real === false || strncmp(basename($real), $prefix, strlen($prefix)) !== 0) return;
    $it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($real, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
    foreach ($it as $item) { $item->isDir() ? @rmdir($item->getPathname()) : @unlink($item->getPathname()); }
    @rmdir($real);
});

try {
    $opts = [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_CASE => PDO::CASE_LOWER, PDO::ATTR_EMULATE_PREPARES => false];
    $admin = new PDO($dsn, $user, $pass, $opts); $admin->exec("DROP DATABASE IF EXISTS $quoted");
    $admin->exec("CREATE DATABASE $quoted CHARACTER SET utf8mb4 COLLATE utf8mb4_bin");
    $pdo = new PDO($dsn . ';dbname=' . $schema, $user, $pass, $opts); $pdo->exec("SET time_zone = '+00:00'");
    $pdo->exec("CREATE TABLE tenants(id INT UNSIGNED NOT NULL,status ENUM('active','suspended','closed') NOT NULL DEFAULT 'active',PRIMARY KEY(id)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin");
    $pdo->exec('CREATE TABLE users(id INT UNSIGNED NOT NULL,tenant_id INT UNSIGNED NOT NULL,PRIMARY KEY(id)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin');
    $pdo->exec('CREATE TABLE clients(id INT UNSIGNED NOT NULL,tenant_id INT UNSIGNED NOT NULL,name VARCHAR(128) NOT NULL DEFAULT \'\',PRIMARY KEY(id)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin');
    $pdo->exec('CREATE TABLE sites(id INT UNSIGNED NOT NULL,client_id INT UNSIGNED NOT NULL,name VARCHAR(64) NULL,PRIMARY KEY(id)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin');
    $pdo->exec("CREATE TABLE agents(id INT UNSIGNED NOT NULL,tenant_id INT UNSIGNED NOT NULL,client_id INT UNSIGNED NULL,
        site_id INT UNSIGNED NULL,is_archived TINYINT(1) NOT NULL DEFAULT 0,hostname VARCHAR(128) NOT NULL DEFAULT '',
        display_name VARCHAR(128) NOT NULL DEFAULT '',os_name VARCHAR(128) NOT NULL DEFAULT '',local_ip VARCHAR(45) NOT NULL DEFAULT '',
        agent_version VARCHAR(32) NOT NULL DEFAULT '',last_seen_at DATETIME NULL,capabilities_json TEXT NULL,PRIMARY KEY(id))
        ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin");
    $pdo->exec('CREATE TABLE inventory(agent_id INT UNSIGNED NOT NULL,data_json MEDIUMTEXT NOT NULL,PRIMARY KEY(agent_id)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4');
    $pdo->exec("CREATE TABLE jobs(id INT UNSIGNED NOT NULL AUTO_INCREMENT,agent_id INT UNSIGNED NOT NULL,job_type ENUM('powershell') NOT NULL DEFAULT 'powershell',PRIMARY KEY(id)) ENGINE=InnoDB");
    require_once __DIR__ . '/sql_file.php';
    $portal = dirname(__DIR__);
    foreach (['2026-08-13_phase7_3_snmp_foundation.sql', '2026-08-13_phase7_3_snmp_client_secrets.sql', '2026-08-14_phase7_3_snmp_health_monitoring.sql',
        '2026-08-14_phase7_3_snmp_interfaces.sql', '2026-08-15_phase7_3_snmp_lldp_topology.sql', '2026-09-25_unifi_network.sql',
        '2026-07-23_lan_discovery.sql'] as $migration) mp_test_execute_sql_file($pdo, $portal . '/db/migrations/' . $migration);

    if (!mkdir($root . '/portal/lib', 0700, true) || !mkdir($root . '/portal/config', 0700, true)) throw new RuntimeException('fixture mkdir failed');
    foreach (['bootstrap.php', 'snmp_foundation.php', 'tenancy.php', 'capabilities.php', 'snmp_collector_contract.php', 'snmp_polling.php',
        'snmp_network_alerts.php', 'snmp_health_monitoring.php', 'snmp_health_pilot_stop.php', 'snmp_health_pilot.php', 'snmp_health_assignment.php',
        'snmp_interface_history.php', 'snmp_network_rules.php', 'snmp_interfaces.php', 'snmp_lldp_topology.php', 'snmp_client_secrets.php',
        'snmp_network_topology.php', 'lan.php', 'network_map_types.php', 'network_map_build.php', 'network_map_sources.php', 'network_map_store.php',
        'network_map_edits.php', 'network_map_edits_store.php'] as $file)
        if (!copy($portal . '/lib/' . $file, $root . '/portal/lib/' . $file)) throw new RuntimeException('fixture copy failed: ' . $file);
    $off = ['discovery_enabled' => false, 'polling_enabled' => false, 'interfaces_enabled' => false, 'lldp_topology_enabled' => false,
        'allow_v2c' => false, 'credential_master_key_b64' => base64_encode(str_repeat('M', 32)), 'collector_lease_sec' => 180,
        'collector_stale_after_sec' => 900, 'max_profile_hosts' => 4096];
    file_put_contents($root . '/portal/config/config.php', "<?php\nreturn " . var_export(['db' => ['host' => $host, 'port' => $port,
        'name' => $schema, 'user' => $user, 'pass' => $pass, 'charset' => 'utf8mb4'], 'network_snmp' => $off,
        'lan_discovery' => ['enabled' => true, 'scan_interval_hours' => 6]], true) . ";\n");
    require_once $root . '/portal/lib/network_map_store.php';
    require_once $root . '/portal/lib/network_map_edits_store.php';

    nmdb_t('the network map tables are absent before the migration', !network_map_tables_present($pdo));
    $pdo->exec("INSERT INTO tenants(id,status) VALUES(1,'active'),(2,'active')");
    $pdo->exec('INSERT INTO users(id,tenant_id) VALUES(1,1),(2,2)');
    $pdo->exec("INSERT INTO clients(id,tenant_id,name) VALUES(11,1,'Rocky Point'),(12,1,'Second'),(21,2,'Other MSP client')");
    $pdo->exec('INSERT INTO sites(id,client_id,name) VALUES(111,11,\'Main\'),(211,21,\'Theirs\')');
    tenant_bind(1);
    nmdb_t('before the migration the page gets "unavailable", never an error', network_map_current($pdo, 1, 11)['state'] === 'unavailable');
    tenant_unbind();
    mp_test_execute_sql_file($pdo, $portal . '/db/migrations/2026-11-13_network_maps.sql');
    nmdb_t('the migration creates the three tables', network_map_tables_present($pdo));
    $fks = $pdo->query("SELECT CONSTRAINT_NAME FROM information_schema.REFERENTIAL_CONSTRAINTS WHERE CONSTRAINT_SCHEMA = DATABASE()
        AND TABLE_NAME IN ('network_maps','network_map_nodes','network_map_edits') ORDER BY CONSTRAINT_NAME")->fetchAll(PDO::FETCH_COLUMN);
    nmdb_t('every foreign key has its own unique fk_<table>_<column> name', $fks === ['fk_network_map_edits_client_id', 'fk_network_map_edits_created_by',
        'fk_network_map_edits_tenant_id', 'fk_network_map_edits_updated_by', 'fk_network_map_nodes_client_id', 'fk_network_map_nodes_tenant_id',
        'fk_network_maps_client_id', 'fk_network_maps_tenant_id']);
    nmdb_t('the migration is safe to apply twice', !nmdb_throws(fn() => mp_test_execute_sql_file($pdo, $portal . '/db/migrations/2026-11-13_network_maps.sql')));
    mp_test_execute_sql_file($pdo, $portal . '/db/migrations/2026-11-14_network_map_rebuild_backoff.sql');
    nmdb_t('the backoff migration adds its two columns', (int)$pdo->query("SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE()
        AND TABLE_NAME = 'network_maps' AND COLUMN_NAME IN ('rebuild_failures','rebuild_failed_at')")->fetchColumn() === 2);

    $now = time();
    $fresh = gmdate('Y-m-d H:i:s', $now - 60);
    $agent = $pdo->prepare('INSERT INTO agents(id,tenant_id,client_id,hostname,display_name,os_name,local_ip,last_seen_at,is_archived) VALUES(?,?,?,?,?,?,?,?,?)');
    $inventory = $pdo->prepare('INSERT INTO inventory(agent_id,data_json) VALUES(?,?)');
    foreach ([[101, 1, 11, 'FRONT-DESK', '192.168.1.20', 'bc:00:00:00:01:01'], [102, 1, 11, 'BACK-OFFICE', '192.168.1.21', 'bc:00:00:00:01:02'],
        [103, 1, 12, 'SECOND-PC', '10.5.0.3', 'bc:00:00:00:01:03'], [201, 2, 21, 'THEIR-PC', '192.168.1.20', 'bc:00:00:00:02:01'],
        // Corrupt on purpose: another tenant's agent pointing at tenant 1's client must never be read.
        [301, 2, 11, 'FOREIGN-ROW', '192.168.1.99', 'bc:00:00:00:03:01']] as [$id, $tenant, $client, $name, $ip, $mac]) {
        $agent->execute([$id, $tenant, $client, $name, '', 'Microsoft Windows 11 Pro', $ip, $fresh, 0]);
        $inventory->execute([$id, json_encode(['system' => ['x' => str_repeat('y', 1000)],
            'network' => [['name' => 'Ethernet', 'ipv4' => $ip, 'subnet' => '255.255.255.0', 'mac' => strtoupper($mac)]]])]);
    }
    $inventory->execute([999, '{not json']);
    $lan = $pdo->prepare('INSERT INTO lan_nodes(client_id,agent_id,ip,mac,hostname,is_online,is_gateway,matched_agent_id,last_seen_at) VALUES(?,?,?,?,?,?,?,?,?)');
    $lan->execute([11, 101, '192.168.1.1', 'EE:00:00:00:00:01', 'router', 1, 1, null, $fresh]);
    $lan->execute([11, 101, '192.168.1.50', 'CC:00:00:00:00:50', "printer\u{202E}x", 1, 0, null, $fresh]);
    $lan->execute([11, 101, '192.168.1.21', 'BC:00:00:00:01:02', 'BACK-OFFICE', 1, 0, 102, $fresh]);
    $lan->execute([21, 201, '192.168.1.77', 'CC:00:00:00:02:77', 'their-printer', 1, 0, null, $fresh]);
    // The discovery profile and its credential are out of scope here; only the saved device row matters.
    $pdo->exec('SET FOREIGN_KEY_CHECKS = 0');
    $pdo->exec("INSERT INTO network_devices(id,tenant_id,client_id,site_id,discovery_profile_id,durable_key,identity_source,sys_name,base_mac,sys_object_id,device_status)
        VALUES(1000,1,11,111,100,'" . str_repeat('a', 64) . "','base_mac','ServerClosetAP','aa:00:00:00:00:02','1.3.6.1.4.1.41112.1.6','discovered')");
    $pdo->exec('SET FOREIGN_KEY_CHECKS = 1');
    $pdo->exec("INSERT INTO network_device_addresses(tenant_id,device_id,ip_address,prefix_length,is_primary) VALUES(1,1000,'192.168.1.2',32,1)");
    $gw = '0a000000-0000-4000-8000-000000000001'; $ap = '0a000000-0000-4000-8000-000000000002';
    $snapshot = static fn(string $name, array $clients = []): string => json_encode(['version' => 2, 'devices' => [
        ['id' => $gw, 'name' => 'RPM', 'model' => 'UDM Pro', 'state' => 'ONLINE', 'ip' => '192.168.1.1', 'mac' => 'ee:00:00:00:00:01', 'firmware' => '',
            'update_available' => false, 'features' => ['gateway', 'switching'], 'uplink_id' => ''],
        ['id' => $ap, 'name' => $name, 'model' => 'AC Pro', 'state' => 'ONLINE', 'ip' => '192.168.1.2', 'mac' => 'aa:00:00:00:00:02', 'firmware' => '',
            'update_available' => false, 'features' => ['accessPoint'], 'uplink_id' => $gw]],
        'clients' => $clients, 'uplinks' => ['status' => 'ok', 'observed_at' => gmdate('Y-m-d H:i:s', time() - 60), 'refresh_failure' => '']]);
    $connection = $pdo->prepare('INSERT INTO unifi_connections(tenant_id,client_id,public_ref,label,console_id,unifi_site_id,available_sites_json,key_enc,is_enabled,last_success_at,snapshot_json)
        VALUES(?,?,?,?,?,?,?,?,1,?,?)');
    $connection->execute([1, 11, str_repeat('a', 32), 'RPM', '11111111-1111-4111-8111-111111111111', '22222222-2222-4222-8222-222222222222', '[]', str_repeat('k', 44), $fresh,
        $snapshot('Server Closet AP', [['name' => 'laptop', 'type' => 'WIRELESS', 'ip' => '192.168.1.20', 'mac' => 'bc:00:00:00:01:01', 'uplink_id' => $ap]])]);
    $connection->execute([2, 21, str_repeat('b', 32), 'Theirs', '33333333-3333-4333-8333-333333333333', '44444444-4444-4444-8444-444444444444', '[]', str_repeat('k', 44), $fresh,
        $snapshot('THEIR AP')]);

    tenant_scope(1, function () use ($pdo, $now, $gw, $ap): void {
        $saved = network_map_rebuild($pdo, 1, 11, $now);
        $map = $saved['map'];
        $keys = array_column($map['nodes'], 'key');
        $json = json_encode($map);
        nmdb_t('the first build is saved as version 1', $saved['saved'] === true && $saved['map_version'] === 1
            && (int)$pdo->query('SELECT map_version FROM network_maps WHERE tenant_id = 1 AND client_id = 11')->fetchColumn() === 1);
        nmdb_t('the map merges UniFi, SNMP, agents and the LAN scan for this client only',
            in_array('unifi:' . $gw, $keys, true) && in_array('unifi:' . $ap, $keys, true) && in_array('agent:101', $keys, true)
            && in_array('agent:102', $keys, true) && in_array('mac:cc:00:00:00:00:50', $keys, true) && count($keys) === 5);
        nmdb_t('the saved SNMP AP and the UniFi AP are one device through the real SNMP model',
            in_array('snmp:1000', array_merge(...array_column($map['nodes'], 'aliases')), true)
            && array_column($map['nodes'], 'refs', 'key')['unifi:' . $ap]['snmp_device_id'] === 1000);
        nmdb_t('no other client\'s or tenant\'s agent, scan host or UniFi device is read',
            !str_contains($json, 'THEIR') && !str_contains($json, 'FOREIGN') && !str_contains($json, 'SECOND-PC')
            && !str_contains($json, 'their-printer') && !str_contains($json, 'cc:00:00:00:02:77'));
        nmdb_t('an agent the LAN scan matched is one device with its scan record', in_array('lan:3', array_column($map['nodes'], 'aliases', 'key')['agent:102'], true));
        $classes = [];
        foreach ($map['links'] as $l) $classes[$l['from'] . '>' . $l['to']] = $l['class'] . ':' . implode(',', $l['sources']);
        nmdb_t('links come out with their classes: UniFi uplink confirmed, UniFi client reported, subnet inferred',
            in_array('confirmed:unifi_uplink', $classes, true) && in_array('reported:unifi_client', $classes, true) && in_array('inferred:subnet', $classes, true));
        nmdb_t('another tenant\'s client is refused before anything is read or written',
            nmdb_throws(fn() => network_map_rebuild($pdo, 1, 21, $now))
            && (int)$pdo->query('SELECT COUNT(*) FROM network_maps WHERE client_id = 21')->fetchColumn() === 0
            && (int)$pdo->query('SELECT COUNT(*) FROM network_map_nodes WHERE client_id = 21')->fetchColumn() === 0);
        nmdb_t('the bound tenant is checked again', nmdb_throws(fn() => network_map_inputs($pdo, 2, 21, $now, null)));
        $presence = $pdo->query("SELECT node_key, alias_of FROM network_map_nodes WHERE tenant_id = 1 AND client_id = 11 ORDER BY node_key")->fetchAll(PDO::FETCH_KEY_PAIR);
        $sortedKeys = $keys; sort($sortedKeys);
        nmdb_t('presence records each device once under its stable key', array_keys($presence) === $sortedKeys
            && array_filter($presence, static fn($alias): bool => $alias !== null) === []);

        $pdo->exec("INSERT INTO network_map_edits(tenant_id,client_id,edit_kind,subject_key,value_json,revision,created_by,updated_by,created_at,updated_at)
            VALUES(1,11,'node_label','agent:101',JSON_OBJECT('label','Reception'),4,1,1,'2026-11-01 10:00:00','2026-11-01 10:00:00')");
        $edit = $pdo->query('SELECT * FROM network_map_edits')->fetchAll();
        $again = network_map_rebuild($pdo, 1, 11, $now + 120);
        nmdb_t('a rebuild with nothing new keeps the version and moves only the build time',
            $again['map_version'] === 1 && (string)$pdo->query('SELECT built_at FROM network_maps WHERE client_id = 11')->fetchColumn() === gmdate('Y-m-d H:i:s', $now + 120));
        nmdb_t('a rebuild never touches an administrator\'s edit', $pdo->query('SELECT * FROM network_map_edits')->fetchAll() === $edit);

        $pdo->exec("UPDATE agents SET is_archived = 1 WHERE id = 102");
        $pdo->exec("INSERT INTO agents(id,tenant_id,client_id,hostname,os_name,local_ip,last_seen_at) VALUES(104,1,11,'NEW-LAPTOP','Microsoft Windows 11 Pro','192.168.1.40',UTC_TIMESTAMP())");
        $changed = network_map_rebuild($pdo, 1, 11, $now + 240);
        $byKey = array_column($changed['map']['nodes'], null, 'key');
        $kinds = array_map(static fn(array $c): string => $c['kind'] . ':' . $c['subject'], $changed['map']['changes']);
        nmdb_t('a real change bumps the version once', $changed['map_version'] === 2);
        nmdb_t('an archived agent becomes "not seen since", and the machine the scan still sees is shown on its own',
            ($byKey['agent:102']['state'] ?? '') === 'not_seen' && ($byKey['mac:bc:00:00:00:01:02']['state'] ?? '') === 'present');
        nmdb_t('the change list names the new laptop', in_array('node_new:agent:104', $kinds, true));
        nmdb_t('the edit is still exactly as it was', $pdo->query('SELECT * FROM network_map_edits')->fetchAll() === $edit);

        $pdo->exec("INSERT INTO network_map_nodes(tenant_id,client_id,node_key,first_seen_at,last_seen_at,last_name,last_type)
            VALUES(1,11,'agent:900','2024-01-01 00:00:00','2025-01-01 00:00:00','Ancient','computer')");
        network_map_rebuild($pdo, 1, 11, $now + 360);
        nmdb_t('presence older than a year is pruned', (int)$pdo->query("SELECT COUNT(*) FROM network_map_nodes WHERE node_key = 'agent:900'")->fetchColumn() === 0);
    });

    // The per-client lock: a second builder for the same client gets null and writes nothing.
    $other = new PDO($dsn . ';dbname=' . $schema, $user, $pass, $opts);
    $other->query("SELECT GET_LOCK('milepost:network-map:1:11', 0)")->fetchColumn();
    tenant_scope(1, function () use ($pdo, $now): void {
        $before = $pdo->query('SELECT built_at FROM network_maps WHERE client_id = 11')->fetchColumn();
        nmdb_t('a client already being built is skipped, not built twice', network_map_rebuild($pdo, 1, 11, $now + 600) === null
            && $pdo->query('SELECT built_at FROM network_maps WHERE client_id = 11')->fetchColumn() === $before);
        $current = network_map_current($pdo, 1, 11, $now + 7200);
        nmdb_t('an old map with a busy builder is still shown as saved', $current['state'] === 'ready'
            && $current['map_version'] === (int)$pdo->query('SELECT map_version FROM network_maps WHERE client_id = 11')->fetchColumn()
            && $pdo->query('SELECT built_at FROM network_maps WHERE client_id = 11')->fetchColumn() === $before);
    });
    $other->query("SELECT RELEASE_LOCK('milepost:network-map:1:11')");

    tenant_scope(1, function () use ($pdo, $now): void {
        $fresh = network_map_current($pdo, 1, 11, $now + 400);
        nmdb_t('a fresh saved map is shown without rebuilding', $fresh['state'] === 'ready'
            && (string)$pdo->query('SELECT built_at FROM network_maps WHERE client_id = 11')->fetchColumn() === gmdate('Y-m-d H:i:s', $now + 360));
        $page = network_map_current($pdo, 1, 11, $now + 360 + 1801, true);
        nmdb_t('the page shows an old map as saved and never rebuilds it while the person waits',
            $page['state'] === 'ready' && $page['built_at'] === gmdate('Y-m-d H:i:s', $now + 360)
            && (string)$pdo->query('SELECT built_at FROM network_maps WHERE client_id = 11')->fetchColumn() === gmdate('Y-m-d H:i:s', $now + 360));
        network_map_current($pdo, 1, 11, $now + 360 + 1801);
        nmdb_t('a map older than 30 minutes is rebuilt when opened',
            (string)$pdo->query('SELECT built_at FROM network_maps WHERE client_id = 11')->fetchColumn() === gmdate('Y-m-d H:i:s', $now + 360 + 1801));
        $empty = network_map_current($pdo, 1, 12, $now);
        nmdb_t('a client with something to draw gets a map on first open', $empty['state'] === 'ready' && count($empty['map']['nodes']) === 1);
        nmdb_t('tenant 1 cannot load tenant 2\'s map', network_map_load($pdo, 1, 21) === null);
    });
    tenant_scope(2, function () use ($pdo, $now): void {
        $theirs = network_map_rebuild($pdo, 2, 21, $now);
        $json = json_encode($theirs['map']);
        nmdb_t('tenant 2 builds only its own client', str_contains($json, 'THEIR AP') && str_contains($json, 'their-printer')
            && !str_contains($json, 'FRONT-DESK') && !str_contains($json, 'Server Closet'));
        nmdb_t('tenant 2 cannot load tenant 1\'s map', network_map_load($pdo, 2, 11) === null);
    });
    // Administrators' edits: validated against the saved map, fenced on its version, tenant-scoped.
    tenant_scope(1, function () use ($pdo, $now): void {
        $version = network_map_load($pdo, 1, 11)['map_version'];
        $row = static fn(): array => $pdo->query("SELECT revision, value_json FROM network_map_edits WHERE client_id = 11 AND edit_kind = 'node_label' AND subject_key = 'agent:101'")->fetch() ?: [];
        $before = $row();
        $result = network_map_edit_handle($pdo, 1, 11, 1, 'rename', ['map_version' => (string)$version, 'node' => 'agent:101', 'label' => 'Front desk'], $now);
        $after = $row();
        nmdb_t('an edit replaces the same edit and bumps its revision', $result === ['action' => 'rename', 'written' => 1]
            && (int)$after['revision'] === (int)$before['revision'] + 1 && json_decode($after['value_json'], true) === ['label' => 'Front desk']);
        nmdb_t('an edit made against an older map version writes nothing', nmdb_throws(fn() => network_map_edit_handle($pdo, 1, 11, 1, 'hide',
            ['map_version' => (string)($version - 1), 'node' => 'agent:101'], $now)) && (int)$pdo->query("SELECT COUNT(*) FROM network_map_edits WHERE edit_kind = 'node_hidden'")->fetchColumn() === 0);
        nmdb_t('a device that is not on the saved map is refused', nmdb_throws(fn() => network_map_edit_handle($pdo, 1, 11, 1, 'hide',
            ['map_version' => (string)$version, 'node' => 'agent:201'], $now)));
        nmdb_t('another tenant\'s client is refused before anything is written', nmdb_throws(fn() => network_map_edit_handle($pdo, 1, 21, 1, 'mark_reviewed',
            ['map_version' => '1'], $now)) && (int)$pdo->query('SELECT COUNT(*) FROM network_map_edits WHERE client_id = 21')->fetchColumn() === 0);
        network_map_edit_handle($pdo, 1, 11, 1, 'save_positions', ['map_version' => (string)$version, 'positions' => '{"agent:101":[40,30]}'], $now);
        $edits = $pdo->query('SELECT * FROM network_map_edits ORDER BY id')->fetchAll();
        network_map_rebuild($pdo, 1, 11, $now + 5000);
        nmdb_t('rebuilding the map leaves every edit exactly as it was', $pdo->query('SELECT * FROM network_map_edits ORDER BY id')->fetchAll() === $edits);
        $shown = network_map_apply_edits(network_map_load($pdo, 1, 11)['map'], network_map_edits_load($pdo, 1, 11));
        $agent = array_column($shown['nodes'], null, 'key')['agent:101'];
        nmdb_t('the rebuilt map shows the person\'s name and position', $agent['name'] === 'Front desk' && $agent['auto_name'] === 'FRONT-DESK' && $agent['pos'] === [40, 30]);
        // Another client of the same tenant: it reads none of client 11's edits and can delete none of them.
        $client12 = network_map_load($pdo, 1, 12) ?? (network_map_rebuild($pdo, 1, 12, $now + 5100) ? network_map_load($pdo, 1, 12) : null);
        $edits11 = $pdo->query('SELECT * FROM network_map_edits WHERE client_id = 11 ORDER BY id')->fetchAll();
        nmdb_t('a second client of the same tenant sees none of the first client\'s edits',
            $edits11 !== [] && network_map_edits_load($pdo, 1, 12) === [] && network_map_edits_for_page($pdo, 1, 12) === []);
        $seen = null;
        network_map_edits_store($pdo, 1, 12, 1, static function (array $edits) use (&$seen, $pdo): array {
            $seen = ['edits' => $edits, 'in_transaction' => $pdo->inTransaction()];
            return [['op' => 'delete', 'kind' => 'node_label', 'subject' => 'agent:101', 'value' => null],
                ['op' => 'delete', 'kind' => 'node_position', 'subject' => 'agent:101', 'value' => null]];
        }, (int)$client12['map_version'], $now);
        nmdb_t('a delete for the second client never removes the first client\'s edits',
            $pdo->query('SELECT * FROM network_map_edits WHERE client_id = 11 ORDER BY id')->fetchAll() === $edits11);
        nmdb_t('a change is validated inside the transaction, against edits read under the map row lock',
            $seen === ['edits' => [], 'in_transaction' => true]);
    });
    tenant_scope(2, function () use ($pdo): void {
        nmdb_t('tenant 2 reads none of tenant 1\'s edits', network_map_edits_load($pdo, 2, 11) === [] && network_map_edits_for_page($pdo, 2, 11) === []);
    });
    // A saved row that cannot be used (another model version, JSON that is not a map) is overwritten,
    // never inserted again under the unique key, so the job and the page recover by themselves.
    tenant_scope(1, function () use ($pdo, $now): void {
        $version = static fn(): int => (int)$pdo->query('SELECT map_version FROM network_maps WHERE client_id = 12')->fetchColumn();
        $start = $version();
        $pdo->exec('UPDATE network_maps SET model_version = 99 WHERE client_id = 12');
        nmdb_t('a row from another model version is not read as a map', network_map_load($pdo, 1, 12) === null);
        $fixed = network_map_rebuild($pdo, 1, 12, $now + 9000);
        nmdb_t('a row from another model version is replaced in place, its version moving on',
            $fixed['saved'] === true && $version() === $start + 1 && network_map_load($pdo, 1, 12) !== null
            && (int)$pdo->query('SELECT COUNT(*) FROM network_maps WHERE client_id = 12')->fetchColumn() === 1);
        $pdo->exec("UPDATE network_maps SET map_json = JSON_OBJECT('not', 'a map') WHERE client_id = 12");
        $current = network_map_current($pdo, 1, 12, $now + 9001);
        nmdb_t('a row whose JSON is not a map is rebuilt when the map is opened', $current['state'] === 'ready'
            && $current['map_version'] === $start + 2 && ($current['map']['version'] ?? null) === MP_NETWORK_MAP_MODEL_VERSION);
    });
    // Backoff: a map whose rebuild keeps failing is not rebuilt on every page view.
    $pdo->exec("INSERT INTO clients(id,tenant_id,name) VALUES(13,1,'Third')");
    tenant_scope(1, function () use ($pdo, $now): void {
        $calls = 0;
        $broken = static function () use (&$calls): array { $calls++; throw new RuntimeException('builder failed'); };
        $failures = static fn(int $client): array => $pdo->query("SELECT rebuild_failures, rebuild_failed_at, model_version FROM network_maps WHERE client_id = $client")->fetch() ?: [];
        $t = $now + 20000;
        nmdb_t('a failed rebuild of an existing map is counted', nmdb_throws(fn() => network_map_rebuild($pdo, 1, 12, $t, $broken))
            && (int)$failures(12)['rebuild_failures'] === 1 && $failures(12)['rebuild_failed_at'] === gmdate('Y-m-d H:i:s', $t));
        $calls = 0;
        $shown = network_map_current($pdo, 1, 12, $t + 60, false, $broken);
        nmdb_t('within the backoff a page view shows the saved map and does not try again', $calls === 0 && $shown['state'] === 'ready');
        nmdb_t('after the backoff a page view tries again, and the next backoff is longer',
            nmdb_throws(fn() => network_map_current($pdo, 1, 12, $t + 301, false, $broken)) && $calls === 1
            && (int)$failures(12)['rebuild_failures'] === 2 && network_map_in_backoff($pdo, 1, 12, $t + 301 + 599)
            && !network_map_in_backoff($pdo, 1, 12, $t + 301 + 600));
        network_map_rebuild($pdo, 1, 12, $t + 1000);
        nmdb_t('a good rebuild clears the failures', (int)$failures(12)['rebuild_failures'] === 0 && $failures(12)['rebuild_failed_at'] === null);
        nmdb_t('a client whose first map fails gets an unused placeholder that carries the backoff',
            nmdb_throws(fn() => network_map_rebuild($pdo, 1, 13, $t, $broken)) && (int)$failures(13)['model_version'] === 0
            && (int)$failures(13)['rebuild_failures'] === 1 && network_map_load($pdo, 1, 13) === null);
        $calls = 0;
        nmdb_t('within that backoff the page falls back without building', network_map_current($pdo, 1, 13, $t + 60, false, $broken) === ['state' => 'unavailable'] && $calls === 0);
        $pdo->exec("INSERT INTO agents(id,tenant_id,client_id,hostname,os_name,local_ip,last_seen_at) VALUES(105,1,13,'THIRD-PC','Microsoft Windows 11 Pro','10.9.0.5',UTC_TIMESTAMP())");
        $first = network_map_rebuild($pdo, 1, 13, $t + 400);
        nmdb_t('the next good build replaces the placeholder in place', $first['saved'] === true && network_map_load($pdo, 1, 13) !== null
            && (int)$failures(13)['rebuild_failures'] === 0 && (int)$pdo->query('SELECT COUNT(*) FROM network_maps WHERE client_id = 13')->fetchColumn() === 1);
    });
    mp_test_execute_sql_file($pdo, mp_test_migration('2026-12-21_network_map_designer.sql'));
    tenant_scope(1, function () use ($pdo, $now): void {
        $pdo->exec("INSERT INTO clients(id,tenant_id,name) VALUES(14,1,'Design studio')");
        $snmp = static fn(int $port, int $extra): array => ['nodes' => [
            ['kind' => 'managed', 'id' => 'd501', 'device_id' => 501, 'name' => 'Core'],
            ['kind' => 'managed', 'id' => "d$extra", 'device_id' => $extra, 'name' => "Printer $extra"],
            ['kind' => 'unmanaged', 'id' => 'uabcdef123456', 'name' => 'Office', 'chassis_mac' => 'bc:00:00:00:00:14']],
            'edges' => [['from' => 'd501', 'to' => 'uabcdef123456', 'from_port' => ['label' => "Port $port"]]]];
        $first = network_map_rebuild($pdo, 1, 14, $now, fn() => $snmp(1, 502));
        $version = $first['map_version'];
        $save = static function (string $action, array $fields) use ($pdo, &$version, $now): array {
            return network_map_edit_handle($pdo, 1, 14, 1, $action, $fields + ['map_version' => (string)$version], $now);
        };
        $rows = static fn() => network_map_edits_load($pdo, 1, 14);
        $snapshot = static fn() => $pdo->query('SELECT * FROM network_map_edits WHERE tenant_id=1 AND client_id=14 ORDER BY id')->fetchAll();
        $shown = static fn() => network_map_apply_edits(network_map_load($pdo, 1, 14)['map'], $rows());
        $old = 'mac:bc:00:00:00:00:14';
        try {
            $added = $save('add_node', ['type' => 'switch', 'label' => 'Desk', 'x' => '40', 'y' => '90']);
            $key = $added['node'] ?? '';
            nmdb_t('add_node returns the key of the stored manual node', preg_match('/^man:[0-9a-f]{16}$/D', $key) === 1 && count($rows()) === 2);
            $save('add_link', ['from' => $key, 'to' => $old, 'note' => 'Desk cable']);
            $save('set_link_media', ['from' => $old, 'to' => 'snmp:501', 'media' => 'fiber']);
            $save('save_positions', ['positions' => [$old => [140, 220], $key => [100, 40]]]);
            $before = $snapshot();
            $pdo->exec("INSERT INTO agents(id,tenant_id,client_id,hostname) VALUES(114,1,14,'OFFICE')");
            $pdo->prepare('INSERT INTO inventory(agent_id,data_json) VALUES(114,?)')->execute([json_encode(['network' => [
                ['name' => 'Ethernet', 'mac' => 'bc:00:00:00:00:14', 'ipv4' => '10.1.1.14']]])]);
            $next = network_map_rebuild($pdo, 1, 14, $now + 600, fn() => $snmp(7, 503));
            $stale = false;
            try { $save('save_positions', ['positions' => [$key => [333, 444]]]); }
            catch (NetworkMapEditRefused $e) { $stale = $e->status === 409; }
            nmdb_t('rebuild fences a stale drop and leaves all edits byte-for-byte intact', $stale && $before === $snapshot());
            $version = $next['map_version'];
            $map = $shown(); $nodes = array_column($map['nodes'], null, 'key');
            $byClass = array_column($map['links'], null, 'class');
            $line = $byClass['reported'] ?? []; $manual = $byClass['manual'] ?? [];
            nmdb_t('a new device, a gone device and a new port preserve both positions, the manual link and the media',
                isset($nodes['snmp:503']) && ($nodes['snmp:502']['state'] ?? '') === 'not_seen'
                && ($nodes[$key]['name'] ?? '') === 'Desk' && ($nodes[$key]['pos'] ?? []) === [100, 40]
                && ($nodes['agent:114']['pos'] ?? []) === [140, 220]
                && ($manual['from'] ?? '') === 'agent:114' && ($manual['to'] ?? '') === $key
                && ($line['to_port'] ?? '') === 'Port 7' && ($line['media'] ?? '') === 'fiber'
                && ($line['key'] ?? '') !== $first['map']['links'][0]['key']);
            $save('set_link_media', ['from' => 'snmp:501', 'to' => $old, 'media' => 'copper']);
            $choices = array_values(array_filter($rows(), fn($r) => $r['kind'] === 'link_media'));
            $ends = $choices[0]['value'] ?? [];
            nmdb_t('saving through the old alias replaces the old choice with exactly one current pair',
                count($choices) === 1 && $choices[0]['subject'] === network_map_media_subject('agent:114', 'snmp:501')
                && !array_diff(['agent:114', 'snmp:501'], [$ends['from'] ?? '', $ends['to'] ?? ''])
                && (array_column($shown()['links'], 'media', 'class')['reported'] ?? '') === 'copper');
            $save('set_link_media', ['from' => 'agent:114', 'to' => 'snmp:501', 'media' => 'unknown']);
            nmdb_t('unknown removes the stored choice', !in_array('link_media', array_column($rows(), 'kind'), true));
            $save('rename', ['node' => $key, 'label' => 'Corner']);
            $save('set_type', ['node' => $key, 'type' => 'server']);
            $save('hide', ['node' => $key]);
            $remaining = array_values(array_filter($snapshot(), fn($r) => $r['subject_key'] === $old));
            $save('remove_node', ['node' => $key]);
            nmdb_t('removing a hidden manual device keeps just the other device position', count($remaining) === 1 && $snapshot() === $remaining);
            $save('set_link_media', ['from' => 'agent:114', 'to' => 'snmp:501', 'media' => 'copper']);
            $unrelated = $snapshot();
            $other = $save('add_node', ['type' => 'switch', 'label' => 'Roof', 'x' => '120', 'y' => '30'])['node'];
            $save('set_link_media', ['from' => $other, 'to' => 'agent:114', 'media' => 'fiber']);
            $save('set_link_media', ['from' => 'snmp:501', 'to' => $other, 'media' => 'wireless']);
            $mediaCount = static fn() => count(array_filter($rows(), static fn($row) => $row['kind'] === 'link_media'));
            $beforeRemoval = $mediaCount();
            $save('remove_node', ['node' => $other]);
            nmdb_t('removing a device frees both touching media choices and preserves the unrelated row unchanged',
                $beforeRemoval === 3 && $mediaCount() === 1 && $snapshot() === $unrelated);
            $save('set_link_media', ['from' => 'agent:114', 'to' => 'snmp:501', 'media' => 'unknown']);
        } catch (RuntimeException $e) {
            nmdb_t('designer edits across a rebuild: ' . $e->getMessage(), false);
        }
        // Keep two real, editable rows among the historical changes for the at-cap checks.
        $save('rename', ['node' => 'snmp:501', 'label' => 'Core before']);
        $save('hide', ['node' => 'snmp:501']);
        $fill = $pdo->prepare("INSERT INTO network_map_edits(tenant_id,client_id,edit_kind,subject_key,value_json,created_at,updated_at)
            VALUES(1,14,'node_label',?,JSON_OBJECT('label','Saved'),UTC_TIMESTAMP(),UTC_TIMESTAMP())");
        for ($i = count($snapshot()); $i < 2000; $i++) $fill->execute(["agent:" . (10000 + $i)]);
        $atCap = $snapshot();
        nmdb_t('the loader reads all 2,000 saved changes', count($rows()) === 2000);
        $blocked = false;
        try { $save('mark_reviewed', []); }
        catch (NetworkMapEditRefused $e) {
            $blocked = $e->status === 422 && $e->getMessage() === 'This map has too many changes saved. Remove some before adding more.';
        }
        nmdb_t('an extra change is refused at the cap without losing a row', $blocked && $snapshot() === $atCap);
        $otherRows = static fn(array $raw): array => array_values(array_filter($raw, fn($r) => $r['subject_key'] !== 'snmp:501'));
        $save('rename', ['node' => 'snmp:501', 'label' => 'Core after']);
        $afterRename = $snapshot();
        $labels = array_column(array_filter($rows(), fn($r) => $r['kind'] === 'node_label'), 'value', 'subject');
        nmdb_t('overwriting a label at 2,000 preserves every other device and the count',
            count($afterRename) === 2000 && ($labels['snmp:501']['label'] ?? '') === 'Core after'
            && $otherRows($afterRename) === $otherRows($atCap));
        $save('unhide', ['node' => 'snmp:501']);
        $afterDelete = $snapshot();
        nmdb_t('a delete-only change at 2,000 removes just the hidden row',
            count($afterDelete) === 1999 && $afterDelete === array_values(array_filter($afterRename,
                fn($r) => $r['edit_kind'] !== 'node_hidden' || $r['subject_key'] !== 'snmp:501')));
        $blocked = false;
        try { $save('add_node', ['type' => 'switch', 'label' => 'Overflow', 'x' => '0', 'y' => '4000']); }
        catch (NetworkMapEditRefused $e) {
            $blocked = $e->status === 422 && $e->getMessage() === 'This map has too many changes saved. Remove some before adding more.';
        }
        nmdb_t('a two-row add at 1,999 saves neither the node nor its position', $blocked && $snapshot() === $afterDelete);
        $save('mark_reviewed', []);
        nmdb_t('one new change fits after freeing a row', count($rows()) === 2000 && in_array('reviewed', array_column($rows(), 'kind'), true));
        // Simulate a restore from outside the fenced writer. No caller may mistake a prefix for the full map.
        $fill->execute(['agent:99999']);
        $overLimit = static function (callable $load): bool {
            try { $load(); return false; }
            catch (NetworkMapEditRefused $e) {
                return $e->status === 422 && $e->getMessage() === 'This map cannot be displayed because it has too many saved changes.';
            }
        };
        nmdb_t('restored edits beyond the load bound are reported instead of silently truncated',
            $overLimit($rows) && $overLimit(fn() => network_map_edits_for_page($pdo, 1, 14)) && count($snapshot()) === 2001);
        $restored = $snapshot();
        $blocked = false;
        try { $save('rename', ['node' => 'snmp:501', 'label' => 'After restore']); }
        catch (NetworkMapEditRefused $e) {
            $blocked = $e->status === 422 && $e->getMessage() === 'This map has too many saved changes to accept edits.';
        }
        nmdb_t('a save over the restored limit reports a save refusal and changes no rows',
            $blocked && !$pdo->inTransaction() && $snapshot() === $restored);
    });

    nmdb_t('a rebuild with no bound tenant is refused', nmdb_throws(fn() => network_map_rebuild($pdo, 1, 11, $now)));
    nmdb_t('a duplicate map row for one client is refused by the schema',
        nmdb_throws(fn() => $pdo->exec("INSERT INTO network_maps(tenant_id,client_id,model_version,content_sha256,map_json,created_at,built_at,changed_at)
            VALUES(1,11,1,'" . str_repeat('0', 64) . "','{}',UTC_TIMESTAMP(),UTC_TIMESTAMP(),UTC_TIMESTAMP())")));
} catch (Throwable $e) {
    $fails++; echo 'FAIL unexpected ' . get_class($e) . ': ' . $e->getMessage() . "\n";
} finally {
    if (isset($admin)) $admin->exec("DROP DATABASE IF EXISTS $quoted");
}
echo "\nnetwork map DB: $passes passed, $fails failed\n";
exit($fails === 0 ? 0 : 1);
