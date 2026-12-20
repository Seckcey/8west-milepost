<?php
/** Private two-tenant portal for computer read tests. Reuse the guarded scratch database and HTTP runner. */
declare(strict_types=1);
require_once __DIR__ . '/file_transfer_mysql_fixture.php';

function computer_test_portal(array $pages, array $settings = []): array
{
    [$db, $config] = ft_test_database();
    $app = core_test_root() . '/app';
    foreach (glob(__DIR__ . '/../lib/*.php') as $file) {
        core_test_put("$app/lib/" . basename($file), file_get_contents($file));
    }
    foreach ($pages as $page) {
        core_test_put("$app/public/$page.php", file_get_contents(__DIR__ . "/../public/$page.php"));
    }
    $config = ['db' => $config, 'tenancy' => ['mode' => 'pool'], 'force_https' => true,
        'app_secret' => bin2hex(random_bytes(32))] + $settings;
    core_test_put("$app/config/config.php", '<?php return ' . var_export($config, true) . ';');

    li_test_schema($db);
    foreach (['users', 'clients', 'audit_log', 'agents'] as $table) {
        $db->exec("ALTER TABLE $table ADD tenant_id INT UNSIGNED DEFAULT 1");
    }
    $db->exec('ALTER TABLE agents ADD capabilities_json JSON');
    foreach (mp_test_sql_statements(file_get_contents(mp_test_migration('2026-08-10_phase7_t2_tenancy.sql'))) as $sql) {
        if (preg_match('/^INSERT IGNORE INTO tenants \(/im', $sql)) $db->exec($sql);
    }
    $db->exec("INSERT INTO tenants(id,slug,name) VALUES(2,'two','Two')");
    $db->exec("INSERT INTO users(id,tenant_id,username,password_hash,role) VALUES
        (1,1,'one','','admin'),(2,2,'two','','admin'),(3,1,'three','','tech')");
    $db->exec("INSERT INTO clients(id,tenant_id,name) VALUES(1,1,'One'),(2,2,'Two')");
    $insert = $db->prepare("INSERT INTO agents(id,tenant_id,client_id,agent_uid,auth_token_hash,os_name,agent_version,last_seen_at)
        VALUES(?,?,?,UUID(),?,'Windows','1.32.0',UTC_TIMESTAMP())");
    foreach ([1, 2] as $id) $insert->execute([$id, $id, $id, bin2hex(random_bytes(32))]);
    $cookies = [];
    foreach ([1, 3] as $uid) {
        $sid = bin2hex(random_bytes(16));
        $cookies[$uid] = ['Cookie: EIGHTWEST_RMM=' . $sid];
        core_test_put("$app/sess_$sid", 'uid|' . serialize($uid) . 'auth_origin|' . serialize('local'));
    }
    return [$db, $app, $cookies];
}
