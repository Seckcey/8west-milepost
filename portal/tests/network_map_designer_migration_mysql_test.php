<?php
/** Apply the designer migration twice to the original schema with all eight edit kinds in use. */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }
require_once __DIR__ . '/sql_file.php';

$host = (string)getenv('MILEPOST_TEST_DB_HOST'); $port = (int)(getenv('MILEPOST_TEST_DB_PORT') ?: 3306);
$user = (string)getenv('MILEPOST_TEST_DB_USER'); $pass = (string)getenv('MILEPOST_TEST_DB_PASS');
$base = (string)getenv('MILEPOST_TEST_DB_NAME');
$schema = $base . '_map_designer';
if ($host === '' || $user === '' || getenv('MILEPOST_TEST_DB_ALLOW_DROP') !== 'YES'
    || !preg_match('/^[a-zA-Z0-9_]*test[a-zA-Z0-9_]*$/iD', $base) || strlen($schema) > 64) {
    fwrite(STDERR, "Designer migration test requires the explicit throwaway test DB environment\n"); exit(2);
}
$quoted = chr(96) . $schema . chr(96);
$passed = 0; $failed = 0;
function nmm_t(string $name, bool $ok): void
{
    global $passed, $failed;
    if ($ok) { $passed++; echo "ok $name\n"; } else { $failed++; echo "FAIL $name\n"; }
}
try {
    $pdo = new PDO("mysql:host=$host;port=$port;charset=utf8mb4", $user, $pass, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
    $pdo->exec("DROP DATABASE IF EXISTS $quoted");
    $pdo->exec("CREATE DATABASE $quoted CHARACTER SET utf8mb4 COLLATE utf8mb4_bin");
    $pdo->exec("USE $quoted");
    foreach (['tenants', 'clients', 'users'] as $parent) {
        $pdo->exec("CREATE TABLE $parent (id INT UNSIGNED PRIMARY KEY) ENGINE=InnoDB");
        $pdo->exec("INSERT INTO $parent VALUES (1)");
    }
    mp_test_execute_sql_file($pdo, mp_test_migration('2026-11-13_network_maps.sql'));
    $old = ['node_position','node_label','node_type','node_hidden','link_decision','manual_link','layout_lock','reviewed'];
    $insert = $pdo->prepare("INSERT INTO network_map_edits(tenant_id,client_id,edit_kind,value_json,created_at,updated_at)
        VALUES(1,1,?,JSON_OBJECT(),UTC_TIMESTAMP(),UTC_TIMESTAMP())");
    foreach ($old as $kind) $insert->execute([$kind]);
    $ordinals = static fn() => array_map('intval', $pdo->query('SELECT edit_kind, edit_kind+0 FROM network_map_edits ORDER BY id')->fetchAll(PDO::FETCH_KEY_PAIR));
    $migration = mp_test_migration('2026-12-21_network_map_designer.sql');
    mp_test_execute_sql_file($pdo, $migration);
    nmm_t('all eight original edit ordinals are intact', $ordinals() === array_combine($old, range(1, 8)));
    $insert->execute(['manual_node']); $insert->execute(['link_media']);
    mp_test_execute_sql_file($pdo, $migration);
    $all = array_merge($old, ['manual_node', 'link_media']);
    $type = $pdo->query("SELECT COLUMN_TYPE FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE()
        AND TABLE_NAME='network_map_edits' AND COLUMN_NAME='edit_kind' AND IS_NULLABLE='NO'")->fetchColumn();
    nmm_t('the second run preserves all ten rows and appends only the two designer kinds',
        $ordinals() === array_combine($all, range(1, 10)) && $type === "enum('" . implode("','", $all) . "')");
} catch (Throwable $e) {
    $failed++; echo 'FAIL designer migration: ' . $e->getMessage() . "\n";
} finally {
    if (isset($pdo)) $pdo->exec("DROP DATABASE IF EXISTS $quoted");
}
echo "\nnetwork map designer migration: $passed passed, $failed failed\n";
exit($failed === 0 ? 0 : 1);
