<?php
/** MySQL assigns ENUM ordinals by declaration order. Compare the complete ordered definitions. */
declare(strict_types=1);
require_once __DIR__ . '/file_transfer_mysql_fixture.php';

[$db] = ft_test_database();
li_test_schema($db);
$fresh = $db->query('SHOW CREATE TABLE computer_rename_secrets')->fetchColumn(1);
$db->exec('DROP TABLE computer_rename_secrets');
mp_test_execute_sql_file($db, mp_test_migration('2026-12-10_file_transfers.sql'));
$column = static fn() => $db->query("SHOW COLUMNS FROM jobs LIKE 'job_type'")->fetch();
$before = $column();
$migration = mp_test_migration('2026-12-22_computer_rename.sql');
mp_test_execute_sql_file($db, $migration);
ft_same(substr($before['Type'], 0, -1) . ",'computer_rename')", $column()['Type'], 'all historical ordinals preserved');
$ddl = static fn() => $db->query('SHOW CREATE TABLE computer_rename_secrets')->fetchColumn(1);
$first = $ddl();
ft_same($fresh, $first, 'fresh bootstrap and upgraded credential storage match');
mp_test_execute_sql_file($db, $migration);
$after = $column();
ft_same(substr($before['Type'], 0, -1) . ",'computer_rename')", $after['Type'], 'append only once');
ft_same('powershell', $after['Default'], 'unchanged default');
ft_same($first, $ddl(), 'rerun preserves table definition');
$fields = $db->query('SHOW COLUMNS FROM computer_rename_secrets')->fetchAll(PDO::FETCH_UNIQUE | PDO::FETCH_ASSOC);
foreach (['job_id'=>'int unsigned', 'tenant_id'=>'int unsigned', 'secret_enc'=>'varbinary(4096)', 'created_at'=>'datetime'] as $key=>$type) {
    ft_same($type, $fields[$key]['Type'], "column type for $key");
    ft_same('NO', $fields[$key]['Null'], "required $key");
}
ft_same('PRI', $fields['job_id']['Key'], 'job is primary key');
ft_same('CASCADE', $db->query("SELECT DELETE_RULE FROM information_schema.REFERENTIAL_CONSTRAINTS
    WHERE CONSTRAINT_SCHEMA=DATABASE() AND CONSTRAINT_NAME='fk_computer_rename_secrets_job_id'
      AND TABLE_NAME='computer_rename_secrets' AND REFERENCED_TABLE_NAME='jobs'")->fetchColumn(), 'named cascade');
echo "Computer rename migration tests passed\n";
