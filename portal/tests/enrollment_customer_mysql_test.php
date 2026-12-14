<?php
/** Actual enrollment endpoint, bootstrap, UID lock and audit writer; isolated synthetic MySQL. */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') exit(2);
$host = getenv('MILEPOST_TEST_DB_HOST'); $base = getenv('MILEPOST_TEST_DB_NAME');
if (!$host || !preg_match('/^milepost_[a-z0-9_]*test[a-z0-9_]*$/', (string)$base)
    || getenv('MILEPOST_TEST_DB_ALLOW_DROP') !== 'YES') exit(2);
$schema = $base . '_enroll_' . bin2hex(random_bytes(3));
$root = sys_get_temp_dir() . '/mp-enroll-' . bin2hex(random_bytes(6));
mkdir($root . '/lib', 0700, true); mkdir($root . '/config', 0700, true); mkdir($root . '/public/api', 0700, true);
foreach (glob(__DIR__ . '/../lib/*.php') as $file) copy($file, $root . '/lib/' . basename($file));
copy(__DIR__ . '/../public/api/enroll.php', $root . '/public/api/enroll.php');
$config = ['db' => ['host' => $host, 'port' => (int)(getenv('MILEPOST_TEST_DB_PORT') ?: 3306),
    'name' => $schema, 'user' => getenv('MILEPOST_TEST_DB_USER'), 'pass' => getenv('MILEPOST_TEST_DB_PASS') ?: '',
    'charset' => 'utf8mb4'], 'tenancy' => ['mode' => 'pool'], 'force_https' => false];
file_put_contents($root . '/config/config.php', '<?php return ' . var_export($config, true) . ';');
$p = new PDO('mysql:host=' . $host . ';port=' . $config['db']['port'], $config['db']['user'], $config['db']['pass'],
    [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]);
$p->exec('CREATE DATABASE `' . $schema . '`');
register_shutdown_function(static function () use ($p, $schema, $root): void {
    $p->exec('DROP DATABASE IF EXISTS `' . $schema . '`');
    foreach (glob($root . '/lib/*') as $file) unlink($file);
    unlink($root . '/public/api/enroll.php'); unlink($root . '/config/config.php');
    rmdir($root . '/public/api'); rmdir($root . '/public'); rmdir($root . '/config'); rmdir($root . '/lib'); rmdir($root);
});
$p->exec('USE `' . $schema . '`');
foreach ([
    'CREATE TABLE tenants (id INT PRIMARY KEY,slug VARCHAR(40),status VARCHAR(20))',
    'CREATE TABLE clients (id INT PRIMARY KEY,tenant_id INT,name VARCHAR(128),notes TEXT)',
    'CREATE TABLE enrollment_keys (id INT PRIMARY KEY,client_id INT,key_value CHAR(64),is_active INT DEFAULT 1,
        expires_at DATETIME NULL,site VARCHAR(128) DEFAULT "",tags VARCHAR(255) DEFAULT "",name_prefix VARCHAR(32) DEFAULT "",use_count INT DEFAULT 0)',
    'CREATE TABLE agents (id INT PRIMARY KEY AUTO_INCREMENT,tenant_id INT,client_id INT NULL,agent_uid CHAR(36) UNIQUE,
        auth_token_hash CHAR(64),hostname VARCHAR(128),display_name VARCHAR(128) DEFAULT "",site VARCHAR(128) DEFAULT "",tags VARCHAR(255) DEFAULT "",
        os_name VARCHAR(128),os_version VARCHAR(64),agent_version VARCHAR(32),target_version VARCHAR(32) NULL,
        capabilities_json JSON NULL,rustdesk_status_json JSON NULL,is_archived INT DEFAULT 0,last_seen_at DATETIME,heartbeat_secs INT DEFAULT 60)',
    'CREATE TABLE audit_log (id INT PRIMARY KEY AUTO_INCREMENT,tenant_id INT NULL,user_id INT NULL,agent_id INT NULL,
        action VARCHAR(64),detail TEXT,ip VARCHAR(45),created_at DATETIME DEFAULT CURRENT_TIMESTAMP)',
    'CREATE TABLE inventory (agent_id INT PRIMARY KEY,updated_at DATETIME)',
] as $sql) $p->exec($sql . ' ENGINE=InnoDB');
$p->exec("INSERT INTO tenants VALUES (1,'8west','active'),(2,'other','active');
    INSERT INTO clients VALUES (10,1,'First customer',''),(11,1,'Another customer',''),(20,2,'Other MSP customer','');
    INSERT INTO enrollment_keys (id,client_id,key_value) VALUES (101,10,REPEAT('a',64)),(102,11,REPEAT('b',64)),(201,20,REPEAT('c',64));");
$uid = static fn(int $n): string => sprintf('00000000-0000-4000-8000-%012d', $n);
$insert = $p->prepare('INSERT INTO agents (id,tenant_id,client_id,agent_uid,auth_token_hash,capabilities_json,rustdesk_status_json) VALUES (?,?,?,?,?, ?,?)');
foreach ([[1,1,10],[2,2,20],[3,1,null]] as [$id,$tid,$cid]) $insert->execute([$id,$tid,$cid,$uid($id),str_repeat('f',64),'["powershell_jobs"]','{"state":"old"}']);
$checks = 0;
function enroll_check(bool $ok, string $message): void { global $checks; if (!$ok) throw new RuntimeException($message); $checks++; }
function enroll_request(string $root, string $key, string $uid): array
{
    $proc = proc_open([PHP_BINARY, __DIR__ . '/run_page.php', $root . '/public/api/enroll.php',
        base64_encode(json_encode(['method'=>'POST'], JSON_THROW_ON_ERROR))],
        [0=>['pipe','r'],1=>['pipe','w'],2=>['pipe','w']], $pipes);
    if (!is_resource($proc)) throw new RuntimeException('Enrollment process unavailable');
    fwrite($pipes[0], json_encode(['enrollment_key'=>$key,'agent_uid'=>$uid,'hostname'=>'Synthetic computer',
        'os_name'=>'Windows 11','os_version'=>'test','agent_version'=>'1.24.0'], JSON_THROW_ON_ERROR));
    fclose($pipes[0]); $output = stream_get_contents($pipes[1]); fclose($pipes[1]);
    $errors = stream_get_contents($pipes[2]); fclose($pipes[2]); $exit = proc_close($proc);
    if ($exit !== 0 || $errors !== '') throw new RuntimeException('Enrollment endpoint emitted a runtime error');
    return json_decode($output, true, 512, JSON_THROW_ON_ERROR);
}
$key = str_repeat('a',64);
$response = enroll_request($root, $key, $uid(4));
$new = $p->query('SELECT * FROM agents WHERE agent_uid="' . $uid(4) . '"')->fetch();
enroll_check(($response['ok'] ?? false) && $new && (int)$new['client_id'] === 10, 'new computer enrolled under exact customer');
enroll_check(hash_equals($new['auth_token_hash'], hash('sha256', $response['token'])), 'returned credential matches committed computer');
$receipt = $p->query("SELECT * FROM audit_log WHERE action='enrollment_receipt'")->fetch();
enroll_check((int)$receipt['tenant_id'] === 1 && (int)$receipt['agent_id'] === (int)$new['id']
    && $receipt['detail'] === 'v1 key=101 client=10', 'receipt records exact non-secret link and customer');
enroll_check(!str_contains($receipt['detail'], $key) && !str_contains($receipt['detail'], $response['token']), 'receipt does not disclose credentials');
$originalHash = $new['auth_token_hash'];
$response = enroll_request($root, $key, $uid(4));
$currentHash = $p->query('SELECT auth_token_hash FROM agents WHERE id=' . $new['id'])->fetchColumn();
enroll_check(($response['ok'] ?? false) && $currentHash !== $originalHash
    && (int)$p->query('SELECT COUNT(*) FROM agents')->fetchColumn() === 4, 'same-customer reinstall rotates one existing identity');
$uses = (int)$p->query('SELECT use_count FROM enrollment_keys WHERE id=101')->fetchColumn();
$receiptCount = (int)$p->query("SELECT COUNT(*) FROM audit_log WHERE action='enrollment_receipt'")->fetchColumn();
$response = enroll_request($root, str_repeat('b',64), $uid(4));
enroll_check(($response['ok'] ?? true) === false && !isset($response['token']), 'same-MSP wrong-customer key refuses enrollment');
enroll_check($p->query('SELECT auth_token_hash FROM agents WHERE id=' . $new['id'])->fetchColumn() === $currentHash
    && (int)$p->query('SELECT use_count FROM enrollment_keys WHERE id=102')->fetchColumn() === 0
    && (int)$p->query("SELECT COUNT(*) FROM audit_log WHERE action='enrollment_receipt'")->fetchColumn() === $receiptCount,
    'wrong-customer refusal preserves credential, key uses and receipts');
$response = enroll_request($root, str_repeat('c',64), $uid(4));
enroll_check(($response['ok'] ?? true) === false && !isset($response['token'])
    && $p->query('SELECT auth_token_hash FROM agents WHERE id=' . $new['id'])->fetchColumn() === $currentHash,
    'foreign-MSP key cannot rotate an existing credential');
$response = enroll_request($root, $key, $uid(1));
$old = $p->query('SELECT * FROM agents WHERE id=1')->fetch();
enroll_check(($response['ok'] ?? false) && json_decode($old['capabilities_json'], true) === ['key_changed'] && $old['rustdesk_status_json'] === null,
    'existing customer computer reenrolls while clearing previous installation facts');
$response = enroll_request($root, $key, $uid(3));
enroll_check(($response['ok'] ?? false) && (int)$p->query('SELECT client_id FROM agents WHERE id=3')->fetchColumn() === 10,
    'unassigned owned computer can join this customer');
require $root . '/lib/tenancy.php'; require $root . '/lib/enrollment_evidence.php'; tenant_bind(1);
$receipts = mp_enrollment_receipts($p,1,10,101);
enroll_check(count($receipts) === 3 && count(array_unique(array_column($receipts,'agent_id'))) === 3,
    'actual committed receipts expose only each current enrollment generation');
enroll_check(mp_enrollment_receipts($p,1,11,102) === [] && mp_enrollment_receipts($p,1,20,201) === [],
    'another customer or tenant cannot see these receipts');
$uses = (int)$p->query('SELECT use_count FROM enrollment_keys WHERE id=101')->fetchColumn();
$auditCount = (int)$p->query('SELECT COUNT(*) FROM audit_log')->fetchColumn();
$p->exec("CREATE TRIGGER refuse_receipt BEFORE INSERT ON audit_log FOR EACH ROW BEGIN
    IF NEW.action='enrollment_receipt' THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='fixture receipt refusal'; END IF; END");
$response = enroll_request($root, $key, $uid(5));
enroll_check(($response['ok'] ?? true) === false && !isset($response['token'])
    && (int)$p->query('SELECT COUNT(*) FROM agents')->fetchColumn() === 4, 'receipt failure rolls back new identity and withholds credential');
$response = enroll_request($root, $key, $uid(4));
enroll_check(($response['ok'] ?? true) === false && !isset($response['token'])
    && $p->query('SELECT auth_token_hash FROM agents WHERE id=' . $new['id'])->fetchColumn() === $currentHash,
    'receipt failure rolls back credential rotation');
enroll_check((int)$p->query('SELECT use_count FROM enrollment_keys WHERE id=101')->fetchColumn() === $uses
    && (int)$p->query('SELECT COUNT(*) FROM audit_log')->fetchColumn() === $auditCount,
    'receipt failure rolls back link usage and preceding enrollment audit');
echo "PASS enrollment endpoint MySQL: $checks checks\n";
