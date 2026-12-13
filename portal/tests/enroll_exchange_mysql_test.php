<?php
/** S5 exchange through both real HTTP entry points and the disposable customer-portal schema. */
declare(strict_types=1);
define('MP_INSTALLER_ENROLLMENT_TEST_BOOTSTRAP', true);
require __DIR__.'/customer_portal_mysql_test.php';
require_once $root.'/lib/bootstrap.php';
require_once $root.'/lib/installer_delivery.php';
mp_test_execute_sql_file($p, mp_test_migration('2026-12-02_enroll_refusals.sql'));
copy(__DIR__.'/../public/api/enroll_exchange.php', $root.'/public/api/enroll_exchange.php');
$p->exec("SET time_zone='+00:00'");
$secrets = [];
$newKey = static function (?int $client = 10, int $active = 1, ?string $expiry = null) use ($p, $config, &$secrets): array {
    $value = bin2hex(random_bytes(32));
    $p->prepare('INSERT INTO enrollment_keys(client_id,key_value,is_active,expires_at) VALUES(?,?,?,?)')
        ->execute([$client,$value,$active,$expiry]);
    $id = (int)$p->lastInsertId();
    $token = mp_et_make($config['app_secret'], $id);
    array_push($secrets, $value, $token);
    return [$id, $value, $token];
};
$scan = static function (string $text) use (&$secrets): void {
    foreach ($secrets as $s) cp_check(stripos($text, $s) === false, 'row 17 response and persistent records exclude setup credentials');
};
$scanStores = static function () use ($p, $scan): void {
    foreach (['audit_log','enroll_refusals'] as $table) $scan(json_encode($p->query("SELECT * FROM $table")->fetchAll(), JSON_THROW_ON_ERROR));
};
$resetWindow = static function () use ($p, $scanStores): void {
    $scanStores();
    $p->exec('DELETE FROM enroll_refusals');
    $p->exec('DELETE FROM audit_log');
};
$one = static function (string $sql, ...$args) use ($p): ?array {
    $q = $p->prepare($sql); $q->execute($args);
    return $q->fetch(PDO::FETCH_ASSOC) ?: null;
};
$refusal = static fn(string $uid): ?array => $one('SELECT * FROM enroll_refusals WHERE agent_uid=?', $uid);
$agent = static fn(string $uid): ?array => $one('SELECT * FROM agents WHERE agent_uid=?', $uid);
$body = ['agent_uid'=>$uuid(5100), 'hostname'=>'S5 workstation', 'os_name'=>'Microsoft Windows 11',
    'os_version'=>'10', 'agent_version'=>'1.29.0'];
$listener = stream_socket_server('tcp://127.0.0.1:0');
if (!$listener) throw new RuntimeException('No loopback listener');
$address = stream_socket_get_name($listener, false);
fclose($listener);
$server = proc_open([PHP_BINARY,'-d','opcache.enable=0','-S',$address,'-t',$root.'/public'],
    [0=>['pipe','r'],1=>['file',$root.'/http.log','a'],2=>['file',$root.'/http.log','a']], $pipes);
if (!is_resource($server)) throw new RuntimeException('Could not start the exchange fixture');
fclose($pipes[0]);
$parse = static function (array $headers, string $wire) use ($scan): array {
    if (!preg_match('~^HTTP/\S+ (\d+)~', $headers[0] ?? '', $m)) throw new RuntimeException('Missing HTTP status');
    $retry = [];
    foreach ($headers as $header) if (stripos($header, 'Retry-After:') === 0) $retry[] = trim(substr($header, 12));
    $scan(implode("\r\n", $headers)."\r\n\r\n".$wire);
    return [(int)$m[1], $wire, $retry];
};
$post = static function (bool $exchange, string $credential, array $fields = [], ?string $bearer = null, string $method = 'POST',
    ?string $rawBody = null)
    use ($body, $address, $parse): array {
    $headers = ['Content-Type: application/json'];
    if ($bearer !== null) $headers[] = 'Authorization: Bearer '.$bearer;
    $presented = $exchange ? ['enroll_token'=>$credential] : ['enrollment_key'=>$credential];
    $payload = $presented + $fields + $body;
    $ctx = stream_context_create(['http'=>['method'=>$method,'header'=>$headers, 'follow_location'=>0,
        'ignore_errors'=>true, 'timeout'=>10, 'content'=>$rawBody ?? json_encode($payload, JSON_THROW_ON_ERROR)]]);
    $wire = file_get_contents('http://'.$address.($exchange ? '/api/enroll_exchange.php' : '/api/enroll.php'), false, $ctx);
    if ($wire === false) throw new RuntimeException('Missing fixture response');
    return $parse($http_response_header, $wire);
};
$error = static fn(int $status, string $message): array => [$status, json_encode(['ok'=>false,'error'=>$message]),
    $status === 410 ? ['259200'] : []];
$accepted = static function (array $reply, string $uid, int $tenant, int $client) use ($agent): string {
    $j = json_decode($reply[1], true, 16, JSON_THROW_ON_ERROR);
    $row = $agent($uid);
    cp_check($reply[0] === 200 && ($j['ok'] ?? false) === true && $reply[2] === [] && is_string($j['token'] ?? null)
        && preg_match('/^[a-f0-9]{64}$/D', $j['token']) === 1 && $row !== null
        && (int)$row['tenant_id'] === $tenant && (int)$row['client_id'] === $client
        && $row['auth_token_hash'] === hash('sha256', $j['token']), 'row 8 bearer and ownership match the committed device');
    return $j['token'];
};
try {
    for ($attempt = 0; $attempt < 150; $attempt++) {
        $probe = @stream_socket_client('tcp://'.$address, $errno, $message, .1);
        if ($probe) { fclose($probe); break; }
        usleep(20000);
    }
    cp_check($attempt < 150, 'Loopback HTTP ready');
    require __DIR__.'/enroll_exchange_http_cases.php';
    $scanStores();
} finally {
    proc_terminate($server);
    proc_close($server);
}
echo "PASS S5 exchange HTTP and MySQL ($checks checks)\n";
