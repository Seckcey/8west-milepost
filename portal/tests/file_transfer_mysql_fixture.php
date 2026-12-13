<?php
/** Disposable lab database and private portal copy. */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') exit(2);
ini_set('zend.exception_ignore_args','1');
require_once __DIR__ . '/sql_file.php';
require_once __DIR__ . '/agent_update_core_fixture.php';
require_once __DIR__ . '/lan_install_mysql_fixture.php';

function ft_same(mixed $expected, mixed $actual, string $label): void
{
    if ($expected === $actual) return;
    $flags=JSON_UNESCAPED_SLASHES|JSON_INVALID_UTF8_SUBSTITUTE|JSON_THROW_ON_ERROR;
    $describe=static function (mixed $value) use ($flags): string {
        if (is_string($value) && (preg_match('//u',$value)!==1 || preg_match('/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/',$value))) {
            return strlen($value).' bytes, SHA-256 '.hash('sha256',$value);
        }
        return json_encode($value,$flags);
    };
    throw new RuntimeException($label.': expected '.$describe($expected).', actual '.$describe($actual));
}

function ft_check(bool $ok, string $label): void
{
    ft_same(true,$ok,$label);
}

function ft_test_database(): array
{
    $host = getenv('MILEPOST_TEST_DB_HOST');
    if (!$host || !getenv('MILEPOST_TEST_DB_USER') || getenv('MILEPOST_TEST_DB_ALLOW_DROP') !== 'YES'
        || !preg_match('/\Amilepost_[a-z0-9_]*test[a-z0-9_]*\z/', (string)getenv('MILEPOST_TEST_DB_NAME'))) exit(2);
    $schema = 'milepost_transfer_test_' . bin2hex(random_bytes(6));
    $config = ['host'=>$host,'port'=>(int)(getenv('MILEPOST_TEST_DB_PORT') ?: 3306),'name'=>$schema,
        'user'=>getenv('MILEPOST_TEST_DB_USER'),'pass'=>(string)getenv('MILEPOST_TEST_DB_PASS'),'charset'=>'utf8mb4'];
    $pdo = new PDO("mysql:host=$host;port={$config['port']};charset=utf8mb4", $config['user'], $config['pass'],
        [PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION,PDO::ATTR_DEFAULT_FETCH_MODE=>PDO::FETCH_ASSOC,PDO::ATTR_EMULATE_PREPARES=>false]);
    $pdo->exec("CREATE DATABASE $schema CHARACTER SET utf8mb4 COLLATE utf8mb4_bin");
    register_shutdown_function(static function () use ($pdo,$schema): void {
        if ($pdo->inTransaction()) $pdo->rollBack();
        $pdo->exec("DROP DATABASE $schema");
    });
    $pdo->exec("USE $schema");
    $pdo->exec("SET time_zone='+00:00'");
    return [$pdo,$config];
}

function ft_test_http_start(string $root, array $options = []): string
{
    $bind = gethostbyname((string)(getenv('MILEPOST_TEST_HTTP_BIND') ?: getenv('MILEPOST_TEST_DB_HOST')));
    $packed = @inet_pton($bind);
    ft_check($packed!==false && strlen($packed)===4 && ord($packed[0])===127, 'Set a loopback HTTP fixture bind address');
    $socket = stream_socket_server("tcp://$bind:0");
    $address = stream_socket_get_name($socket, false);
    fclose($socket);
    $sink = PHP_OS_FAMILY === 'Windows' ? 'NUL' : '/dev/null';
    $server = proc_open([PHP_BINARY,'-d','display_errors=0','-d','log_errors=1','-d','error_log='.$root.'/php-errors',
<<<<<<< HEAD
        '-d','zend.exception_ignore_args=1','-d','session.save_path='.$root, ...$options,
=======
        '-d','zend.exception_ignore_args=1','-d','session.save_path='.$root,
>>>>>>> origin/main
        '-d','opcache.enable_cli=0','-S',$address,'-t',"$root/public"],
        [0=>['file',$sink,'r'],1=>['file',$sink,'a'],2=>['file',$sink,'a']], $pipes);
    ft_check(is_resource($server), 'start HTTP process');
    register_shutdown_function(static function () use ($server): void { proc_terminate($server); proc_close($server); });
    for ($i=0; $i<150; $i++) {
        $socket = @stream_socket_client("tcp://$address", $errno, $message, 0.1);
        if ($socket) { fclose($socket); return $address; }
        usleep(20000);
    }
    throw new RuntimeException('HTTP fixture failed to start');
}

function ft_test_tick(string $app): array
{
    $p=proc_open([PHP_BINARY,'-d','display_errors=0','-d','log_errors=1','-d','error_log='.$app.'/php-errors',
        "$app/cron/script_run_reconcile.php"],[0=>['pipe','r'],1=>['pipe','w'],2=>['pipe','w']],$pipes);
    fclose($pipes[0]);
    $out=stream_get_contents($pipes[1]); fclose($pipes[1]);
    $err=stream_get_contents($pipes[2]); fclose($pipes[2]);
    ft_same(0,proc_close($p),'reconcile tick exit code');
    ft_same('',$err,'reconcile tick stderr');
    ft_same('script_run_reconcile ',substr($out,0,strlen('script_run_reconcile ')),'reconcile tick output prefix');
    return json_decode(substr($out,strlen('script_run_reconcile ')),true,8,JSON_THROW_ON_ERROR);
}

function ft_test_errors(string $app): array
{
    $lines=is_file("$app/php-errors")?file("$app/php-errors",FILE_IGNORE_NEW_LINES):[];
    return array_map(static fn(string $line): string=>preg_replace('/^\[[^\]]+\] /','',$line),$lines);
}

/** Agent routes are relative to public/api/. */
function ft_test_http(string $route, int $agent = 1, ?string $body = null, array $headers = []): array
{
    global $tokens;
    if (isset($tokens[$agent])) $headers[] = 'Authorization: Bearer ' . $tokens[$agent];
    return ft_test_request("api/$route", $body === null ? 'GET' : 'POST', $body, $headers);
}

/** Paths are relative to the public directory, without a leading slash. */
function ft_test_request(string $route, string $method, ?string $body, array $headers): array
{
    global $address;
    $headers[] = 'Connection: close';
    $headers[] = 'X-Forwarded-Proto: https';
    if ($body!==null && !preg_grep('/^Content-Type:/i',$headers)) $headers[]='Content-Type: application/octet-stream';
    $options = ['method'=>$method,'header'=>implode("\r\n",$headers),
        'ignore_errors'=>true,'follow_location'=>0,'timeout'=>10];
    if ($body !== null) $options['content'] = $body;
<<<<<<< HEAD
    $response = file_get_contents("http://$address/$route", false, stream_context_create(['http'=>$options]));
=======
    $path = str_starts_with($route,'/') ? $route : "/api/$route";
    $response = file_get_contents("http://$address$path", false, stream_context_create(['http'=>$options]));
>>>>>>> origin/main
    $lines = function_exists('http_get_last_response_headers') ? http_get_last_response_headers() : ($http_response_header ?? []);
    ft_check(is_string($response) && preg_match('~^HTTP/\S+ (\d+)~',$lines[0] ?? '',$match) === 1,'receive HTTP status');
    $fields = [];
    foreach (array_slice($lines,1) as $line) {
        [$key,$value] = explode(':',$line,2);
        $fields[strtolower($key)] = trim($value);
    }
    return [(int)$match[1],$response,$fields];
}
