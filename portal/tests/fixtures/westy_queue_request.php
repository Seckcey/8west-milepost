<?php
/**
 * One request to the real public/api/assistant_queue.php in its own process, with a real PHP session and the real lock and
 * tenant binding. Sign-in and queue storage are stand-ins. Run by westy_workflow_start_lock_mysql_test.php:
 *   php westy_queue_request.php <staged portal> <session folder> <action> <tenant>
 */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }
ini_set('session.use_cookies', '0');
ini_set('session.cache_limiter', '');
session_save_path($argv[2]);
session_id('westybusyfixture');
$_SERVER['REQUEST_METHOD'] = 'POST';
$_POST = ['action' => $argv[3], 'queue_id' => 'none'];

function cfg(string $key, mixed $default = null): mixed { return $default; }
function enforce_https(): void {}
function session_start_secure(): void { if (session_status() !== PHP_SESSION_ACTIVE) session_start(); }
// Like the real one, it opens the session again whenever the signed-in person is asked for.
function current_user(): ?array { session_start_secure(); return ['id' => 9, 'role' => 'tech', 'tenant_id' => (int)$GLOBALS['argv'][4]]; }
function csrf_check(): void { session_start_secure(); }
function json_out(mixed $body, int $code = 200): void { echo $code, "\n"; exit; }
function json_err(string $message, int $code = 400): void { json_out(null, $code); }
function db(): PDO
{
    static $pdo = null;
    return $pdo ??= new PDO('mysql:host=' . getenv('MILEPOST_TEST_DB_HOST') . ';port=' . (getenv('MILEPOST_TEST_DB_PORT') ?: 3306) . ';charset=utf8mb4',
        (string)getenv('MILEPOST_TEST_DB_USER'), (string)getenv('MILEPOST_TEST_DB_PASS'), [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
}
function tenant_bind(int $tenant): void { $GLOBALS['bound_tenant'] = $tenant; }
function tenant_require(): int { return $GLOBALS['bound_tenant'] ?? current_user()['tenant_id']; }
final class WestyQueueRefused extends RuntimeException { public string $reason = 'fixture'; }
function westy_queue_installed(PDO $pdo): bool { return true; }
function westy_workflow_uuid_valid(string $id): bool { return false; }
require $argv[1] . '/lib/westy_diag_lock.php';
require $argv[1] . '/public/api/assistant_queue.php';
