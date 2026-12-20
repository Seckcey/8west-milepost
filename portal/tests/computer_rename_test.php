<?php
/** Pure rename contracts with an ephemeral application secret. */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') exit(2);
ini_set('zend.exception_ignore_args', '1');
function cfg(string $key, mixed $default = null): mixed
{
    static $secret;
    return $key === 'app_secret' ? ($secret ??= bin2hex(random_bytes(32))) : $default;
}
require_once __DIR__ . '/../lib/computer_rename.php';
require_once __DIR__ . '/../lib/computer_rename_view.php';
require_once __DIR__ . '/../lib/capabilities.php';
require_once __DIR__ . '/../lib/computer_head.php';
require_once __DIR__ . '/page_head_standin.php';
function e($value): string { return htmlspecialchars((string)$value, ENT_QUOTES, 'UTF-8'); }
function workspace_enabled(): bool { return true; }
function scripts_list(): array { return []; }
eval(page_head_source());

$pass = $fail = 0;
function cr_test(string $label, callable $test): void
{
    global $pass, $fail;
    try {
        if ($test()) {
            $pass++;
            echo "ok   - $label\n";
            return;
        }
    } catch (Throwable $e) {
        $label .= ' (' . (preg_match('/^not implemented: cr_\w+$/D', $e->getMessage())
            ? $e->getMessage() : get_class($e)) . ')';
    }
    $fail++;
    echo "FAIL - $label\n";
}

foreach (['FRONT-DESK-2', 'pc1', 'abcdefghijklmno', 'Z'] as $name) {
    cr_test("accept name $name", fn() => cr_name_error($name, 'OLD') === null);
}
foreach (['', 'abcdefghijklmnop', '-pc', 'pc-', '12345', 'pc_1', 'pc 1', 'pc.1', 'oLd', "pc\n"] as $name) {
    cr_test('reject name ' . json_encode($name), fn() => (string)cr_name_error($name, 'OLD') !== '');
}

cr_test('dedicated rename key', fn() => hash_equals(
    hash_hkdf('sha256', cfg('app_secret'), 32, 'milepost:computer-rename:v1'), cr_key()));
$account = 'EXAMPLE\rename';
$password = random_bytes(32) . "\0\xff";
$seal = fn() => cr_seal(21, $account, $password);
cr_test('credential round trip including binary password', fn() =>
    cr_open($seal(), 21) === ['account' => $account, 'password' => $password]);
cr_test('authenticated envelope binds account and password to job', function () use ($seal, $account, $password) {
    $blob = $seal();
    $plain = openssl_decrypt(substr($blob, 28), 'aes-256-gcm', cr_key(), OPENSSL_RAW_DATA,
        substr($blob, 0, 12), substr($blob, 12, 16));
    return is_string($plain) && json_decode($plain, true) == [
        'job_id' => 21, 'account' => $account, 'password_b64' => base64_encode($password),
    ];
});
cr_test('reject flipped ciphertext byte', function () use ($seal) {
    $blob = $seal();
    $blob[28] = chr(ord($blob[28]) ^ 1);
    return cr_open($blob, 21) === null;
});
cr_test('reject another job id', fn() => cr_open($seal(), 22) === null);

$done = ['status' => 'done', 'payload' => '{"new_name":"DESK","domain":false}'];
cr_test('restart note while old name reported', fn() => cr_pending_note(['hostname' => 'OLD'], $done)
    === 'Renamed to DESK. Restart this computer to finish.');
cr_test('restart note clears after inventory catches up', fn() => cr_pending_note(['hostname' => 'desk'], $done) === null);
cr_test('no restart note for an unfinished job', fn() =>
    cr_pending_note(['hostname' => 'OLD'], ['status' => 'running'] + $done) === null);

function cr_test_head(array $overrides, bool $admin = false): string
{
    $agent = $overrides + ['id'=>7, 'client_id'=>1, 'hostname'=>'OLD', 'display_name'=>'Reception',
        'os_name'=>'Windows 11', 'os_version'=>'', 'local_ip'=>'', 'agent_version'=>'1.36.0',
        'capabilities_json'=>'["computer_rename"]'];
    ob_start();
    try {
        mp_computer_head(['agent'=>$agent, 'platform'=>'windows', 'online'=>true, 'isAdmin'=>$admin,
            'csrf'=>'fixture', 'canRename'=>mp_agent_job_decision($agent, 'computer_rename')['ok']]);
        return ob_get_contents();
    } finally {
        ob_end_clean();
    }
}
foreach ([false=>'technician', true=>'admin'] as $admin=>$role) {
    cr_test("$role sees the rename form and a blank password field", function () use ($admin) {
        $html = cr_test_head([], (bool)$admin);
        return str_contains($html, 'value="computer_rename"') && str_contains($html, 'name="new_name"')
            && str_contains($html, 'name="domain"') && str_contains($html, 'name="account"')
            && preg_match('/<input\b[^>]*\bname="password"[^>]*>/i', $html, $field)
            && str_contains($field[0], 'type="password"') && str_contains($field[0], 'autocomplete="off"')
            && !preg_match('/\bvalue="[^"]+"/i', $field[0]);
    });
}
cr_test('old agent hides rename form', fn() =>
    !str_contains(cr_test_head(['agent_version'=>'1.35.9']), 'value="computer_rename"'));
cr_test('missing capability hides rename form', fn() =>
    !str_contains(cr_test_head(['capabilities_json'=>'[]']), 'value="computer_rename"'));

echo "\nComputer rename: $pass passed, $fail failed\n";
exit($fail === 0 ? 0 : 1);
