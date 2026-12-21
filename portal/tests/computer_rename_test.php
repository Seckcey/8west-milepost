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
require_once __DIR__ . '/../lib/audit_trail.php';
require_once __DIR__ . '/../lib/computer_head.php';
require_once __DIR__ . '/page_head_standin.php';
function e($value): string { return htmlspecialchars((string)$value, ENT_QUOTES, 'UTF-8'); }
function workspace_enabled(): bool { return true; }
function scripts_list(): array { return []; }
eval(page_head_source());
eval(render_functions_source(['mp_job_type_label']));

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
cr_test('maximum credential fits the 4096-byte envelope', function () {
    $account = str_repeat("\u{1F600}", 256);
    $password = random_bytes(256);
    $blob = cr_seal(4294967295, $account, $password);
    return strlen($blob) <= 4096 && cr_open($blob, 4294967295) === compact('account', 'password');
});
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
cr_test('a second seal uses a fresh IV and different ciphertext', function () use ($seal) {
    $first = $seal();
    $second = $seal();
    return substr($first, 0, 12) !== substr($second, 0, 12) && substr($first, 28) !== substr($second, 28);
});
foreach (['IV'=>0, 'tag'=>12, 'short'=>null, 'empty'=>null] as $kind=>$offset) {
    cr_test("invalid $kind rejected without warnings", function () use ($seal, $kind, $offset) {
        set_error_handler(static function () { throw new RuntimeException('unexpected warning'); });
        try {
            $blob = $offset === null ? str_repeat('x', $kind === 'short' ? 27 : 0) : $seal();
            if ($offset !== null) $blob[$offset] = chr(ord($blob[$offset]) ^ 1);
            return cr_open($blob, 21) === null;
        } finally {
            restore_error_handler();
        }
    });
}

$done = ['status' => 'done', 'payload' => '{"new_name":"DESK","domain":false}'];
cr_test('restart note while old name reported', fn() => cr_pending_note(['hostname' => 'OLD'], $done)
    === 'Renamed to DESK. Restart this computer to finish.');
cr_test('restart note clears after inventory catches up', fn() => cr_pending_note(['hostname' => 'desk'], $done) === null);
cr_test('no restart note for an unfinished job', fn() =>
    cr_pending_note(['hostname' => 'OLD'], ['status' => 'running'] + $done) === null);
cr_test('no restart note without history', fn() => cr_pending_note(['hostname'=>'OLD'], null) === null);
cr_test('no restart note for failed rename', fn() =>
    cr_pending_note(['hostname'=>'OLD'], ['status'=>'error'] + $done) === null);
cr_test('plain job type label', fn() => mp_job_type_label('computer_rename') === 'Rename this PC');
foreach (['computer_rename', 'computer_hostname_changed'] as $action) {
    cr_test("plain audit words for $action", fn() => preg_match('/^[A-Z][a-zA-Z ]+$/D', mp_audit_action_label($action)) === 1);
}

function cr_test_head(array $overrides, bool $admin = false): string
{
    $agent = $overrides + ['id'=>7, 'client_id'=>1, 'hostname'=>'OLD', 'display_name'=>'Reception',
        'os_name'=>'Windows 11', 'os_version'=>'', 'local_ip'=>'', 'agent_version'=>'1.36.0',
        'capabilities_json'=>'["computer_rename"]'];
    ob_start();
    try {
        mp_computer_head(['agent'=>$agent, 'platform'=>'windows', 'online'=>true, 'isAdmin'=>$admin,
            'user'=>['role'=>$admin ? 'admin' : 'tech'], 'csrf'=>'fixture', 'canRename'=>mp_agent_job_decision($agent, 'computer_rename')['ok']]);
        return ob_get_contents();
    } finally {
        ob_end_clean();
    }
}
foreach ([false=>'technician', true=>'admin'] as $admin=>$role) {
    cr_test("$role can open rename help without leaving the form", function () use ($admin) {
        $html = cr_test_head([], (bool)$admin);
        return str_contains($html, '<p class="muted small" id="rename-help">Use up to 15 letters, numbers or hyphens. The name cannot be all numbers or start or end with a hyphen.</p>')
            && preg_match('~<form id="computer-rename"[^>]*>(?:(?!</form>).)*</button>\s*<a class="mp-help-link" target="_blank" rel="noopener" href="help.php#mp-rename-computer"[^>]*>\?</a>\s*</form>~s', $html) === 1;
    });
    cr_test("$role sees the rename form and a blank password field", function () use ($admin) {
        $html = cr_test_head([], (bool)$admin);
        return str_contains($html, 'value="computer_rename"') && str_contains($html, 'name="new_name"')
            && str_contains($html, 'name="domain"') && str_contains($html, 'name="account"')
            && preg_match('/<input\b[^>]*\bname="password"[^>]*>/i', $html, $field)
            && str_contains($field[0], 'type="password"') && str_contains($field[0], 'autocomplete="off"')
            && !preg_match('/\bvalue="[^"]+"/i', $field[0]);
    });
}
cr_test('rename remains available without the catalog', function () {
    help_catalog_use_dir(__DIR__ . '/missing-help-catalog');
    try {
        $html = cr_test_head([]);
        return str_contains($html, '<form id="computer-rename"') && !str_contains($html, 'mp-rename-computer');
    } finally {
        help_catalog_use_dir(null);
    }
});
cr_test('old agent hides rename form', fn() =>
    !str_contains(cr_test_head(['agent_version'=>'1.35.9']), 'value="computer_rename"'));
cr_test('missing capability hides rename form', fn() =>
    !str_contains(cr_test_head(['capabilities_json'=>'[]']), 'value="computer_rename"'));
foreach (['domain', 'hybrid', 'workgroup', 'entra', null] as $join) {
    cr_test('domain checkbox follows ' . ($join ?? 'missing inventory'), function () use ($join) {
        $html = cr_test_head($join === null ? [] : ['rename_join'=>$join]);
        return preg_match('/<input\b[^>]*\bname="domain"[^>]*>/i', $html, $field)
            && str_contains($field[0], 'type="checkbox"')
            && (preg_match('/\schecked\b/i', $field[0]) === 1) === in_array($join, ['domain','hybrid'], true);
    });
}
cr_test('head shows a completed rename until inventory catches up', function () use ($done) {
    $text = 'Renamed to DESK. Restart this computer to finish.';
    $html = cr_test_head(['last_rename'=>$done]);
    return str_contains($html, $text)
        && preg_match('~</div>\s*<p class="cp-head-note" role="status">' . preg_quote($text, '~') . '</p>\s*<dl class="cp-facts">~', $html)
        && !str_contains(cr_test_head(['last_rename'=>$done, 'hostname'=>'DESK']), $text);
});

echo "\nComputer rename: $pass passed, $fail failed\n";
exit($fail === 0 ? 0 : 1);
