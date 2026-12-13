<?php
/**
 * terminal_open.php at the request level: runs the REAL endpoint in a child process with the real
 * lib/terminal_grant.php, behind stubbed auth, tenancy, realtime and capability libraries, and
 * checks what each request is answered and which audit rows it writes.
 *
 * What matters most (Frank, 2026-11-15: only admins open the admin shell):
 *   - a technician POSTing mode=system gets 403 and NO audit row, and nothing is minted or sent;
 *   - a technician cannot record a close (403, no audit row);
 *   - non-string fields (arrays) are 400 with no PHP warning and no audit row;
 *   - a wrong typed confirmation is 400 with no audit row;
 *   - a close is accepted only for a session this person opened (a terminal_open row of theirs);
 *   - an administrator's good open audits mode=system and returns only the ticket half.
 * No database, no network. Every name here is made up.
 *
 *   php portal/tests/terminal_open_endpoint_test.php
 */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') exit(2);

$count = 0;
function term_check(bool $ok, string $why): void { global $count; if (!$ok) throw new RuntimeException($why); ++$count; }

$root = sys_get_temp_dir() . '/mp-term-open-' . bin2hex(random_bytes(8));
mkdir($root . '/public', 0700, true); mkdir($root . '/lib', 0700);
copy(__DIR__ . '/../public/terminal_open.php', $root . '/public/terminal_open.php');
copy(__DIR__ . '/../lib/terminal_grant.php', $root . '/lib/terminal_grant.php');
copy(__DIR__ . '/../lib/rt_hello.php', $root . '/lib/rt_hello.php');
require_once __DIR__ . '/page_head_standin.php';
file_put_contents($root . '/lib/render.php', "<?php\n" . render_functions_source(['agent_is_online']));
$written = ['public/terminal_open.php', 'lib/terminal_grant.php', 'lib/rt_hello.php', 'lib/render.php', 'lib/native_update.php', 'lib/auth.php', 'lib/tenancy.php', 'lib/realtime.php', 'lib/capabilities.php', 'run.php'];
register_shutdown_function(static function () use ($root, $written): void {
    foreach ($written as $file) @unlink($root . '/' . $file);
    @rmdir($root . '/public'); @rmdir($root . '/lib'); @rmdir($root);
});

file_put_contents($root . '/lib/auth.php', <<<'PHP'
<?php
function enforce_https(): void {}
function current_user(): ?array { return $GLOBALS['FX']['user']; }
function csrf_check(): void {}
function cfg(string $k, $d = null) { return $GLOBALS['FX']['cfg'][$k] ?? $d; }
function db(): object { return new class { public function prepare(string $sql): TermFakeStmt { return new TermFakeStmt($sql); } }; }
function audit(?int $u, ?int $a, string $action, string $detail = ''): void {
    $GLOBALS['T']['audits'][] = ['user' => $u, 'agent' => $a, 'action' => $action, 'detail' => $detail];
}
function json_out($data, int $code = 200): void { $GLOBALS['T']['status'] = $code; $GLOBALS['T']['body'] = $data; exit; }
function json_err(string $msg, int $code = 400): void { $GLOBALS['T']['status'] = $code; $GLOBALS['T']['body'] = ['ok' => false, 'error' => $msg]; exit; }
PHP);
file_put_contents($root . '/lib/tenancy.php', <<<'PHP'
<?php
final class TermFakeStmt {
    public array $params = [];
    public function __construct(private string $sql) {}
    public function execute(array $p): bool { $this->params = $p; $GLOBALS['T']['queries'][] = ['sql' => $this->sql, 'params' => $p]; return true; }
    public function fetch() {
        if (str_contains($this->sql, 'FROM agents')) {
            $a = $GLOBALS['FX']['agent'];
            return ($a !== null && (int)$this->params[1] === (int)$a['id']) ? $a : false;
        }
        return false;
    }
    public function fetchColumn() {
        if (str_contains($this->sql, 'FROM audit_log')) {
            // this person's terminal_open rows on this computer, oldest first; the endpoint asks for
            // the newest one whose detail ends with ' ref=<ref>' (its LIKE parameter is '% ref=<ref>')
            $suffix = substr((string)($this->params[4] ?? ''), 1);
            foreach (array_reverse($GLOBALS['FX']['open_rows']) as $detail) {
                if ($suffix !== '' && str_ends_with($detail, $suffix)) return $detail;
            }
            return false;
        }
        return false;
    }
}
function tenant_require(): int { return 5; }
function tenant_prepare($pdo, string $sql): TermFakeStmt { return new TermFakeStmt($sql); }
PHP);
file_put_contents($root . '/lib/realtime.php', <<<'PHP'
<?php
function rt_enabled(): bool { return true; }
function rt_agent_online(int $agentId, int $tenantId): bool {
    $GLOBALS['T']['presence_checked'] = true;
    return $GLOBALS['FX']['online'];
}
function rt_call(string $m, string $path, array $body = [], string $q = '', int $timeout = 0): ?array {
    $GLOBALS['T']['rt_calls'][] = ['path' => $path, 'body' => array_keys($body), 'grant_version' => substr((string)($body['grant'] ?? ''), 0, 2)];
    if ($path === '/svc-term-close') return $GLOBALS['FX']['close_ok'] ? ['ok' => true, 'closed' => true] : null;
    $res = ['ok' => true, 'opened' => true, 'sid' => 'sid-1'];
    if (($GLOBALS['FX']['ack'] ?? '') === 'good') {
        // what an agent holding the right term_key would sign for a SYSTEM shell
        $snonce = explode('.', (string)$body['grant'])[6] ?? '';
        $res += ['mode' => 'system', 'session' => 0, 'user' => '',
                 'proof' => mp_term_ack_proof(mp_term_agent_key($GLOBALS['FX']['agent']), $snonce, 'system', 0, '')];
    }
    return $res;
}
PHP);
file_put_contents($root . '/lib/capabilities.php', <<<'PHP'
<?php
function mp_agent_supports_capability(array $agent, string $cap): bool { return in_array($cap, $GLOBALS['FX']['caps'], true); }
function mp_agent_platform(array $agent): string { return $agent['os_name'] ?? 'windows'; }
PHP);
file_put_contents($root . '/run.php', <<<'PHP'
<?php
declare(strict_types=1);
set_error_handler(static function (int $no, string $msg): bool { $GLOBALS['T']['warnings'][] = $msg; return true; });
$GLOBALS['FX'] = json_decode((string)stream_get_contents(STDIN), true, 32, JSON_THROW_ON_ERROR);
$GLOBALS['T'] = ['status' => null, 'body' => null, 'audits' => [], 'rt_calls' => [], 'queries' => [], 'warnings' => []];
$_SERVER['REQUEST_METHOD'] = 'POST';
$_POST = $GLOBALS['FX']['post'];
register_shutdown_function(static function (): void { echo '__TEST_STATE__' . json_encode($GLOBALS['T']); });
require __DIR__ . '/public/terminal_open.php';
PHP);

$agent = ['id' => 42, 'hostname' => 'FRONT-DESK-01', 'display_name' => 'Front desk', 'auth_token_hash' => hash('sha256', 'synthetic-agent'), 'tenant_id' => 5];
$base = [
    'user' => ['id' => 9, 'role' => 'admin'],
    'agent' => $agent,
    'caps' => ['terminal'],
    'online' => true,
    'open_rows' => [],
    'close_ok' => true,
    'ack' => '',
    'cfg' => ['service_secret' => str_repeat('ab', 32), 'realtime' => ['enabled' => true, 'agent_ws_url' => 'wss://rt.example.test/agent']],
    'post' => [],
];
$run = static function (array $over) use ($root, $base): array {
    $fx = array_replace($base, $over);
    $pipes = [];
    $proc = proc_open([PHP_BINARY, $root . '/run.php'], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
    if (!is_resource($proc)) throw new RuntimeException('Child process unavailable');
    fwrite($pipes[0], json_encode($fx, JSON_THROW_ON_ERROR)); fclose($pipes[0]);
    $out = stream_get_contents($pipes[1]); fclose($pipes[1]); $err = stream_get_contents($pipes[2]); fclose($pipes[2]);
    proc_close($proc);
    if ($err !== '' || !str_contains($out, '__TEST_STATE__')) throw new RuntimeException('Endpoint failed: ' . $err . substr($out, -600));
    return json_decode(explode('__TEST_STATE__', $out, 2)[1], true, 32, JSON_THROW_ON_ERROR);
};
$open = ['action' => 'open', 'mode' => 'system', 'agent_id' => '42', 'confirm' => 'front-desk-01', 'cols' => '100', 'rows' => '30'];
$tech = ['user' => ['id' => 11, 'role' => 'tech']];

// A technician asking for the SYSTEM shell: 403, no audit row, nothing looked up, minted or sent.
$r = $run($tech + ['post' => $open]);
term_check($r['status'] === 403, 'a technician POSTing mode=system gets 403');
term_check($r['audits'] === [] && $r['rt_calls'] === [] && $r['queries'] === [], 'and no audit row, no lookup, no backend call');
term_check(str_contains((string)$r['body']['error'], 'Only administrators'), 'and is told only administrators can open it');

// A technician cannot record a close either.
$r = $run($tech + ['post' => ['action' => 'close', 'agent_id' => '42', 'ref' => '00000000000000aa', 'reason' => 'user_close', 'duration_secs' => '5'],
    'open_rows' => ['mode=system cols=80 rows=24 ref=00000000000000aa']]);
term_check($r['status'] === 403 && $r['audits'] === [], 'a technician close is 403 with no audit row');

// Non-string fields: 400, no "Array" warning, no audit row.
foreach (['mode', 'confirm', 'agent_id', 'action'] as $field) {
    $r = $run(['post' => [$field => ['x']] + $open]);
    term_check($r['status'] === 400 && $r['audits'] === [] && $r['warnings'] === [], "an array $field is 400 with no warning and no audit row");
}
$r = $run(['post' => ['agent_id' => '4x2'] + $open]);
term_check($r['status'] === 400 && $r['audits'] === [], 'a non-decimal agent id is 400');

// An unknown mode (the user shell is not openable yet) and a wrong typed confirmation.
$r = $run(['post' => ['mode' => 'user'] + $open]);
term_check($r['status'] === 400 && $r['audits'] === [], 'mode=user is not openable yet: 400, no audit row');
$r = $run(['post' => ['confirm' => 'FRONT-DESK-02'] + $open]);
term_check($r['status'] === 400 && $r['audits'] === [] && $r['rt_calls'] === [], 'a wrong typed confirmation is 400 with no audit row');
$r = $run(['post' => array_diff_key($open, ['confirm' => 1])]);
term_check($r['status'] === 400 && $r['audits'] === [], 'a missing confirmation is 400');

// Another tenant's or a missing computer: 404, no audit row.
$r = $run(['post' => ['agent_id' => '43'] + $open]);
term_check($r['status'] === 404 && $r['audits'] === [], 'an unknown computer is 404 with no audit row');

// Offline is answered before any audit or mint.
$r = $run(['online' => false, 'post' => $open]);
term_check($r['status'] === 409 && $r['audits'] === [] && $r['rt_calls'] === [], 'offline is 409 before any audit row');

// An administrator's good open: audited with the mode, then the backend open, then only the ticket.
$r = $run(['post' => $open]);
term_check($r['status'] === 200 && $r['body']['ok'] === true, 'an administrator opens the SYSTEM shell');
term_check(count($r['audits']) === 2 && $r['audits'][1]['action'] === 'terminal_opened' && $r['audits'][1]['detail'] === 'mode=system proof=none',
    'an older (v1) agent open is recorded as started, unsigned');
$sessionRef = (string)($r['body']['session_ref'] ?? '');
term_check($r['audits'][0]['action'] === 'terminal_open'
    && $r['audits'][0]['detail'] === 'mode=system cols=100 rows=30 ref=' . $sessionRef && $r['audits'][0]['user'] === 9 && $r['audits'][0]['agent'] === 42,
    'the open is audited first, with the mode, the geometry and the session reference');
$ticketBody = json_decode((string)base64_decode(strtr(explode('.', (string)$r['body']['ticket'])[0], '-_', '+/')), true);
term_check(preg_match('/^[a-f0-9]{16}$/', $sessionRef) === 1
    && $sessionRef === substr(hash('sha256', 'milepost-term-ref|' . $ticketBody['snonce']), 0, 16)
    && !str_contains($sessionRef, (string)$ticketBody['snonce']), 'the reference is a one-way label of this session\'s nonce');
term_check(count($r['rt_calls']) === 1 && $r['rt_calls'][0]['path'] === '/svc-term-open', 'the grant goes to the backend once');
term_check(isset($r['body']['ticket']) && !isset($r['body']['grant']), 'the browser receives the ticket, never the grant');

// Closes: only for a session this person opened.
$refA = '00000000000000aa'; $refB = '00000000000000bb';
$rows = ['mode=user cols=80 rows=24 ref=' . $refA, 'mode=system cols=80 rows=24 ref=' . $refB];   // B is the later open
$close = ['action' => 'close', 'agent_id' => '42', 'ref' => $refB, 'reason' => 'user_close', 'duration_secs' => '61'];
$r = $run(['post' => $close, 'open_rows' => []]);
term_check($r['status'] === 409 && $r['audits'] === [], 'a close with no open session of theirs is 409 with no audit row');
$r = $run(['post' => ['ref' => '00000000000000cc'] + $close, 'open_rows' => $rows]);
term_check($r['status'] === 409 && $r['audits'] === [], 'a close naming a session that is not theirs is 409, even when they have other sessions');
foreach ([['x'], 'not-a-ref', '00000000000000A', '%'] as $bad) {
    $r = $run(['post' => ['ref' => $bad] + $close, 'open_rows' => $rows]);
    term_check($r['status'] === 400 && $r['audits'] === [] && $r['warnings'] === [], 'a malformed session reference is 400 with no audit row');
}
$r = $run(['post' => array_diff_key($close, ['ref' => 1]), 'open_rows' => $rows]);
term_check($r['status'] === 400 && $r['audits'] === [], 'a close with no session reference is 400');
$r = $run(['post' => $close, 'open_rows' => $rows]);
term_check($r['status'] === 200 && count($r['audits']) === 1 && $r['audits'][0]['action'] === 'terminal_close'
    && $r['audits'][0]['detail'] === 'mode=system reason=user_close duration=61', 'a close of their own session is audited, with the mode of that open');
$r = $run(['post' => ['ref' => $refA] + $close, 'open_rows' => $rows]);
term_check($r['audits'][0]['detail'] === 'mode=user reason=user_close duration=61', 'the mode is that of the session named, not of the latest open');
$r = $run(['post' => ['mode' => 'user'] + $close, 'open_rows' => $rows]);
term_check($r['audits'][0]['detail'] === 'mode=system reason=user_close duration=61', 'the close mode comes from the open row, never from the browser');
$q = end($r['queries']);
term_check(str_contains($q['sql'], 'FROM audit_log') && str_contains($q['sql'], 'tenant_id = ?') && str_contains($q['sql'], 'user_id = ?')
    && str_contains($q['sql'], 'detail LIKE ?') && $q['params'][0] === 5 && $q['params'][1] === 9 && $q['params'][2] === 42
    && $q['params'][4] === '% ref=' . $refB, 'the session check is tenant-, user-, computer- and session-scoped');
$r = $run(['post' => ['reason' => ['x']] + $close, 'open_rows' => $rows]);
term_check($r['status'] === 200 && $r['audits'][0]['detail'] === 'mode=system reason=error duration=61' && $r['warnings'] === [], 'an array reason is recorded as error, with no warning');

// Grant v2: only with terminal.key_secret set AND the agent's stored terminal_v2 capability.
$seed = implode('-', ['synthetic', 'terminal', 'seed', 'for', 'this', 'test', 'only', '0001']);   // assembled: not a real value
$rotatedAgent = ['capabilities_json' => '["terminal","terminal_v2","token_rotated_v2"]'] + $agent;
$v2 = ['caps' => ['terminal', 'terminal_v2'], 'agent' => $rotatedAgent, 'cfg' => ['terminal' => ['key_secret' => $seed]] + $base['cfg']];
$r = $run(['agent' => $agent] + $v2 + ['post' => $open, 'ack' => 'good']);
term_check($r['status'] === 200 && $r['rt_calls'][0]['grant_version'] === 'v1',
    'with the secret set but no rotation marker (its token may have reached the RT backend), only v1');
$r = $run(['caps' => ['terminal', 'terminal_v2'], 'post' => $open]);
term_check($r['status'] === 200 && $r['rt_calls'][0]['grant_version'] === 'v1', 'with no key secret, even a terminal_v2 agent gets only v1');
$r = $run($v2 + ['post' => $open, 'ack' => 'good']);
term_check($r['status'] === 200 && $r['rt_calls'][0]['grant_version'] === 'v2', 'with the secret set, a terminal_v2 agent gets v2');
term_check(end($r['audits'])['action'] === 'terminal_opened' && end($r['audits'])['detail'] === 'mode=system proof=signed', 'a signed answer is audited as proof=signed');
$r = $run($v2 + ['post' => $open, 'ack' => '']);
term_check($r['status'] === 502 && !isset($r['body']['ticket']), 'an unsigned answer to a v2 open: 502, no ticket');
term_check(count($r['rt_calls']) === 2 && $r['rt_calls'][1]['path'] === '/svc-term-close', 'and the session is closed on the backend');
term_check(array_column($r['audits'], 'action') === ['terminal_open', 'terminal_close'] && $r['audits'][1]['detail'] === 'mode=system reason=ack_invalid duration=0',
    'and the close is audited as ack_invalid');
$r = $run($v2 + ['post' => $open, 'ack' => '', 'close_ok' => false]);
term_check(array_column($r['audits'], 'action') === ['terminal_open', 'terminal_close', 'terminal_close_unconfirmed'], 'a close the backend did not confirm is recorded');

require_once __DIR__ . '/../lib/terminal_grant.php';
require_once __DIR__ . '/../lib/rt_hello.php';
file_put_contents($root . '/lib/native_update.php', <<<'PHP'
<?php
final class MpNativeAuthority {
    public static function linuxTerminal(string $payload, array $authority, string $portalRoot): string {
        $GLOBALS['T']['sign_attempts'] = 1;
        throw new Error('test-only signer detail');
    }
}
PHP);
$kid = mp_term_key_id(mp_term_key_hex($seed, 42, $agent['auth_token_hash']));
$linuxCaps = ['linux_realtime_ws', 'linux_terminal', 'linux_terminal_key', 'token_rotated_v2', MP_LINUX_TERM_KEY_RECEIPT . $kid];
$linux = ['agent' => ['os_name' => 'linux', 'capabilities_json' => json_encode($linuxCaps)] + $agent,
    'caps' => $linuxCaps, 'cfg' => $v2['cfg']];
$cfg = $linux['cfg'];
$checkRefusal = static function (array $r, string $text, string $case): void {
    term_check($r['status'] === 409 && $r['body'] === ['ok' => false, 'error' => $text], $case);
    term_check($r['warnings'] === [] && $r['audits'] === [] && $r['rt_calls'] === []
        && !isset($r['presence_checked']) && !isset($r['sign_attempts']), "$case: no warnings, audit, presence, signing or dispatch");
    term_check(count($r['queries']) === 1 && str_contains($r['queries'][0]['sql'], 'FROM agents')
        && $r['queries'][0]['params'] === [5, 42, 5], "$case: only the scoped computer lookup");
};
foreach ([false, 0, '0', 'false', null, '', 'off', 'no', 'FALSE', 'TRUE', 2, []] as $off) {
    $cfg['terminal']['linux_enabled'] = $off;
    $r = $run(['cfg' => $cfg, 'post' => $open] + $linux);
    $checkRefusal($r, "Terminal: switched off for Linux computers in this portal's settings.", 'the Linux switch takes priority');
}
foreach ([true, 1, '1', 'true'] as $on) {
    $cfg['terminal']['linux_enabled'] = $on;
    $r = $run(['cfg' => $cfg, 'post' => $open] + $linux);
    term_check(($r['sign_attempts'] ?? 0) === 1, 'explicit on values keep Linux signing enabled');
}
$cfg['terminal']['linux_enabled'] = false;
$r = $run(['cfg' => $cfg, 'post' => $open, 'ack' => 'good'] + $v2);
term_check($r['status'] === 200 && $r['rt_calls'][0]['grant_version'] === 'v2', 'the Linux switch leaves Windows opens available');

$r = $run($linux + ['post' => ['mode' => 'user'] + $open]);
term_check($r['status'] === 400 && str_contains($r['body']['error'], 'shell')
    && $r['audits'] === [] && $r['rt_calls'] === [] && !isset($r['sign_attempts']),
    'a Linux user-shell request is refused before audit, signing or dispatch');
$offline = 'Terminal: this computer is offline. The terminal is available when it checks in again.';
foreach ([
    ['missing version', [], 'Terminal: needs Milepost agent 0.3.0 or later. This computer has not reported its version. Update the agent, then check again after its next check-in.'],
    ['old agent', ['agent_version'=>'0.2.4'], 'Terminal: needs Milepost agent 0.3.0 or later. This computer has 0.2.4. Update the agent, then check again after its next check-in.'],
    ['never seen', ['agent_version'=>'0.3.0'], $offline],
    ['stale heartbeat', ['agent_version'=>'0.3.0', 'last_seen_at'=>gmdate('Y-m-d H:i:s', time() - 600)], $offline],
    ['turned off', ['agent_version'=>'0.3.0', 'last_seen_at'=>gmdate('Y-m-d H:i:s')],
        'Terminal: turned off on this computer. The computer\'s owner controls this. To turn it on, someone with root access on the computer sets "allow_terminal": true in /etc/milepost-agent/terminal-policy.json. The terminal is offered here a few minutes later.'],
] as [$case, $fields, $expected]) {
    $caps = ['linux_realtime_ws'];
    if ($case === 'turned off') $caps[] = 'linux_terminal_off';
    $row = $fields + ['heartbeat_secs'=>60, 'capabilities_json'=>json_encode($caps)] + $linux['agent'];
    $checkRefusal($run(['agent'=>$row, 'caps'=>$caps, 'post'=>$open] + $linux), $expected, $case);
}
$r = $run(['agent' => ['capabilities_json' => '["token_rotated_v2"]'] + $linux['agent'], 'post' => $open] + $linux);
term_check($r['status'] === 409 && str_contains($r['body']['error'], 'next check-in'), 'a missing key receipt tells the administrator when to retry');
$r = $run($linux + ['post' => $open]);
term_check(($r['sign_attempts'] ?? 0) === 1 && $r['status'] === 503 && $r['warnings'] === [] && $r['rt_calls'] === []
    && $r['body'] === ['ok' => false, 'error' => 'Terminal signing is unavailable. Ask your portal administrator to check the signing configuration.'],
    'a non-Runtime signer error returns only a plain refusal before dispatch');
term_check(array_column($r['audits'], 'action') === ['terminal_open', 'terminal_close']
    && $r['audits'][1]['detail'] === 'mode=system reason=error duration=0', 'the failed Linux mint closes exactly its open audit pair');

echo "Terminal open endpoint: $count checks passed\n";
