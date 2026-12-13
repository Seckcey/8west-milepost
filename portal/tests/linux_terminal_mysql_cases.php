<?php
/** Cases for the disposable rt_hello_mysql_test.php schema. Only the realtime peer and page chrome are stand-ins. */
declare(strict_types=1);
if (PHP_SAPI !== 'cli' || !isset($p, $linuxId, $root, $linuxKid)) exit(2);

$config['terminal'] = ['key_secret'=>$termSeed];
$config['realtime'] = ['enabled'=>true, 'agent_ws_url'=>'wss://rt.8westit.com/agent'];
$config['service_secret'] = bin2hex(random_bytes(32));
au_config_save();
$missingReport = rth_beat($linuxToken, ['agent_version'=>'0.3.0']);
au_check(!isset($missingReport['realtime_url']), 'Linux needs a current transport advertisement to receive the WebSocket address');
$r = rth_beat($linuxToken, ['terminal_key_id'=>$linuxKid] + $linuxBeat);
au_check(($r['realtime_url'] ?? null) === $config['realtime']['agent_ws_url'], 'the authenticated Linux heartbeat advertises the terminal transport');
// Render the real computer page before replacing the picker chrome and realtime peer.
require_once $root.'/lib/render.php';
require_once $root.'/lib/native_workspace.php';
$savedConfig = $GLOBALS['CONFIG'];
$GLOBALS['CONFIG'] = $config;
$computer = au_agent($linuxId) + ['local_ip'=>'', 'client_name'=>'Fixture'];
au_check(agent_is_online($computer), 'the ready Linux computer is online');
foreach ([['linux_enabled'=>false], []] as $settings) {
    $GLOBALS['CONFIG']['terminal'] = $settings + $config['terminal'];
    ob_start();
    mp_native_workspace(['agent'=>$computer, 'user'=>['id'=>7, 'role'=>'admin'], 'csrf'=>'fixture', 'tab'=>'overview',
        'snapshot'=>null, 'inventory'=>[], 'history'=>[], 'flash'=>null, 'unavailable'=>false, 'openAlerts'=>[],
        'healthPreview'=>[], 'previewKey'=>'', 'advice'=>null]);
    $page = ob_get_clean();
    au_check(str_contains($page, 'href="terminal.php#computer-'.$linuxId.'">Open terminal</a>') === ($settings === []),
        'the administrator link disappears when disabled and returns when the switch is absent');
}
$GLOBALS['CONFIG'] = $savedConfig;
foreach (['terminal', 'terminal_open', 'agent'] as $page) copy(__DIR__.'/../public/'.$page.'.php', $root.'/public/'.$page.'.php');
file_put_contents($root.'/lib/realtime.php', <<<'PHP'
<?php
function rt_enabled(): bool { return true; }
function rt_agent_ws_url(): string { return ''; }
function rt_presence(array $ids, int $tenant): array { return array_fill_keys($ids, ['online'=>true]); }
function rt_agent_online(int $id, int $tenant): bool {
    if (getenv('MP_TEST_BEFORE_PRESENCE') === '1') throw new RuntimeException('Forbidden request reached presence');
    return true;
}
function rt_call(string $method, string $path, array $body, string $query = '', int $timeout = 0): array {
    if ($path === '/svc-term-close') return ['ok'=>true, 'closed'=>true];
    if ($path !== '/svc-term-open' || getenv('MP_TEST_NO_OPEN') === '1') throw new RuntimeException('Unexpected service call');
    $stmt = db()->prepare('SELECT * FROM agents WHERE id=? AND tenant_id=?');
    $stmt->execute([$body['agent_id'], tenant_require()]);
    $key = mp_term_agent_key($stmt->fetch());
    $pub = base64_decode(cfg('native_agent_management')['update_public_key'], true);
    $grant = mp_term_verify_grant_v3($key, $pub, $body['grant'], $body['agent_id'], time());
    if ($grant === null || $grant['tenant_id'] !== tenant_require() || $grant['user_id'] !== (int)current_user()['id']) {
        throw new RuntimeException('Invalid grant or principal binding');
    }
    $proof = mp_term_ack_proof($key, $grant['snonce'], 'system', 0, '');
    return ['ok'=>true, 'sid'=>'test-session', 'mode'=>'system', 'session'=>0, 'user'=>'',
        'proof'=>getenv('MP_TEST_BAD_ACK') === '1' ? str_repeat('0',64) : $proof];
}
PHP);
$session = ['uid'=>7, 'csrf'=>'fixture'];
$post = ['csrf'=>'fixture', 'action'=>'open', 'mode'=>'system', 'agent_id'=>(string)$linuxId, 'confirm'=>'Synthetic 0.3.0'];
$openLinux = static fn(array $fields = [], array $env = [], int $uid = 7) => au_page('terminal_open.php',
    ['method'=>'POST', 'session'=>['uid'=>$uid] + $session, 'post'=>$fields + $post, 'env'=>$env]);
$setCaps = static function (int $id, array $caps) use ($p): void {
    $p->prepare('UPDATE agents SET capabilities_json=? WHERE id=?')->execute([json_encode($caps), $id]);
};
$ready = rth_caps($linuxId);
// Capture the status separately so any extra bytes in the JSON fail the comparison.
file_put_contents($root.'/public/refused_open.php', <<<'PHP'
<?php
register_shutdown_function(static function () {
    if (!in_array(realpath(__DIR__.'/../lib/render.php'), get_included_files(), true)) throw new RuntimeException('Missing render.php');
    echo "\n" . http_response_code();
});
require __DIR__.'/terminal_open.php';
PHP);
$setCaps($linuxId, ['linux_terminal_off']);
$refusedOpen = au_page('refused_open.php', ['method'=>'POST', 'session'=>$session, 'post'=>$post, 'env'=>['MP_TEST_BEFORE_PRESENCE'=>'1']]);
$turnedOff = 'Terminal: turned off on this computer. The computer\'s owner controls this. To turn it on, someone with root access on the computer sets "allow_terminal": true in /etc/milepost-agent/terminal-policy.json. The terminal is offered here a few minutes later.';
au_check($refusedOpen === json_encode(['ok'=>false, 'error'=>$turnedOff], JSON_UNESCAPED_SLASHES) . "\n409",
    'the real render library leaves the refused open response clean and unchanged');
$setCaps($linuxId, $ready);

file_put_contents($root.'/lib/render.php', <<<'PHP'
<?php
require_once __DIR__.'/auth.php';
require_once __DIR__.'/capabilities.php';
const MP_ASSET_VER = 'test';
function layout_header(...$args): void {}
function layout_footer(): void {}
PHP);
require_once __DIR__ . '/page_head_standin.php';
file_put_contents($root.'/lib/render.php', "\n" . page_head_source() . render_functions_source(['agent_is_online', 'time_ago', 'workspace_enabled']), FILE_APPEND);
file_put_contents($root.'/lib/help_page.php', '<?php function mp_help_link(...$args): string { return ""; }');
$config['terminal']['linux_enabled'] = false; au_config_save();
$r = $openLinux([], ['MP_TEST_BEFORE_PRESENCE'=>'1']);
au_check(empty($r['ok']) && !isset($r['ticket']) && rth_audits($linuxId, 'terminal_open') === []
    && rth_audits($linuxId, 'terminal_close') === [], 'the Linux switch refuses before presence or audit');
$offPage = au_page('terminal.php', ['session'=>$session]);
au_check(is_string($offPage) && str_contains($offPage, 'data-platform="windows"')
    && !str_contains($offPage, 'data-platform="linux"') && !str_contains($offPage, 'Windows or Linux computer'),
    'the picker offers only Windows when Linux terminals are off');
unset($config['terminal']['linux_enabled']); au_config_save();
$r = $openLinux(['mode'=>'user'], ['MP_TEST_BEFORE_PRESENCE'=>'1']);
au_check(empty($r['ok']) && !isset($r['ticket']) && rth_audits($linuxId, 'terminal_open') === []
    && rth_audits($linuxId, 'terminal_close') === [], 'a refused Linux shell mode writes no open or close row');
$r = $openLinux();
au_check(($r['ok'] ?? false) && isset($r['ticket'], $r['session_ref']) && !isset($r['grant']), 'a Linux admin open returns only the browser ticket and session metadata');
au_check(rth_audits($linuxId, 'terminal_opened') === ['mode=system proof=signed'], 'the verified Linux ack is audited');
$closed = $openLinux(['action'=>'close', 'ref'=>$r['session_ref'], 'reason'=>'user_close', 'duration_secs'=>'3']);
au_check(!empty($closed['ok']) && rth_audits($linuxId, 'terminal_close') === ['mode=system reason=user_close duration=3'], 'a Linux close matches the owner and reference');
$badAck = $openLinux([], ['MP_TEST_BAD_ACK'=>'1']);
au_check(empty($badAck['ok']) && !isset($badAck['ticket']) && in_array('mode=system reason=ack_invalid duration=0', rth_audits($linuxId, 'terminal_close'), true), 'a forged Linux ack gets no ticket and closes the audit pair');
foreach ([['mode'=>'user'], ['confirm'=>'mismatch']] as $fields) {
    $r = $openLinux($fields, ['MP_TEST_BEFORE_PRESENCE'=>'1']);
    au_check(empty($r['ok']) && !isset($r['ticket']), 'Linux refuses the wrong shell or typed name before contacting the backend');
}
au_check(empty($openLinux([], ['MP_TEST_BEFORE_PRESENCE'=>'1'], 8)['ok']), 'a technician cannot open a Linux shell');
foreach ([['terminal','terminal_v2','token_rotated_v2'], array_diff($ready, ['token_rotated_v2']),
    array_diff($ready, ['linux_terminal']), array_diff($ready, ['linux_realtime_ws']), array_diff($ready, ['linux_terminal_key_id:'.$linuxKid])] as $caps) {
    $setCaps($linuxId, array_values($caps));
    $r = $openLinux([], ['MP_TEST_BEFORE_PRESENCE'=>'1']);
    au_check(empty($r['ok']) && !isset($r['ticket']), 'incomplete Linux readiness refuses before presence or a legacy grant');
}
$setCaps($linuxId, $ready);
$config['terminal']['key_secret'] = bin2hex(random_bytes(32)); au_config_save();
au_check(empty($openLinux([], ['MP_TEST_BEFORE_PRESENCE'=>'1'])['ok']), 'changing the portal terminal key invalidates an older heartbeat receipt');
$config['terminal']['key_secret'] = $termSeed;
$signing = $config['native_agent_management'];
foreach ([[], ['update_public_key'=>base64_encode(random_bytes(32))] + $signing] as $badAuthority) {
    $config['native_agent_management'] = $badAuthority; au_config_save();
    $r = $openLinux([], ['MP_TEST_NO_OPEN'=>'1']);
    au_check(empty($r['ok']) && !isset($r['ticket']) && str_contains($r['error'] ?? '', 'signing'), 'absent or mismatched signing authority refuses before dispatch');
}
$config['native_agent_management'] = $signing; au_config_save();

// Give the other tenant an independently ready device, including its own matching key receipt.
$foreignKid = mp_term_key_id(mp_term_key_hex($termSeed, 20, au_agent(20)['auth_token_hash']));
$foreignCaps = array_values(array_diff($ready, [MP_LINUX_TERM_KEY_RECEIPT.$linuxKid]));
$foreignCaps[] = MP_LINUX_TERM_KEY_RECEIPT.$foreignKid;
$p->prepare("UPDATE agents SET os_name='Linux',agent_version='0.3.0',display_name='Other device',capabilities_json=? WHERE id=20")->execute([json_encode($foreignCaps)]);
$missing = $openLinux(['agent_id'=>'999999'], ['MP_TEST_BEFORE_PRESENCE'=>'1']);
$foreign = $openLinux(['agent_id'=>'20', 'confirm'=>'Other device'], ['MP_TEST_BEFORE_PRESENCE'=>'1']);
au_check($foreign === $missing && ($foreign['error'] ?? '') === 'Not found' && rth_audits(20, 'terminal_open') === [], 'another tenant gives the identical not-found response and produces no audit, grant or ticket');
$html = au_page('terminal.php', ['session'=>$session]);
au_check(is_string($html) && str_contains($html, 'data-term-open="'.$linuxId.'"') && str_contains($html, 'data-platform="linux"')
    && !str_contains($html, 'data-term-open="20"') && !str_contains($html, 'Other device'), 'the real picker shows only the owned Linux computer');
$techPage = au_page('terminal.php', ['session'=>['uid'=>8] + $session]);
au_check(is_string($techPage) && !str_contains($techPage, 'data-term-open="'.$linuxId.'"'), 'a technician cannot see a Linux open control');
au_check(str_contains($html, 'Windows or Linux computer'), 'the mixed fleet picker describes both platforms');
$config['terminal']['linux_enabled'] = true; au_config_save();
$r = $openLinux();
au_check(!empty($r['ok']) && isset($r['ticket']), 'explicitly enabling Linux also allows a ready computer to open');
$setCaps($linuxId, []);
$windowsPage = au_page('terminal.php', ['session'=>$session]);
au_check(is_string($windowsPage) && str_contains($windowsPage, 'Type commands on a Windows computer as they run.')
    && !str_contains($windowsPage, 'data-platform="linux"'), 'the picker keeps its Windows message with no owned Linux transport');

// An unready open uses the computer's status before presence, signing or audit.
$beforeOpen = rth_audits($linuxId, 'terminal_open');
$beforeClose = rth_audits($linuxId, 'terminal_close');
$why = static fn() => $openLinux([], ['MP_TEST_BEFORE_PRESENCE'=>'1'])['error'] ?? '';
$computer = static fn(int $uid) => au_page('agent.php', ['session'=>['uid'=>$uid] + $session, 'get'=>['id'=>(string)$linuxId]]);
$config['native_agent_management']['releases']['linux']['amd64']['version'] = '0.3.1';
$config['native_agent_management']['releases']['linux']['amd64']['package_version'] = '0.3.1-1';
au_config_save();
rth_beat($linuxToken, ['agent_version'=>'0.3.0', 'capabilities'=>['native_jobs_linux', 'native_update_linux']]);
$auto = $p->prepare('SELECT job_id FROM agent_auto_updates WHERE tenant_id=1 AND agent_id=? AND client_id=10');
$auto->execute([$linuxId]);
$autoId = (int)$auto->fetchColumn();
$updating = 'Terminal: the agent is updating. Check again in a few minutes.';
au_check($autoId > 0 && $why() === $updating, 'a queued automatic update explains the refusal');
$p->prepare("UPDATE jobs SET status='running' WHERE id=?")->execute([$autoId]);
au_check($why() === $updating, 'a running automatic update explains the refusal');
$p->prepare("UPDATE jobs SET status='done' WHERE id=?")->execute([$autoId]);
au_check(str_starts_with($why(), 'Terminal: not ready yet.'), 'a completed automatic update no longer explains the refusal');
$p->prepare('UPDATE agents SET last_seen_at=UTC_TIMESTAMP() WHERE id=?')->execute([$linuxId]);
$setCaps($linuxId, ['native_jobs_linux', 'native_update_linux']);
$requestUpdate = static fn() => mp_native_request($p, $linuxId, 7, bin2hex(random_bytes(16)),
    ['schema'=>'milepost.native_job.v1', 'operation'=>'agent_update'], 'RUN ' . $linuxId);
$requestUpdate();
au_check($why() === $updating, 'a queued manual update explains the refusal');
$newest = $requestUpdate();
$p->prepare("UPDATE jobs SET status='running' WHERE id=?")->execute([$newest]);
$refused = $p->prepare("INSERT INTO audit_log (tenant_id,agent_id,action,detail,created_at)
    VALUES (?,?,'token_rotation_refused','reason=expired_key',?)");
$refused->execute([1, $linuxId, gmdate('Y-m-d H:i:s', time() - MP_ROTATION_REFUSED_SHOW_SECS - 60)]);
$refused->execute([2, $linuxId, gmdate('Y-m-d H:i:s')]);
au_check($why() === $updating, 'an old or foreign refusal cannot mask a running update');
$p->prepare("UPDATE jobs SET status='done' WHERE id=?")->execute([$newest]);
au_check(str_starts_with($why(), 'Terminal: not ready yet.'), 'a newer completed update supersedes the queued job');
$pending = $requestUpdate();
$refused->execute([1, $linuxId, gmdate('Y-m-d H:i:s')]);
au_check(str_contains($why(), mp_rotation_refusal_text('expired_key')), 'a current refusal comes before updating');
$p->prepare("UPDATE jobs SET status='done' WHERE id=?")->execute([$pending]);
$success = $p->prepare("INSERT INTO audit_log (tenant_id,agent_id,action,created_at) VALUES (?,?,?,UTC_TIMESTAMP())");
$success->execute([2, $linuxId, 'enroll']);
$success->execute([1, 17, 'enroll_reattach']);
au_check(str_contains($why(), mp_rotation_refusal_text('expired_key')), 'another tenant or computer cannot clear the refusal');
rth_enroll($linuxUid, '0.3.0', 'Linux');
$setCaps($linuxId, ['linux_terminal_blocked']);
$blocked = 'Terminal: it can\'t start on this computer. On the computer, check that the Milepost helper service is running and that the system is Debian 11, Ubuntu 20.04 or later. The agent guide lists the checks under "Terminal not available".';
au_check($why() === $blocked, 'successful re-enrollment clears a previous refusal');
$adminPage = $computer(7);
$techPage = $computer(8);
au_check(str_contains($adminPage, 'data-ep-workspace') && str_contains($adminPage, e($blocked)) && !str_contains($adminPage, 'Open terminal'),
    'the Linux page shows the administrator the same explanation');
au_check(str_contains($techPage, 'data-ep-workspace') && !str_contains($techPage, 'Terminal:') && !str_contains($techPage, 'Open terminal'),
    'the same Linux page offers technicians neither text nor link');
$setCaps($linuxId, []);
unset($config['realtime']['agent_ws_url']);
au_config_save();
$liveMissing = "Terminal: the portal's live connection service is not set up.";
au_check($why() === $liveMissing, 'after re-enrollment the missing live service is visible');
$refused->execute([1, $linuxId, gmdate('Y-m-d H:i:s', time() - 60)]);
au_check(str_contains($why(), mp_rotation_refusal_text('expired_key')), 'a higher refusal id wins even with an earlier timestamp');
$changed = $p->prepare("INSERT INTO audit_log (tenant_id,agent_id,action,detail,created_at)
    VALUES (1,?,'token_rotation_refused','reason=state_changed',UTC_TIMESTAMP())");
$changed->execute([$linuxId]);
au_check(str_contains($why(), mp_rotation_refusal_text('expired_key')), 'a transient state change preserves the last real refusal');
$success->execute([1, $linuxId, 'enroll']);
au_check($why() === $liveMissing, 'a newer enroll also clears the refusal');
$changed->execute([$linuxId]);
au_check($why() === $liveMissing, 'a transient state change after enrollment does not call for reinstalling');
$p->prepare('UPDATE agents SET last_seen_at=NULL WHERE id=?')->execute([$linuxId]);
$unseen = $computer(7);
au_check(str_contains($unseen, 'This computer has not reported yet.') && !str_contains($unseen, 'Terminal:'),
    'a computer with no check-in shows only its existing notice');
au_check(rth_audits($linuxId, 'terminal_open') === $beforeOpen && rth_audits($linuxId, 'terminal_close') === $beforeClose,
    'explaining a refusal writes no terminal audit rows');
