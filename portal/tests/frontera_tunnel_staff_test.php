<?php
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}

// Copy only the libraries under test and their dependencies. Never bootstrap the checkout's configuration.
$fixture = sys_get_temp_dir() . '/mp-frontera-tunnel-staff-' . bin2hex(random_bytes(8));
$assetDir = $fixture . '/config/frontera-staff-tunnel';
$sessionDir = $fixture . '/sessions';
$libraries = ['frontera_tunnel_staff.php', 'frontera_tunnel_assets.php', 'frontera_tunnel.php', 'frontera_fleet.php',
    'frontera_tunnel_bridge.php', 'frontera_access.php', 'frontera_bridge.php', 'tenancy.php', 'capabilities.php'];
if (!mkdir($assetDir, 0700, true) || !mkdir($fixture . '/public', 0700) || !mkdir($sessionDir, 0700)) {
    throw new RuntimeException('Could not create fixture');
}
register_shutdown_function(static function () use ($fixture, $assetDir, $sessionDir, $libraries): void {
    if (session_status() === PHP_SESSION_ACTIVE) {
        session_abort();
    }
    foreach (glob($sessionDir . '/sess_*') ?: [] as $sessionFile) {
        unlink($sessionFile);
    }
    foreach (['viewer.js', 'viewer.css', 'manifest.json'] as $file) {
        unlink($assetDir . '/' . $file);
    }
    foreach ([...$libraries, 'bootstrap.php'] as $file) {
        unlink($fixture . '/' . $file);
    }
    foreach ([$assetDir, $sessionDir, $fixture . '/config', $fixture . '/public', $fixture] as $directory) {
        rmdir($directory);
    }
});
foreach ($libraries as $file) {
    if (!copy(__DIR__ . '/../lib/' . $file, $fixture . '/' . $file)) {
        throw new RuntimeException('Could not copy fixture library');
    }
}
file_put_contents($fixture . '/bootstrap.php', '<?php');
require $fixture . '/frontera_tunnel_assets.php';

function check_staff_tunnel(bool $condition, string $message): void
{
    if (!$condition) {
        throw new RuntimeException($message);
    }
}

$js = 'document.documentElement.dataset.test = "synthetic";';
$css = 'main { display: block; }';
$manifest = ['version' => 2, 'js_sha256' => hash('sha256', $js), 'css_sha256' => hash('sha256', $css)];
file_put_contents($assetDir . '/viewer.js', $js);
file_put_contents($assetDir . '/viewer.css', $css);
file_put_contents($assetDir . '/manifest.json', json_encode($manifest));
$config = [
    'viewer_origin' => 'https://staff.example.test',
    'host_origin' => MP_FRONTERA_TUNNEL_HOST_ORIGIN,
    'host_socket_target' => 'wss://host.example.test',
    'admin_origin' => 'http://127.0.0.1:18882',
    'secret' => str_repeat('a', 64),
    'asset_js_sha256' => $manifest['js_sha256'],
    'asset_css_sha256' => $manifest['css_sha256'],
];
check_staff_tunnel(mp_frontera_tunnel_assets($config, $fixture) === ['js' => $js, 'css' => $css], 'Approved fixture bytes');
check_staff_tunnel(mp_frontera_tunnel_assets(array_diff_key($config, ['asset_js_sha256' => true]), $fixture) === null,
    'The release manifest cannot stand in for an independent pin');
file_put_contents($assetDir . '/viewer.js', $js . ' ');
check_staff_tunnel(mp_frontera_tunnel_assets($config, $fixture) === null, 'Tampered viewer JS');
file_put_contents($assetDir . '/viewer.js', $js);
file_put_contents($assetDir . '/manifest.json', '{"version":2,"\u0076ersion":2,' . substr(json_encode($manifest), 13));
check_staff_tunnel(mp_frontera_tunnel_assets($config, $fixture) === null, 'Duplicate release manifest key');
file_put_contents($assetDir . '/manifest.json', json_encode($manifest));

$target = str_repeat('b', 64);
// The computer page's own state, from one status reading.
$ssoEnabled = true;
function cfg(string $key, mixed $default = null): mixed
{
    global $ssoEnabled;
    return $key === 'suite_sso' ? ['enabled' => $ssoEnabled] : $default;
}
$pageState = static fn(array $status, ?string $origin = 'sso', ?array $record = null, array $settings = []): array =>
    mp_frontera_tunnel_page_state($status, $settings + $config, $origin, $record, 1_000_000, $fixture);
$readyStatus = ['state' => 'ready', 'target' => $target];
check_staff_tunnel($pageState($readyStatus) === ['version' => 2, 'state' => 'ready', 'target' => $target, 'requires_id' => false,
    'sign_in_ready' => true, 'request_open' => false], 'A ready computer with the approved viewer can be offered');
check_staff_tunnel($pageState($readyStatus, settings: ['asset_js_sha256' => str_repeat('0', 64)])['state'] === 'unavailable'
    && $pageState($readyStatus, settings: ['asset_js_sha256' => str_repeat('0', 64)])['target'] === null, 'A changed viewer pin offers nothing');
rename($assetDir . '/viewer.js', $assetDir . '/viewer.gone');
check_staff_tunnel($pageState($readyStatus)['state'] === 'unavailable', 'Missing viewer files offer nothing');
rename($assetDir . '/viewer.gone', $assetDir . '/viewer.js');
check_staff_tunnel($pageState(['state' => 'locked', 'target' => null])['state'] === 'locked', 'Other states pass through');
$approvalOnly = ['support_approvals' => []];
check_staff_tunnel($pageState($readyStatus, 'password', settings: $approvalOnly)['requires_id'] === true, 'A password sign-in needs 8 West ID for an approved computer');
$ssoEnabled = false;
check_staff_tunnel($pageState($readyStatus, 'password', settings: $approvalOnly)['sign_in_ready'] === false, 'The page knows when 8 West ID sign-in is off');
$ssoEnabled = true;
$csrf = str_repeat('c', 64);
$handle = str_repeat('d', 64);
$kx = rtrim(strtr(base64_encode(str_repeat("\x01", 32)), '+/', '-_'), '=');
$sign = rtrim(strtr(base64_encode(str_repeat("\x02", 32)), '+/', '-_'), '=');
$base = 'csrf=' . $csrf;
$open = $base . '&action=open&id=11&target=' . $target;
$viewer = $base . '&action=viewer&handle=' . $handle . '&kx=' . $kx . '&sign=' . $sign;
check_staff_tunnel(mp_frontera_tunnel_staff_form($open)['id'] === 11, 'Open accepts an exact selection');
$switch = $base . '&action=sign_in&id=11';
check_staff_tunnel(mp_frontera_tunnel_staff_form($switch) === ['csrf' => $csrf, 'action' => 'sign_in', 'id' => 11],
    'An explicit ID sign-in carries no viewer or return data');
foreach ([$switch . '&return=other', $switch . '&target=' . $target, $switch . '&id=12',
    'action=sign_in&id=11', $base . '&action=sign_in&id=01'] as $badSwitch) {
    check_staff_tunnel(mp_frontera_tunnel_staff_form($badSwitch) === null, 'Reject unintended sign-in fields');
}
check_staff_tunnel(mp_frontera_tunnel_staff_form($viewer)['action'] === 'viewer', 'Viewer accepts distinct public keys');
foreach ([$open . '&%63srf=' . $csrf, $open . '&id[]=11', $open . '&generation=7', $open . '&role=admin',
    $open . '&', $open . '%Q0', str_replace('id=11', 'id=011', $open), str_replace('id=11', 'id=999999999999999999999', $open),
    str_replace($sign, $kx, $viewer), str_replace('&sign=', '&sign%5B%5D=', $viewer)] as $invalid) {
    check_staff_tunnel(mp_frontera_tunnel_staff_form($invalid) === null, 'Malformed or unauthorized POST fields');
}

$origin = $config['viewer_origin'];
$request = ['HTTP_HOST' => 'staff.example.test', 'REQUEST_URI' => MP_FRONTERA_TUNNEL_STAFF_PATH];
check_staff_tunnel(mp_frontera_tunnel_staff_request_matches($request, $origin, MP_FRONTERA_TUNNEL_STAFF_PATH), 'Canonical host and path');
check_staff_tunnel(!mp_frontera_tunnel_staff_request_matches($request + ['QUERY_STRING' => 'id=11'], $origin, MP_FRONTERA_TUNNEL_STAFF_PATH),
    'Query strings are rejected');
check_staff_tunnel(!mp_frontera_tunnel_staff_request_matches(['HTTP_HOST' => 'other.example.test'] + $request, $origin,
    MP_FRONTERA_TUNNEL_STAFF_PATH), 'Host aliases are rejected');
$navigation = ['HTTP_ORIGIN' => 'null', 'HTTP_SEC_FETCH_SITE' => 'same-origin', 'HTTP_SEC_FETCH_MODE' => 'navigate',
    'HTTP_SEC_FETCH_DEST' => 'document'];
check_staff_tunnel(mp_frontera_tunnel_staff_post_origin($navigation, $origin, false), 'Chrome native form under no-referrer');
check_staff_tunnel(!mp_frontera_tunnel_staff_post_origin($navigation, $origin, true), 'Native navigation is not AJAX');
check_staff_tunnel(mp_frontera_tunnel_staff_post_origin(['HTTP_ORIGIN' => $origin], $origin, true), 'Same-origin AJAX');
check_staff_tunnel(!mp_frontera_tunnel_staff_post_origin(['HTTP_SEC_FETCH_SITE' => 'same-site'] + $navigation, $origin, false),
    'Sibling subdomain cannot use a null Origin');
check_staff_tunnel(!mp_frontera_tunnel_staff_post_origin(['HTTP_ORIGIN' => 'https://other.example.test'] + $navigation, $origin, false),
    'Explicit foreign origin is rejected');
check_staff_tunnel(!mp_frontera_tunnel_staff_post_origin(['HTTP_ORIGIN' => 'null'], $origin, false), 'A bare null Origin is rejected');

$now = 1_800_000_000_000;
$staff = ['tenant_id' => 7, 'client_id' => 9, 'agent_id' => 11, 'generation' => 9007199254740999, 'user_id' => 3, 'role' => 'tech'];
$snapshot = ['revision' => str_repeat('e', 64), 'staff' => $staff, 'enrollment_marker' => ['synthetic' => true], 'config' => $config];
$prepared = mp_frontera_tunnel_staff_record($snapshot, $target, $now);
check_staff_tunnel(mp_frontera_tunnel_staff_record_matches($prepared, $staff, $prepared['handle']), 'Handle binds to signed-in actor');
check_staff_tunnel(!mp_frontera_tunnel_staff_record_matches($prepared, ['tenant_id' => 8] + $staff, $prepared['handle']),
    'Handle rejected in another tenant');
check_staff_tunnel(!mp_frontera_tunnel_staff_record_matches($prepared, $staff, $handle), 'Another tab handle is refused');
check_staff_tunnel(mp_frontera_tunnel_staff_record_blocks_open($prepared, $now), 'Cannot replace a preparing session');
check_staff_tunnel(mp_frontera_tunnel_page_state($readyStatus, $config, 'sso', $prepared, $now, $fixture)['request_open'] === true,
    'The page shows that an earlier request is still open');
check_staff_tunnel(mp_frontera_tunnel_staff_cancel($prepared, $now)['phase'] === 'stopped', 'Stop before connect needs no broker evidence');
check_staff_tunnel(!mp_frontera_tunnel_staff_record_blocks_open($prepared, $prepared['expires']), 'Unused preparing session expires');
$connecting = mp_frontera_tunnel_staff_reserve($prepared, 'connect', $now);
check_staff_tunnel(mp_frontera_tunnel_staff_reserve($connecting, 'connect', $now) === null, 'Connect can only be issued once');
$cancelingConnect = mp_frontera_tunnel_staff_cancel($connecting, $now);
check_staff_tunnel($cancelingConnect['phase'] === 'stopping' && $cancelingConnect['operation'] === 'connect'
    && !mp_frontera_tunnel_staff_same_reservation($cancelingConnect, $connecting), 'Stop invalidates the in-flight connect reservation');
check_staff_tunnel(mp_frontera_tunnel_staff_record_blocks_open($cancelingConnect, $now), 'No replacement during in-flight cleanup');

$attempt = str_repeat('f', 32);
$pending = mp_frontera_tunnel_staff_accept($connecting, ['state' => 'pending', 'attempt' => $attempt], $now);
check_staff_tunnel($pending !== null && mp_frontera_tunnel_staff_reserve($pending, 'viewer', $now) === null, 'Pending needs device authorization');
$querying = mp_frontera_tunnel_staff_reserve($pending, 'progress', $now);
$authorized = mp_frontera_tunnel_staff_accept($querying, ['state' => 'authorized'], $now);
$claiming = mp_frontera_tunnel_staff_reserve($authorized, 'viewer', $now);
$expiry = $now + 1000;
$viewerReply = ['state' => 'connected', 'bootstrap' => ['hardExpiryMs' => $expiry, 'tickets' => ['secret' => 'synthetic']]];
check_staff_tunnel(mp_frontera_tunnel_staff_accept($claiming, $viewerReply, $expiry) === null, 'Expired claim cannot be published');
$connected = mp_frontera_tunnel_staff_accept($claiming, $viewerReply, $now);
check_staff_tunnel($connected['expires'] === $expiry && !str_contains(serialize($connected), 'tickets'), 'Persist only hard expiry from bootstrap');
check_staff_tunnel(mp_frontera_tunnel_staff_reserve($connected, 'viewer', $now) === null, 'Viewer cannot be claimed twice');
$liveCheck = mp_frontera_tunnel_staff_reserve($connected, 'progress', $now);
check_staff_tunnel(mp_frontera_tunnel_staff_accept($liveCheck, ['state' => 'authorized'], $now)['phase'] === 'connected',
    'Authorized progress keeps the same connection after viewer claim');
check_staff_tunnel(mp_frontera_tunnel_staff_accept($liveCheck, ['state' => 'pending'], $now) === null, 'Live progress cannot regress');
$rolling = mp_frontera_tunnel_staff_accept($claiming,
    ['state' => 'connected', 'bootstrap' => ['hardExpiryMs' => MP_FRONTERA_TUNNEL_RENEWABLE_MS]], $now);
for ($step = 1; $step <= 70; ++$step) {
    $tick = $now + 30_000 * $step;
    $progress = mp_frontera_tunnel_staff_reserve($rolling, 'progress', $tick);
    check_staff_tunnel($progress !== null, 'Active fleet viewer can keep checking progress past 30 minutes');
    $rolling = mp_frontera_tunnel_staff_accept($progress, ['state' => 'authorized'], $tick);
}
check_staff_tunnel($rolling['expires'] === $tick + 60_000
    && mp_frontera_tunnel_staff_reserve($rolling, 'progress', $tick + 60_001) === null,
    'An abandoned viewer cannot keep the browser slot forever');
$cancelingViewer = mp_frontera_tunnel_staff_cancel($claiming, $now);
check_staff_tunnel($cancelingViewer['phase'] === 'stopping' && $cancelingViewer['attempt'] === $attempt
    && !mp_frontera_tunnel_staff_same_reservation($cancelingViewer, $claiming), 'Stop fences an outstanding viewer claim');

$stopCalls = 0;
$transport = static function (array $profile, string $body, string $op) use ($staff, $attempt, $target, &$stopCalls): string {
    $stopCalls++;
    check_staff_tunnel($op === 'stop' && json_decode($body, true) === ['protocol' => MP_FRONTERA_TUNNEL_PROTOCOL, 'op' => 'stop']
        + $staff + ['binding' => $target, 'attempt' => $attempt], 'Stop uses only exact original scope');
    return '{"protocol":"' . MP_FRONTERA_TUNNEL_PROTOCOL . '","state":"stop_confirmed"}';
};
check_staff_tunnel(mp_frontera_tunnel_staff_stop_exact($config, $cancelingViewer, $transport) === 'stop_confirmed' && $stopCalls === 1,
    'Confirmed cleanup requires one exact private stop request');
check_staff_tunnel(mp_frontera_tunnel_staff_stop_exact(['secret' => str_repeat('9', 64)] + $config, $cancelingViewer, $transport)
    === 'stop_unconfirmed' && $stopCalls === 1, 'A replaced transport never receives the stop request');
check_staff_tunnel(mp_frontera_tunnel_staff_stop_exact($config, $cancelingViewer, static fn() => null) === 'stop_unconfirmed',
    'Loss of the receipt is unconfirmed');
check_staff_tunnel(!mp_frontera_tunnel_staff_record_blocks_open(mp_frontera_tunnel_staff_finish_stop($cancelingViewer, 'stop_confirmed'), $now),
    'A confirmed old handle allows opening a distinct attempt');

// Persist the failure, cancellation and replacement through separate PHP session acquisitions.
session_save_path($sessionDir);
check_staff_tunnel(mp_frontera_tunnel_staff_origin_allowed([], 'local'), 'Attended profile retains its existing sign-in path');
$supportProfile = ['support_approvals' => [['approval_ref' => 'synthetic']]];
$selection = $supportProfile + ['staff_user_id' => $staff['user_id'], 'tenant_id' => $staff['tenant_id']];
check_staff_tunnel(mp_frontera_tunnel_signin_required($selection, $staff, 'local'),
    'The nominated password user can choose 8 West ID');
foreach ([null, [], array_replace($selection, ['staff_user_id' => 999]), array_replace($selection, ['tenant_id' => 999])] as $otherSelection) {
    check_staff_tunnel(!mp_frontera_tunnel_signin_required($otherSelection, $staff, 'local'),
        'No sign-in prompt or account switch for unrelated selections');
}
foreach (['sso', null, 'unexpected'] as $originType) {
    check_staff_tunnel(!mp_frontera_tunnel_signin_required($selection, $staff, $originType),
        'Never switch an existing ID session or an invalid session');
}
check_staff_tunnel(mp_frontera_tunnel_staff_origin_allowed($supportProfile, 'sso'), 'Validated 8 West ID sign-in can use managed support');
foreach (['local', null, '', 'SSO'] as $notSuite) {
    check_staff_tunnel(!mp_frontera_tunnel_staff_origin_allowed($supportProfile, $notSuite),
        'A local or unknown session cannot use the advance approval profile');
}
check_staff_tunnel(session_start(), 'Start isolated PHP file session');
$sessionId = session_id();
$_SESSION = ['uid' => $staff['user_id'], 'csrf' => $csrf];
$reopenSession = static function () use ($sessionId, $staff, $csrf): void {
    check_staff_tunnel(session_write_close() && session_start(), 'Reopen saved PHP session');
    check_staff_tunnel(mp_frontera_tunnel_staff_session_matches($staff, $csrf, $sessionId), 'Reused authenticated session');
};

mp_frontera_tunnel_staff_install($prepared, $now);
$_SESSION[MP_FRONTERA_TUNNEL_STAFF_SLOT] = $connecting;
$reopenSession();
$running = $_SESSION[MP_FRONTERA_TUNNEL_STAFF_SLOT];
$unavailable = mp_frontera_tunnel_bridge_call($config, 'connect', $staff + ['binding' => $target], static fn() => null);
check_staff_tunnel(mp_frontera_tunnel_staff_accept($running, $unavailable, $now) === null, 'Lost Connect response cannot grant a claim');
$failed = mp_frontera_tunnel_staff_begin_stop($running, $now);
$_SESSION[MP_FRONTERA_TUNNEL_STAFF_SLOT] = mp_frontera_tunnel_staff_finish_stop($failed, 'stop_unconfirmed');
$reopenSession();
$failed = $_SESSION[MP_FRONTERA_TUNNEL_STAFF_SLOT];
check_staff_tunnel($failed['phase'] === 'stop_unconfirmed' && $failed['retain_until'] > $failed['expires']
    && !mp_frontera_tunnel_staff_record_blocks_open($failed, $now), 'Failed Connect preserves uncertainty and releases local admission');

$retry = mp_frontera_tunnel_staff_record($snapshot, $target, $now);
mp_frontera_tunnel_staff_install($retry, $now);
$reopenSession();
$current = $_SESSION[MP_FRONTERA_TUNNEL_STAFF_SLOT];
$oldOutcome = mp_frontera_tunnel_staff_previous_outcome($staff, $prepared['handle'], $now);
check_staff_tunnel($current === $retry && !mp_frontera_tunnel_staff_same_reservation($current, $running)
    && $oldOutcome['state'] === 'stop_unconfirmed' && array_keys($oldOutcome) === ['handle', 'staff', 'state', 'retain_until'],
    'Replacement fences the failed worker and preserves only its scoped outcome');
check_staff_tunnel(mp_frontera_tunnel_staff_previous_outcome(['tenant_id' => 8] + $staff, $prepared['handle'], $now) === null,
    'A different tenant cannot read old outcomes');
check_staff_tunnel(mp_frontera_tunnel_staff_previous_outcome($staff, $prepared['handle'], $failed['retain_until']) === null,
    'Old outcomes expire independently of active admission');

$retry = mp_frontera_tunnel_staff_reserve($current, 'connect', $now);
$retry = mp_frontera_tunnel_staff_accept($retry, ['state' => 'pending', 'attempt' => $attempt], $now);
$admin = ['role' => 'admin'] + $staff;
$adminSnapshot = ['staff' => $admin] + $snapshot;
check_staff_tunnel(mp_frontera_tunnel_staff_record_blocks_open($retry, $now)
    && !mp_frontera_tunnel_staff_record_blocks_open($retry, $retry['expires']), 'A pending attempt holds admission until its preclaim deadline');
check_staff_tunnel(mp_frontera_tunnel_staff_session_matches($admin, $csrf, $sessionId)
    && mp_frontera_tunnel_staff_record_matches($retry, $admin, $retry['handle']),
    'The same signed-in staff member can Stop the original handle after a role change');
$stopping = mp_frontera_tunnel_staff_cancel($retry, $now);
$_SESSION[MP_FRONTERA_TUNNEL_STAFF_SLOT] = $stopping;
$reopenSession();
$stopping = $_SESSION[MP_FRONTERA_TUNNEL_STAFF_SLOT];
$stopDeadline = $now + MP_FRONTERA_TUNNEL_CLEANUP_GRACE_MS;
check_staff_tunnel(mp_frontera_tunnel_staff_record_blocks_open($stopping, $stopDeadline - 1)
    && !mp_frontera_tunnel_staff_record_blocks_open($stopping, $stopDeadline), 'A network Stop has a bounded cancellation fence');
$lost = mp_frontera_tunnel_staff_stop_exact($config, $stopping, static function (array $profile, string $body, string $op) use ($transport): ?string {
    $transport($profile, $body, $op);
    return null;
});
check_staff_tunnel($lost === 'stop_unconfirmed' && $stopCalls === 2, 'A role-changed Stop still sends the exact original scope');
$_SESSION[MP_FRONTERA_TUNNEL_STAFF_SLOT] = mp_frontera_tunnel_staff_finish_stop($stopping, $lost);
$reopenSession();
check_staff_tunnel(!mp_frontera_tunnel_staff_record_blocks_open($_SESSION[MP_FRONTERA_TUNNEL_STAFF_SLOT], $now),
    'Lost Stop receipt releases local admission in the same PHP session');
$adminRecord = mp_frontera_tunnel_staff_record($adminSnapshot, $target, $now);
mp_frontera_tunnel_staff_install($adminRecord, $now);
$reopenSession();
check_staff_tunnel($_SESSION[MP_FRONTERA_TUNNEL_STAFF_SLOT] === $adminRecord
    && !mp_frontera_tunnel_staff_same_reservation($adminRecord, $stopping)
    && mp_frontera_tunnel_staff_previous_outcome($admin, $stopping['handle'], $now)['state'] === 'stop_unconfirmed',
    'The new role obtains a new handle while the old lost receipt stays unconfirmed');

$adminConnecting = mp_frontera_tunnel_staff_reserve($adminRecord, 'connect', $now);
$cancelingAdmin = mp_frontera_tunnel_staff_cancel($adminConnecting, $now);
$_SESSION[MP_FRONTERA_TUNNEL_STAFF_SLOT] = $cancelingAdmin;
$reopenSession();
$connectDeadline = $cancelingAdmin['operation_expires'] + MP_FRONTERA_TUNNEL_CLEANUP_GRACE_MS;
check_staff_tunnel(mp_frontera_tunnel_staff_record_blocks_open($_SESSION[MP_FRONTERA_TUNNEL_STAFF_SLOT], $connectDeadline - 1)
    && !mp_frontera_tunnel_staff_record_blocks_open($_SESSION[MP_FRONTERA_TUNNEL_STAFF_SLOT], $connectDeadline),
    'An abandoned Connect worker yields at its bounded deadline');
$afterExpiry = mp_frontera_tunnel_staff_record($snapshot, $target, $connectDeadline);
mp_frontera_tunnel_staff_install($afterExpiry, $connectDeadline);
$reopenSession();
check_staff_tunnel(!mp_frontera_tunnel_staff_same_reservation($_SESSION[MP_FRONTERA_TUNNEL_STAFF_SLOT], $adminConnecting)
    && mp_frontera_tunnel_staff_previous_outcome($staff, $cancelingAdmin['handle'], $connectDeadline)['state'] === 'stop_unconfirmed',
    'An expired worker is fenced while its result is still unconfirmed');
session_write_close();

echo "Frontera staff tunnel tests passed.\n";
