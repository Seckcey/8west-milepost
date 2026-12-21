<?php
declare(strict_types=1);

require_once __DIR__ . '/../lib/render.php';
require_once __DIR__ . '/../lib/frontera_tunnel_assets.php';

function mp_frontera_tunnel_staff_reply(
    int $code, array $reply, bool $json, ?int $agentId = null, ?string $signInCsrf = null
): never
{
    if (session_status() === PHP_SESSION_ACTIVE) {
        session_write_close();
    }
    mp_frontera_tunnel_staff_headers();
    http_response_code($code);
    if ($json) {
        header('Content-Type: application/json; charset=utf-8');
        echo json_encode($reply, JSON_UNESCAPED_SLASHES);
        exit;
    }
    $signIn = $reply['state'] === 'sign_in_required' && $agentId !== null && $signInCsrf !== null;
    $forms = $signIn ? "'self' https://id.8westit.com" : "'none'";
    header("Content-Security-Policy: default-src 'none'; style-src 'self'; font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action $forms");
    header('Content-Type: text/html; charset=utf-8');
    $message = match ($reply['state']) {
        'second_factor_required' => MP_FLEET_MFA_NOTICE,
        'sign_in_required' => !empty($reply['needs_factor']) ? MP_FLEET_MFA_NOTICE
            : 'You signed in with a Milepost password. This computer requires 8 West ID for Frontera.',
        // Only a refused start comes here. The reason alone can read as if it were starting now.
        'not_ready' => 'Frontera did not start. ' . $reply['notice'],
        // The viewer says the same about a Stop.
        'stopped' => 'Request canceled. No connection was opened.',
        'stop_confirmed' => 'Session ended. The computer confirmed that it stopped.',
        'stop_unconfirmed' => 'Not confirmed: this computer may still be connected. Go back to the computer and choose Refresh status.',
        default => match ($code) {
            403 => 'Milepost could not verify this request. Refresh the computer page and try again with your authorized account.',
            409 => 'This connection request is no longer current. Check for an open viewer, then refresh the computer page.',
            default => 'The Frontera viewer is unavailable. Return to the computer page and refresh its status.',
        },
    };
    $back = $agentId === null ? '/clients.php' : '/agent.php?id=' . $agentId;
    ?>
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Frontera · Milepost</title>
<link rel="stylesheet" href="/assets/css/app.css?v=<?= e(MP_ASSET_VER) ?>">
</head>
<body class="login-body mp-entry-page mp-entry-finished">
<main class="login-card">
  <p class="small">Milepost · Frontera</p>
  <h1><?= $signIn ? 'Sign in with 8 West ID' : 'Frontera' ?></h1>
  <p role="status"><?= e($message) ?></p>
  <?php if ($signIn): ?>
  <p>Switching signs you out of Milepost in all tabs of this browser. Save your work first. After signing in, open the computer and choose Frontera again.</p>
  <form method="post" action="/frontera-v2.php">
    <input type="hidden" name="csrf" value="<?= e($signInCsrf) ?>">
    <input type="hidden" name="id" value="<?= $agentId ?>">
    <input type="hidden" name="action" value="sign_in">
    <button type="submit" class="btn-primary btn-lg">Switch to 8 West ID</button>
  </form>
  <?php endif; ?>
  <p class="mp-entry-back"><a href="<?= e($back) ?>"><?= $agentId === null ? 'Back to clients and computers' : 'Back to computer' ?></a></p>
</main>
</body>
</html>
    <?php
    exit;
}

function mp_frontera_tunnel_staff_page(array $config, array $record, string $csrf, string $device): never
{
    mp_frontera_tunnel_staff_headers();
    $https = $config['viewer_origin'];
    $wss = 'wss://' . substr($https, 8);
    $script = MP_FRONTERA_TUNNEL_JS_PATH;
    $style = MP_FRONTERA_TUNNEL_CSS_PATH;
    $endpoint = MP_FRONTERA_TUNNEL_STAFF_PATH;
    header("Content-Security-Policy: default-src 'none'; script-src {$https}{$script} 'wasm-unsafe-eval'; style-src {$https}{$style}; "
        . "connect-src {$https}{$endpoint} {$wss}/frontera/v2/control {$wss}/frontera/v2/media; "
        . "frame-ancestors 'none'; base-uri 'none'; form-action {$https}{$endpoint}");
    header('Content-Type: text/html; charset=utf-8');
    $jsSri = 'sha256-' . base64_encode(hex2bin($config['asset_js_sha256']));
    $cssSri = 'sha256-' . base64_encode(hex2bin($config['asset_css_sha256']));
    ?>
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title><?= e($device) ?> · Frontera · Milepost</title>
  <link rel="stylesheet" href="<?= $style ?>" integrity="<?= e($cssSri) ?>">
  <script src="<?= $script ?>" integrity="<?= e($jsSri) ?>" defer></script>
</head>
<body>
<main id="ft-root"<?= isset($record['console']) ? ' data-payload="console"' : '' ?>>
  <header>
    <div>
      <h1 id="ft-device"><?= e($device) ?></h1>
      <p id="ft-status" role="status">Preparing the Frontera viewer.</p>
    </div>
    <div>
      <button type="button" id="ft-fullscreen" disabled>Fullscreen</button>
      <form method="post" action="<?= $endpoint ?>" id="ft-form">
        <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
        <input type="hidden" name="handle" value="<?= e($record['handle']) ?>">
        <button type="submit" id="ft-stop" name="action" value="stop">Stop</button>
      </form>
      <a id="ft-back" href="/agent.php?id=<?= $record['staff']['agent_id'] ?>">Back to computer</a>
    </div>
  </header>
  <canvas id="ft-screen" tabindex="0" hidden></canvas>
</main>
</body>
</html>
    <?php
    exit;
}

/** Keep this check on the primary, outside transactions and without network I/O. */
function mp_frontera_tunnel_staff_reader(PDO $pdo, array $actor, int $clientId, int $agentId): Closure
{
    return static function () use ($pdo, $actor, $clientId, $agentId): ?array {
        $snapshot = mp_frontera_tunnel_staff_snapshot($pdo, $actor['user_id'], $actor['tenant_id'], $clientId, $agentId);
        return ($snapshot['staff']['role'] ?? null) === $actor['role'] ? $snapshot : null;
    };
}

function mp_frontera_tunnel_staff_open(
    PDO $pdo, array $actor, array $input, ?array $config, Closure $reopen, bool $json
): never {
    $unavailable = ['state' => 'unavailable'];
    $agentId = $input['id'];
    if (!isset($config['fleet'])) $config = mp_frontera_tunnel_for_agent($config, $agentId);
    if ($config === null || $agentId !== $config['agent_id'] || $actor['user_id'] !== $config['staff_user_id']
        || $actor['tenant_id'] !== $config['tenant_id']) {
        mp_frontera_tunnel_staff_reply(403, $unavailable, $json);
    }
    if (mp_frontera_tunnel_staff_record_blocks_open($_SESSION[MP_FRONTERA_TUNNEL_STAFF_SLOT] ?? null, mp_frontera_tunnel_now_ms())) {
        mp_frontera_tunnel_staff_reply(409, $unavailable, $json, $agentId);
    }
    if (!session_write_close()) {
        mp_frontera_tunnel_staff_reply(503, $unavailable, $json, $agentId);
    }

    $read = mp_frontera_tunnel_staff_reader($pdo, $actor, $config['client_id'], $agentId);
    if (mp_frontera_tunnel_assets($config) === null) {
        mp_frontera_tunnel_staff_reply(503, $unavailable, $json, $agentId);
    }
    $before = $read();
    if (isset($config['fleet']) && mp_fleet_launch_claims($config['fleet'], $actor['role'], $notice) === null) {
        mp_frontera_tunnel_staff_reply(403, $notice === null ? $unavailable : ['state' => 'second_factor_required'], $json, $agentId);
    }
    if ($before === null || $before['config'] !== $config || mp_frontera_tunnel_viewer($config, $before['console']['payload'] ?? null) === null) {
        mp_frontera_tunnel_staff_reply(503, $unavailable, $json, $agentId);
    }
    $ready = mp_frontera_tunnel_staff_ready($before, $input['target'], $why, prepare: true);
    if (($ready === null && $why === null) || !$reopen() || !mp_frontera_tunnel_snapshots_match($before, $read())) {
        mp_frontera_tunnel_staff_reply(503, $unavailable, $json, $agentId);
    }
    if ($ready === null) {
        mp_frontera_tunnel_staff_reply(409, ['state' => 'not_ready', 'notice' => $why], $json, $agentId);
    }
    $now = mp_frontera_tunnel_now_ms();
    if (mp_frontera_tunnel_staff_record_blocks_open($_SESSION[MP_FRONTERA_TUNNEL_STAFF_SLOT] ?? null, $now)) {
        mp_frontera_tunnel_staff_reply(409, $unavailable, $json, $agentId);
    }
    $device = mp_frontera_staff_enrollment($pdo, $actor['user_id'], $actor['tenant_id'], $agentId, $config['client_id'], true);
    if ($device === null || $device['staff_role'] !== $actor['role']) {
        mp_frontera_tunnel_staff_reply(503, $unavailable, $json, $agentId);
    }
    $record = mp_frontera_tunnel_staff_record($before, $ready['binding'], $now, $ready['console']);
    mp_frontera_tunnel_staff_install($record, $now);
    if (!session_write_close()) {
        mp_frontera_tunnel_staff_reply(503, $unavailable, $json, $agentId);
    }
    mp_frontera_tunnel_staff_page($before['config'], $record, $input['csrf'], (string)($device['display_name'] ?: $device['hostname'] ?: 'Computer'));
}

/** Save evidence only if the original cancellation still owns the slot. No caller can overwrite a replacement. */
function mp_frontera_tunnel_staff_save_stop(Closure $reopen, array $record, string $state): bool
{
    try {
        if ($reopen() && mp_frontera_tunnel_staff_same_reservation($_SESSION[MP_FRONTERA_TUNNEL_STAFF_SLOT] ?? null, $record)) {
            $_SESSION[MP_FRONTERA_TUNNEL_STAFF_SLOT] = mp_frontera_tunnel_staff_finish_stop($record, $state);
            return session_write_close();
        }
    } catch (Throwable) {
        return false;
    } finally {
        if (session_status() === PHP_SESSION_ACTIVE) {
            session_write_close();
        }
    }
    return false;
}

function mp_frontera_tunnel_staff_audit_action(array $staff, string $action): void
{
    try {
        mp_frontera_tunnel_audit(db(), $staff['tenant_id'], $staff['user_id'], $staff['agent_id'], $action);
    } catch (Throwable) {
        // Audit availability must not change the result of the private request.
    }
}

function mp_frontera_tunnel_staff_stop(array $record, ?array $config, Closure $reopen, bool $json): never
{
    $canceled = mp_frontera_tunnel_staff_cancel($record, mp_frontera_tunnel_now_ms());
    $_SESSION[MP_FRONTERA_TUNNEL_STAFF_SLOT] = $canceled;
    $saved = session_write_close();
    $state = $canceled['phase'];
    if ($state === 'stopping' && $record['version'] !== $canceled['version'] && $canceled['operation'] === null) {
        $settings = cfg('frontera', []);
        $baseUrl = cfg('base_url', '');
        $revision = mp_frontera_tunnel_config_revision();
        $state = $config !== null && mp_frontera_tunnel_config_current($settings, $baseUrl, $revision)
            ? mp_frontera_tunnel_staff_stop_exact($config, $canceled) : 'stop_unconfirmed';
        if (!mp_frontera_tunnel_config_current($settings, $baseUrl, $revision)) {
            $state = 'stop_unconfirmed';
        }
        if (!$saved || !mp_frontera_tunnel_staff_save_stop($reopen, $canceled, $state)) {
            $state = 'stop_unconfirmed';
        }
    } elseif (!$saved || !in_array($state, ['stopped', 'stop_confirmed'], true)) {
        $state = 'stop_unconfirmed';
    }
    if ($record['version'] !== $canceled['version']) {
        mp_frontera_tunnel_staff_audit_action($record['staff'], 'frontera_tunnel_' . $state);
    }
    $agentId = $record['staff']['agent_id'];
    mp_frontera_tunnel_staff_reply($state === 'stop_unconfirmed' ? 503 : 200, ['state' => $state], $json, $agentId);
}

function mp_frontera_tunnel_staff_run(
    PDO $pdo, array $actor, array $input, array $record, ?array $config, Closure $reopen
): never {
    $unavailable = ['state' => 'unavailable'];
    $op = $input['action'];
    $staff = $record['staff'];
    $console = $record['console'] ?? null;
    if (($console['payload'] ?? null) !== ($input['payload'] ?? null)) {
        // This viewer does not speak what this session is. Stop still works for every kind.
        mp_frontera_tunnel_staff_reply(409, $unavailable, true);
    }
    $reservation = mp_frontera_tunnel_staff_reserve($record, $op, mp_frontera_tunnel_now_ms());
    if ($reservation === null) {
        mp_frontera_tunnel_staff_reply(409, $unavailable, true);
    }
    $_SESSION[MP_FRONTERA_TUNNEL_STAFF_SLOT] = $reservation;
    if (!session_write_close()) {
        mp_frontera_tunnel_staff_reply(503, $unavailable, true);
    }

    $read = mp_frontera_tunnel_staff_reader($pdo, $actor, $staff['client_id'], $staff['agent_id']);
    $reply = $unavailable;
    $connectSent = false;
    $before = null;
    try {
        $assetsReady = $op !== 'connect' || ($config !== null && mp_frontera_tunnel_viewer($config, $console['payload'] ?? null) !== null);
        $before = $read();
        $valid = $assetsReady && $before !== null && hash_equals($record['snapshot'], mp_frontera_tunnel_staff_snapshot_pin($before, $console));
        if ($valid && $op === 'connect' && isset($before['config']['fleet'])) {
            $valid = mp_fleet_launch_claims($before['config']['fleet'], $actor['role']) !== null;
        }
        if ($valid && $op === 'connect') {
            $target = mp_frontera_tunnel_staff_target($staff, $before['config'], $record['binding'], $console);
            $valid = $target !== null
                && mp_frontera_tunnel_staff_ready($before, $target) === ['binding' => $record['binding'], 'console' => $console];
        }
        $valid = $valid && $reopen()
            && mp_frontera_tunnel_staff_same_reservation($_SESSION[MP_FRONTERA_TUNNEL_STAFF_SLOT] ?? null, $reservation)
            && mp_frontera_tunnel_snapshots_match($before, $read());
        if (session_status() === PHP_SESSION_ACTIVE) {
            $valid = session_write_close() && $valid;
        }
        if ($valid && mp_frontera_tunnel_now_ms() < $reservation['operation_expires']) {
            $connectSent = $op === 'connect';
            $diagnostic = new FronteraTunnelDiagnostic();
            $reply = mp_frontera_tunnel_bridge_call($before['config'], $op, mp_frontera_tunnel_staff_request($record, $op, $input),
                fleetDevice: isset($before['fleet_policy']), diagnostic: $diagnostic);
            if ($op === 'connect' && $reply['state'] === 'pending') {
                mp_frontera_tunnel_staff_audit_action($staff, 'frontera_tunnel_connect_pending');
            } elseif ($op === 'viewer' && $reply['state'] === 'connected') {
                mp_frontera_tunnel_staff_audit_action($staff, 'frontera_tunnel_viewer_issued');
            }
        }
    } catch (Throwable) {
        // Process the uncertain result through the same exact-attempt cleanup path.
    }

    $current = null;
    $currentAuthority = false;
    try {
        if ($reopen()) {
            $current = $_SESSION[MP_FRONTERA_TUNNEL_STAFF_SLOT] ?? null;
            $currentAuthority = mp_frontera_tunnel_snapshots_match($before, $read());
        }
    } catch (Throwable) {
        // The session or authority could not be revalidated. No claim can be published.
    }
    $ownsReservation = mp_frontera_tunnel_staff_same_reservation($current, $reservation);
    $now = mp_frontera_tunnel_now_ms();
    if ($ownsReservation && $currentAuthority && $now < $reservation['operation_expires']) {
        $accepted = mp_frontera_tunnel_staff_accept($reservation, $reply, $now);
        if ($accepted !== null && $op === 'connect' && isset($before['config']['fleet'])) {
            try {
                $claims = mp_fleet_launch_claims($before['config']['fleet'], $actor['role']);
                if ($claims === null) throw new RuntimeException('Launch authorization changed.');
                mp_fleet_bind_attempt($pdo, $staff, $reply['attempt'], $claims);
            } catch (Throwable) {
                $accepted = null; // Run the ordinary exact-attempt cancellation below.
            }
        }
        if ($accepted !== null && $op === 'progress' && isset($before['config']['fleet'])) {
            try {
                $claims = mp_fleet_verified_claims(false);
                if (!$claims || !mp_fleet_progress($pdo, $staff, $accepted['attempt'], $claims)) $accepted = null;
            } catch (Throwable) {
                $accepted = null;
            }
        }
        if ($accepted !== null) {
            $_SESSION[MP_FRONTERA_TUNNEL_STAFF_SLOT] = $accepted;
            if (session_write_close()) {
                $body = ['state' => $reply['state']];
                if ($op === 'viewer') {
                    $body['bootstrap'] = $reply['bootstrap'];
                    $diagnostic->sendTime();
                }
                mp_frontera_tunnel_staff_reply($reply['state'] === 'pending' ? 202 : 200, $body, true);
            }
        }
    }

    $canceledConnect = $op === 'connect' && $current !== null && $current['handle'] === $reservation['handle']
        && $current['phase'] === 'stopping' && $current['operation'] === 'connect';
    if ($op === 'connect' && mp_frontera_attempt($reply['attempt'] ?? null)) {
        $reservation['attempt'] = $reply['attempt'];
    }
    $cleanupRecord = null;
    if (($ownsReservation || $canceledConnect) && session_status() === PHP_SESSION_ACTIVE) {
        $cleanupRecord = mp_frontera_tunnel_staff_begin_stop($reservation, $now);
        $cleanupRecord['version'] = $current['version'] + 1;
        $_SESSION[MP_FRONTERA_TUNNEL_STAFF_SLOT] = $cleanupRecord;
    }
    if (session_status() === PHP_SESSION_ACTIVE) {
        session_write_close();
    }
    // An explicit Stop owns cleanup when it cancels a known attempt. A lost browser or
    // cancellation during connect can leave only this worker with the returned attempt.
    if ($ownsReservation || $canceledConnect || $current === null || $current['handle'] !== $reservation['handle']) {
        $cleanupConfig = $before['config'] ?? $config;
        $state = $op === 'connect' && !$connectSent ? 'stopped' : 'stop_unconfirmed';
        if ($reservation['attempt'] !== null && $cleanupConfig !== null) {
            $state = mp_frontera_tunnel_staff_stop_exact($cleanupConfig, $reservation);
        }
        if ($cleanupRecord !== null) {
            mp_frontera_tunnel_staff_save_stop($reopen, $cleanupRecord, $state);
        }
        if ($cleanupRecord !== null || $reservation['attempt'] !== null) {
            mp_frontera_tunnel_staff_audit_action($staff, 'frontera_tunnel_' . $state);
        }
    }
    mp_frontera_tunnel_staff_reply(503, $unavailable, true);
}

mp_frontera_tunnel_staff_headers();
$json = ($_SERVER['HTTP_ACCEPT'] ?? '') === 'application/json';
$unavailable = ['state' => 'unavailable'];
if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    header('Allow: POST');
    mp_frontera_tunnel_staff_reply(405, $unavailable, $json);
}
try {
    $origin = mp_frontera_tunnel_normalize_base_url(cfg('base_url', ''));
    if ($origin === null || !mp_frontera_is_https()
        || !mp_frontera_tunnel_staff_request_matches($_SERVER, $origin, MP_FRONTERA_TUNNEL_STAFF_PATH)) {
        mp_frontera_tunnel_staff_reply(400, $unavailable, $json);
    }
    enforce_https();
    if (!mp_frontera_tunnel_staff_post_origin($_SERVER, $origin, $json)) {
        mp_frontera_tunnel_staff_reply(403, $unavailable, $json);
    }
    if (preg_match('/\Aapplication\/x-www-form-urlencoded(?:;[ ]*charset=utf-8)?\z/i', $_SERVER['CONTENT_TYPE'] ?? '') !== 1
        || isset($_SERVER['HTTP_CONTENT_ENCODING'])) {
        mp_frontera_tunnel_staff_reply(415, $unavailable, $json);
    }
    $body = file_get_contents('php://input', false, null, 0, 1025);
    $input = is_string($body) ? mp_frontera_tunnel_staff_form($body) : null;
    if ($input === null || ($json && in_array($input['action'], ['open', 'sign_in'], true))
        || (!$json && !in_array($input['action'], ['open', 'sign_in', 'stop'], true))) {
        mp_frontera_tunnel_staff_reply(400, $unavailable, $json);
    }

    if (current_user() === null) {
        // Global ID enforcement can refuse the login before the fleet check.
        // Give the same next step without admitting the session or the target.
        $profile = mp_frontera_tunnel_config();
        $needsFactor = $input['action'] === 'open' && isset($profile['fleet']) && mp_fleet_mfa_required($profile['fleet'], suite_sso_local_role($_SESSION['suite_role'] ?? null) ?? '');
        mp_frontera_tunnel_staff_reply(403, $needsFactor ? ['state' => 'second_factor_required'] : $unavailable, $json);
    }
    $actor = mp_frontera_tunnel_staff_actor(require_login('clients.php'));
    $sessionId = session_id();
    if ($actor === null || !mp_frontera_tunnel_staff_session_matches($actor, $input['csrf'], $sessionId)) {
        mp_frontera_tunnel_staff_reply(403, $unavailable, $json);
    }
    csrf_check();
    tenant_bind($actor['tenant_id']);
    $config = mp_frontera_tunnel_config();
    // Never promote a password login or replay a launch. Only the explicit second POST
    // ends the local login. ID handles sign-in and Milepost checks the new user afresh.
    if ($input['action'] === 'check') {
        if (!isset($config['fleet']) || !mp_frontera_tunnel_staff_origin_allowed($config, auth_session_origin($_SESSION))
            || mp_fleet_launch_claims($config['fleet'], $actor['role']) === null
            || mp_frontera_tunnel_staff_record_blocks_open($_SESSION[MP_FRONTERA_TUNNEL_STAFF_SLOT] ?? null, mp_frontera_tunnel_now_ms())) {
            mp_frontera_tunnel_staff_reply(403, $unavailable, true);
        }
        // One 65-second wait at 750 ms intervals fits with room for retries.
        // Charge before releasing the session lock or requesting another wake.
        $now = time();
        $byComputer = [];
        foreach ($_SESSION['frontera_checks'] ?? [] as $id => $times) {
            if (!is_array($times)) continue; // Old sessions stored a single list.
            $recent = array_filter($times, static fn(int $at): bool => $at > $now - 120);
            if ($recent) $byComputer[$id] = $recent;
        }
        $checks = $byComputer[$input['id']] ?? [];
        if (count($checks) >= 96) mp_frontera_tunnel_staff_reply(429, $unavailable, true);
        $checks[] = $now;
        $byComputer[$input['id']] = array_values($checks);
        $_SESSION['frontera_checks'] = $byComputer;
        session_write_close();
        $row = mp_frontera_staff_enrollment(db(), $actor['user_id'], $actor['tenant_id'], $input['id'], liveFields: true);
        $status = !$row ? null : mp_frontera_tunnel_staff_status(db(), $actor['user_id'], $actor['tenant_id'], (int)$row['client_id'], $input['id'], prepare: true);
        if (isset($status['wait_target'])) {
            if ($status['state'] === 'waiting') mp_frontera_tunnel_staff_reply(200, ['state' => 'waiting'], true);
            if ($status['state'] === 'ready' && (hash_equals($status['target'], $input['target'])
                || hash_equals($status['wait_target'], $input['target']))) {
                mp_frontera_tunnel_staff_reply(200, ['state' => 'ready', 'target' => $status['target']], true);
            }
        }
        mp_frontera_tunnel_staff_reply(409, $unavailable, true);
    }
    if (!$json && in_array($input['action'], ['open', 'sign_in'], true)) {
        if (isset($config['fleet'])) {
            $enrollment = mp_frontera_staff_enrollment(db(), $actor['user_id'], $actor['tenant_id'], $input['id'], liveFields: true);
            $config = $enrollment === null ? null : mp_fleet_target($config, (int)$enrollment['client_id'], $input['id'], $actor['user_id']);
            $selected = $config;
        } else {
            $selected = mp_frontera_tunnel_for_agent($config, $input['id']);
        }
        if (mp_frontera_tunnel_signin_required($selected, $actor, auth_session_origin($_SESSION))) {
            if (empty(cfg('suite_sso', [])['enabled'])) {
                mp_frontera_tunnel_staff_reply(503, $unavailable, false, $input['id']);
            }
            if (mp_frontera_tunnel_staff_record_blocks_open($_SESSION[MP_FRONTERA_TUNNEL_STAFF_SLOT] ?? null, mp_frontera_tunnel_now_ms())) {
                mp_frontera_tunnel_staff_reply(409, $unavailable, false, $input['id']);
            }
            $snapshot = mp_frontera_tunnel_staff_snapshot(db(), $actor['user_id'], $actor['tenant_id'],
                $selected['client_id'], $input['id'], requireOnline: false);
            if (($snapshot['staff']['role'] ?? null) !== $actor['role'] || $snapshot['config'] !== $selected) {
                mp_frontera_tunnel_staff_reply(403, $unavailable, false);
            }
            if ($input['action'] === 'open') {
                mp_frontera_tunnel_staff_reply(200, ['state' => 'sign_in_required',
                    'needs_factor' => isset($config['fleet']) && mp_fleet_mfa_required($config['fleet'], $actor['role'])], false, $input['id'], $input['csrf']);
            }
            $destination = suite_login_handoff_url(client_dashboard_return_path($selected['client_id']));
            logout();
            header('Location: ' . $destination, true, 303);
            exit;
        }
        if ($input['action'] === 'sign_in') {
            mp_frontera_tunnel_staff_reply(403, $unavailable, false);
        }
    }
    $originAllowed = static fn(): bool => $input['action'] === 'stop'
        || mp_frontera_tunnel_staff_origin_allowed($config, auth_session_origin($_SESSION));
    if (!$originAllowed()) {
        mp_frontera_tunnel_staff_reply(403, $unavailable, $json);
    }
    $reopen = static fn(): bool => mp_frontera_tunnel_staff_actor(current_user()) === $actor
        && mp_frontera_tunnel_staff_session_matches($actor, $input['csrf'], $sessionId) && $originAllowed();
    ignore_user_abort(true);
    if ($input['action'] === 'open') {
        mp_frontera_tunnel_staff_open(db(), $actor, $input, $config, $reopen, $json);
    }
    $record = $_SESSION[MP_FRONTERA_TUNNEL_STAFF_SLOT] ?? null;
    if (!mp_frontera_tunnel_staff_record_matches($record, $actor, $input['handle'])) {
        $outcome = $input['action'] === 'stop'
            ? mp_frontera_tunnel_staff_previous_outcome($actor, $input['handle'], mp_frontera_tunnel_now_ms()) : null;
        if ($outcome !== null) {
            $state = $outcome['state'];
            mp_frontera_tunnel_staff_reply(
                $state === 'stop_unconfirmed' ? 503 : 200, ['state' => $state], $json, $outcome['staff']['agent_id']
            );
        }
        mp_frontera_tunnel_staff_reply(409, $unavailable, $json);
    }
    // Cleanup remains bound to the original attempt and transport even after removing a device.
    if ($input['action'] === 'stop') {
        mp_frontera_tunnel_staff_stop($record, $config, $reopen, $json);
    }
    mp_frontera_tunnel_staff_run(db(), $actor, $input, $record, $config, $reopen);
} catch (Throwable) {
    mp_frontera_tunnel_staff_reply(503, $unavailable, $json);
}
