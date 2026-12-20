<?php
declare(strict_types=1);

require_once __DIR__ . '/frontera_tunnel_staff.php';

const MP_FRONTERA_TUNNEL_JS_PATH = '/frontera-v2-js.php';
const MP_FRONTERA_TUNNEL_CSS_PATH = '/frontera-v2-css.php';

function mp_frontera_tunnel_asset_bytes(string $directory, string $file, int $limit): ?string
{
    $path = $directory . DIRECTORY_SEPARATOR . $file;
    clearstatcache(true, $path);
    if (!is_file($path) || is_link($path) || realpath($path) !== $path) {
        return null;
    }
    $bytes = @file_get_contents($path, false, null, 0, $limit + 1);
    return is_string($bytes) && $bytes !== '' && strlen($bytes) <= $limit ? $bytes : null;
}

/** Read and verify the same bytes the authenticated asset routes will serve. */
function mp_frontera_tunnel_assets(array $config, string $portalRoot = APP_ROOT): ?array
{
    $pins = ['js' => $config['asset_js_sha256'] ?? null, 'css' => $config['asset_css_sha256'] ?? null];
    if (!mp_frontera_tunnel_sha256_hex($pins['js']) || !mp_frontera_tunnel_sha256_hex($pins['css'])) {
        return null;
    }
    $root = realpath($portalRoot);
    $public = realpath($portalRoot . '/public');
    if ($root === false || $public !== $root . DIRECTORY_SEPARATOR . 'public') {
        return null;
    }
    $directory = $root . DIRECTORY_SEPARATOR . 'config' . DIRECTORY_SEPARATOR . 'frontera-staff-tunnel';
    clearstatcache(true);
    if (realpath($directory) !== $directory) {
        return null;
    }
    $manifestBytes = mp_frontera_tunnel_asset_bytes($directory, 'manifest.json', 512);
    $manifest = $manifestBytes === null ? null : mp_frontera_tunnel_decode_json_object($manifestBytes, 512);
    if ($manifest === null || !mp_frontera_tunnel_require_exact_fields($manifest, ['version', 'js_sha256', 'css_sha256'])
        || $manifest['version'] !== 2 || $manifest['js_sha256'] !== $pins['js'] || $manifest['css_sha256'] !== $pins['css']) {
        return null;
    }
    $js = mp_frontera_tunnel_asset_bytes($directory, 'viewer.js', 4 * 1024 * 1024);
    $css = mp_frontera_tunnel_asset_bytes($directory, 'viewer.css', 64 * 1024);
    if ($js === null || !hash_equals($pins['js'], hash('sha256', $js))
        || $css === null || !hash_equals($pins['css'], hash('sha256', $css))) {
        return null;
    }
    return ['js' => $js, 'css' => $css];
}

/** The approved viewer. One that cannot show this kind of session does not contain the payload that it would have to send. */
function mp_frontera_tunnel_viewer(array $config, ?string $payload, string $portalRoot = APP_ROOT): ?array
{
    $assets = mp_frontera_tunnel_assets($config, $portalRoot);
    if ($payload !== null && !in_array($payload, MP_FRONTERA_CONSOLE_PAYLOADS, true)) return null;
    if ($payload === 'frontera_console_v3' && !str_contains($assets['js'] ?? '', 'frontera_console_v2')) return null;
    return $assets !== null && $payload !== null && !str_contains($assets['js'], $payload) ? null : $assets;
}

/**
 * What the computer page shows for Frontera, from one status reading. Ready needs the approved viewer files
 * on this server too. The launch checks the person, the computer and the target again.
 */
function mp_frontera_tunnel_page_state(
    array $status, array $config, ?string $origin, ?array $record, int $now, string $portalRoot = APP_ROOT
): array {
    $console = $status['console'] ?? null;
    $payload = $status['payload'] ?? null;
    if ($status['state'] === 'ready' && mp_frontera_tunnel_viewer($config, $payload, $portalRoot) === null) {
        $status = ['state' => 'unavailable', 'target' => null];
        $console = match ($payload) {
            null => null,
            'frontera_console_v1' => 'update',
            default => 'viewer',
        };
    }
    // Whoever could not confirm the last Stop here reads that, until the computer has registered again.
    if ($console !== null && ($record['phase'] ?? null) === 'stop_unconfirmed'
        && $record['staff']['agent_id'] === $config['agent_id'] && $now < $record['retain_until']) {
        $console = match ($console) {
            'unregistered' => 'stop_waiting',
            'cleanup' => 'stop_unfinished',
            default => $console,
        };
    }
    return ['version' => 2, 'state' => $status['state'], 'target' => $status['target'],
        'requires_id' => !mp_frontera_tunnel_staff_origin_allowed($config, $origin),
        'sign_in_ready' => !empty(cfg('suite_sso', [])['enabled']),
        'request_open' => mp_frontera_tunnel_staff_record_blocks_open($record, $now),
        ...($console === null ? [] : ['notice' => mp_frontera_tunnel_console_text($console)])];
}

function mp_frontera_tunnel_asset_serve(string $kind, array $user): never
{
    $method = $_SERVER['REQUEST_METHOD'] ?? '';
    if (!in_array($method, ['GET', 'HEAD'], true)) {
        header('Allow: GET, HEAD');
        http_response_code(405);
        exit;
    }
    $origin = mp_frontera_tunnel_normalize_base_url(cfg('base_url', ''));
    $path = $kind === 'js' ? MP_FRONTERA_TUNNEL_JS_PATH : MP_FRONTERA_TUNNEL_CSS_PATH;
    if ($origin === null || !mp_frontera_is_https() || !mp_frontera_tunnel_staff_request_matches($_SERVER, $origin, $path)
        || !in_array($_SERVER['HTTP_SEC_FETCH_SITE'] ?? 'none', ['none', 'same-origin'], true)) {
        http_response_code(400);
        exit;
    }
    try {
        $actor = mp_frontera_tunnel_staff_actor($user);
        $config = mp_frontera_tunnel_config();
        if (isset($config['additional_devices'])) {
            $config = mp_frontera_tunnel_record_config(
                $config, $actor, $_SESSION[MP_FRONTERA_TUNNEL_STAFF_SLOT] ?? null
            );
        }
        if ($actor === null || $config === null
            || !mp_frontera_tunnel_staff_origin_allowed($config, auth_session_origin($_SESSION))) {
            http_response_code(403);
            exit;
        }
        tenant_bind($actor['tenant_id']);
        $pdo = db();
        $snapshot = mp_frontera_tunnel_staff_snapshot(
            $pdo, $actor['user_id'], $actor['tenant_id'], $config['client_id'], $config['agent_id'], false
        );
        if ($snapshot === null || $snapshot['staff']['role'] !== $actor['role']) {
            http_response_code(403);
            exit;
        }
        $bytes = mp_frontera_tunnel_assets($snapshot['config'])[$kind] ?? null;
        $current = mp_frontera_tunnel_staff_snapshot(
            $pdo, $actor['user_id'], $actor['tenant_id'], $config['client_id'], $config['agent_id'], false
        );
        if ($bytes === null || !mp_frontera_tunnel_snapshots_match($snapshot, $current, false)) {
            http_response_code(503);
            exit;
        }
        if (!session_write_close()) {
            http_response_code(503);
            exit;
        }
        header('Content-Type: ' . ($kind === 'js' ? 'text/javascript' : 'text/css') . '; charset=utf-8');
        header('Content-Length: ' . strlen($bytes));
        if ($method === 'GET') {
            echo $bytes;
        }
        exit;
    } catch (Throwable) {
        http_response_code(503);
        exit;
    }
}
