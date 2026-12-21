<?php
declare(strict_types=1);

require_once __DIR__ . '/../../lib/render.php';
require_once __DIR__ . '/../../lib/frontera_tunnel.php';

function mp_frontera_tunnel_device_reply(array $reply, int $status = 200): never
{
    http_response_code($status);
    echo json_encode($reply, JSON_UNESCAPED_SLASHES);
    exit;
}

// Share one empty marker across PHP workers, including when MySQL itself is
// unavailable. Before a validated attempt exists, coalesce by device and site.
function mp_frontera_tunnel_device_failure(string $code, int $status, int $agentId = 0, ?string $attempt = null): never
{
    $dir = sys_get_temp_dir() . '/mp-frontera-refused-' . hash('sha256', __DIR__);
    if (!is_dir($dir)) @mkdir($dir, 0700);
    $key = $attempt ?? "$agentId/$code/" . intdiv(time(), 150);
    $marker = $dir . '/' . hash('sha256', $key);
    if (@mkdir($marker, 0700) || !is_dir($marker)) {
        error_log('Frontera device: ' . $code);
        // Occasionally retire only old, empty markers left by this route.
        if (mt_rand(1, 128) === 1 && !is_link($dir)) {
            foreach (@glob($dir . '/*', GLOB_ONLYDIR | GLOB_NOSORT) ?: [] as $old) {
                if (mp_frontera_tunnel_sha256_hex(basename($old)) && !is_link($old)
                    && (@filemtime($old) ?: PHP_INT_MAX) < time() - 86400) @rmdir($old);
            }
        }
    }
    mp_frontera_tunnel_device_reply(mp_frontera_tunnel_unavailable(), $status);
}

security_headers();
header('Cache-Control: no-store, private, max-age=0');
header('Referrer-Policy: no-referrer');
header('Content-Type: application/json; charset=utf-8');
if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    header('Allow: POST');
    mp_frontera_tunnel_device_failure('method', 405);
}
if (!mp_frontera_is_https() || ($_SERVER['QUERY_STRING'] ?? '') !== '') {
    mp_frontera_tunnel_device_failure('request_uri', 400);
}
enforce_https();
if (($_SERVER['CONTENT_TYPE'] ?? '') !== 'application/json' || isset($_SERVER['HTTP_CONTENT_ENCODING'])) {
    mp_frontera_tunnel_device_failure('content_type', 415);
}

$diagnostic = new FronteraTunnelDiagnostic();
$agentId = 0;
try {
    $agent = require_agent();
    $agentId = (int)$agent['id'];
    $diagnostic->code = 'request_body';
    $body = file_get_contents('php://input', false, null, 0, MP_FRONTERA_TUNNEL_BODY_LIMIT + 1);
    if (!is_string($body) || strlen($body) > MP_FRONTERA_TUNNEL_BODY_LIMIT) {
        mp_frontera_tunnel_device_failure('body_limit', 413, $agentId);
    }
    $request = mp_frontera_tunnel_parse_device_request($body);
    if ($request === null) {
        mp_frontera_tunnel_device_failure('request_invalid', 400, $agentId);
    }

    $diagnostic->attempt = $request['attempt'] ?? null;
    $diagnostic->code = 'tenant';
    $tenantId = tenant_of_agent($agent);
    tenant_bind($tenantId);
    $pdo = db();
    $operation = $request['op'];
    unset($request['protocol'], $request['op']);
    $reply = mp_frontera_tunnel_device_call($pdo, $agent, $operation, $request,
        supportV1: ($_SERVER['HTTP_X_FRONTERA_SUPPORT'] ?? '') === 'v1', diagnostic: $diagnostic);
    if ($reply['state'] === 'unavailable') {
        mp_frontera_tunnel_device_failure($diagnostic->code, 200, $agentId, $diagnostic->attempt);
    }
    if ($operation === 'register_host' && $reply['state'] === 'connected') {
        $diagnostic->code = 'registration_audit';
        mp_frontera_tunnel_audit($pdo, $tenantId, null, (int)$agent['id'], 'frontera_tunnel_host_registered');
    }
    mp_frontera_tunnel_device_reply($reply);
} catch (Throwable $e) {
    // Never log exception messages, SQL, request data, identity or keys.
    $suffix = $e instanceof PDOException ? '_sql_' . (int)($e->errorInfo[1] ?? 0) : '_exception';
    mp_frontera_tunnel_device_failure($diagnostic->code . $suffix, 503, $agentId, $diagnostic->attempt);
}
