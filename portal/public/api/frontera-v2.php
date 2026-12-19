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

security_headers();
header('Cache-Control: no-store, private, max-age=0');
header('Referrer-Policy: no-referrer');
header('Content-Type: application/json; charset=utf-8');
$unavailable = mp_frontera_tunnel_unavailable();

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    header('Allow: POST');
    mp_frontera_tunnel_device_reply($unavailable, 405);
}
if (!mp_frontera_is_https() || ($_SERVER['QUERY_STRING'] ?? '') !== '') {
    mp_frontera_tunnel_device_reply($unavailable, 400);
}
enforce_https();
if (($_SERVER['CONTENT_TYPE'] ?? '') !== 'application/json' || isset($_SERVER['HTTP_CONTENT_ENCODING'])) {
    mp_frontera_tunnel_device_reply($unavailable, 415);
}

try {
    $agent = require_agent();
    $body = file_get_contents('php://input', false, null, 0, MP_FRONTERA_TUNNEL_BODY_LIMIT + 1);
    if (!is_string($body) || strlen($body) > MP_FRONTERA_TUNNEL_BODY_LIMIT) {
        mp_frontera_tunnel_device_reply($unavailable, 413);
    }
    $request = mp_frontera_tunnel_parse_device_request($body);
    if ($request === null) {
        mp_frontera_tunnel_device_reply($unavailable, 400);
    }

    $tenantId = tenant_of_agent($agent);
    tenant_bind($tenantId);
    $pdo = db();
    $operation = $request['op'];
    unset($request['protocol'], $request['op']);
    $reply = mp_frontera_tunnel_device_call($pdo, $agent, $operation, $request,
        supportV1: ($_SERVER['HTTP_X_FRONTERA_SUPPORT'] ?? '') === 'v1');
    if ($operation === 'register_host' && $reply['state'] === 'connected') {
        mp_frontera_tunnel_audit($pdo, $tenantId, null, (int)$agent['id'], 'frontera_tunnel_host_registered');
    }
    mp_frontera_tunnel_device_reply($reply);
} catch (Throwable $e) {
    mp_frontera_tunnel_device_reply($unavailable, 503);
}
