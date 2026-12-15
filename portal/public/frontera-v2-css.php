<?php
declare(strict_types=1);

require_once __DIR__ . '/../lib/render.php';
require_once __DIR__ . '/../lib/frontera_tunnel_assets.php';

mp_frontera_tunnel_staff_headers();
if (!mp_frontera_is_https()) {
    http_response_code(400);
    exit;
}
enforce_https();
if (current_user() === null) {
    http_response_code(403);
    exit;
}
mp_frontera_tunnel_asset_serve('css', require_login('clients.php'));
