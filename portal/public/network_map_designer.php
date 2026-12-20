<?php
/** Administrator-only network map designer page. */
declare(strict_types=1);
require_once __DIR__ . '/../lib/render.php';
require_once __DIR__ . '/../lib/client_dashboard.php';
require_once __DIR__ . '/../lib/network_map_store.php';
require_once __DIR__ . '/../lib/network_map_edits_store.php';
require_once __DIR__ . '/../lib/network_map_presentation.php';
enforce_https();

$user = require_admin();
http_response_code(501);
layout_header('Network map designer', $user, false);
echo 'not implemented';
layout_footer();
