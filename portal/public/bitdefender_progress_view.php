<?php
declare(strict_types=1);
require_once __DIR__ . '/../lib/render.php';
require_once __DIR__ . '/../lib/bitdefender_progress.php';

// Show installation progress in a standalone window.
enforce_https();
security_headers();
header('Cache-Control: no-store');
http_response_code(501);
exit('not implemented');
