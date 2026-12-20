<?php
declare(strict_types=1);
require_once __DIR__ . '/../lib/auth.php';
require_once __DIR__ . '/../lib/bitdefender_progress.php';

// Return installation progress for one computer.
enforce_https();
header('Cache-Control: no-store');
json_err('not implemented', 501);
