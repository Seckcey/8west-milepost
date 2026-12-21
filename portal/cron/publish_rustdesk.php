<?php
/** Publish the unmodified, previously vendor-verified release artifact. CLI only. */
declare(strict_types=1);

if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }
require_once __DIR__ . '/../lib/agent_modules.php';

if ($argc !== 4 || !preg_match('/\A[0-9a-f]{64}\z/', $argv[2]) || !ctype_digit($argv[3]) || (int)$argv[3] < 1) {
    fwrite(STDERR, "Usage: php publish_rustdesk.php <verified-file> <approved-sha256> <approved-bytes>\n");
    exit(2);
}
try {
    mp_publish_rustdesk(dirname(__DIR__) . '/installers/modules', $argv[1], $argv[2], (int)$argv[3]);
    echo "RustDesk package verified and published.\n";
} catch (Throwable) {
    fwrite(STDERR, "Publication failed. Check the approved artifact, pins and protected directory.\n");
    exit(1);
}
