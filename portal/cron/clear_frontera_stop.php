<?php
/** Resume one reviewed release on the protected portal host. */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }
require_once __DIR__ . '/../lib/bootstrap.php';
require_once __DIR__ . '/../lib/frontera_offers.php';

if ($argc !== 4 || !ctype_digit($argv[1]) || (int)$argv[1] <= 0) {
    fwrite(STDERR, "Usage: php clear_frontera_stop.php <tenant-id> <installer-sha256> <review-reference>\n");
    exit(2);
}
try {
    $operator = posix_getpwuid(posix_geteuid())['name'] ?? '';
    tenant_bind((int)$argv[1]);
    if (!mp_fleet_clear_stop(db(), (int)$argv[1], $argv[2], $operator, $argv[3])) {
        fwrite(STDERR, "No matching stop.\n");
        exit(1);
    }
    echo "Stop cleared and audited.\n";
} catch (Throwable) {
    fwrite(STDERR, "Could not clear this stop. Verify tenant, release, operator and audit log.\n");
    exit(1);
}
