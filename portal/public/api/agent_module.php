<?php
/** GET the fixed package named by an enrolled computer's compiled-in SHA-256. */
declare(strict_types=1);
require_once __DIR__ . '/../../lib/auth.php';
require_once __DIR__ . '/../../lib/agent_modules.php';
enforce_https();
header('Cache-Control: no-store, no-transform');
if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'GET') json_err('GET required', 405);
$agent = require_agent();
$agentId = (int)$agent['id'];
$tenantId = tenant_of_agent($agent);
tenant_bind($tenantId);

$query = mp_agent_module_query($_SERVER['QUERY_STRING'] ?? '');
if ($query === null) json_err('Module unavailable', 404);
if ($query['name'] === 'rustdesk') {
    require_once __DIR__ . '/../../lib/capabilities.php';
    if (mp_agent_platform($agent) !== 'windows' || (int)($agent['isolated'] ?? 0) !== 0) json_err('Module unavailable', 404);
}
$file = mp_agent_module_open(APP_ROOT . '/installers/modules', $query['name'], $query['sha256']);
if ($file === null) json_err('Module unavailable', 404);
$stat = fstat($file);
if ($stat === false) json_err('Module unavailable', 404);
$size = $stat['size'];
$range = $_SERVER['HTTP_RANGE'] ?? null;
$start = mp_agent_module_offset($range, $size);
header('Accept-Ranges: bytes');
if ($start === null) {
    header('Content-Range: bytes */' . $size);
    json_err('Range not satisfiable', 416);
}
if (fseek($file, $start) !== 0) json_err('Module unavailable', 404);

$hold = mp_agent_module_acquire($agentId);
if ($hold === null) {
    header('Retry-After: 120');
    json_err('Download busy', 503);
}
register_shutdown_function('desktop_hold_release', $hold);

// Recheck the authenticated device under the lifecycle lock before recording the start.
// The short transaction ends before the first byte. Only file locks survive the stream.
try {
    $admitted = mp_active_tenant_write(db(), $tenantId,
        static function (PDO $pdo) use ($agent, $agentId, $tenantId, $start, $query): bool {
            $current = $pdo->prepare('SELECT * FROM agents WHERE id = ? AND tenant_id = ? AND auth_token_hash = ? AND is_archived = 0 FOR UPDATE');
            $current->execute([$agentId, $tenantId, $agent['auth_token_hash']]);
            $device = $current->fetch(PDO::FETCH_ASSOC);
            if (!$device || ($query['name'] === 'rustdesk' && (mp_agent_platform($device) !== 'windows'
                || (int)($device['isolated'] ?? 0) !== 0))) return false;
            if ($start === 0) {
                $detail = 'name=' . $query['name'] . ' sha256=' . $query['sha256'];
                $seen = $pdo->prepare("SELECT 1 FROM audit_log WHERE tenant_id = ? AND agent_id = ?
                    AND created_at > UTC_TIMESTAMP() - INTERVAL 24 HOUR
                    AND action = 'agent_module_fetch' AND detail = ? LIMIT 1");
                $seen->execute([$tenantId, $agentId, $detail]);
                if ($seen->fetchColumn() === false) {
                    mp_audit_write($pdo, $tenantId, null, $agentId, 'agent_module_fetch', $detail, client_ip(), true);
                }
            }
            return true;
        });
} catch (TenantLifecycleInvalid) {
    json_err('Not accepted', 403);
}
if (!$admitted) json_err('Unauthorized', 401);

set_time_limit(0);
ignore_user_abort(false);
ini_set('zlib.output_compression', '0');
while (ob_get_level() > 0 && ob_end_clean()) {}
header('Content-Type: application/octet-stream');
header('X-Content-Type-Options: nosniff');
if ($range !== null) {
    http_response_code(206);
    header('Content-Range: bytes ' . $start . '-' . ($size - 1) . '/' . $size);
}
$remaining = $size - $start;
header('Content-Length: ' . $remaining);
while ($remaining > 0 && !connection_aborted()) {
    $chunk = fread($file, min($remaining, 65536));
    if ($chunk === false || $chunk === '') break;
    echo $chunk;
    flush();
    $remaining -= strlen($chunk);
}
fclose($file);
