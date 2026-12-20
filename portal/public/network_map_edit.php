<?php
/**
 * POST network_map_edit.php: one administrator adjustment to a client's automatic network map.
 *
 * Signed-in administrators only, with the CSRF token, exactly like the network page that shows the
 * map. The client is resolved through the tenant-scoped lookup, so another workspace's client, a
 * missing one and a malformed id are all "Not found". The change itself is validated against the
 * saved map, stored in network_map_edits fenced on the map version the person saw, and audited with
 * the action name and a count only (never a name, note or key).
 *
 * An administrator who accepts a Westy suggestion in the chat posts here too, with source=westy. That
 * fixed word is the only thing added to the audit detail, and it is allowed only for the changes Westy
 * may suggest (confirm or reject an inferred link, add a manual link). Any other source value is ignored.
 *
 * A plain form post redirects back to the map with a message. The layout script and the Westy chat send
 * format=json and get JSON back.
 */
declare(strict_types=1);
require_once __DIR__ . '/../lib/render.php';
require_once __DIR__ . '/../lib/client_dashboard.php';
require_once __DIR__ . '/../lib/network_map_edits_store.php';
require_once __DIR__ . '/../lib/network_map_presentation.php';
enforce_https();

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'POST') {
    http_response_code(405); header('Allow: POST'); exit('POST required.');
}
$rawClient = $_POST['client_id'] ?? '';
$clientId = is_string($rawClient) && preg_match('/^[1-9][0-9]{0,9}$/D', $rawClient) === 1 ? (int)$rawClient : null;
$json = ($_POST['format'] ?? '') === 'json';
$user = require_admin($clientId === null ? null : network_integrations_return_path($clientId));
// The shared check exits on failure. Log the reason with a fixed page name and a canonical id only.
$sentCsrf = $_POST['csrf'] ?? '';
$issuedCsrf = $_SESSION['csrf'] ?? '';
if (!is_string($sentCsrf) || !is_string($issuedCsrf) || $issuedCsrf === '' || !hash_equals($issuedCsrf, $sentCsrf)) {
    try {
        audit((int)$user['id'], null, 'security_action_denied', 'client#' . ($clientId ?? 'unknown') . ' reason=csrf page=network_map_edit');
    } catch (Throwable $e) {
        // A logging outage must not prevent the shared 403 response.
        error_log('[milepost] network map CSRF audit failed: ' . get_class($e));
    }
}
csrf_check();

$back = static fn(int $id): string => network_integrations_return_path($id) . '#network-diagram';
$refuse = static function (string $message, int $status) use ($json, $clientId, $back): never {
    if ($json) json_err($message, $status);
    if ($clientId === null || $status === 404) { http_response_code(404); exit('Not found.'); }
    $_SESSION['mp_flash'] = ['err', $message];
    header('Location: ' . $back($clientId)); exit;
};
if ($clientId === null || client_dashboard_find_client(db(), $clientId) === null) $refuse('Not found', 404);

$action = is_string($_POST['action'] ?? null) ? $_POST['action'] : '';
$fromWesty = ($_POST['source'] ?? null) === 'westy';
if ($fromWesty && !in_array($action, MP_NETWORK_MAP_SUGGESTABLE_ACTIONS, true)) $refuse('That change cannot come from a Westy suggestion.', 422);
try {
    $result = network_map_edit_handle(db(), tenant_require(), $clientId, (int)$user['id'], $action, $_POST, null,
        static fn(array $map): array => network_map_layout_positions($map, MP_NETWORK_MAP_VIEW_WIDE));
} catch (NetworkMapEditRefused $e) {
    $refuse($e->getMessage(), $e->status);
}
audit((int)$user['id'], null, 'network_map.edit', 'client#' . $clientId . ' action=' . $result['action'] . ' edits=' . (int)$result['written'] . ($fromWesty ? ' source=westy' : ''));
if ($json) {
    $response = ['ok' => true, 'written' => (int)$result['written'], 'message' => network_map_edit_done($result['action'])];
    if ($result['action'] === 'add_node') $response['node'] = $result['node'];
    json_out($response);
}
$_SESSION['mp_flash'] = ['ok', network_map_edit_done($result['action'])];
header('Location: ' . $back($clientId));
exit;
