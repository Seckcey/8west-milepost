<?php
declare(strict_types=1);
/**
 * One threat. The page opens at once with what the last check knows. The details, with the commands and names an
 * attacker chose, come live from Bitdefender: loaded into the page (fragment=1), or with it when there is no script
 * (live=1). They are drawn and gone: not saved, not cached, not logged. It changes nothing at Bitdefender.
 * Westy's card stands above it: fragment=diagnosis is that card alone, from Milepost's own tables.
 */
require_once __DIR__ . '/../lib/render.php';
require_once __DIR__ . '/../lib/bitdefender_workspace_store.php';
require_once __DIR__ . '/../lib/bitdefender_threats.php';
require_once __DIR__ . '/../lib/bitdefender_threat_actions.php';
require_once __DIR__ . '/../lib/westy_threat_view.php';

enforce_https();
$user = require_login();
if (!in_array((string)($user['role'] ?? ''), ['admin', 'tech'], true)) {
    http_response_code(403);
    exit('Unavailable');
}
if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'GET') {
    header('Allow: GET');
    http_response_code(405);
    exit('Method not allowed');
}
header('Cache-Control: no-store, private');
$tenantId = tenant_require();
$ref = $_GET['incident'] ?? null;
$fragment = $_GET['fragment'] ?? null;
$live = $fragment === '1' || ($fragment === null && isset($_GET['live']));
$client = null;
if (array_diff(array_keys($_GET), ['client_id', 'incident', 'fragment', 'live']) === [] && in_array($fragment, [null, '1', 'diagnosis'], true) && ($_GET['live'] ?? '1') === '1'
    && mp_security_gateway_reference_valid($ref, 'incident') && is_string($_GET['client_id'] ?? null) && preg_match('/^[1-9][0-9]{0,9}$/D', $_GET['client_id']) === 1) {
    $st = tenant_prepare(db(), 'SELECT id, name, suite_customer_id FROM clients WHERE id = :client AND tenant_id = :tenant');
    $st->execute(['client' => (int)$_GET['client_id'], 'tenant' => $tenantId]);
    $client = $st->fetch() ?: null;
}
$raw = cfg('security_gateway', []);
$raw = is_array($raw) ? $raw : [];
$slug = (string)bd_deploy_tenant_slug(db(), $tenantId);
if ($client === null || mp_bd_incidents_config($slug, $raw) === null) {
    http_response_code(404);
    exit('Threat not found.');
}
$clientId = (int)$client['id'];
$now = time();
$answers = mp_bd_saved_read(db(), mp_bd_saved_source($slug, $raw), [$clientId], ['incidents', 'computers'], $now);
$saved = $answers[$clientId]['incidents'] ?? null;
$known = mp_bd_saved_usable($saved) && $saved['state'] === 'ok' ? array_column($saved['payload']['items'], null, 'incident_ref')[$ref] ?? null : null;
$computers = mp_bd_threat_computers(db(), $answers, $clientId)[$clientId] ?? [];
$details = $refusal = null;
// Whether Westy could read the threat: the last live answer says it, or else the saved one.
$closed = westy_threat_live($clientId, $ref, $now) ?? ['refused' => 'threat_refused', 'not_connected' => 'not_connected'][mp_bd_saved_usable($saved) ? $saved['state'] : ''] ?? '';
if (!mp_bd_customer_uuid_valid($client['suite_customer_id'])) {
    $refusal = 'This client is not connected to a Bitdefender company.';
} elseif ($live) {
    // Bitdefender can take many seconds to answer. The person's other pages must not wait for it.
    tenant_bind($tenantId);
    session_write_close();
    $read = mp_bd_incident_read($slug, (string)$client['suite_customer_id'], $ref, $raw);
    bd_session_reopen(db(), $user);
    $told = $read['ok'] ? '' : ['incident_not_listed' => 'threat_gone', 'incidents_refused' => 'threat_refused', 'not_mapped' => 'not_connected'][$read['reason'] ?? ''] ?? null;
    if ($told !== null) westy_threat_live_save($clientId, $ref, $closed = $told, time());
    if ($read['ok']) {
        $details = $read['data'];
        audit((int)$user['id'], null, 'bitdefender_threat_viewed', "client=$clientId incident=" . $details['incident']['number']);
    } else {
        $refusal = match (true) {
            ($read['reason'] ?? '') === 'incident_not_listed' => 'Bitdefender no longer lists this threat for this client. It may have been closed or removed in GravityZone. Go back to Threats to see what is open now.',
            ($read['reason'] ?? '') === 'incidents_refused' => "Bitdefender doesn't let Milepost read this client's threats.",
            mp_bd_customer_failure($read) === 'not_mapped' => 'This client is not connected to a Bitdefender company.',
            default => null,
        };
        if ($refusal === null) {
            http_response_code(503);
            $refusal = 'Milepost could not read the details from Bitdefender just now. Open this page again in a moment.';
        }
    }
}
$incident = $details['incident'] ?? $known;
$agent = $computers[$incident['computer']['endpoint_ref'] ?? ''] ?? null;
$model = ['clientId' => $clientId, 'clientName' => (string)$client['name'], 'ref' => $ref, 'incident' => $incident, 'checkedAt' => $known === null ? null : $saved['checked_at'],
    'agent' => $agent, 'actions' => $fragment === 'diagnosis' ? null : mp_bd_threat_actions(db(), $slug, $raw, $user, $agent), 'details' => $details, 'refusal' => $refusal, 'now' => $live ? time() : $now];
$westy = $fragment === '1' ? null : westy_threat_model(db(), $user, $client, $ref, $incident, $agent, $now, $closed);
if ($fragment === 'diagnosis' && $westy === null) {
    http_response_code(404);
    exit('Threat not found.');
}
if ($fragment !== null) {
    security_headers();
    // The page's script reads this and puts it into the page. Opened by itself it is an attacker's text without the page's
    // rules, so it gets the strictest ones: nothing runs, loads, is sent or framed, and nobody learns the address.
    header("Content-Security-Policy: default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'");
    header('Referrer-Policy: no-referrer');
    header('Content-Type: text/html; charset=utf-8');
    header('X-Milepost-Fragment: ' . ($westy === null ? 'bitdefender-threat' : 'westy-threat'));
    $westy === null ? mp_bd_threat_render($model) : westy_threat_render($westy);
    exit;
}
// Drawn as a secret page: no Westy script beside what an attacker wrote, and its script may ask for the details and nothing else.
layout_header('Threat', $user, false, true, '', 'bitdefender_threat.php');
?>
<link rel="stylesheet" href="assets/css/bitdefender.css?v=19">
<div class="bd-workspace">
  <p><a href="<?= e(mp_bd_threats_url($clientId)) ?>">← Threats</a></p>
  <h1>Threat</h1>
<?php if ($westy !== null) westy_threat_render(['notice' => westy_threat_notice_take($clientId, $ref)] + $westy); ?>
<?php mp_bd_threat_render($model); ?>
</div>
<script src="assets/js/bitdefender-panel.js?v=<?= e(MP_ASSET_VER) ?>" defer></script>
<?php if ($westy !== null): ?><script src="assets/js/westy-threat.js?v=<?= e(MP_ASSET_VER) ?>" defer></script><?php endif; ?>
<?php
layout_footer(true);
