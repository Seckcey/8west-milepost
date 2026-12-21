<?php
/**
 * GET /api/agent_update.php?variant=lite|full   (Authorization: Bearer <token>)
 *
 * The agent self-update pull: streams the upgrade MSI to an already-enrolled agent. No
 * enrollment key is needed — the agent authenticates with its existing bearer token (the same
 * token heartbeat.php uses), and its state.json identity/token survives the MSI MajorUpgrade.
 *
 * CRITICAL: this streams verified bytes VERBATIM (readfile for legacy, an already verified open
 * descriptor for catalog packages). Unlike download.php it does NOT
 * byte-patch the enrollment key in — any mutation would change the bytes and break the agent's
 * SHA-256 check against the RELEASE-PINNED hash (config 'agent_update.expected_sha256').
 *
 * TRUST ANCHOR: bytes are served ONLY while they match that config pin, or the operator-pinned
 * package catalog when configured (config.php lives
 * outside the docroot and is never app-writable). This endpoint never self-computes a digest
 * and trusts it — missing/invalid pin or a byte mismatch is a generic 404, audited. So a
 * tampered installers/ tree alone can no longer push code to the fleet.
 *
 * EnrollKey across auto-update: the unpatched template carries the build placeholder key, but
 * the MSI (1.1.6+) preserves an existing real registry EnrollKey (RegistrySearch/SetProperty —
 * full story in config.sample.php 'agent_update'). It is therefore SAFE to reset/revoke an
 * auto-updated agent's token: on the next HTTP 401 the agent re-enrolls with its preserved
 * registry EnrollKey — no manual reinstall via download.php needed.
 */
declare(strict_types=1);
require_once __DIR__ . '/../../lib/auth.php';
require_once __DIR__ . '/../../lib/update_policy.php';
enforce_https();

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'GET') json_err('GET required', 405);

$coreRequest = ($_GET['layout'] ?? null) === 'core' || ($_GET['variant'] ?? null) === 'core';
// A pinned v2 request still gets the generic refusal when duplicate keys hide both core selectors.
if (!$coreRequest && is_string($_GET['catalog'] ?? null) && preg_match('/\A[a-f0-9]{64}\z/', $_GET['catalog'])) {
    $delivery = cfg('installer_delivery', []);
    $coreRequest = $_GET['catalog'] === ($delivery['core_catalog_sha256'] ?? null)
        && $_GET['catalog'] !== ($delivery['package_catalog_sha256'] ?? null);
}
if ($coreRequest) {
    $handle = null;
    try {
        $agent = authenticate_agent();
        if ($agent === null) json_err('Update unavailable', 404);
        tenant_bind(tenant_of_agent($agent));
        $directive = agent_update_resolve_current(db(), $agent);
        if (($directive['variant'] ?? null) !== 'core') json_err('Update unavailable', 404);
        $package = $directive['package'];
        mp_wp_require(mp_wp_core_request_matches($_SERVER['QUERY_STRING'] ?? '', $package['catalog_sha256']));
        $handle = mp_wp_core_open(APP_ROOT, $package['source_commit'], $package['bytes'], $directive['sha256']);
        $fresh = agent_update_resolve_current(db(), $agent);
        mp_wp_require($fresh === $directive);
        mp_audit_write(db(), (int)$agent['tenant_id'], null, (int)$agent['id'], 'agent_update',
            'variant=core version=' . $directive['target_version'], client_ip(), true);
        header('Content-Type: application/octet-stream');
        header('Cache-Control: no-store, no-transform');
        header('Content-Length: ' . $package['bytes']);
        header('X-Content-Type-Options: nosniff');
        fpassthru($handle); fclose($handle); exit;
    } catch (Throwable $e) {
        if (is_resource($handle)) fclose($handle);
        json_err('Update unavailable', 404);
    }
}

$agent = require_agent();

// Variant: from ?variant=, validated against the known templates; default from config.
$au = cfg('agent_update', []);
$default = in_array(($au['variant'] ?? 'lite'), ['lite', 'full'], true) ? $au['variant'] : 'lite';
$variant = (string)($_GET['variant'] ?? $default);
if (!in_array($variant, ['lite', 'full'], true)) json_err('Invalid variant');

// Recheck current holds, kill switch, release selection, ownership and busy work:
// an earlier heartbeat is not continuing authorization for a later download.
$directive = agent_update_resolve_current(db(), $agent);
if ($directive === null || $directive['variant'] !== $variant) json_err('Update unavailable', 404);

if (isset($directive['package'])) {
    $handle = null;
    try {
        $raw = cfg('installer_delivery', []);
        $catalog = mp_wp_load(APP_ROOT, is_array($raw) ? $raw : []);
        mp_wp_require($catalog !== null);
        $p = mp_wp_package($catalog, $directive['package']['layout'], $variant);
        mp_wp_require(mp_wp_request_matches($_GET, $p)
            && $p['catalog_sha256'] === $directive['package']['catalog_sha256']);
        $artifact = mp_wp_artifact($p, $_GET['module']);
        $handle = mp_wp_open(APP_ROOT . '/installers/packages', mp_wp_relative($p, $artifact), $artifact);
        $fresh = agent_update_resolve_current(db(), $agent);
        mp_wp_require($fresh !== null && $fresh === $directive);
        header('Content-Type: application/octet-stream');
        header('Cache-Control: no-store, no-transform');
        header('Content-Length: ' . $artifact['bytes']);
        header('X-Content-Type-Options: nosniff');
        fpassthru($handle); fclose($handle); exit;
    } catch (Throwable $e) {
        if (is_resource($handle)) fclose($handle);
        json_err('Update unavailable', 404);
    }
}
// A stale modular request cannot be answered with a different legacy release.
if (isset($_GET['catalog']) || isset($_GET['module']) || isset($_GET['layout'])) json_err('Update unavailable', 404);

$tpl = APP_ROOT . '/installers/agent-template-' . $variant . '.msi';
if (!is_file($tpl)) {
    http_response_code(404);
    exit('Update template not available.');
}

// Trust anchor: stream ONLY bytes matching the release-pinned hash from config. Missing/invalid
// pin or a byte mismatch = the SAME generic 404 as above (no oracle about which check failed).
$pin    = agent_update_pin($variant);
$actual = $pin !== '' ? hash_file('sha256', $tpl) : false;
if ($pin === '' || $actual === false || !hash_equals($pin, strtolower((string)$actual))) {
    agent_update_pin_audit($variant, $pin === '' ? 'missing' : 'mismatch');
    http_response_code(404);
    exit('Update template not available.');
}

audit(null, (int)$agent['id'], 'agent_update', 'variant=' . $variant);
if (agent_update_resolve_current(db(), $agent) === null) json_err('Update unavailable', 404);

// Stream the exact bytes the resolver hashed. readfile() avoids loading the (up to 24 MB) MSI
// into memory.
//
// Phase 1D note (COMMENT ONLY — no behavior change): this self-update path already streams the MSI
// VERBATIM (readfile, no byte-patching), exactly as the new immutable enrollment-delivery artifact
// endpoint does. It is unaffected by the delivery mode and must stay verbatim so the agent's SHA-256
// check against the resolver's hash keeps matching.
header('Content-Type: application/x-msi');
header('Cache-Control: no-store, no-transform');
header('Content-Length: ' . filesize($tpl));
header('X-Content-Type-Options: nosniff');
readfile($tpl);
