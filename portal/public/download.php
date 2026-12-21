<?php
/**
 * Public agent download endpoint.
 *
 *   GET /download.php?t=<deployment-share-token>
 *   The link carries a signed share token. After the deployment checks it serves the published
 *   core MSI under its enrollment file name, or the v1 ticket-based .cmd when requested.
 *   Without a core publication the same link serves the v1 .cmd.
 *
 * No login is required. The signed share token authorizes the download.
 */
declare(strict_types=1);
require_once __DIR__ . '/../lib/bootstrap.php';
require_once __DIR__ . '/../lib/installer_delivery.php';
require_once __DIR__ . '/../lib/installer_funnel.php';
require_once __DIR__ . '/../lib/customer_portal.php';
require_once __DIR__ . '/../lib/tenancy.php';   // T-4: the enrollment-key resolvers
require_once __DIR__ . '/../lib/setup_link_page.php';   // what a person sees when the link cannot be used
enforce_https();

$deliverySettings = cfg('installer_delivery');
$hasCore = is_array($deliverySettings) && array_key_exists('core_catalog_sha256', $deliverySettings);
$deliveryCfg = id_delivery_config($deliverySettings);

if ($hasCore || $deliveryCfg['mode'] === 'immutable') {
    /* ========================= IMMUTABLE ENROLLMENT DELIVERY (Phase 1D) =========================
     * Accept ONLY the signed deployment-share token. Never byte-patch an MSI on this path. Failures
     * are generic and never reveal whether a given deployment exists. */
    $genericFail = static function (): void {
        mp_setup_link_fail_page(404, false);   // one page for unknown, switched off and expired
    };

    $baseUrl = rtrim((string)cfg('base_url', ''), '/');
    if (!id_portal_url_is_cmd_safe($baseUrl)) {
        mp_setup_link_fail_page(500, true, 'download.php: base_url is not an HTTPS address a .cmd can carry');
    }
    // Immutable delivery relies entirely on app_secret for token security — fail closed if it is
    // empty, too short, or still the shipped sample. (Never echo the secret.)
    if (!id_app_secret_ok(cfg('app_secret', ''))) {
        mp_setup_link_fail_page(500, true, 'download.php: app_secret is not usable for immutable delivery');
    }

    $subkey = id_derive_subkey((string)cfg('app_secret', ''));
    if ($hasCore && !is_string($_GET['t'] ?? '')) { $genericFail(); }
    $rowId  = id_verify_share_token($subkey, (string)($_GET['t'] ?? ''));
    if ($rowId === null) { $genericFail(); }

    // T-4: the registered resolver (key row named by the VERIFIED token). is_active/expiry stay
    // checked by id_row_is_valid() after the fetch, exactly as before.
    $dep = tenant_resolve_by('enrollment_key_id', $rowId);
    if (!id_row_is_valid($dep, time())) { $genericFail(); }
    if (!mp_cp_enrollment_guard(db(), $dep, time())) { $genericFail(); }

    $auditDownload = static function (?string $ticket, string $variant) use ($dep, $subkey): void {
        try {
            $owner = mp_enroll_tenant_gate($dep);
            $attempt = mp_if_attempt($subkey, $ticket);
            $detail = mp_if_detail('agent_download_immutable', $attempt ?? [], (string)($dep['client_name'] ?? ''), ['variant'=>$variant]);
            mp_if_defer(static function () use ($owner, $detail): void {
                $write = static fn() => audit(null, null, 'agent_download_immutable', $detail);
                if ($owner['ok'] && $owner['tenant_id'] > 0 && mp_audit_has_tenant_column()) {
                    tenant_scope($owner['tenant_id'], $write);
                } else {
                    $write();
                }
            });
        } catch (Throwable) { /* Audit storage is independent of download availability. */ }
    };

    if ($hasCore && array_key_exists('f', $_GET) && $_GET['f'] !== 'cmd') { $genericFail(); }
    if ($hasCore && !array_key_exists('f', $_GET)) {
        require_once __DIR__ . '/../lib/agent_modules.php';
        require_once __DIR__ . '/../lib/desktop_hold.php';
        $linkSlot = $portalSlot = $handle = null;
        $release = static function () use (&$linkSlot, &$portalSlot, &$handle): void {
            if (is_resource($handle)) fclose($handle);
            if (is_resource($portalSlot[1] ?? null)) fclose($portalSlot[1]);
            if (is_resource($linkSlot[1] ?? null)) {
                // desktop_hold_lock rechecks the inode after locking. Remove a per-link marker while we still own it.
                @unlink($linkSlot[0]);
                fclose($linkSlot[1]);
            }
        };
        register_shutdown_function($release);
        try {
            $directory = desktop_transient_directory();
            $linkSlot = mp_agent_module_slot($directory . '/installer-core-link-' . $rowId, 2);
            if ($linkSlot !== null) $portalSlot = mp_agent_module_slot($directory . '/installer-core-slot', 6);
        } catch (Throwable) {
            mp_setup_link_log('Direct MSI slot directory unavailable.');
            $genericFail();
        }
        if ($portalSlot === null) {
            $release();
            foreach (id_no_store_headers() as $h) { header($h); }
            http_response_code(429);
            header('Retry-After: 120');
            header('Content-Type: text/plain; charset=utf-8');
            echo htmlspecialchars('The download is busy. Try again in two minutes.', ENT_QUOTES, 'UTF-8');
            exit;
        }
        $reason = 'Direct MSI catalog verification failed.';
        try {
            require_once __DIR__ . '/../lib/windows_package.php';
            $owner = mp_enroll_tenant_gate($dep);
            $catalog = mp_wp2_load(APP_ROOT, $deliverySettings, $owner['tenant_id'] ?? 0);
            $reason = 'Direct MSI core package verification failed.';
            $core = mp_wp2_open_core(APP_ROOT, $catalog);
            $handle = $core['handle'];
            $fname = mp_et_filename((string)cfg('app_secret', ''), $rowId, (string)($dep['client_name'] ?? ''));
            if ($fname === null) { $genericFail(); }
        } catch (Throwable) {
            mp_setup_link_log($reason);
            $genericFail();
        }
        $auditDownload(null, 'core');
        set_time_limit(0);
        ignore_user_abort(false);
        ini_set('zlib.output_compression', '0');
        while (ob_get_level() > 0 && ob_end_clean()) {}
        foreach (id_no_store_headers() as $h) { header($h); }
        header('Content-Type: application/octet-stream');
        header('Content-Disposition: attachment; filename="' . $fname . '"');
        header('Content-Length: ' . $core['bytes']);
        $remaining = $core['bytes'];
        while ($remaining > 0 && !connection_aborted()) {
            $chunk = fread($handle, min(65536, $remaining));
            if ($chunk === false || $chunk === '') break;
            echo $chunk;
            flush();
            $remaining -= strlen($chunk);
        }
        $release();
        exit;
    }

    // Issue a fresh bounded install ticket ONLY after all deployment checks pass. The Windows
    // bootstrap may be transferred to another laptop, so retain the four-hour transfer floor even
    // when an existing server config still contains the former 30-minute sample value.
    $ticketTtl = id_windows_transfer_ticket_ttl(cfg('installer_delivery'));
    $ticket  = id_make_install_ticket($subkey, (int)$dep['id'], $ticketTtl, time());
    $ps1Path = APP_ROOT . '/resources/immutable_installer_bootstrap.ps1';
    if (!is_file($ps1Path)) { mp_setup_link_fail_page(503, true, 'download.php: resources/immutable_installer_bootstrap.ps1 is missing'); }

    // The generated .cmd carries only the ticket + non-secret portal URL (never the key/path/token-in-URL).
    $cmd = id_render_bootstrap_cmd((string)file_get_contents($ps1Path), $baseUrl, $ticket);

    $auditDownload($ticket, id_variant_for_row($dep));

    $fname = id_bootstrap_filename((string)($dep['client_name'] ?? 'Client'));
    foreach (id_no_store_headers() as $h) { header($h); }
    header('Content-Type: application/octet-stream');
    header('Content-Disposition: attachment; filename="' . $fname . '"');
    header('Content-Length: ' . strlen($cmd));
    echo $cmd;
    exit;
}

mp_setup_link_fail_page(503, true, 'Windows installer delivery requires installer_delivery.mode to be immutable.');
