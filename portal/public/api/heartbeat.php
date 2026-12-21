<?php
/**
 * POST /api/heartbeat.php   (Authorization: Bearer <token>)
 * Agent reports it's alive plus volatile state. Returns whether jobs are waiting.
 *
 * Body: { last_user, public_ip, local_ip, agent_version, rustdesk_id, rustdesk_pass,
 *         rustdesk_version, rustdesk_status }
 * Returns: { ok, pending_jobs }
 *
 * rustdesk_pass semantics (reliability fix): the Windows agent sends it only after a
 * verified apply. macOS ignores this untrusted field (the protected portal-admin workflow owns
 * the credential) except for a Mac 0.6.0 managed-credential build, whose generated value is
 * accepted only beside a same-heartbeat agent_managed readiness fact and acknowledged with a
 * one-way digest (rustdesk_credential.digest). The CASE guard below keeps the stored value — so a failed
 * provisioning can never overwrite a working credential. A server-owned boolean in
 * the sanitized status records whether THIS heartbeat supplied a verified credential;
 * historical storage is never accepted as current-heartbeat proof. rustdesk_version /
 * rustdesk_status are the RustDesk inventory. Legacy and non-Windows agents may omit status and
 * keep prior storage; Windows v3 builds get a current non-ready receipt when they omit it so an
 * older ready receipt can never ride a newer heartbeat.
 */
declare(strict_types=1);
require_once __DIR__ . '/../../lib/auth.php';
require_once __DIR__ . '/../../lib/tenancy.php';   // Phase 7 / T-1: the scoping seam
require_once __DIR__ . '/../../lib/realtime.php';
require_once __DIR__ . '/../../lib/update_policy.php';
require_once __DIR__ . '/../../lib/patch.php';
require_once __DIR__ . '/../../lib/winget.php';
require_once __DIR__ . '/../../lib/lan.php';
require_once __DIR__ . '/../../lib/policy.php';   // effective policy → monitor_services directive
require_once __DIR__ . '/../../lib/script_runs.php';
require_once __DIR__ . '/../../lib/capabilities.php';   // R3: capability advertise sanitize/store
require_once __DIR__ . '/../../lib/agent_modules.php';
require_once __DIR__ . '/../../lib/terminal_grant.php'; // user shell: terminal key delivery + capability check
require_once __DIR__ . '/../../lib/rt_hello.php';       // the server-only token-rotation marker
require_once __DIR__ . '/../../lib/rustdesk.php';       // Windows v3 status-omission fail-closed floor
require_once __DIR__ . '/../../lib/isolation.php';      // 6.1c: measured isolation state + events (pure)
require_once __DIR__ . '/../../lib/alerts.php';         // 6.1c: latched alerts for agent-reported isolation events
require_once __DIR__ . '/../../lib/snmp_client_secrets.php'; // 7.3: recurring gate + explicit one-target tests
require_once __DIR__ . '/../../lib/snmp_health_assignment.php'; // 7.3: exact saved-device health polling
enforce_https();

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') json_err('POST required', 405);

$agent = require_agent();
// Phase 7 / T-6 suspension (pool mode only — the decided lean: refuse-in-pool, tolerate-in-single):
// a non-active tenant's devices poll no directives and receive no work. In single mode this block
// costs nothing and changes nothing — the house tenant cannot suspend itself out of its own fleet.
// Job RESULT uploads are deliberately NOT refused (drain-in-flight: refusing a result would lose
// work a device already performed); starving the heartbeat starves all new work anyway.
if (tenant_mode() === 'pool') {
    $tSt = db()->prepare('SELECT t.status FROM tenants t WHERE t.id = ?');
    $tSt->execute([(int)($agent['tenant_id'] ?? 0)]);
    if ((string)$tSt->fetchColumn() !== 'active') {
        audit(null, (int)$agent['id'], 'agent_tenant_deny', 'endpoint=heartbeat reason=tenant_not_active');
        json_err('Not accepted', 403);
    }
}
// The tenant derives from the AUTHENTICATED device — never from anything in the request body.
// Placed before any early return so every scoped read below this line is in scope.
tenant_bind(tenant_of_agent($agent));
$in = read_json_body($heartbeatJson);
$heartbeatPlatform = mp_agent_platform($agent);
$watchWithoutCapabilityList = false;
if ($heartbeatPlatform === 'windows' && isset($in['rustdesk_status']['inbound'])) {
    $wire = json_decode($heartbeatJson);
    // Associative decoding turns {} and {"0": ...} into PHP lists. Only a JSON list can prove coverage.
    if (!is_array($wire->rustdesk_status->inbound->intervals ?? null)) unset($in['rustdesk_status']['inbound']);
    else $watchWithoutCapabilityList = !is_array($wire->capabilities ?? null);
}
unset($heartbeatJson, $wire);
$modulesJson = array_key_exists('modules', $in)
    ? json_encode(mp_agent_modules_sanitize($in['modules']), JSON_THROW_ON_ERROR) : null;

$lastUser = mb_substr(trim((string)($in['last_user'] ?? '')), 0, 128);
$localIp  = mb_substr(trim((string)($in['local_ip'] ?? '')), 0, 45);
$ver      = mb_substr(trim((string)($in['agent_version'] ?? '')), 0, 32);
$rdId     = mb_substr(trim((string)($in['rustdesk_id'] ?? '')), 0, 32);
$rdPass   = mb_substr(trim((string)($in['rustdesk_pass'] ?? '')), 0, 128);
$rdVer    = mb_substr(trim((string)($in['rustdesk_version'] ?? '')), 0, 32);
$publicIp = client_ip(); // trust the connection's source IP, not the body

// Mac credentials enter only through remote.php's locked, CSRF-protected admin workflow, or through
// the exact Mac 0.6.0 managed-credential contract evaluated below with this heartbeat's own
// readiness report. Every other Mac value is discarded here. Windows keeps its legacy path.
$macHeartbeat = $heartbeatPlatform === 'macos';
$macReportedPass = $macHeartbeat ? $rdPass : '';
if ($macHeartbeat) $rdPass = '';

// Agent capability advertisement (Phase 6 readiness R3): whitelist-sanitize against the known
// registry and re-encode canonically (unknown/invented keys never reach storage). '' = not
// reported (older agent, or an agent that predates the key) -> keep the prior stored set via the
// CASE guard below, exactly like rustdesk_status_json. The advertised set is a compile-time
// constant of the agent build — version-pinned by construction.
$capJson = '';
$capsReported = is_array($in['capabilities'] ?? null);
$termKeyToSend = '';
$capabilityStorageKey = 'capabilities_json';
// The token-rotation marker (lib/rt_hello.php) is enroll.php's alone. It is honoured only while
// the stored platform and reported version support hello v2. An unknown platform cannot retain
// the marker, and an older build may send its raw token to the RT backend again.
$storedCaps  = $agent['capabilities_json'] ?? null;
$rotated     = mp_heartbeat_rotated($storedCaps, $ver, $heartbeatPlatform);
$revokeMarker = mp_token_rotated($storedCaps) && !$rotated;
if (isset($in['capabilities']) && is_array($in['capabilities'])) {
<<<<<<< HEAD
<<<<<<< HEAD
=======
>>>>>>> claude/frontera-140s-agent-78442df3
    $retiredConsole = mp_frontera_console_retired($in['capabilities']);
    $capSet = mp_capabilities_sanitize($in['capabilities']);
    // Sessions on the Windows screen are stored only for the computer that was chosen for them. For every other one the list is
    // what it was before they existed, also when it is full. Nothing that goes wrong here may cost a check-in.
    $consoleChosen = false;
    if ($retiredConsole || array_intersect(MP_FRONTERA_CONSOLE_PAYLOADS, $capSet) !== []) {
        try {
            require_once __DIR__ . '/../../lib/frontera_tunnel.php';
            $consoleChosen = mp_frontera_tunnel_console_chosen(mp_frontera_tunnel_config(), (int)$agent['id']);
        } catch (Throwable) {
            // Not chosen.
        }
        if (!$consoleChosen) $capSet = mp_capabilities_sanitize_without($in['capabilities'], MP_FRONTERA_CONSOLE_PAYLOADS);
    }
=======
    // Console inventory has its own two slots outside the ordinary budget.
    $capSet = mp_capabilities_sanitize_without($in['capabilities'], MP_FRONTERA_CONSOLE_PAYLOADS);
    $console = $heartbeatPlatform === 'windows' ? mp_frontera_console_inventory($in['capabilities']) : [];
>>>>>>> claude/frontera-fleet-portal-78442df3
    // The terminal key for grant v2 (docs/TERMINAL_USER_SHELL_DESIGN.md §5): 'terminal_v2' is
    // stored only while the agent reports the id of its current term_key; otherwise it is stripped
    // and the key goes back in THIS response (HTTPS, bearer-authenticated, never the realtime
    // socket). Neither the key nor the request/response body is logged or audited.
    // The terminal key goes only to an agent that carries the marker (its token never reached the
    // RT backend) and says it can hold one ('terminal_v2_capable').
    [$capSet, $termKeyToSend] = mp_term_heartbeat_key($capSet, $in['terminal_key_id'] ?? null,
        $rotated ? mp_term_agent_key($agent) : '', $heartbeatPlatform);
    $capSet = mp_heartbeat_keep_rotation($capSet, $rotated);
<<<<<<< HEAD
<<<<<<< HEAD
    if ($consoleChosen) {
        if ($retiredConsole) $capSet[] = MP_FRONTERA_CONSOLE_REJECTED;
        else $capSet = mp_frontera_candidate_add($capSet, $in['frontera_candidate_sha256'] ?? null);
=======
    if ($console !== []) {
        array_push($capSet, ...$console);
        $capSet = mp_frontera_candidate_add($capSet, $in['frontera_candidate_sha256'] ?? null);
        $marker = mp_frontera_release_marker($in['frontera_helper_version'] ?? null, $in['frontera_installer_sha256'] ?? null);
        if ($marker !== null) $capSet[] = $marker;
>>>>>>> claude/frontera-fleet-portal-78442df3
=======
    if ($consoleChosen) {
        if ($retiredConsole) $capSet[] = MP_FRONTERA_CONSOLE_REJECTED;
        else $capSet = mp_frontera_candidate_add($capSet, $in['frontera_candidate_sha256'] ?? null);
>>>>>>> claude/frontera-140s-agent-78442df3
    }
    // An explicit [] is meaningful: this build reports no execution surface, so clear any
    // capability set retained from an older installation. Only an ABSENT key preserves storage.
    $enc = json_encode(array_values($capSet), JSON_UNESCAPED_SLASHES);
    if ($enc !== false && strlen($enc) <= 4000) $capJson = $enc;
}
if ($revokeMarker) {
    // No capability list in this heartbeat (or it could not be stored): still take the marker off.
    if ($capJson === '') $capJson = mp_capabilities_without_rotation($storedCaps);
    audit(null, (int)$agent['id'], 'token_rotation_revoked', 'reason=' . mp_heartbeat_revoke_reason($ver, $heartbeatPlatform));
}

// Phase 6.1c: MEASURED isolation state (founder-ruled D5 "Option B" — the badge follows the
// agent's own report, never job history). null = not reported (older agent) -> the CASE guard
// keeps the stored value, exactly like capabilities_json. The transition EVENT (dead-man
// self-lift / external removal) is handled after the write — self-reversal must be MORE visible
// than operator action, never less.
$iso      = mp_isolation_sanitize_state($in['isolated'] ?? null);
$isoEvent = mp_isolation_sanitize_event($in['isolation_event'] ?? null);

// Tech-phishing tripwire: a change to an already-provisioned RustDesk ID is unusual (reinstall
// aside) and is exactly what a stolen agent token would push to steer a technician's "Remote
// In" toward an attacker-controlled ID. Detection only — never blocked (legit reinstalls and
// RustDesk re-provisioning change it too). The receipt records only the fixed event category;
// remote identifiers do not belong in logs or audit detail.
if ($rdId !== ''
    && (string)($agent['rustdesk_id'] ?? '') !== ''
    && $rdId !== (string)$agent['rustdesk_id']) {
    audit(null, (int)$agent['id'], 'rustdesk_id_change',
          'provider=rustdesk change=device_id');
}

// RustDesk diagnostics blob: whitelist-sanitize to known scalar keys (the agent payload
// is untrusted — never store raw bytes or non-scalar leaves that would break rendering)
// and re-encode canonically. A reported root always replaces the prior root; an absent or
// malformed nested remote report is deliberately omitted so stale readiness closes immediately.
// Only an entirely absent rustdesk_status key from a legacy/non-Windows agent preserves storage.
// A Windows v3 build is required to report the complete readiness root; omission writes a fresh,
// server-owned non-ready receipt. That prevents an old ready=true receipt from remaining launchable
// while this same endpoint advances last_seen with a blank/missing current credential.
require_once __DIR__ . '/../../lib/remote_readiness.php';
$heartbeatReceivedAt = time();
// Judge Mac 0.6.0 capability from this heartbeat's own version/capability report: that is the
// build which generated and applied the credential now being delivered.
$macManagedSnapshot = $agent;
$macManagedSnapshot['agent_version'] = $ver;
if ($capJson !== '') $macManagedSnapshot['capabilities_json'] = $capJson;
$macManagedCredential = $macHeartbeat && mp_remote_mac_credential_managed($macManagedSnapshot);
if ($macManagedCredential) {
    $rdPass = mp_remote_mac_heartbeat_credential($macManagedSnapshot, $macReportedPass,
        $in['rustdesk_status'] ?? null, $rdId, $heartbeatReceivedAt);
}
$macReportedPass = '';
// Set only by the committed write below; null means no ack may be sent for this heartbeat.
$macStoredCredential = null;
$rdStatus = '';
$rdStatusReported = array_key_exists('rustdesk_status', $in);
$windowsV3Heartbeat = $heartbeatPlatform === 'windows'
    && (rustdesk_readiness_repair_supported($ver)
        || rustdesk_readiness_repair_supported((string)($agent['agent_version'] ?? '')));
if ($rdStatusReported || $windowsV3Heartbeat) {
    $rdStatus = mp_remote_status_sanitize(
        $rdStatusReported ? $in['rustdesk_status'] : [],
        $rdId,
        $heartbeatReceivedAt,
        $rdPass !== '',
        $heartbeatPlatform
    );
}

$heartbeatTenantId = (int)($agent['tenant_id'] ?? 0);
try {
    // The early status read is only a cheap refusal. This lock is the authoritative write gate:
    // suspend/close takes the same tenant row first, so a heartbeat either commits wholly before
    // reclaim or waits, sees the inactive tenant, and writes nothing to the now-house-owned agent.
    mp_active_tenant_write(
        db(),
        $heartbeatTenantId,
        static function (PDO $transactionPdo) use (
            $agent, $heartbeatPlatform, $heartbeatTenantId, $lastUser, $publicIp, $localIp, $ver,
            $rdId, $rdPass, $rdVer, $rdStatus, $iso, $isoEvent, $macManagedCredential, $modulesJson, $watchWithoutCapabilityList, $capsReported,
            &$macStoredCredential, &$termKeyToSend, &$rotated, &$capJson
        ): void {
            // The same locked ownership read supplies the prior stored credential (Mac 0.6.0 rotation audit)
            // and the capability cell as it is NOW, under the lock.
            $owner = $transactionPdo->prepare(
                'SELECT id, rustdesk_pass, capabilities_json FROM agents
                  WHERE id = ? AND tenant_id = ? AND is_archived = 0 AND auth_token_hash = ? FOR UPDATE'
            );
            $ownerRow = false;
            if (!$owner instanceof PDOStatement
                || $owner->execute([(int)$agent['id'], $heartbeatTenantId, (string)$agent['auth_token_hash']]) !== true
                || ($ownerRow = $owner->fetch(PDO::FETCH_ASSOC)) === false) {
                throw new TenantLifecycleInvalid('heartbeat agent ownership changed');
            }
            $priorMacCredential = (string)($ownerRow['rustdesk_pass'] ?? '');
            // The marker decision above used the row read before this lock. A raw-token hello may
            // have revoked the marker since (verify_agent.php). Decide again from the locked row: if
            // it no longer counts as rotated, this heartbeat must not put the marker back, keep a v2
            // capability, send the terminal key, or skip the rotate directive.
            $lockedCaps = $ownerRow['capabilities_json'] ?? null;
            if ($rotated && !mp_heartbeat_rotated(is_string($lockedCaps) ? $lockedCaps : null, $ver, $heartbeatPlatform)) {
                $rotated = false;
                $termKeyToSend = '';
            }
            // A new watch without a capability list cannot inherit its advertisement from an older heartbeat.
            // Read under the agent lock so every other retained capability and the rotation marker survive.
            if ($watchWithoutCapabilityList) {
                $caps = json_decode($capJson !== '' ? $capJson : (string)$lockedCaps);
                if (is_array($caps)) {
                    $others = array_filter($caps, static fn($key): bool => $key !== 'rustdesk_inbound_watch_v1');
                    if (count($others) !== count($caps)) $capJson = json_encode(array_values($others), JSON_THROW_ON_ERROR);
                }
            }
            if (!$capsReported) $capJson = mp_frontera_console_withdraw($capJson !== '' ? $capJson : (string)$lockedCaps) ?? $capJson;
            // $capJson is captured by reference: the list decided here is also the one the pending-job
            // count and the SNMP health snapshot below work from, never the one computed before the lock.
            $capJson = mp_heartbeat_caps_under_lock($capJson, is_string($lockedCaps) ? $lockedCaps : null, $ver, $heartbeatPlatform);

            // Try the added column only for a reported list. During the migration window,
            // retry the same full heartbeat without that column before using the older fallback.
            $moduleVariants = $modulesJson === null ? [[]] : [[$modulesJson], []];
            $writtenCaps = $lockedCaps;
            foreach ($moduleVariants as $moduleValues) {
                try {
                    $stmt = $transactionPdo->prepare(
                        'UPDATE agents SET last_seen_at = NOW(), last_user = ?, public_ip = ?, local_ip = ?,
                            agent_version = ?,
                            rustdesk_id   = CASE WHEN ? <> \'\' THEN ? ELSE rustdesk_id   END,
                            rustdesk_pass = CASE WHEN ? <> \'\' THEN ? ELSE rustdesk_pass END,
                            rustdesk_version     = CASE WHEN ? <> \'\' THEN ? ELSE rustdesk_version END,
                            rustdesk_status_json = CASE WHEN ? <> \'\' THEN ? ELSE rustdesk_status_json END,
                            capabilities_json    = CASE WHEN ? <> \'\' THEN ? ELSE capabilities_json    END,
                            isolated             = CASE WHEN ? IS NOT NULL THEN ? ELSE isolated         END'
                        . ($moduleValues === [] ? '' : ', modules_json = ?') . '
                         WHERE id = ? AND tenant_id = ? AND is_archived = 0'
                    );
                    $stmt->execute([
                        $lastUser, $publicIp, $localIp, $ver, $rdId, $rdId, $rdPass, $rdPass,
                        $rdVer, $rdVer, $rdStatus, $rdStatus, $capJson, $capJson, $iso, $iso, ...$moduleValues,
                        (int)$agent['id'], $heartbeatTenantId,
                    ]);
                    if ($capJson !== '') $writtenCaps = $capJson;
                    break;
                } catch (PDOException $e) {
                    // Pre-migration tolerance: only an unknown column (SQLSTATE 42S22) may
                    // drop a field set. Older RustDesk schemas still use the original update.
                    if (($e->errorInfo[0] ?? $e->getCode()) !== '42S22') throw $e;
                    if ($moduleValues !== []) continue;
                    $stmt = $transactionPdo->prepare(
                        'UPDATE agents SET last_seen_at = NOW(), last_user = ?, public_ip = ?, local_ip = ?,
                            agent_version = ?,
                            rustdesk_id   = CASE WHEN ? <> \'\' THEN ? ELSE rustdesk_id   END,
                            rustdesk_pass = CASE WHEN ? <> \'\' THEN ? ELSE rustdesk_pass END
                         WHERE id = ? AND tenant_id = ? AND is_archived = 0'
                    );
                    $stmt->execute([
                        $lastUser, $publicIp, $localIp, $ver, $rdId, $rdId, $rdPass, $rdPass,
                        (int)$agent['id'], $heartbeatTenantId,
                    ]);
                }
            }

            // A reported list normally replaced the hold already (including explicit []).
            // Also release on omitted lists, revocation writes and the older schema fallback.
            if (mp_key_changed_has($writtenCaps)) {
                $released = mp_key_changed_remove($writtenCaps);
                $transactionPdo->prepare('UPDATE agents SET capabilities_json = ?
                    WHERE id = ? AND tenant_id = ? AND is_archived = 0 AND auth_token_hash = ?')
                    ->execute([$released, (int)$agent['id'], $heartbeatTenantId, (string)$agent['auth_token_hash']]);
                $capJson = $released ?? '';
            }

            if ($macManagedCredential) {
                // The CASE guard above keeps the prior value when no credential was accepted.
                $macStoredCredential = $rdPass !== '' ? $rdPass : $priorMacCredential;
                if ($rdPass !== '' && !hash_equals($priorMacCredential, $rdPass)) {
                    // Fixed, value-free detail. remote.php refuses to record a test result that
                    // predates this rotation, and the new storage changes the endpoint generation.
                    audit(null, (int)$agent['id'], 'remote_credential_rotated',
                        'provider=rustdesk mode=unattended_user source=agent');
                }
            }

            // Keep the event under the same ownership lock. Otherwise a heartbeat admitted just
            // before reclaim could attach a fresh isolation alert to the house-owned endpoint.
            if ($isoEvent !== null) {
                try {
                    isolation_record_event(
                        $transactionPdo,
                        (int)$agent['id'],
                        $isoEvent,
                        gmdate('Y-m-d H:i:s')
                    );
                } catch (TenantScopeMissing|TenantNotScoped|TenantLifecycleInvalid $e) {
                    throw $e;
                } catch (Throwable $e) { /* best-effort visibility; never hide a tenancy refusal */ }
            }
        }
    );
} catch (TenantLifecycleInvalid $e) {
    audit(null, (int)$agent['id'], 'agent_tenant_deny', 'endpoint=heartbeat reason=state_changed');
    json_err('Not accepted', 403);
}

// Count only work this exact platform/capability snapshot may claim. A Linux/macOS presence agent
// therefore receives a truthful zero even if a stale or manually-inserted Windows job still exists;
// jobs.php remains the authoritative locked claim/refusal boundary.
// Supported native agents already understand the signed agent_update job. Admission is
// idempotent, update-only and transactional; old clients are never assigned this work.
require_once __DIR__ . '/../../lib/native_management.php';
native_auto_update_admit(db(), $agent);
$pendingAgent = $agent;
if ($capJson !== '') $pendingAgent['capabilities_json'] = $capJson;
$pendingTypes = mp_agent_allowed_job_types($pendingAgent);
$pending = 0;
if ($pendingTypes !== []) {
    $pendingMarks = implode(',', array_fill(0, count($pendingTypes), '?'));
    $stmt = db()->prepare(
        script_runs_legacy_sql(db(), 'SELECT COUNT(*) FROM jobs WHERE agent_id = ? AND status = "queued" AND job_type IN (' . $pendingMarks . ')/*script_run_legacy*/')
    );
    $stmt->execute(array_merge([(int)$agent['id']], $pendingTypes));
    $pending = (int)$stmt->fetchColumn();
}

// The shared resolver below consumes only satisfied one-release selections, under the
// current tenant/agent lock. Durable holds and their revisions remain unchanged.

if (script_runs_enabled()) {
    require_once __DIR__ . '/../../lib/script_run_admission.php';
    $pending += script_run_heartbeat_hint(db(), $pendingAgent);
}
$resp = ['ok' => true, 'pending_jobs' => $pending];
// Repeat the portal-managed RustDesk identity on every heartbeat. Enrollment is normally a
// one-time event, so this lets already-fielded agents persist the private relay across service
// restarts and receive a later relay/key rotation. Old agents ignore this unknown key.
$rd = cfg('rustdesk', []);
$resp['rustdesk'] = [
    'relay_host' => $rd['relay_host'] ?? '',
    'relay_key'  => $rd['relay_key'] ?? '',
];
// Mac 0.6.0 compares this one-way digest with the password it applied. A match lets it forget its
// in-memory copy; '' or a different digest makes it rotate to a fresh password. The value itself
// is never echoed. Older agents and other platforms never receive this key.
if ($macManagedCredential && is_string($macStoredCredential)) {
    $resp['rustdesk_credential'] = ['digest' => mp_remote_mac_credential_digest($macStoredCredential)];
}
$macStoredCredential = null;
// Advertise the real-time WS endpoint so already-fielded agents can upgrade without an MSI
// change, but only to an agent that treats a realtime frame as a wake-up (1.27.0+). An older
// agent would run whatever a frame carried, so it is not told about the endpoint.
$ws = rt_agent_ws_url();
if ($ws !== '' && rt_version_takes_wakeups((string)($agent['os_name'] ?? ''),
        $ver !== '' ? $ver : (string)($agent['agent_version'] ?? ''))) {
    $resp['realtime_url'] = $ws;
}
// A Linux terminal socket carries no command jobs. Its address comes only from this HTTPS response.
if ($ws !== '' && $rotated && isset($capSet)
    && mp_agent_supports_capability(['agent_version' => $ver] + $pendingAgent, 'linux_realtime_ws')) {
    $resp['realtime_url'] = $ws;
}
if ($termKeyToSend !== '') $resp['terminal_key'] = $termKeyToSend;   // only when the reported id is missing or wrong
// The agent knows its GUID, not its integer id; a terminal grant names the integer id, so the agent
// needs it to check that a grant is for itself. Sent only in this bearer-authenticated response.
$resp['agent_id'] = (int)$agent['id'];
// The agent says when it could not lock its own data folder (it holds the bearer token). Record it
// in the activity trail, at most once a day for a computer, so it is seen without a log dig.
if (mp_heartbeat_data_acl_failed($in['data_acl'] ?? null)) {
    try {
        $seen = db()->prepare(
            "SELECT 1 FROM audit_log WHERE tenant_id = ? AND agent_id = ? AND action = 'data_folder_lock_failed'
                AND created_at >= ? LIMIT 1");
        $seen->execute([$heartbeatTenantId, (int)$agent['id'], gmdate('Y-m-d H:i:s', time() - 86400)]);
        if ($seen->fetchColumn() === false) audit(null, (int)$agent['id'], 'data_folder_lock_failed', 'reported=heartbeat');
    } catch (Throwable $e) { /* reporting must never break a heartbeat */ }
}
// A hello-v2 agent without the marker (never rotated, or revoked) is told to rotate its token: one
// re-enrollment with its enrollment key. The agent paces its own retries (an hour, doubling to a day
// while the portal keeps refusing). The portal never stops asking: a refusal on record must not be
// able to silence the request, or whoever caused the refusals could keep a revoked computer from
// ever being asked again.
if (mp_rotation_needed($ver !== '' ? $ver : (string)($agent['agent_version'] ?? ''), $rotated, $heartbeatPlatform)) $resp['rotate_token'] = true;
if (array_key_exists('enroll_refresh', $in)) {
    try {
        require_once __DIR__ . '/../../lib/enroll_credential.php';
        $offer = mp_ec_offer(db(), $agent, $in['enroll_refresh'], cfg('app_secret', ''), time(),
            cfg('enroll_refresh_recorded_before', null));
        if ($offer['token'] !== null) {
            foreach (id_no_store_headers() as $header) header($header);
            $resp['enroll_refresh'] = ['token' => $offer['token']];
        }
        if ($offer['rotate']) $resp['rotate_token'] = true;
    } catch (Throwable) { /* The rest of the heartbeat still succeeds. */ }
}

// Resolve from the committed current row under the same lock used by hold/resume.
// Old clients ignore the unchanged directive format; current version prevents repeat offers.
$upd = agent_update_resolve_current(db(), $agent, true, $in['frontera_update'] ?? null);
if ($upd !== null) $resp['update'] = $upd;

// Patch management directive (Phase 3, off by default). Its presence tells the agent to run
// Windows Update scans on its own timer; absent = don't scan. Old agents ignore this unknown key.
if (patch_enabled()) {
    $resp['patch'] = ['enabled' => true, 'interval_hours' => patch_scan_interval_hours()];
}

// Third-party app patching directive (Phase 3, winget; off by default). Present => the agent runs
// `winget upgrade` scans on its own timer. Absent = don't scan. Old agents ignore the unknown key.
if (winget_enabled()) {
    $resp['winget'] = ['enabled' => true, 'interval_hours' => winget_scan_interval_hours()];
}

// LAN discovery directive (PR 1; off by default). Present => 1.7.0+ agents scan their own /24
// subnet(s) on this cadence and POST results to /api/lan_report.php. Absent = never scan.
// Old agents ignore this unknown key.
if (lan_enabled()) {
    $resp['lan_scan'] = ['enabled' => true, 'interval_hours' => lan_scan_interval_hours()];
}

// Phase 7.3: this directive authorizes only a claim attempt. The separate agent endpoint rechecks
// the version floor, advertised capability, active ownership, assignment, credential, and
// lease election before returning any work. Missing key/gate => omitted => capable agents stop.
$healthAgent=$agent;
$healthAgent['agent_version']=$ver;
if($capJson!=='')$healthAgent[$capabilityStorageKey]=$capJson;
$healthDirective=false;
if(snmp_health_pilot_agent_supported($healthAgent)){
    $healthClock=snmp_collector_now();$healthWindow=snmp_health_pilot_window_load($healthClock,false);
    $healthClientId=(int)($agent['client_id']??0);
    $healthDirective=$healthWindow!==null&&$healthClientId>0
        &&snmp_health_pilot_window_allows_agent(
            $healthWindow,$heartbeatTenantId,$healthClientId,(int)$agent['id'],$healthClock
        )&&snmp_health_runtime_ready(null,db(),$healthWindow,$healthClock);
}
if ($healthDirective
    || snmp_polling_runtime_ready()
    || snmp_credential_test_pending_for_agent(db(), (int)$agent['id'], $heartbeatTenantId)) {
    $resp['snmp_collector'] = ['enabled' => true];
}

// Service-monitoring directive (Phase 2.1): the device's EFFECTIVE policy may list Windows
// services to watch (`monitor_services`, authored on the admin Policies page); the agent samples
// each as svc_running (1/0) through the normal metrics series channel. Absent/empty policy =>
// no key; old agents ignore the unknown key. Best-effort on the heartbeat hot path — a policy
// resolution failure must never fail the heartbeat.
try {
    $eff = effective_policy_for_agent((int)$agent['id'])['effective'] ?? [];
    $svcs = mp_monitor_services_sanitize($eff['monitor_services'] ?? null);
    if ($svcs !== []) $resp['monitor_services'] = $svcs;
    $processes = mp_monitor_processes_sanitize($eff['monitor_processes'] ?? null);
    if ($processes !== []) $resp['monitor_processes'] = $processes;
    // Enabled by default. An explicit policy value {"enabled":false} is the safe stop control.
    $resp['monitor_event_logs'] = mp_monitor_event_logs_sanitize($eff['monitor_event_logs'] ?? null);
    // Phase 6.1a: AV/EDR posture sensor directive (SENSING ONLY). Present only when the device's
    // effective policy enables it; absent/disabled policy => no key and the agent samples nothing
    // (DEFAULT-OFF by omission). Old agents ignore the unknown key.
    $avp = mp_sensor_av_posture_sanitize($eff['sensor_av_posture'] ?? null);
    if ($avp !== []) $resp['sensor_av_posture'] = $avp;
    // Phase 6.1b: ransomware canary + write-velocity directive (SENSING ONLY — it can never carry
    // a response action). Present only when the device's effective policy enables it; absent/
    // disabled policy => no key, the agent plants nothing and samples nothing (DEFAULT-OFF by
    // omission). `trip_open` tells the agent whether an unresolved canary-trip alert exists:
    // while true the agent latches 1 and must NOT re-plant; once false it re-plants with new
    // identities and reports 0 (design §7, D4). Old agents ignore the unknown key.
    $rwc = mp_sensor_rw_canary_sanitize($eff['sensor_rw_canary'] ?? null);
    if ($rwc !== []) {
        $rwc['trip_open'] = alert_canary_trip_open(db(), (int)$agent['id']);
        $resp['sensor_rw_canary'] = $rwc;
    }
    // Phase 6.2b: USB storage presence directive (SENSING ONLY — it can never carry a response
    // action). Present only when the device's effective policy enables it; absent/disabled policy
    // => no key, the agent samples nothing (DEFAULT-OFF by omission). Old agents ignore the
    // unknown key.
    $usb = mp_sensor_usb_storage_sanitize($eff['sensor_usb_storage'] ?? null);
    if ($usb !== []) $resp['sensor_usb_storage'] = $usb;
} catch (Throwable $e) { /* best-effort: heartbeat must always succeed */ }

// A private profile may advertise Frontera availability after a successful core heartbeat.
if ($heartbeatPlatform === 'windows') {
    $frontera = cfg('frontera', []);
    if (is_array($frontera) && array_key_exists('staff_tunnel_v2', $frontera)) {
        try {
            require_once __DIR__ . '/../../lib/frontera_tunnel.php';
            if (mp_frontera_is_https() && $iso !== 1) {
                require_once __DIR__ . '/../../lib/render.php';
                $offer = mp_frontera_tunnel_heartbeat_offer(db(), $agent);
                if ($offer !== null) $resp['frontera'] = $offer;
            }
        } catch (Throwable $e) {
            // Optional discovery must preserve the successful core heartbeat.
        }
    } else {
        $proofOnly = is_array($frontera) && array_key_exists('managed_pilot', $frontera);
        $pilot = is_array($frontera) ? ($frontera[$proofOnly ? 'managed_pilot' : 'session_pilot'] ?? null) : null;
        if (is_array($pilot) && ($frontera['managed_preview'] ?? null) === true
            && ($pilot['agent_id'] ?? null) === $resp['agent_id'] && $iso !== 1 && (int)($agent['isolated'] ?? 1) === 0) {
            try {
                require_once __DIR__ . '/../../lib/frontera_access.php';
                require_once __DIR__ . '/../../lib/frontera_bridge.php';
                if (mp_frontera_is_https() && (!$proofOnly || mp_frontera_bridge_config() !== null)) {
                    require_once __DIR__ . '/../../lib/render.php';
                    $offer = $proofOnly
                        ? mp_frontera_heartbeat_offer(db(), $agent, $pilot)
                        : mp_frontera_session_heartbeat_offer(db(), $agent, $frontera);
                    if ($offer !== null) $resp['frontera'] = $offer;
                }
            } catch (Throwable $e) {
                // Optional discovery must preserve the successful core heartbeat.
            }
        }
    }
}

json_out($resp);
