<?php
declare(strict_types=1);
require_once __DIR__ . '/../lib/render.php';
require_once __DIR__ . '/../lib/tenancy.php';   // Phase 7 / T-1: the scoping seam
require_once __DIR__ . '/../lib/agent_modules.php';
require_once __DIR__ . '/../lib/realtime.php';
require_once __DIR__ . '/../lib/jobs.php';
require_once __DIR__ . '/../lib/job_dispatch.php';
require_once __DIR__ . '/../lib/update_policy_view.php';
require_once __DIR__ . '/../lib/patch.php';
require_once __DIR__ . '/../lib/winget.php';
require_once __DIR__ . '/../lib/scripts.php';
require_once __DIR__ . '/../lib/tools.php';
require_once __DIR__ . '/../lib/isolation.php';   // 6.1c: measured ISOLATED badge (pure fold)
require_once __DIR__ . '/../lib/rustdesk.php';
require_once __DIR__ . '/../lib/lan.php';
require_once __DIR__ . '/../lib/bitdefender_deploy_panel.php';
require_once __DIR__ . '/../lib/bitdefender_isolation.php';
require_once __DIR__ . '/../lib/bitdefender_agent_view.php';
enforce_https();
$user    = require_login();
$isAdmin = ($user['role'] ?? '') === 'admin';   // raw command + saved scripts are admin-only; quick actions are governed
$toolsOn = tools_enabled();                      // Governed Quick Actions master switch

$id = (int)($_GET['id'] ?? 0);
$stmt = tenant_prepare(db(), 'SELECT a.*, c.name AS client_name FROM agents a
       LEFT JOIN clients c ON c.id = a.client_id AND c.tenant_id = ?
      WHERE a.id = ? AND a.is_archived = 0 AND a.tenant_id = ?'
);
$stmt->execute([tenant_require(), $id, tenant_require()]);
$agent = $stmt->fetch();
if (!$agent) { http_response_code(404); exit('Agent not found.'); }

// Phase 6.1c: the ISOLATED badge reads ONLY the measured agents.isolated flag (founder-ruled D5 —
// never job history); the tooltip context comes from the latest isolation invocation. Pre-migration
// the column is absent ($agent['isolated'] ?? 0 => no badge); a tooltip lookup failure likewise
// degrades to a bare badge — this page never 500s over a deploy-order slip.
$isoBadge = null;
if ((int)($agent['isolated'] ?? 0) === 1) {
    $isoInv = null;
    try {
        $iSt = db()->prepare("SELECT * FROM tool_invocations WHERE agent_id=? AND action_id IN ('host_isolate','host_isolate_lift') ORDER BY id DESC LIMIT 1");
        $iSt->execute([(int)$agent['id']]);
        $isoInv = $iSt->fetch() ?: null;
    } catch (Throwable $e) { $isoInv = null; }
    $isoBadge = mp_isolation_badge($agent['isolated'], $isoInv);
}

// Closed-world platform boundary. Every existing execution/update surface on this page is a
// Windows-agent feature. macOS may additionally advertise the separate read-only Remote In readiness
// surface, but macOS, Linux, and unknown devices still have no job execution/update surface. The POST
// boundary is authoritative; hiding the controls is only the matching presentation.
$agentPlatform = mp_agent_platform($agent);
// The Mac and Linux page, here at the one address for every computer (P16 slice 5). Staff, a GET, and the
// computer's stored platform decide it, before anything is printed; no request value does. Every request but a
// POST is answered here (a HEAD or an OPTIONS too), so nothing but a POST ever reaches the page below for them. The page's own gate
// (lib/native_page.php, shared with native_device.php, which takes its POSTs) checks the person and the
// computer again, then it is printed with the strict headers of a page that holds secrets: nothing from another
// address, no Westy, connections to this site only. Windows, viewers and every POST go on to the page below,
// whose headers and authorization are unchanged.
if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'POST'
    && in_array($user['role'] ?? '', ['admin', 'tech'], true)
    && in_array($agentPlatform, ['linux', 'macos'], true)) {
    // The same five sections on both pages (P16 slice 3): a Windows section's key opens the matching one, and a
    // part of a section lands on that part.
    $nativeTab = ['timeline' => 'activity', 'activity' => 'activity', 'actions' => 'run', 'console' => 'run', 'scripts' => 'run', 'run' => 'run',
        'services' => 'run#services', 'software' => 'software', 'performance' => 'details#performance', 'details' => 'details'][is_string($_GET['tab'] ?? null) ? $_GET['tab'] : ''] ?? 'overview';
    if (str_contains($nativeTab, '#')) { header('Location: agent.php?id=' . $id . '&tab=' . $nativeTab); exit; }   // one of the two values above
    require_once __DIR__ . '/../lib/native_page.php';
    $agent = mp_native_page_agent($user, $id);
    $flash = $_SESSION['mp_flash'] ?? null;
    unset($_SESSION['mp_flash']);
    $view = mp_native_page_data($agent, $user) + ['agent' => $agent, 'user' => $user, 'flash' => $flash, 'advice' => null,
        'tab' => $nativeTab, 'selectedJob' => mp_native_page_job($_GET)];
    layout_header($agent['display_name'] ?: $agent['hostname'], $user, true, true, '', true);
    echo '<link rel="stylesheet" href="assets/css/computer.css?v=' . e(MP_ASSET_VER) . '-c13">';
    mp_native_workspace($view);
    layout_footer(true);
    exit;
}
$isWindows = $agentPlatform === 'windows';
$isRestrictedPlatform = !$isWindows;
$platformLabel = ['macos' => 'macOS', 'linux' => 'Linux', 'unknown' => 'unknown-platform'][$agentPlatform] ?? 'Windows';
$hasRemoteSurface = $isWindows || $agentPlatform === 'macos';
$canWake = mp_agent_job_decision($agent, 'wol_send')['ok'];

$WS_TAB_ALLOW = ['overview','actions','console','software','scripts','timeline','performance','details']; // Device section allowlist
// Non-Windows: narrow to the subset whose content exists without a Windows execution surface.
// guard pins the full list above, and this only ever removes entries.
if ($isRestrictedPlatform) $WS_TAB_ALLOW = ['overview', 'timeline'];

// Typed flash survives the Post/Redirect/Get below via the session: ['ok'|'err', msg]. On the GET
// render, $flash holds that array (or null); every POST branch stashes it directly and redirects.
$flash = $_SESSION['mp_flash'] ?? null;
unset($_SESSION['mp_flash']);
if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
    csrf_check();
    $action = $_POST['action'] ?? '';

    // Non-Windows agents: metadata and archive are platform-neutral. Linux additionally exposes its
    // deliberate fail-closed token revocation flow; Mac/unknown keep that control closed. Every
    // execution/update action remains refused regardless of what the browser submitted.
    $restrictedActions = ['update_agent', 'archive'];
    if ($agentPlatform === 'linux') $restrictedActions[] = 'reset_token';
    if ($isRestrictedPlatform && !in_array($action, $restrictedActions, true)) {
        $_SESSION['mp_flash'] = ['err', "Not available for $platformLabel devices — this agent does not support Windows job actions."];
        header('Location: agent.php?id=' . $id);
        exit;
    }

    if ($action === 'queue_job') {
      // Raw ad-hoc command execution is ADMIN-ONLY (Phase 5): techs use Governed Quick Actions instead.
      if (!$isAdmin) {
        $_SESSION['mp_flash'] = ['err', 'Only admins can run raw commands. Use Quick Actions instead.'];
      } else {
        $type = in_array($_POST['job_type'] ?? '', ['powershell','cmd','restart'], true)
            ? $_POST['job_type'] : 'powershell';
        $payload = (string)($_POST['payload'] ?? '');
        if ($type === 'restart') $payload = '';
        if ($type !== 'restart' && trim($payload) === '') {
            $_SESSION['mp_flash'] = ['err', 'Nothing to run — command was empty.'];
        } else {
            // RT-first with a guaranteed polling floor — the shared orchestration
            // (lib/job_dispatch.php): pre-claimed RT mint + push when the agent is connected,
            // guarded demotion on non-delivery, plain polling mint when offline.
            try {
                $commandOptions = $type === 'restart' ? [] : ['execution'=>['kind'=>'operator','subject_id'=>(int)$user['id']]];
                $commandOptions['person_act'] = ['user_id'=>(int)$user['id'], 'entry'=>'agent_queue_job', 'script_run_id'=>null];
                $d = mp_job_dispatch_rt(db(), $id, (int)$user['id'], $type, $payload, $commandOptions);
                if ($d['path'] === 'realtime') {
                    audit((int)$user['id'], $id, 'queue_job', "type=$type via=realtime job={$d['job_id']}");
                    $_SESSION['mp_flash'] = ['ok', 'Command sent in real time — running now on the agent.'];
                } elseif ($d['path'] === 'rt_fallback') {
                    audit((int)$user['id'], $id, 'queue_job', "type=$type via=poll(rt_fallback) job={$d['job_id']}");
                    $_SESSION['mp_flash'] = ['ok', 'Command queued. It will run on the next agent check-in.'];
                } else {
                    audit((int)$user['id'], $id, 'queue_job', "type=$type via=poll");
                    $_SESSION['mp_flash'] = ['ok', 'Command queued. It will run on the next agent check-in.'];
                }
            } catch (MpManualCommandRefused $error) {
                $_SESSION['mp_flash'] = ['err', $error->getMessage()];
            }
        }
      }
    } elseif (in_array($action, ['bitdefender_deploy', 'bitdefender_match_answer', 'bitdefender_not_installed'], true)) {
        // Role, typed confirmation, live re-check and eligibility all live in the lib, so the page and
        // any future caller cannot drift apart on what is allowed. The session is released while the
        // Gateway answers, so another tab never waits for it.
        $bdTenant = tenant_require();
        tenant_bind($bdTenant);
        session_write_close();
        [$level, $message] = match ($action) {
            'bitdefender_match_answer' => bd_match_handle_answer(db(), $agent, $user, $_POST),
            'bitdefender_not_installed' => bd_deploy_handle_not_installed(db(), $agent, $user, $_POST),
            default => bd_deploy_handle_request(db(), $agent, $user, $_POST),
        };
        bd_session_reopen(db(), $user);
        $toReview = $action === 'bitdefender_match_answer' && ($_POST['return'] ?? '') === 'review' && (int)$agent['client_id'] > 0;
        $_SESSION[$toReview ? 'bd_install_notice' : 'bd_deploy_notice'] = ['tenant' => $bdTenant, 'client' => (int)$agent['client_id'], 'agent' => $id, 'flash' => [$level, $message]];
        header('Location: ' . ($toReview ? bd_customer_install_url((int)$agent['client_id'], $id)
            : 'agent.php?id=' . $id . '&tab=actions#bitdefender-deploy'), true, 303);
        exit;
    } elseif ($action === 'bitdefender_confirm_match') {
        // Founder ruling: Milepost guesses and asks when unsure. This is the answer to the ask —
        // admin-only, and only a choice the rule itself offers at this moment is accepted.
        // The session is released while Bitdefender answers, so another tab never waits for it.
        tenant_bind(tenant_require());
        session_write_close();
        [$level, $message] = bd_deploy_handle_match_confirmation(db(), $agent, $user, $_POST);
        bd_session_reopen(db(), $user);
        $_SESSION['mp_flash'] = [$level, $message];
    } elseif ($action === 'run_script') {
        // Run a saved library script on this device (DESTRUCTIVE → admin-only; the click is the approval).
        if (($user['role'] ?? '') !== 'admin') {
            $_SESSION['mp_flash'] = ['err', 'Only admins can run scripts.'];
        } else {
            $sid = (int)($_POST['script_id'] ?? 0);
            try {
                $jid = $sid > 0 ? script_run_on_agent($sid, $id, (int)$user['id']) : 0;
            } catch (Throwable $e) {
                $text = repair_execution_refusal_text($e, 'this script');
                if ($text === null) throw $e;
                $_SESSION['mp_flash'] = ['err', $text];
                $jid = null;
            }
            if ($jid > 0) { audit((int)$user['id'], $id, 'run_script', "script#$sid job#$jid"); $_SESSION['mp_flash'] = ['ok', 'Script queued — it runs on the next agent check-in.']; }
            elseif ($jid === 0) { $_SESSION['mp_flash'] = ['err', 'Pick a script to run.']; }
        }
    } elseif ($action === 'update_agent') {
        $name = mb_substr(trim((string)($_POST['display_name'] ?? '')), 0, 128);
        $cid  = ($_POST['client_id'] ?? '') !== '' ? (int)$_POST['client_id'] : null;
        // Techs may rename a device, but moving it to another client is admin-only: a posted
        // client change from a non-admin is ignored (never silently applied).
        $reassignBlocked = false;
        if (!$isAdmin) {
            $curCid = $agent['client_id'] !== null ? (int)$agent['client_id'] : null;
            $reassignBlocked = ($cid !== $curCid);
            $cid = $curCid;
        }
        if ($cid === null) {
            $_SESSION['mp_flash'] = ['err', 'Every computer must belong to a client.'];
            header('Location: agent.php?id=' . $id); exit;
        }
        // T-SR remediation round 2 (2026-08-10): the DEVICE is ownership-checked upstream, but the
        // posted client was not. An admin could move their own device into ANOTHER tenant's client,
        // leaving agents.tenant_id and agents.client_id disagreeing — the "two sources of truth"
        // split tenancy.php warns about, and the device would surface in the other tenant's
        // client-scoped views. Refuse rather than silently keep the old value: a rejected
        // reassignment the operator believes succeeded is its own bug.
        if ($cid !== null) {
            $co = tenant_prepare(db(), 'SELECT id FROM clients WHERE id = ? AND tenant_id = ?');
            $co->execute([$cid, tenant_require()]);
            if (!$co->fetch()) {
                $_SESSION['mp_flash'] = ['err', 'Unknown client.'];
                header('Location: agent.php?id=' . $id); exit;
            }
        }
        require_once __DIR__ . '/../lib/native_management.php';
        try { mp_native_save_metadata(db(), $id, $name, $cid); }
        catch (RuntimeException $e) {
            $_SESSION['mp_flash'] = ['err', $e instanceof PDOException ? 'The computer could not be saved.' : $e->getMessage()];
            header('Location: agent.php?id=' . $id); exit;
        }
        $_SESSION['mp_flash'] = $reassignBlocked
            ? ['ok', 'Saved. (Client reassignment is admin-only — left unchanged.)']
            : ['ok', 'Saved.'];
    } elseif ($action === 'update_agent_version') {
        try {
            agent_update_change(db(), $id, (int)$user['id'], (string)($_POST['revision'] ?? ''), 'target');
            $_SESSION['mp_flash'] = ['ok', 'The current published release is selected for this computer.'];
        } catch (Throwable $e) {
            $_SESSION['mp_flash'] = ['err', $e instanceof PDOException ? 'Update could not be selected.' : $e->getMessage()];
        }
    } elseif ($action === 'patch_scan') {
        // On-demand Windows Update scan (read-only; login-only). Queued job the agent runs at check-in.
        if (!patch_enabled()) {
            $_SESSION['mp_flash'] = ['err', 'Windows patching is disabled by the Milepost master switch.'];
            header('Location: agent.php?id=' . $id); exit;
        }
        mp_job_insert(db(), $id, (int)$user['id'], 'patch_scan', '');
        audit((int)$user['id'], $id, 'patch_scan', '');
        $_SESSION['mp_flash'] = ['ok', 'Windows Update scan queued — results appear within a minute.'];
    } elseif ($action === 'patch_install') {
        // Install selected updates (DESTRUCTIVE → admin-only; the human click is the approval).
        if (($user['role'] ?? '') !== 'admin') {
            $_SESSION['mp_flash'] = ['err', 'Only admins can install updates.'];
        } elseif (!patch_enabled()) {
            $_SESSION['mp_flash'] = ['err', 'Windows patching is disabled by the Milepost master switch.'];
        } elseif (!mp_agent_has_capability($agent, 'action_patch_install')) {
            $_SESSION['mp_flash'] = ['err', 'This computer has not advertised safe automated patch installation. Update its Milepost agent first.'];
        } else {
            $kbs = patch_kb_sanitize($_POST['kb'] ?? []);   // KB-validate + de-dupe + cap (shared helper)
            if (!$kbs) {
                $_SESSION['mp_flash'] = ['err', 'No updates selected.'];
            } else {
                try {
                    $_SESSION['mp_flash'] = mp_active_tenant_write(db(), tenant_require(), static function (PDO $pdo) use ($id,$user,$kbs): array {
                        $blocked = array_intersect($kbs, patch_tenant_stop($pdo)['blocked_kbs']);
                        if ($blocked) return ['err', 'These updates are blocked: ' . implode(', ', $blocked) . '. No updates were queued.'];
                        mp_job_insert($pdo, $id, (int)$user['id'], 'patch_install', implode(',', $kbs));
                        audit((int)$user['id'], $id, 'patch_install', count($kbs) . ' KBs: ' . implode(',', $kbs));
                        return ['ok', count($kbs) . ' update(s) queued to install — this can take several minutes. Use "Scan now" afterward to refresh.'];
                    });
                } catch (WestyAdaptiveUpdateBusy $e) {
                    $_SESSION['mp_flash'] = ['err', 'A Windows update is already queued or running on this computer.'];
                } catch (Throwable $e) {
                    error_log('Manual Windows install could not be confirmed. ' . get_class($e));
                    $_SESSION['mp_flash'] = ['err', 'Could not confirm this install. Check the computer before trying again.'];
                }
            }
        }
    } elseif ($action === 'patch_rollback') {
        // Best-effort uninstall of selected KBs (DESTRUCTIVE → admin-only). Honest: some updates
        // (servicing-stack / feature / many cumulative) can't be removed — the job output says so per-KB.
        if (($user['role'] ?? '') !== 'admin') {
            $_SESSION['mp_flash'] = ['err', 'Only admins can roll back updates.'];
        } elseif (!patch_enabled()) {
            $_SESSION['mp_flash'] = ['err', 'Windows patching is disabled by the Milepost master switch.'];
        } elseif (!mp_agent_has_capability($agent, 'action_patch_install')) {
            $_SESSION['mp_flash'] = ['err', 'This computer has not advertised safe automated patch rollback. Update its Milepost agent first.'];
        } else {
            $kbs = patch_kb_sanitize($_POST['kb'] ?? []);
            if (!$kbs) {
                $_SESSION['mp_flash'] = ['err', 'No updates selected.'];
            } else {
                mp_job_insert(db(), $id, (int)$user['id'], 'patch_rollback', implode(',', $kbs));
                audit((int)$user['id'], $id, 'patch_rollback', count($kbs) . ' KBs: ' . implode(',', $kbs));
                $_SESSION['mp_flash'] = ['ok', count($kbs) . ' update(s) queued to roll back — best-effort (some may not be reversible). Use "Scan now" afterward to refresh.'];
            }
        }
    } elseif ($action === 'winget_scan') {
        // On-demand winget upgrade scan (read-only; login-only). Queued job the agent runs at check-in.
        if (!winget_enabled()) {
            $_SESSION['mp_flash'] = ['err', 'Third-party app patching is disabled by the Milepost master switch.'];
            header('Location: agent.php?id=' . $id); exit;
        }
        mp_job_insert(db(), $id, (int)$user['id'], 'winget_scan', '');
        audit((int)$user['id'], $id, 'winget_scan', '');
        $_SESSION['mp_flash'] = ['ok', 'App update scan queued — results appear within a minute.'];
    } elseif ($action === 'winget_install') {
        // Upgrade selected third-party apps (DESTRUCTIVE → admin-only; the human click is the approval).
        if (($user['role'] ?? '') !== 'admin') {
            $_SESSION['mp_flash'] = ['err', 'Only admins can upgrade apps.'];
        } elseif (!winget_enabled()) {
            $_SESSION['mp_flash'] = ['err', 'Third-party app patching is disabled by the Milepost master switch.'];
        } elseif (!mp_agent_has_capability($agent, 'action_winget_install')) {
            $_SESSION['mp_flash'] = ['err', 'This computer has not advertised safe automated app patching. Update its Milepost agent first.'];
        } else {
            $ids = winget_id_sanitize($_POST['appid'] ?? []);
            if (!$ids) {
                $_SESSION['mp_flash'] = ['err', 'No apps selected.'];
            } else {
                mp_job_insert(db(), $id, (int)$user['id'], 'winget_install', implode(',', $ids));
                audit((int)$user['id'], $id, 'winget_install', count($ids) . ' apps: ' . implode(',', $ids));
                $_SESSION['mp_flash'] = ['ok', count($ids) . ' app upgrade(s) queued — this runs in the background. Use "Scan now" afterward to refresh.'];
            }
        }
    } elseif ($action === 'rustdesk_repair') {
        // Repair RustDesk (DESTRUCTIVE to the old password → admin-only). The agent verifies the
        // install, private relay, service, NEW password, and current ID before it reports ready;
        // the password itself never appears in the job payload, output, logs, or audit.
        // This unlocked decision is presentation only. mp_job_insert authoritatively repeats the
        // same shared capability/version contract from the tenant-owned row under FOR UPDATE.
        $repairDecision = mp_agent_job_decision($agent, 'rustdesk_refresh');
        if (($user['role'] ?? '') !== 'admin') {
            $_SESSION['mp_flash'] = ['err', 'Only admins can repair remote-access credentials.'];
        } elseif (!$repairDecision['ok']) {
            if (($repairDecision['reason'] ?? '') === 'capability_missing') {
                $_SESSION['mp_flash'] = ['err', 'This computer has not advertised verified remote-access repair. Update or reinstall Milepost agent '
                    . rustdesk_readiness_repair_min_version() . ' or newer, let it check in, then try again.'];
            } else {
                $_SESSION['mp_flash'] = ['err', 'This computer runs Milepost agent '
                    . (trim((string)$agent['agent_version']) !== '' ? $agent['agent_version'] : '(version unknown)')
                    . ' — verified remote-access repair needs agent ' . rustdesk_readiness_repair_min_version()
                    . ' or newer with the remote-access capability. Update the Milepost agent, let it check in, then repair.'];
            }
        } else {
            try {
                $repairJobId = mp_job_insert(db(), $id, (int)$user['id'], 'rustdesk_refresh', '');
                audit((int)$user['id'], $id, 'rustdesk_repair', 'job=' . $repairJobId);
                $_SESSION['mp_flash'] = ['ok', 'Remote-access repair is queued — if one was already pending, Milepost safely reused it. The computer rechecks RustDesk and verifies a new password and current device ID on its next check-in.'];
            } catch (MpRustDeskRepairRefused $e) {
                $_SESSION['mp_flash'] = ['err', 'This computer changed before the repair could be queued and no password was rotated. Update or reinstall Milepost agent '
                    . rustdesk_readiness_repair_min_version() . ' or newer, let it report the remote-access capability, then try again.'];
            }
        }
    } elseif ($action === 'rustdesk_update') {
        // Controlled RustDesk upgrade (DESTRUCTIVE → admin-only). The payload pins the
        // admin-approved version + installer URL + SHA-256 from config.php; the agent
        // refuses a hash mismatch and fails the job if the expected version isn't installed.
        // SERVER-SIDE version gate: pre-1.6.0 agents don't understand rustdesk_update and
        // would error the job (or worse on future types) — refuse before any row is minted.
        if (($user['role'] ?? '') !== 'admin') {
            $_SESSION['mp_flash'] = ['err', 'Only admins can update the remote-access client.'];
        } elseif (!rustdesk_agent_supported((string)($agent['agent_version'] ?? ''))) {
            $_SESSION['mp_flash'] = ['err', 'This computer runs Milepost agent '
                . (trim((string)$agent['agent_version']) !== '' ? $agent['agent_version'] : '(version unknown)')
                . ' — RustDesk updates need agent ' . rustdesk_agent_min_version()
                . ' or newer. Update the Milepost agent on this computer first.'];
        } else {
            $ru  = cfg('rustdesk_update', []);
            $tv  = trim((string)($ru['target_version'] ?? ''));
            $url = trim((string)($ru['installer_url'] ?? ''));
            $sha = trim((string)($ru['sha256'] ?? ''));
            if (empty($ru['enabled']) || $tv === '' || $url === '' || $sha === '') {
                $_SESSION['mp_flash'] = ['err', 'RustDesk updates are not configured. Set rustdesk_update {enabled, target_version, installer_url, sha256} in config.php.'];
            } elseif (!preg_match('#^https://#i', $url) || !preg_match('/^[0-9a-f]{64}$/i', $sha)) {
                $_SESSION['mp_flash'] = ['err', 'rustdesk_update config invalid: installer_url must be https and sha256 a 64-char hex hash.'];
            } else {
                $payload = json_encode(['version' => $tv, 'url' => $url, 'sha256' => $sha], JSON_UNESCAPED_SLASHES);
                try {
                    mp_job_insert(db(), $id, (int)$user['id'], 'rustdesk_update', $payload);
                    audit((int)$user['id'], $id, 'rustdesk_update', 'target=' . $tv);
                    $_SESSION['mp_flash'] = ['ok', 'RustDesk update to ' . $tv . ' queued — hash-verified, credentials preserved (requires agent 1.6.0+).'];
                } catch (PDOException $e) {
                    // Friendly pre-migration failure (rustdesk_update not in the job_type ENUM yet).
                    $_SESSION['mp_flash'] = ['err', 'Could not queue the update — import migration 2026-07-09_rustdesk_reliability.sql first.'];
                }
            }
        }
    } elseif ($action === 'computer_rename') {
        require_once __DIR__ . '/../lib/computer_rename.php';
        [$kind, $message] = cr_request(db(), $agent, $user,
            is_string($_POST['new_name'] ?? null) ? $_POST['new_name'] : '', isset($_POST['domain']),
            is_string($_POST['account'] ?? null) ? $_POST['account'] : null,
            is_string($_POST['password'] ?? null) ? $_POST['password'] : null, time());
        unset($_POST['account'], $_POST['password'], $_REQUEST['account'], $_REQUEST['password']);
        $_SESSION['mp_flash'] = [$kind, $message];
    } elseif ($action === 'wol_send') {
        // Wake this OFFLINE computer: a magic packet broadcast by an online job-capable agent on
        // the same /24 (the >1-node rule). MAC (from the agent's reported NIC inventory) and the
        // sender are resolved server-side — never from the request. Harmless by design: WoL is an
        // unauthenticated L2 broadcast, and the worst case is a machine turns on.
        if (!lan_enabled()) {
            $_SESSION['mp_flash'] = ['err', 'LAN discovery is disabled (lan_discovery.enabled in config).'];
        } else {
            $invJ = db()->prepare('SELECT data_json FROM inventory WHERE agent_id = ?');
            $invJ->execute([$id]);
            $clientId = $agent['client_id'] !== null ? (int)$agent['client_id'] : null;
            // An offline computer is exactly the one least likely to have reported a local_ip, so
            // both its address and its MAC fall back to what a neighbouring agent DISCOVERED.
            $node   = lan_agent_node($agent, lan_nodes_for_client(db(), $clientId));
            $target = lan_wake_target($agent, $node,
                lan_agent_mac($agent, json_decode((string)($invJ->fetchColumn() ?: ''), true)));
            if ($target['mac'] === '') {
                $_SESSION['mp_flash'] = ['err', 'Cannot wake — no MAC address on record for this computer yet (needs one inventory report, or one LAN scan that sees it).'];
            } elseif ($target['ip'] === '') {
                // Distinct from "nobody to send it": we do not know which network to broadcast on.
                $_SESSION['mp_flash'] = ['err', 'Cannot wake — no network address on record for this computer, so Milepost cannot tell which network to broadcast on.'];
            } else {
                $sender = lan_wol_sender_for(db(), $clientId, $target['ip']);
                if ($sender === null) {
                    $_SESSION['mp_flash'] = ['err', 'No online Milepost agent on ' . lan_subnet24($target['ip']) . '.0/24 to broadcast the wake packet.'];
                } else {
                    $jid = mp_job_insert(db(), (int)$sender['id'], (int)$user['id'], 'wol_send', $target['mac']);
                    audit((int)$user['id'], (int)$sender['id'], 'wol_send', 'mac=' . $target['mac'] . ' for_agent#' . $id . ' job#' . $jid);
                    $_SESSION['mp_flash'] = ['ok', 'Wake packet queued for this computer via ' . ($sender['hostname'] ?: ('agent #' . $sender['id'])) . '.'];
                }
            }
        }
    } elseif ($action === 'reset_token') {
        // Revoke this agent's bearer token (admin-only). The stored hash is overwritten with the
        // hash of a random value nobody holds — cryptographically equivalent to revocation. The
        // Windows re-enrolls after the next 401 using its established local enrollment key. Linux
        // instead persists a local enrollment block and requires explicit local recovery. Mac and
        // unknown platforms cannot reach this branch through the restricted-platform allowlist.
        if (($user['role'] ?? '') !== 'admin') {
            $_SESSION['mp_flash'] = ['err', 'Only admins can reset agent tokens.'];
        } else {
            require_once __DIR__ . '/../lib/script_run_controls.php';
            try {
                if (script_run_reset_token(db(), $id, (int)$user['id'])) {
                    $_SESSION['mp_flash'] = $agentPlatform === 'linux'
                        ? ['ok', 'Token revoked. This Linux agent will stop on its next request and requires explicit local re-enrollment.']
                        : ['ok', 'Token reset. The computer re-enrolls itself on its next check-in.'];
                } else {
                    $_SESSION['mp_flash'] = ['err', 'The computer changed ownership; its token was not changed.'];
                }
            } catch (ScriptRunRefused | ScriptRunUnavailable $error) {
                $_SESSION['mp_flash'] = ['err', 'The token could not be reset because access changed or the service is unavailable. Reload and try again.'];
            }
        }
    } elseif ($action === 'archive') {
        // Archiving removes a device from the fleet view (history kept) — admin-only.
        if (($user['role'] ?? '') !== 'admin') {
            $_SESSION['mp_flash'] = ['err', 'Only admins can remove a computer from Milepost.'];
        } else {
            $tenantId = tenant_require();
            $resolved = mp_active_tenant_write(db(), $tenantId, static function (PDO $tx) use ($id, $tenantId): ?int {
                $archive = $tx->prepare('UPDATE agents SET is_archived=1 WHERE id=? AND tenant_id=? AND is_archived=0');
                $archive->execute([$id, $tenantId]);
                if ($archive->rowCount() !== 1) return null;
                return alerts_resolve_archived($tx, $tenantId, gmdate('Y-m-d H:i:s'), $id);
            });
            if ($resolved !== null) {
                audit((int)$user['id'], $id, 'archive', 'alerts_resolved=' . $resolved);
                header('Location: index.php'); exit;
            }
            $_SESSION['mp_flash'] = ['err', 'The computer changed ownership; it was not archived.'];
        }
    }
    // Post/Redirect/Get: the flash is already stashed in the session (typed ['ok'|'err', msg]); redirect
    // to a clean GET so a refresh / Back / double-click can't re-submit this action and mint a duplicate
    // job. (The archive action already redirected away.)
    $rt = $_POST['tab'] ?? '';
    header('Location: agent.php?id=' . $id . ($rt !== '' && in_array($rt, $WS_TAB_ALLOW, true) ? '&tab=' . $rt : ''));
    exit;
}

$clients = tenant_query(db(), 'SELECT id, name FROM clients WHERE tenant_id = ? ORDER BY name', [tenant_require()])->fetchAll();

$inv = db()->prepare('SELECT data_json, updated_at FROM inventory WHERE agent_id=?');
$inv->execute([$id]);
$invRow = $inv->fetch();
$inventory = $invRow ? json_decode($invRow['data_json'], true) : null;

require_once __DIR__ . '/../lib/computer_rename_view.php';
$agent += cr_head_fields(db(), $agent, $user, $inventory);

$patch = patch_status($id);   // Phase 3: latest Windows Update scan (null if none / feature off)

// Phase 6.2a: "Security posture" evidence section — DEFAULT-OFF (vuln.enabled); the closure
// itself gates on cfg() and renders nothing (and never queries) while off. Reuses this page's
// already-decoded inventory software list rather than re-querying it.
require_once __DIR__ . '/../lib/vuln.php';
$render_vuln = function () use ($id, $inventory): void {
    $software = (is_array($inventory) && is_array($inventory['software'] ?? null)) ? $inventory['software'] : [];
    vuln_render_device_section($id, ['software' => $software]);
};

require_once __DIR__ . '/../lib/native_management.php';
$runHistory = script_runs_history_filter(db());
$jobs = db()->prepare('SELECT * FROM jobs WHERE agent_id=? AND job_type NOT IN ("file_push","file_pull")
    AND ' . mp_native_job_visibility_sql('jobs')
    . ' AND ' . $runHistory['sql'] . ' ORDER BY id DESC LIMIT 20');
$jobs->execute(array_merge([$id], $runHistory['params']));
$jobRows = $jobs->fetchAll();

// Phase 5.1: open/acked alerts for THIS device (bounded; severity+status only — drives the Workspace
// work-summary strip). Fail-closed: a read error yields [], which the strip reports as "found none",
// never as a health verdict. Uses the existing idx_alerts_agent index.
$alertsOpen = [];
try {
    $as = db()->prepare(
        "SELECT severity, status FROM alerts
          WHERE agent_id = ? AND status IN ('open','acked')
          ORDER BY FIELD(severity,'critical','warning','info'), opened_at DESC
          LIMIT 50"
    );
    $as->execute([$id]);
    $alertsOpen = $as->fetchAll();
} catch (Throwable $e) { $alertsOpen = []; }

// ── Live metrics card (server-rendered initial values so it works with JS off and
//    never flashes empty). Same three-way source resolution as agent_live.php.
//    realtime.php is already required at the top of this file.
$ms = db()->prepare('SELECT cpu, mem, disk_c, uptime_secs, logged_user, sampled_at FROM agent_metrics_latest WHERE agent_id=?');
$ms->execute([$id]);
$snap = $ms->fetch();
$live = rt_enabled() ? rt_presence_one($id, tenant_effective()) : null;

if ($live && !empty($live['online'])) {
    $liveSrc    = 'realtime';
    $liveOnline = true;
    $liveCpu    = isset($live['cpu'])    ? (float)$live['cpu']    : null;
    $liveMem    = isset($live['mem'])    ? (float)$live['mem']    : null;
    $liveDisk   = isset($live['disk_c']) ? (float)$live['disk_c'] : null;
    $liveUptime = isset($live['uptime_secs']) ? (int)$live['uptime_secs'] : null;
    $liveUser   = ($agent['last_user'] !== '') ? $agent['last_user'] : null;
} elseif ($snap) {
    $liveSrc    = 'snapshot';
    $liveOnline = agent_is_online($agent);
    $liveCpu    = $snap['cpu']    !== null ? (float)$snap['cpu']    : null;
    $liveMem    = $snap['mem']    !== null ? (float)$snap['mem']    : null;
    $liveDisk   = $snap['disk_c'] !== null ? (float)$snap['disk_c'] : null;
    $liveUptime = $snap['uptime_secs'] !== null ? (int)$snap['uptime_secs'] : null;
    $liveUser   = ($snap['logged_user'] !== '') ? $snap['logged_user'] : null;
} else {
    $liveSrc    = 'none';
    $liveOnline = agent_is_online($agent);
    $liveCpu    = null;
    $liveMem    = null;
    $liveDisk   = null;
    $liveUptime = null;
    $liveUser   = ($agent['last_user'] !== '') ? $agent['last_user'] : null;
}
$liveAge = ($snap && !empty($snap['sampled_at']))
    ? max(0, time() - strtotime($snap['sampled_at'] . ' UTC'))
    : null;

// Trim trailing zero from a percentage (42.0 -> "42", 42.5 -> "42.5").
$fmtPct = static function (?float $v): string {
    if ($v === null) return 'Not reported';
    return rtrim(rtrim(number_format($v, 1, '.', ''), '0'), '.');
};
// Humanize a "seconds ago" age (mirrors humanAge() in app.js).
$fmtAge = static function (?int $s): string {
    if ($s === null) return '';
    $s = max(0, $s);
    if ($s < 60)    return $s . 's ago';
    if ($s < 3600)  return intdiv($s, 60) . 'm ago';
    if ($s < 86400) return intdiv($s, 3600) . 'h ago';
    return intdiv($s, 86400) . 'd ago';
};
// A snapshot older than ~2.5 heartbeats is "stale" — flagged visually, not shown as "live".
$staleAfter = max(60, (int)$agent['heartbeat_secs']) * 2.5;
$liveStale  = ($liveSrc === 'snapshot' && $liveAge !== null && $liveAge > $staleAfter);

$online = agent_is_online($agent);
$remoteReceipt = mp_remote_latest_receipt(db(), tenant_require(), $id);
$remoteDecision = mp_remote_access_decision($agent, $remoteReceipt, $online);
$csrf = csrf_token();

// Wake-on-LAN readiness for the page-head button (offline devices only): address + MAC from the
// agent's own report where it has one, else from what a neighbouring agent discovered (see
// lan_wake_target); sender = an online job-capable agent on the same client + /24. The button must
// resolve exactly what the POST handler resolves, or it offers a wake that then refuses itself.
$wolMac = ''; $wolSender = null;
if (!$online && lan_enabled()) {
    $clientIdForWol = $agent['client_id'] !== null ? (int)$agent['client_id'] : null;
    $wolTarget = lan_wake_target(
        $agent,
        lan_agent_node($agent, lan_nodes_for_client(db(), $clientIdForWol)),
        lan_agent_mac($agent, $inventory)
    );
    $wolMac = $wolTarget['mac'];
    if ($wolMac !== '' && $wolTarget['ip'] !== '') {
        $wolSender = lan_wol_sender_for(db(), $clientIdForWol, $wolTarget['ip']);
    }
}

// Did the last wake for THIS computer actually work? "Wake packet queued" and then silence made a
// machine that cannot wake look exactly like one that did. The wake is queued on the SENDING agent,
// so the target is recorded in the audit detail (for_agent#<id>); the JOB's finish time is when the
// packet really went out, which is what the verdict is measured from.
$wolVerdict = ['state' => 'none', 'seconds' => null];
if (lan_enabled()) {
    $wa = db()->prepare(
        "SELECT detail, created_at FROM audit_log
          WHERE action = 'wol_send' AND detail LIKE ? ORDER BY id DESC LIMIT 1"
    );
    $wa->execute(['%for_agent#' . $id . ' %']);
    $waRow = $wa->fetch();
    if ($waRow) {
        // An audit row proves only that a wake was QUEUED. A packet is considered sent only when the
        // linked job has a successful result, exit code zero, and a parseable finished_at.
        $sentTs = null;
        $jobStatus = 'unknown';
        $jobExitCode = null;
        if (preg_match('/job#(\d+)/', (string)$waRow['detail'], $jm)) {
            $jf = db()->prepare('SELECT status, exit_code, finished_at FROM jobs WHERE id = ?');
            $jf->execute([(int)$jm[1]]);
            $jrow = $jf->fetch();
            if ($jrow) {
                $jobStatus = (string)$jrow['status'];
                $jobExitCode = $jrow['exit_code'] !== null ? (int)$jrow['exit_code'] : null;
                if (!empty($jrow['finished_at'])) {
                    $parsed = strtotime((string)$jrow['finished_at'] . ' UTC');
                    if ($parsed !== false) $sentTs = $parsed;
                }
            }
        }
        $wolVerdict = lan_wake_verdict(
            $sentTs,
            !empty($agent['last_seen_at']) ? (strtotime($agent['last_seen_at'] . ' UTC') ?: null) : null,
            time(),
            300,
            $jobStatus,
            $jobExitCode
        );
    }
}

// ── Auto-update / targeted-push state for the System card.
$au           = cfg('agent_update', []);
$auEnabled    = !empty($au['enabled']);
$globalTarget = agent_update_core_target($agent, is_array($au) ? $au : []) ?? trim((string)($au['target_version'] ?? ''));
$curVer       = (string)($agent['agent_version'] ?? '');
$devTarget    = trim((string)($agent['target_version'] ?? ''));
$isAdmin      = (($user['role'] ?? '') === 'admin');
// "update pending" = this device has a per-device target ahead of its current version.
$updatePending = ($devTarget !== '' && version_compare($devTarget, $curVer === '' ? '0' : $curVer, '>'));
// The button is shown only when an admin can actually act: feature on, a global target set,
// and that global target is strictly newer than what this agent is currently running.
$canPushUpdate = !agent_update_policy_state($agent)['held'] && $isWindows && $isAdmin && $auEnabled && $globalTarget !== ''
    && version_compare($globalTarget, $curVer === '' ? '0' : $curVer, '>');   // MSI push — Windows agents only

// ── RustDesk (remote access) reliability state for the System card.
$rdVer      = (string)($agent['rustdesk_version'] ?? '');
$rdStatus   = json_decode((string)($agent['rustdesk_status_json'] ?? ''), true);
$rdStatus   = is_array($rdStatus) ? $rdStatus : null;
$rdProv     = $rdStatus ? (string)($rdStatus['provision_status'] ?? '') : '';
$rdCredentialCurrent = $rdStatus !== null
    && ($rdStatus['credential_present_current_heartbeat'] ?? null) === true;
$rdDegraded = ($rdProv === 'degraded');
$rdRepairRequired = ($isWindows && $rdProv === 'repair_required');
// Retryable degradation and an explicit repair-required sentinel are not success. Surface both
// with the same visibility as failure; repair_required must make the admin action prominent.
$rdFailed   = ($rdProv === 'failed' || $rdDegraded || $rdRepairRequired);
$rdWarnings = ($rdStatus && !empty($rdStatus['config_warnings']) && is_array($rdStatus['config_warnings']))
    ? array_values(array_filter(array_map('strval', $rdStatus['config_warnings']))) : [];
// Last controlled RustDesk update outcome — surfaced as a visible banner (never only
// buried in Advanced details) when it needs attention.
$rdUpdStatus = $rdStatus ? (string)($rdStatus['update_status'] ?? '') : '';
$rdUpdDetail = $rdStatus ? (string)($rdStatus['update_detail'] ?? '') : '';
$ru         = cfg('rustdesk_update', []);
$rdTarget   = trim((string)($ru['target_version'] ?? ''));
// Server-enforced 1.6.0+ gate (lib/rustdesk.php); also drives the button UI below.
$rdAgentOk  = rustdesk_agent_supported((string)($agent['agent_version'] ?? ''));
$rdRepairDecision = mp_agent_job_decision($agent, 'rustdesk_refresh');
$rdRepairAgentOk = $rdRepairDecision['ok'];
$rdRepairBlockedCopy = ($rdRepairDecision['reason'] ?? '') === 'capability_missing'
    ? 'Verified repair is unavailable because this computer has not reported the remote-access capability. Update or reinstall Milepost agent '
        . rustdesk_readiness_repair_min_version() . ' or newer and let it check in.'
    : 'Verified repair needs Milepost agent ' . rustdesk_readiness_repair_min_version()
        . ' or newer with the remote-access capability. Update this computer and let it check in.';
// Update button: agent new enough AND feature configured AND version differs from the pin.
$canRdUpdate = $isWindows && $isAdmin && $rdAgentOk && !empty($ru['enabled']) && $rdTarget !== ''
    && trim((string)($ru['installer_url'] ?? '')) !== ''
    && preg_match('/^[0-9a-f]{64}$/i', trim((string)($ru['sha256'] ?? '')))
    && $rdVer !== '' && $rdVer !== $rdTarget;

$metricsOrigin = parse_url(rt_metrics_ws_url(), PHP_URL_HOST);
$metricsPort = parse_url(rt_metrics_ws_url(), PHP_URL_PORT);
layout_header($agent['display_name'] ?: $agent['hostname'], $user, true, false,
    is_string($metricsOrigin) ? 'wss://' . $metricsOrigin . ($metricsPort ? ':' . $metricsPort : '') : '');
// Page fixes on top of endpoint.css; its own version suffix, so a change here needs no shared version bump.
echo '<link rel="stylesheet" href="assets/css/computer.css?v=' . e(MP_ASSET_VER) . '-c13">';

/* ── Confirmation before an action that changes this computer (lib/computer_confirm.php): the one dialog,
   shared with the Mac and Linux page, in place of the browser's own confirm box. It is printed, and its
   script has run, before any form below exists, in the tabbed page and the classic layout alike. It only
   asks: the POST handlers above decide who may do what, exactly as before. ── */
require_once __DIR__ . '/../lib/endpoint_view.php';   // mp_endpoint_icon()
require_once __DIR__ . '/../lib/computer_confirm.php';
require_once __DIR__ . '/../lib/computer_head.php';      // mp_computer_head(), the one head for every computer
mp_computer_confirm_dialog($agent);

/* ── Phase 5 Tier B: per-card render closures. Each emits its section's EXACT original
   markup; the classic composition below concatenates them byte-for-byte, and the Technician
   Workspace (lib/agent_workspace.php) arranges the same closures into tabs. ── */

// "Open terminal" for this computer. It is a link to the terminal page with this computer chosen: opening
// a session is still that page's own button, checked and audited by terminal_open.php. It is offered where
// that page would offer the computer to this person: someone who may open its shell (the shell runs as SYSTEM, so
// an administrator only, Frank 2026-11-15; terminal_open.php refuses anyone else on its own), a computer that says
// it can open a terminal (its own filter), and the live channel the terminal runs over set up.
// Offline, the computer's button there is disabled, so the link is not offered.
require_once __DIR__ . '/../lib/terminal_grant.php';
require_once __DIR__ . '/../lib/file_transfer.php';
// A computer whose enrollment key cannot be used again cannot renew its sign-in key (hello v2). The
// portal records each refusal; say so here, with the reason, instead of leaving it to a log.
require_once __DIR__ . '/../lib/rt_hello.php';
$rotationNotice = mp_rotation_refusal_notice(db(), $agent, time());
$canTerminal = $isWindows && $online && rt_enabled()
    && mp_term_allowed_modes((string)($user['role'] ?? '')) !== []
    && mp_agent_supports_capability($agent, 'terminal');
if ($isWindows && in_array($user['role'] ?? '', ['admin', 'tech'], true)
    && (int)($agent['client_id'] ?? 0) > 0 && cfg('frontera', []) !== []) {
    require_once __DIR__ . '/../lib/frontera_tunnel_assets.php';
    $tenantId = tenant_require();
    $staffId = (int)$user['id'];
    $clientId = (int)$agent['client_id'];
    $profile = mp_frontera_tunnel_profile();
    $selection = mp_frontera_tunnel_select_staff($staffId, $tenantId, $clientId, $id, $profile);
    if ($profile['status'] === 'disabled') {
        $agent['frontera'] = mp_frontera_staff_status(db(), $staffId, $tenantId, $clientId, $id);
    } elseif ($selection['selected'] && !$selection['blocked']) {
        $switches = null;
        if (isset($selection['config']['fleet'])) {
            try {
                $switches = mp_fleet_switches(db(), $tenantId, $clientId, $id);
            } catch (Throwable) {
                // A failed switch read cannot establish permission.
            }
        }
        $status = null;
        $disabled = $switches !== null && in_array(true, array_column($switches, 'disabled'), true);
        if (!$disabled && (!isset($selection['config']['fleet']) || $switches !== null)) {
            try {
                $status = mp_frontera_tunnel_staff_status(db(), $staffId, $tenantId, $clientId, $id);
            } catch (Throwable) {
                $status = ['state' => 'unavailable', 'target' => null];
            }
        }
        if ($status === null && $switches !== null) $status = ['state' => 'unavailable', 'target' => null];
        if ($status !== null) {
            $agent['frontera'] = mp_frontera_tunnel_page_state($status, $selection['config'], auth_session_origin($_SESSION),
                $_SESSION[MP_FRONTERA_TUNNEL_STAFF_SLOT] ?? null, mp_frontera_tunnel_now_ms());
            if ($switches !== null) {
                if ($isAdmin) $agent['frontera']['switches'] = $switches;
                if (in_array(true, array_column($switches, 'disabled'), true)) {
                    $agent['frontera']['notice'] = 'Frontera is turned off.';
                } elseif (auth_session_origin($_SESSION) === 'sso'
                    && mp_fleet_launch_claims($selection['config']['fleet'], $user['role'], $notice) === null) {
                    $agent['frontera']['state'] = 'unavailable';
                    $agent['frontera']['target'] = null;
                    $agent['frontera']['mfa_required'] = $notice !== null;
                    $agent['frontera']['notice'] = $notice ?? 'Sign in to 8 West ID again to start a new session.';
                }
            }
        }
    }
}
$render_pagehead = function () use ($user, $online, $agent, $wolMac, $wolSender, $wolVerdict, $csrf, $isoBadge, $canWake, $agentPlatform, $remoteDecision, $isAdmin, $toolsOn, $liveUptime, $liveUser, $rdRepairAgentOk, $curVer, $canTerminal): void {
    // The one computer head (lib/computer_head.php), shared with the Mac and Linux page. It decides what to
    // show from these facts and reads nothing itself; the POST handlers above decide who may do what.
    mp_computer_head(['page' => 'agent', 'agent' => $agent, 'platform' => $agentPlatform, 'online' => $online,
        'isAdmin' => $isAdmin, 'remoteDecision' => $remoteDecision, 'liveUser' => $liveUser, 'liveUptime' => $liveUptime,
        'curVer' => $curVer, 'csrf' => $csrf, 'isoBadge' => $isoBadge, 'canWake' => $canWake, 'wolMac' => $wolMac,
        'wolSender' => $wolSender, 'wolVerdict' => $wolVerdict, 'toolsOn' => $toolsOn, 'rdRepairAgentOk' => $rdRepairAgentOk,
        'user' => $user, 'canRename' => !empty($agent['can_rename']),
        'canFiles' => $isAdmin && $agentPlatform === 'windows'
            && $agent['client_name'] !== null && ft_enabled(),
        'canTerminal' => $canTerminal]);
};

$render_flash = function (?array $rotationNotice = null) use ($flash, $id, $isAdmin): void {
    require_once __DIR__.'/../lib/execution_review.php';
    try { $holdNotice = repair_execution_hold_notice(db(), $id); }
    catch (PDOException|WestyQueueRefused|JsonException $e) { $holdNotice = null; }
?>
<?php if ($flash): ?><div class="alert<?= $flash[0] === 'ok' ? ' alert-ok' : '' ?>"><?= e($flash[1]) ?></div><?php endif; ?>
<?php execution_review_bar(db(), $id, $isAdmin); ?>
<?php if ($holdNotice !== null): ?>
<?php $pathParts = explode($holdNotice['releases_at'], $holdNotice['path'], 2); ?>
<div class="alert alert-warning"><strong><?= e($holdNotice['text']) ?></strong>
  since <time data-utc="<?= e($holdNotice['since']) ?>"><?= e($holdNotice['since']) ?> UTC</time>
  (job #<?= e((string)$holdNotice['job_id']) ?>). The deadline below applies to this command only.
  <?php if (isset($pathParts[1])): ?><?= e($pathParts[0]) ?><time data-utc="<?= e($holdNotice['releases_at']) ?>"><?= e($holdNotice['releases_at']) ?> UTC</time><?= e($pathParts[1]) ?><?php else: ?><?= e($holdNotice['path']) ?><?php endif; ?>
  If nothing releases it sooner, this hold ends by itself on <time data-utc="<?= e($holdNotice['releases_at']) ?>"><?= e($holdNotice['releases_at']) ?> UTC</time>.</div>
<?php endif; ?>
<?php if ($rotationNotice !== null): ?>
<div class="alert alert-warning" id="rotation-refused"><strong>This computer could not renew its sign-in key.</strong>
  <?= e($rotationNotice['text']) ?> It keeps working on its current key. To finish the security update, reinstall Milepost on it with a current enrollment key.</div>
<?php endif; ?>
<?php
};

unset($agent['frontera']);   // The status belongs only to the computer head's captured copy.

$render_live = function () use ($id, $agent, $liveStale, $liveSrc, $fmtAge, $liveAge, $liveOnline, $liveCpu, $liveMem, $liveDisk, $fmtPct): void {
    if (in_array(mp_agent_platform($agent), ['linux', 'macos'], true)) {
        require_once __DIR__ . '/../lib/native_view.php';
        try { $snapshot = mp_native_snapshot(db(), $id); } catch (Throwable $e) { $snapshot = null; }
        mp_native_render_summary($agent, $snapshot);
        return;
    }
?>
<section class="card mp-live" data-agent-live="<?= $id ?>" data-heartbeat="<?= (int)$agent['heartbeat_secs'] ?>">
  <h3>Right now
    <span class="mp-fresh<?= $liveStale ? ' mp-stale' : '' ?>" data-live-fresh><?php
      if ($liveSrc === 'realtime') { echo 'Connecting to current readings'; }
      elseif ($liveSrc === 'snapshot') { echo 'Updated ' . e($fmtAge($liveAge)); }
      else { echo 'No reading yet'; }
    ?></span>
    <span class="dot <?= $liveOnline ? 'dot-on' : 'dot-off' ?>" data-live-dot></span>
  </h3>
  <?php
    // The three readings are always on the page (with "Not reported" when a value is missing) so the
    // live viewer can fill them in place, including for a computer that has not reported yet. Each
    // carries a (possibly hidden) unit span the poller reconciles. Uptime and the signed-in person are
    // in the facts under the computer's name (the page head), with the same hooks.
    require_once __DIR__ . '/../lib/agent_volumes.php';
    [$volumes, $overflow] = mp_agent_volume_readings(db(), $id, mp_agent_platform($agent));
    $tiles = [['cpu', 'Processor used', $liveCpu], ['mem', 'Memory used', $liveMem]];
    $renderBar = static function (string $key, ?float $val): void {
        $width = max(0, min(100, $val ?? 0));
        ?>
        <div class="mp-bar"<?= $key === 'volume' ? ' role="img" aria-label="' . round($width, 1) . '% used"' : '' ?>><span class="mp-bar-fill<?= $val !== null && $val >= 90 ? ' is-full' : ($val !== null && $val >= 75 ? ' is-high' : '') ?>" data-bar="<?= e($key) ?>" style="width:<?= $width ?>%"></span></div>
        <?php
    };
  ?>
  <div class="mp-live-grid cp-now">
    <?php foreach ($tiles as [$k, $lbl, $val]): ?>
      <div class="mp-tile">
        <div class="mp-tile-label"><?= $lbl ?></div>
        <div class="mp-tile-val"><span data-metric="<?= $k ?>"><?= e($fmtPct($val)) ?></span><span class="mp-unit" data-unit="<?= $k ?>"<?= $val === null ? ' hidden' : '' ?>>%</span></div>
        <?php $renderBar($k, $val); ?>
        <svg class="mp-spark" data-spark="<?= $k ?>" viewBox="0 0 160 32" role="img" aria-label="<?= e($lbl) ?> recent readings"></svg>
      </div>
    <?php endforeach; ?>
    <div class="mp-tile" data-tile="disks">
      <div class="mp-tile-label">Disks</div>
      <div data-volumes>
        <?php if (!$volumes): ?>No disk information yet.<?php endif; ?>
        <?php foreach ($volumes as $volume):
            $pct = $volume['used_pct'];
            $details = [];
            if ($volume['free_gb'] !== null) {
                $details[] = round($volume['free_gb'], 1) . ' GB free'
                    . ($volume['size_gb'] !== null ? ' of ' . round($volume['size_gb'], 1) . ' GB' : '');
            } elseif ($volume['size_gb'] !== null) {
                $details[] = round($volume['size_gb'], 1) . ' GB';
            }
            if ($volume['filesystem'] !== '') $details[] = $volume['filesystem'];
            if (!$volume['live'] && $volume['as_of']) $details[] = 'as of ' . $volume['as_of'] . ' UTC';
        ?>
          <div class="mp-vol">
            <strong><?= e(trim($volume['drive'] . ' ' . $volume['label'])) ?></strong>
            <?php if ($pct !== null) $renderBar('volume', $pct); ?>
            <div class="muted"><?= e(implode(' · ', $details)) ?></div>
          </div>
        <?php endforeach; ?>
        <?php if ($overflow['more']): ?><div>and <?= $overflow['more'] ?> more</div><?php endif; ?>
      </div>
    </div>
  </div>
  <?php // Disk and network rates are empty until a live stream connects, so they wait behind one line. ?>
  <details class="mp-adv cp-rates">
    <summary>Disk and network activity</summary>
    <div class="mp-live-grid">
      <?php foreach (['disk_read_bps'=>'Disk read', 'disk_write_bps'=>'Disk write', 'net_down_kbps'=>'Download', 'net_up_kbps'=>'Upload'] as $key=>$label): ?>
      <div class="mp-tile mp-tile-rate">
        <div class="mp-tile-label"><?= e($label) ?></div>
        <div class="mp-tile-val" data-rate="<?= e($key) ?>">Not reported</div>
        <svg class="mp-spark" data-spark="<?= e($key) ?>" viewBox="0 0 160 32" role="img" aria-label="<?= e($label) ?> recent readings"></svg>
      </div>
      <?php endforeach; ?>
    </div>
  </details>
  <p class="muted small" data-live-time>Reading and report times appear when available.</p>
  <p class="muted small mp-live-hint" data-live-empty<?= $liveSrc === 'none' ? '' : ' hidden' ?>>Waiting for current usage readings. The computer will report them when it checks in.</p>
</section>
<?php
};

$render_perf = function () use ($id): void {
?>
<section class="card mp-chart-card" data-metric-history="<?= $id ?>">
  <h3>Performance
    <span class="mp-range" role="group" aria-label="Time range">
      <button type="button" data-range="1h" aria-pressed="false">1h</button>
      <button type="button" data-range="6h" aria-pressed="false">6h</button>
      <button type="button" data-range="24h" class="active" aria-pressed="true">24h</button>
      <button type="button" data-range="7d" aria-pressed="false">7d</button>
      <button type="button" data-range="30d" aria-pressed="false">30d</button>
      <button type="button" data-range="90d" aria-pressed="false">90d</button>
    </span>
  </h3>
  <div class="mp-range" role="group" aria-label="Performance metric" data-chart-metrics>
    <button type="button" data-family="usage" class="active" aria-pressed="true">CPU, memory &amp; space</button>
    <button type="button" data-family="disk" aria-pressed="false">Disk activity</button>
    <button type="button" data-family="network" aria-pressed="false">Network</button>
  </div>
  <p class="muted small" data-chart-caption>Historical averages. Select a line in the legend to show or hide it.</p>
  <div class="mp-legend" data-chart-legend></div>
  <div class="mp-chart" data-chart-canvas></div>
  <div class="mp-extras" data-chart-extras hidden></div>
  <p class="muted small mp-chart-empty" data-chart-empty hidden>No performance history yet — samples accrue about once a minute while the agent is online.</p>
</section>
<?php
};

$render_patch = function () use ($patch, $csrf, $user, $id): void {
?>
<?php
$pPending = $patch ? (int)$patch['pending_count']  : 0;
$pCrit    = $patch ? (int)$patch['critical_count'] : 0;
$pReboot  = $patch && (int)$patch['reboot_pending'] === 1;
$pComp    = ($patch && $patch['compliance_pct'] !== null) ? (float)$patch['compliance_pct'] : null;
$pList    = $patch ? (json_decode((string)$patch['pending_json'], true) ?: []) : [];
?>
<section class="card">
  <div class="card-head">
    <h3>Windows updates<?php if ($patch): ?> <small class="muted">scanned <?= e(time_ago($patch['last_scan_at'])) ?></small><?php endif; ?></h3>
    <?php if (patch_enabled()): ?>
      <form method="post" class="cp-flush">
        <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
        <input type="hidden" name="action" value="patch_scan">
        <button class="btn-sm btn-ghost">Scan now</button>
      </form>
    <?php endif; ?>
  </div>
  <?php if (!patch_enabled()): ?>
    <div class="alert alert-info"><strong>Update management is turned off.</strong> Nothing is scanned or installed on this computer.
      <?php if (($user['role'] ?? '') === 'admin'): ?><details class="mp-adv"><summary>Administrator details</summary><p>Turn on <code>patch.enabled</code> in <code>config.php</code> to collect Windows Update status.</p></details><?php endif; ?></div>
  <?php elseif (!$patch): ?>
    <p class="muted">No scan reported yet — waiting for this computer's first update report.</p>
  <?php else: ?>
    <div class="cp-row">
      <span class="pill"><b><?= $pPending === 0 ? ($pReboot ? 'Updates installed · restart needed' : 'Up to date') : $pPending . ($pPending === 1 ? ' update waiting' : ' updates waiting') ?></b></span>
      <?php if ($pCrit > 0): ?><span class="tag tag-sev-critical"><?= $pCrit ?> critical/security</span><?php endif; ?>
      <?php if ($pReboot): ?><span class="tag tag-sev-warning">Restart needed</span><?php endif; ?>
      <?php if ($pComp !== null): ?><span class="pill">compliance <b><?= e(rtrim(rtrim(number_format($pComp, 1), '0'), '.')) ?>%</b></span><?php endif; ?>
    </div>
    <?php if ($pReboot): ?>
      <p class="muted">Save open work and check with the person using this computer before restarting it.
        <a href="agent.php?id=<?= $id ?>&amp;tab=console">Review restart options</a></p>
    <?php endif; ?>
    <?php if ($pList): ?>
      <form method="post" data-cp-confirm="Install the selected updates on this computer now?" data-cp-confirm-body="It runs in the background and may need a restart afterward." data-cp-confirm-ok="Install updates">
        <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
        <input type="hidden" name="action" value="patch_install">
        <table class="grid mini cp-gap-14">
          <thead><tr><th class="cp-check-col"></th><th>Update</th><th>KB</th><th>Classification</th><th>Severity</th></tr></thead>
          <tbody>
          <?php $anyNoKb = false; foreach (array_slice($pList, 0, 100) as $u):
            $ukb   = strtoupper(trim((string)($u['kb'] ?? '')));
            $hasKb = (bool)preg_match('/^KB[0-9]{4,10}$/', $ukb);
            if (!$hasKb) $anyNoKb = true; ?>
            <tr<?= $hasKb ? '' : ' class="cp-dim"' ?>>
              <td><?php if ($hasKb): ?><input type="checkbox" name="kb[]" value="<?= e($ukb) ?>"><?php else: ?><span class="muted small" title="No KB — can't be installed individually; Windows Update installs it automatically">—</span><?php endif; ?></td>
              <td><?= e((string)($u['title'] ?? '')) ?></td>
              <td class="muted"><?= e((string)($u['kb'] ?? '')) ?></td>
              <td class="muted small"><?= e((string)($u['classification'] ?? '')) ?></td>
              <td class="muted small"><?= e((string)($u['severity'] ?? '')) ?></td>
            </tr>
          <?php endforeach; ?>
          </tbody>
        </table>
        <?php if ($anyNoKb): ?><p class="muted small cp-gap-8">Greyed rows have no KB number, so this KB selection cannot install them. Their installation is not confirmed. Westy can assess supported computers using the full Windows Update identity.</p><?php endif; ?>
        <?php if (($user['role'] ?? '') === 'admin'): ?>
          <div class="rule-editor-actions">
            <button class="btn-sm btn-primary">Install selected</button>
            <span class="muted small">Installation can take several minutes. Restart remains a separate action in Commands.</span>
          </div>
        <?php else: ?>
          <p class="muted small cp-gap-10">Only admins can install updates.</p>
        <?php endif; ?>
      </form>
    <?php endif; ?>
    <?php $pInstalled = patch_installed_kbs_for_agent($id); if ($pInstalled && ($user['role'] ?? '') === 'admin'): ?>
      <details class="cp-gap-16">
        <summary class="muted small cp-click">Roll back — updates Milepost installed here (<?= count($pInstalled) ?>)</summary>
        <p class="muted small cp-note-tight">Best-effort uninstall (DISM, then wusa). Servicing-stack, feature, and many cumulative updates
          <b>cannot be removed</b> — the result reports that per-KB (fix-forward is the primary path). If this computer is in a
          running rollout, pause it first so the update isn't re-installed.</p>
        <form method="post" data-cp-confirm="Roll back the selected updates on this computer?" data-cp-confirm-body="Not every update can be uninstalled, so some may stay. It may need a restart afterward." data-cp-confirm-ok="Roll back updates" data-cp-confirm-danger>
          <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
          <input type="hidden" name="action" value="patch_rollback">
          <table class="grid mini">
            <thead><tr><th class="cp-check-col"></th><th>KB</th><th>Installed</th></tr></thead>
            <tbody>
            <?php foreach ($pInstalled as $u): ?>
              <tr>
                <td><input type="checkbox" name="kb[]" value="<?= e($u['kb']) ?>"></td>
                <td class="muted"><?= e($u['kb']) ?></td>
                <td class="muted small"><?= e(time_ago($u['at'])) ?></td>
              </tr>
            <?php endforeach; ?>
            </tbody>
          </table>
          <div class="rule-editor-actions">
            <button class="btn-sm btn-ghost">Roll back selected</button>
          </div>
        </form>
      </details>
    <?php endif; ?>
  <?php endif; ?>
</section>
<?php
};

$render_winget = function () use ($id, $csrf, $user): void {
?>
<?php
$wg     = winget_status($id);   // Phase 3: latest winget upgrade scan (null if none / feature off)
$wgList = $wg ? (json_decode((string)$wg['apps_json'], true) ?: []) : [];
?>
<section class="card">
  <div class="card-head">
    <h3>App updates<?php if ($wg): ?> <small class="muted">scanned <?= e(time_ago($wg['last_scan_at'])) ?></small><?php endif; ?></h3>
    <?php if (winget_enabled()): ?>
      <form method="post" class="cp-flush">
        <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
        <input type="hidden" name="action" value="winget_scan">
        <button class="btn-sm btn-ghost">Scan now</button>
      </form>
    <?php endif; ?>
  </div>
  <?php if (!winget_enabled()): ?>
    <div class="alert alert-info"><strong>App updates are turned off.</strong> Nothing is scanned or installed on this computer.
      <?php if (($user['role'] ?? '') === 'admin'): ?><details class="mp-adv"><summary>Administrator details</summary><p>Turn on <code>winget.enabled</code> in <code>config.php</code> to collect app update status.</p></details><?php endif; ?></div>
  <?php elseif (!$wg): ?>
    <p class="muted">No app-update scan reported yet — waiting for this computer's first update report.</p>
  <?php else: ?>
    <div class="cp-row">
      <span class="pill"><b><?= count($wgList) === 0 ? 'All apps up to date' : count($wgList) . ' upgrade' . (count($wgList) === 1 ? '' : 's') . ' available' ?></b></span>
    </div>
    <?php if ($wgList): ?>
      <form method="post" data-cp-confirm="Upgrade the selected apps on this computer now?" data-cp-confirm-body="Updates run in the background." data-cp-confirm-ok="Upgrade apps">
        <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
        <input type="hidden" name="action" value="winget_install">
        <table class="grid mini cp-gap-14">
          <thead><tr><th class="cp-check-col"></th><th>App</th><th>Id</th><th>Installed</th><th>Available</th><th>Source</th></tr></thead>
          <tbody>
          <?php foreach (array_slice($wgList, 0, 200) as $a): $aid = (string)($a['id'] ?? ''); ?>
            <tr>
              <td><?php if (preg_match('/^[A-Za-z0-9][A-Za-z0-9.\-+_]{0,127}$/', $aid)): ?><input type="checkbox" name="appid[]" value="<?= e($aid) ?>"><?php endif; ?></td>
              <td><?= e((string)($a['name'] ?? '')) ?></td>
              <td class="muted small"><?= e($aid) ?></td>
              <td class="muted small"><?= e((string)($a['version'] ?? '')) ?></td>
              <td class="muted small"><?= e((string)($a['available'] ?? '')) ?></td>
              <td class="muted small"><?= e((string)($a['source'] ?? '')) ?></td>
            </tr>
          <?php endforeach; ?>
          </tbody>
        </table>
        <?php if (($user['role'] ?? '') === 'admin'): ?>
          <div class="rule-editor-actions">
            <button class="btn-sm btn-primary">Upgrade selected</button>
            <span class="muted small">App updates run as the system account; apps installed for a single user only may not appear.</span>
          </div>
        <?php else: ?>
          <p class="muted small cp-gap-10">Only admins can upgrade apps.</p>
        <?php endif; ?>
      </form>
    <?php endif; ?>
  <?php endif; ?>
</section>
<?php
};

// The one Repair form (admin-only, 1.21.3+ agents). Rendered inside the failure banner when
// setup failed, degraded, or requires repair (so the fix is where the problem is announced), else in the
// Advanced details block. Single definition — the POST handler above stays the sole
// authorization/CSRF/version gate.
$render_rd_repair = function () use ($csrf): void {
?>
      <form method="post" class="inline-form" data-cp-confirm="Repair remote access and set a new password on this computer?" data-cp-confirm-body="The computer must be online. Milepost checks the private relay, the service, the new password and the current device ID before remote access is turned on again." data-cp-confirm-ok="Repair remote access">
        <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
        <input type="hidden" name="action" value="rustdesk_repair">
        <button class="btn-sm btn-primary">Repair remote access</button>
        <p class="muted small">Rechecks the RustDesk install, service, private relay, password, and current device ID. It safely restarts RustDesk only when no session is active, then saves the new password only after verification.</p>
      </form>
<?php
};

$render_system = function () use ($au, $online, $agent, $id, $curVer, $auEnabled, $globalTarget, $updatePending, $devTarget, $canPushUpdate, $csrf, $clients, $isAdmin, $rdVer, $rdStatus, $rdProv, $rdCredentialCurrent, $rdFailed, $rdDegraded, $rdRepairRequired, $rdWarnings, $rdTarget, $canRdUpdate, $rdRepairAgentOk, $rdRepairBlockedCopy, $rdUpdStatus, $rdUpdDetail, $render_rd_repair, $isWindows, $hasRemoteSurface, $agentPlatform, $remoteDecision): void {
$westyTools = mp_agent_modules_view($isWindows, $agent['modules_json'] ?? null);
?>
  <section class="card cp-start">
    <h3>Computer details</h3>
    <?php if ($westyTools !== null && $westyTools['blocked']): ?>
      <div class="alert alert-warning"><?= e($westyTools['banner']) ?></div>
    <?php endif; ?>
    <?php if ($hasRemoteSurface && $rdFailed): ?>
      <div class="alert alert-warning" id="remote-repair">Remote-access setup is
        <b><?= $rdRepairRequired ? 'waiting for administrator repair' : ($rdDegraded ? 'degraded and retrying' : 'failed') ?></b> on this computer —
        <?= $rdRepairRequired
            ? 'automatic retry cannot safely change this state. Use Repair remote access below.'
            : 'Connect stays off until the RustDesk service is running and setup reports that it is ready.' ?>
        <span class="muted small"><?= e((string)($rdStatus['provision_detail'] ?? '')) ?></span>
        <?php if ($isWindows && $isAdmin && $rdRepairAgentOk): ?>
          <?php $render_rd_repair(); ?>
        <?php elseif ($isWindows && $isAdmin && !$rdRepairAgentOk): ?>
          <span class="muted small"><?= e($rdRepairBlockedCopy) ?></span>
        <?php endif; ?>
      </div>
    <?php endif; ?>
    <?php if ($isWindows && $rdUpdStatus === 'postponed'): ?>
      <div class="alert alert-info">The last RustDesk update was <b>postponed</b> — someone was in a remote
        session on this computer, so nothing was changed. It can safely be run again later.</div>
    <?php elseif ($isWindows && $rdUpdStatus === 'failed'): ?>
      <div class="alert alert-warning">The last RustDesk update <b>did not complete</b> on this computer.
        <span class="muted small"><?= e($rdUpdDetail) ?></span></div>
    <?php endif; ?>
    <?php foreach ($hasRemoteSurface ? $rdWarnings : [] as $w): ?>
      <div class="alert alert-warning">Remote-access configuration: <?= e($w) ?></div>
    <?php endforeach; ?>
    <?php if ($agentPlatform === 'macos' && empty($remoteDecision['launch_allowed'])): ?>
      <div class="alert <?= !empty($remoteDecision['attended_launch_allowed']) ? 'alert-info' : 'alert-warning' ?>">
        <?php if (!empty($remoteDecision['attended_launch_allowed'])): ?>
          <b>You can connect with the person's OK.</b> The person at the Mac clicks Accept in RustDesk.
          Connecting when nobody is there is still off:
        <?php else: ?>
          <b>Remote access isn't ready on this Mac.</b> Milepost has not yet confirmed everything it checks on
          this computer as it is set up now.
        <?php endif; ?>
        <?php if (!empty($remoteDecision['reason_codes'])): ?>
          <ul><?php foreach ((array)$remoteDecision['reason_codes'] as $reasonCode): ?>
            <li><?= e(mp_remote_reason_text((string)$reasonCode)) ?></li>
          <?php endforeach; ?></ul>
        <?php endif; ?>
        <?php foreach (mp_remote_mac_setup_hints($rdStatus) as $setupHint): ?>
          <p class="small"><b>Mac setup:</b> <?= e($setupHint) ?></p>
        <?php endforeach; ?>
        <a href="remote.php?id=<?= $id ?>">Open the safe setup checklist</a>.
      </div>
    <?php elseif ($agentPlatform === 'windows' && empty($remoteDecision['launch_allowed']) && $isAdmin && !$rdFailed): ?>
      <?php // Why remote access is not ready is said once, under the page head, on every tab (the page-head
            // closure). What stays here is the administrator's repair, where it has always been. ?>
      <div class="cp-remote-repair" id="remote-repair">
        <?php if ($rdRepairAgentOk): ?>
          <?php $render_rd_repair(); ?>
        <?php else: ?>
          <p class="muted small"><?= e($rdRepairBlockedCopy) ?></p>
        <?php endif; ?>
      </div>
    <?php endif; ?>
    <dl class="kv">
      <dt>Status</dt><dd><?= $online ? 'Online' : 'Offline' ?> · <?= e(time_ago($agent['last_seen_at'])) ?></dd>
      <dt>Client</dt><dd><?= e($agent['client_name'] ?? '—') ?></dd>
      <dt>OS</dt><dd><?= e($agent['os_name']) ?> <?= e($agent['os_version']) ?></dd>
      <dt>Logged-in user</dt><dd><?= e($agent['last_user'] ?: '—') ?></dd>
    </dl>
    <details class="mp-adv">
      <summary>Advanced computer details</summary>
      <dl class="kv">
        <dt>Hostname</dt><dd><?= e($agent['hostname']) ?></dd>
        <dt>Public IP</dt><dd><?= e($agent['public_ip'] ?: '—') ?></dd>
        <dt>Local IP</dt><dd><?= e($agent['local_ip'] ?: '—') ?></dd>
        <dt id="agent-update">Monitoring software version</dt><dd>
          <?= e($curVer ?: '—') ?>
          <?php if ($isWindows && $auEnabled && $globalTarget !== ''): // MSI auto-update annotations are Windows-only ?>
            <?php if (agent_update_policy_state($agent)['held']): ?>
              <span class="tag tag-queued">updates paused</span>
            <?php elseif ($updatePending): ?>
              <span class="tag tag-queued">update pending → <?= e($devTarget) ?></span>
            <?php elseif (version_compare($globalTarget, $curVer === '' ? '0' : $curVer, '>')): ?>
              <span class="muted small"><?= ($au['fleet_wide'] ?? true) === true ? 'automatic update available' : 'release available; administrator selection required' ?> → <?= e($globalTarget) ?></span>
            <?php else: ?>
              <span class="muted small">up to date</span>
            <?php endif; ?>
          <?php endif; ?>
        </dd>
        <?php if ($westyTools !== null): ?>
          <dt>Westy tools</dt><dd><?= e($westyTools['text']) ?></dd>
        <?php endif; ?>
        <?php if ($hasRemoteSurface): // Read-only remote-in status exists for Windows and macOS ?>
        <dt>Remote-access ID</dt><dd><?= trim((string)($agent['rustdesk_id'] ?? '')) === ''
            ? 'not reported'
            : (empty($remoteDecision['launch_allowed'])
                ? 'reported; withheld until current readiness passes'
                : e((string)$agent['rustdesk_id'])) ?></dd>
        <dt>Remote client (RustDesk)</dt><dd>
          <?= e($rdVer !== '' ? $rdVer : 'version not reported') ?>
          <?php if ($rdStatus): ?>
            <span class="muted small">· service <?= e((string)($rdStatus['service'] ?? '—')) ?></span>
          <?php endif; ?>
          <?php if ($canRdUpdate): ?><span class="tag tag-queued">pinned target <?= e($rdTarget) ?></span><?php endif; ?>
        </dd>
        <dt>Remote credential</dt><dd>
          <?php if ($agentPlatform === 'macos'): // Presence only; the value is never rendered here. ?>
            <?php if (!empty($remoteDecision['credential_managed'])): ?>
              <?php if (mp_remote_credential_present($agent)): ?>
                managed automatically <span class="muted small">(stored after this Mac confirmed RustDesk accepted it)</span>
              <?php elseif (($rdStatus['credential_status'] ?? '') === 'failed'): ?>
                <span class="tag tag-error">automatic setup failed; retrying</span>
              <?php else: ?>
                <span class="muted small">waiting for this Mac to set and report it</span>
              <?php endif; ?>
            <?php elseif (mp_remote_credential_present($agent)): ?>
              recorded by an administrator <span class="muted small">(agent 0.6.0 sets it automatically)</span>
            <?php else: ?>
              <span class="muted small">not recorded</span>
            <?php endif; ?>
          <?php elseif ($isWindows && ($review = mp_remote_windows_password_review($agent)) !== null): ?>
            <?php if ($review === 'legacy'): ?>
              <span class="tag tag-error">Legacy password, unverified</span>
            <?php else: ?>
              <span class="tag tag-error">No known RustDesk password</span>
            <?php endif; ?>
            <span class="muted small">Verify access before rollout. The Agent leaves the existing password unchanged.</span>
          <?php elseif ($rdProv === 'ok' && (!$isWindows || $rdCredentialCurrent)): ?>
            verified applied <span class="muted small"><?= e((string)($rdStatus['provision_at'] ?? '')) ?></span>
          <?php elseif ($rdProv === 'ok'): ?>
            <span class="tag tag-error">not confirmed in the current heartbeat</span>
          <?php elseif ($rdProv === 'failed'): ?>
            <span class="tag tag-error">setup failed</span>
          <?php elseif ($rdProv === 'degraded'): ?>
            <span class="tag tag-error">setup degraded; automatic retry scheduled</span>
          <?php elseif ($rdProv === 'repair_required'): ?>
            <span class="tag tag-error">administrator repair required; automatic retry stopped</span>
          <?php elseif ($rdProv === 'legacy'): ?>
            unverified <span class="muted small">(set by an older agent — repair if remote login says “Wrong password”)</span>
          <?php elseif ($rdProv === 'applying'): ?>
            being set up <span class="muted small">(Milepost is configuring and verifying remote-access credentials right now — check back in a minute)</span>
          <?php elseif ($rdProv === 'interrupted'): ?>
            recovering <span class="muted small">(the previous setup attempt was interrupted — the agent safely retries with a fresh password within about 10 minutes)</span>
          <?php else: ?>
            <span class="muted small">not reported yet</span>
          <?php endif; ?>
          <?php if ($rdStatus && ($rdStatus['update_status'] ?? '') !== ''): ?>
            <br><span class="muted small">last client update: <?= e((string)$rdStatus['update_status']) ?> —
              <?= e((string)($rdStatus['update_detail'] ?? '')) ?> <?= e((string)($rdStatus['update_at'] ?? '')) ?></span>
          <?php endif; ?>
        </dd>
        <?php endif; /* Windows/macOS read-only remote-in status */ ?>
      </dl>
      <?php if ($isWindows && $isAdmin && $rdRepairAgentOk && !$rdFailed && !empty($remoteDecision['launch_allowed'])): ?>
        <?php $render_rd_repair(); /* on failure the same form renders inside the warning banner above */ ?>
      <?php elseif ($isWindows && $isAdmin && !$rdRepairAgentOk): ?>
      <p class="muted small"><?= e($rdRepairBlockedCopy) ?></p>
      <?php endif; ?>
      <?php if ($canRdUpdate): ?>
      <form method="post" class="inline-form" data-cp-confirm="Update RustDesk to <?= e($rdTarget) ?> on this computer?" data-cp-confirm-body="The installer is verified by SHA-256. The ID and password are kept." data-cp-confirm-ok="Update RustDesk">
        <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
        <input type="hidden" name="action" value="rustdesk_update">
        <button class="btn-sm btn-primary">Update RustDesk to <?= e($rdTarget) ?></button>
        <p class="muted small">Runs on the next check-in. Skipped automatically if a remote session is active.</p>
      </form>
      <?php endif; ?>
      <?php agent_update_policy_render($agent, $isAdmin, $csrf); ?>
      <?php if ($canPushUpdate): ?>
      <form method="post" class="inline-form" data-cp-confirm="Update the monitoring software to <?= e($globalTarget) ?> on this computer?" data-cp-confirm-body="It updates itself on its next check-in." data-cp-confirm-ok="Update">
        <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
        <input type="hidden" name="action" value="update_agent_version">
        <input type="hidden" name="revision" value="<?= e(agent_update_policy_state($agent)['revision']) ?>">
        <button class="btn-sm btn-primary">Update to latest (<?= e($globalTarget) ?>)</button>
        <p class="muted small">Sets the version we want installed on this computer. It updates itself on its next check-in.</p>
      </form>
      <?php endif; ?>
      <form method="post" class="inline-form" id="rename">
        <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
        <input type="hidden" name="action" value="update_agent">
        <label>Display name<input name="display_name" value="<?= e($agent['display_name']) ?>"></label>
        <?php if ($isAdmin): ?>
        <label>Client
          <select name="client_id">
            <option value="">— Select a client —</option>
            <?php foreach ($clients as $c): ?>
              <option value="<?= (int)$c['id'] ?>" <?= $c['id']==$agent['client_id']?'selected':'' ?>><?= e($c['name']) ?></option>
            <?php endforeach; ?>
          </select>
        </label>
        <?php else: ?><input type="hidden" name="client_id" value="<?= (int)$agent['client_id'] ?>"><p class="muted small">Client: <?= e($agent['client_name'] ?? '—') ?>. An MSP administrator can reassign this computer.</p><?php endif; ?>
        <button class="btn-sm btn-primary">Save</button>
      </form>
      <p><a class="btn-sm" href="hardware_outcome.php?id=<?= (int)$agent['id'] ?>">Computer email and hardware outcome</a></p>
    </details>
  </section>
<?php
};

$render_quickactions = function () use ($toolsOn, $isAdmin): void {
?>
  <?php if ($toolsOn): ?>
  <section class="card">
    <h3>Tools</h3>
    <p class="muted small">Run a check or an approved fix on this computer. Tools run with full system rights, so read what one does before you run it.
      <?php if (!$isAdmin): ?>You see the tools your role may run; the rest need an administrator.<?php endif; ?></p>
    <?php if ($isAdmin): ?>
    <details class="mp-adv">
      <summary>Before using a security isolation action</summary>
      <p><b>Isolate host</b> restricts this computer’s network access to help contain a suspected security incident. Normal internet access and connections to other computers are interrupted; Milepost’s support connections are intended to remain available.</p>
      <p><b>Lift isolation</b> restores the previous network access. It does not remove malware or confirm that the computer is safe.</p>
      <p>If you are unsure, ask an experienced technician to review the incident first. Record the reason so the next person knows why access was changed.</p>
    </details>
    <?php endif; ?>
    <div id="qa-actions" class="qa-actions">
      <div class="mp-skel"></div>
      <div class="mp-skel"></div>
      <div class="mp-skel"></div>
    </div>
  </section>
  <?php endif; ?>
<?php
};

$render_bitdefender = function () use ($user, $csrf, $agent): void {
    try {
        // The agent already passed the signed-in tenant's lookup. Keep this gate local to that tenant.
        $gateOpen = tenant_scope((int)$agent['tenant_id'], static fn(): bool => bd_deploy_panel_gate_open(db()));
        $localFacts = $gateOpen ? tenant_scope((int)$agent['tenant_id'],
            static fn(): array => mp_bd_protection_local(db(), (int)$agent['client_id'], (int)$agent['id'], receiptOnly: true)) : null;
    } catch (Throwable $e) {
        $gateOpen = false;
    }
    echo $gateOpen ? bd_deploy_render_panel_placeholder($agent, $localFacts, $user) : bd_deploy_render_panel(null, $csrf, $agent, null, $user);
    try {
        $raw = cfg('security_gateway', []);
        tenant_scope((int)$agent['tenant_id'], static function () use ($agent, $user, $raw): void {
            if (!is_array($raw) || mp_bd_actions_config((string)bd_deploy_tenant_slug(db(), tenant_require()), $raw, 'isolation') === null) return;
            mp_bd_isolation_card($agent, mp_bd_isolation_known(db(), (int)$agent['id']), ($user['role'] ?? '') === 'admin');
        });
    } catch (Throwable $e) { /* The rest of the page does not depend on it. */ }
    try {
        tenant_scope((int)$agent['tenant_id'], static function () use ($agent, $user): void {
            $raw = cfg('security_gateway', []);
            if (($user['role'] ?? '') !== 'admin' || !is_array($raw)) return;
            $slug = (string)bd_deploy_tenant_slug(db(), tenant_require());
            $parts = mp_bd_agent_parts($slug, $raw);
            $computer = $parts === [] ? null : mp_bd_isolation_computer(db(), (string)$agent['id']);
            if ($computer !== null) mp_bd_agent_card($agent, mp_bd_agent_known(db(), $computer, $parts, mp_bd_isolation_record(db(), $slug, $raw, $computer)['ref']), $parts);
        });
    } catch (Throwable $e) { /* Nor on this one. */ }
};

$render_runcmd = function () use ($isAdmin, $csrf, $agent): void {
?>
  <?php if ($isAdmin && tenant_require()===1 && (int)$agent['id']===4): ?>
    <p><a href="repair_reconciliation.php">Review historical task closeout</a></p>
  <?php endif; ?>
  <?php if ($isAdmin): ?>
  <section class="card">
    <h3>Run a command</h3>
    <p class="muted small">Advanced — commands run with full system rights on this computer.</p>
    <form method="post">
      <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
      <input type="hidden" name="action" value="queue_job">
      <label>Type
        <select name="job_type" id="job_type">
          <option value="powershell">PowerShell</option>
          <option value="cmd">Command Prompt</option>
          <option value="restart">Restart this computer</option>
        </select>
      </label>
      <label id="payload_wrap">Command
        <textarea name="payload" rows="4" placeholder="e.g. Get-Service | Where-Object Status -eq 'Stopped'"></textarea>
      </label>
      <button class="btn-primary">Run command</button>
      <?php $checkInMinutes = max(1, (int)ceil(((int)$agent['heartbeat_secs']) / 60)); ?>
      <p class="muted small">Runs with full system rights the next time this computer checks in, usually within <?= $checkInMinutes === 1 ? 'a minute' : $checkInMinutes . ' minutes' ?>.</p>
    </form>
  </section>
  <?php endif; ?>
<?php
};

$render_runscript = function () use ($user, $csrf): void {
?>
  <?php if (($user['role'] ?? '') === 'admin' && ($scriptList = scripts_list())): ?>
  <section class="card">
    <h3>Run a saved script</h3>
    <form method="post" data-cp-confirm="Run this saved script on this computer now?" data-cp-confirm-body="It runs on the next check-in." data-cp-confirm-ok="Run script">
      <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
      <input type="hidden" name="action" value="run_script">
      <label>Script
        <select name="script_id">
          <?php foreach ($scriptList as $s): ?>
            <option value="<?= (int)$s['id'] ?>"><?= e($s['name']) ?> (<?= e($s['language']) ?>)</option>
          <?php endforeach; ?>
        </select>
      </label>
      <button class="btn-primary">Run script</button>
      <p class="muted small">Runs on the next check-in. Manage scripts under <a href="automation.php">Scripts and fixes</a>.</p>
    </form>
  </section>
  <?php endif; ?>
<?php
};

$render_outputcard = function (): void {
?>
<section class="card" id="qa-output-card" hidden>
  <h3 id="qa-out-title">Result</h3>
  <pre id="qa-output" class="mp-code"></pre>
</section>
<?php
};

$render_recent = function () use ($id, $jobRows, $isAdmin): void {
    // A job's state and what came back, in words (display only: the tag's class keeps the raw status).
    // app.js builds and updates rows with the same words: change both together.
    $statusWords = ['queued' => 'Waiting', 'running' => 'Running', 'done' => 'Finished', 'error' => 'Failed', 'expired' => 'Did not finish in time'];
    $priorClaims = tenant_recent_job_prior_claims(db(), $id, $jobRows);
    $resultWords = static function (array $j) use ($priorClaims): string {
        $status = (string)$j['status'];
        if (isset($priorClaims[$j['id']])) return "Can't confirm whether it ran";
        if ($status === 'expired' && $j['picked_at'] === null) return 'Nothing was run';
        if ($j['exit_code'] === null) {
            if (!empty($j['script_run_id']) && in_array($status, ['done','error'], true)) return 'Outcome unknown: no exit code';
            if ($status === 'queued' || $status === 'running') return 'Not finished yet';
            if ($status === 'expired') return 'No result came back';
            return $status === 'error' ? 'Failed' : 'No error';
        }
        return (int)$j['exit_code'] === 0 ? 'No error' : 'Failed (exit code ' . (int)$j['exit_code'] . ')';
    };
?>
<section class="card">
  <h3>Recent commands</h3>
  <?php // Columns: what ran, status, result, when, and a button that opens the result in the page's result
        // panel (the page script listens for data-job-result). The table itself holds no output. ?>
  <table class="grid jobs-table" data-agent="<?= $id ?>">
    <thead><tr><th>What ran</th><th>Status</th><th>Result</th><th>When</th><th aria-label="Open the result"></th></tr></thead>
    <tbody>
    <?php foreach ($jobRows as $j): $startedAt = strtotime((string)$j['created_at'] . ' UTC');
        $statusText = $statusWords[(string)$j['status']] ?? (string)$j['status'];
        if (isset($priorClaims[$j['id']])) $statusText = 'Expired';
        elseif ($j['status'] === 'expired' && $j['picked_at'] === null) $statusText = 'Not sent';
        elseif (!empty($j['script_run_id'])) {
            if ($j['status'] === 'running') $statusText = 'Sent, waiting for result';
            elseif ($j['status'] === 'expired') $statusText = 'Result unknown';
            elseif (in_array($j['status'], ['done','error'], true) && $j['exit_code'] === null) $statusText = 'Finished; outcome unknown';
        }
    ?>
      <tr data-job="<?= (int)$j['id'] ?>">
        <td><?= e(mp_job_type_label((string)$j['job_type'])) ?><?php if ($isAdmin && !empty($j['script_run_id'])): ?> <a data-script-run-history href="script_run.php?id=<?= (int)$j['script_run_id'] ?>">View script run</a><?php endif; ?></td>
        <td><span class="tag tag-<?= e($j['status']) ?>"><?= e($statusText) ?></span></td>
        <td><?= e($resultWords($j)) ?></td>
        <td class="muted"><time<?= $startedAt ? ' datetime="' . e(gmdate('Y-m-d\TH:i:s\Z', $startedAt)) . '" data-cp-when' : '' ?>><?= e(time_ago($j['created_at'])) ?></time></td>
        <td><button type="button" class="btn-sm btn-ghost" data-job-result="<?= (int)$j['id'] ?>">View result</button></td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table>
</section>
<?php
};

$render_software_inventory = function () use ($invRow, $inventory): void {
    require_once __DIR__ . '/../lib/endpoint_view.php';
    $rows = [];
    foreach ($inventory['software'] ?? [] as $software) $rows[] = [$software['name']??'', $software['version']??'', $software['publisher']??''];
    ?><section class="ep-section"><div class="ep-section-head"><h2>Installed software</h2><span class="ep-muted"><?= mp_endpoint_time($invRow['updated_at']??null) ?></span></div><?php mp_endpoint_table(['Name','Version','Publisher'],$rows,'No software inventory has been reported.',true); ?></section><?php
};

$render_inventory = function () use ($invRow, $inventory, $agentPlatform): void {
?>
<section class="card">
  <h3>Inventory <?php if ($invRow): ?><small class="muted">updated <?= e(time_ago($invRow['updated_at'])) ?></small><?php endif; ?></h3>
  <?php if (!$inventory): ?>
    <p class="muted">No inventory reported yet.</p>
  <?php else: ?>
    <?php require_once __DIR__ . '/../lib/inventory_view.php'; render_inventory($inventory, $agentPlatform); ?>
  <?php endif; ?>
</section>
<?php
};

$render_archive = function () use ($csrf, $isAdmin, $agentPlatform): void {
  // Danger zone (archive + token reset) is admin-only — enforced server-side in the POST
  // dispatch above; this just keeps the UI honest for techs.
  if (!$isAdmin) return;
?>
<?php if ($agentPlatform === 'windows' || $agentPlatform === 'linux'): ?>
<details class="card danger mp-adv mp-adv-danger">
  <summary>Reset agent token</summary>
  <?php if ($agentPlatform === 'linux'): ?>
    <p class="muted small">Revokes this Linux agent's bearer token. On its next request the agent persists a local stop and does not reuse its enrollment key automatically. A local identity replacement or purge/reinstall is required to enroll again.</p>
    <form method="post" data-cp-confirm="Revoke this Linux agent token?" data-cp-confirm-body="The agent will stop and must be enrolled again on the computer itself." data-cp-confirm-ok="Revoke token" data-cp-confirm-danger>
  <?php else: ?>
    <p class="muted small">Revokes this computer's bearer token — use after a suspected compromise. The agent re-enrolls itself on its next check-in using the install key saved on the computer; no reinstall needed.</p>
    <form method="post" data-cp-confirm="Reset the token for this computer?" data-cp-confirm-body="It briefly drops out of Milepost and signs in again on its next check-in." data-cp-confirm-ok="Reset token" data-cp-confirm-danger>
  <?php endif; ?>
    <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
    <input type="hidden" name="action" value="reset_token">
    <button class="btn-sm btn-danger">Reset agent token</button>
  </form>
</details>
<?php endif; ?>
<details class="card danger mp-adv mp-adv-danger" id="remove-computer">
  <summary>Remove this computer from Milepost</summary>
  <p class="muted small">Removing takes this computer off Milepost's lists and stops monitoring it. Its history is kept.</p>
  <form method="post" data-cp-confirm="Remove this computer from Milepost?" data-cp-confirm-body="Milepost will stop showing and monitoring it here. Its history is kept." data-cp-confirm-ok="Remove computer" data-cp-confirm-danger>
    <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
    <input type="hidden" name="action" value="archive">
    <button class="btn-sm btn-danger">Remove from Milepost</button>
  </form>
</details>
<?php
};

$render_qascript = function () use ($id, $csrf): void {
?>
<script>
/* Phase 5 Tier A — Quick Actions + near-real-time output (polling). Safe DOM only (textContent). */
(function () {
  const AGENT = <?= (int)$id ?>;
  const CSRF  = <?= json_encode($csrf) ?>;
  const el = (t, c, x) => { const n = document.createElement(t); if (c) n.className = c; if (x !== undefined && x !== null) n.textContent = x; return n; };
  const RISK = { read: 'tag-sev-info', standard: 'tag-sev-info', elevated: 'tag-sev-warning', destructive: 'tag-sev-critical' };
  const qaWrap  = document.getElementById('qa-actions');
  const outCard = document.getElementById('qa-output-card');
  const outPre  = document.getElementById('qa-output');
  const outTitle= document.getElementById('qa-out-title');
  let activeJob = null, timer = null;

  function showOutput(title, text, isErr) {
    if (!outCard) return;
    outCard.hidden = false;
    outTitle.textContent = title || 'Result';
    outPre.textContent = text;
    outPre.className = 'mp-code' + (isErr ? ' qa-err' : '');
  }
  // "View result" in Recent commands opens that job here.
  document.addEventListener('click', function (ev) {
    const button = ev.target instanceof Element ? ev.target.closest('[data-job-result]') : null;
    if (!button) return;
    const row = button.closest('tr');
    watch(Number(button.getAttribute('data-job-result')), row && row.cells[0] ? row.cells[0].textContent.trim() : '');
    if (outCard) outCard.scrollIntoView({ block: 'nearest' });
  });

  async function loadCatalog() {
    if (!qaWrap) return;
    try {
      const r = await fetch('tools_data.php', { headers: { 'Accept': 'application/json' } });
      const d = await r.json();
      qaWrap.textContent = '';
      if (!d.ok || !d.enabled || !(d.actions || []).length) {
        qaWrap.appendChild(el('p', 'muted small', d.enabled === false ? 'Tools are turned off.' : 'No tools are available for your role.'));
        return;
      }
      for (const a of d.actions) qaWrap.appendChild(actionRow(a));
    } catch (e) { /* transient */ }
  }

  function actionRow(a) {
    const wrap = el('div', 'qa-item');
    const head = el('div', 'qa-head');
    const btn = el('button', 'btn-sm ' + (a.tier === 'read' ? 'btn-ghost' : 'btn-primary'), a.display_name);
    btn.type = 'button';
    const inputs = {};
    const pbox = el('div', 'qa-params');
    for (const p of (a.params || [])) {
      const lab = el('label', 'qa-param', p.label + ' ');
      let inp;
      if (p.enum) { inp = el('select'); for (const o of p.enum) { const op = el('option', null, o); op.value = o; inp.appendChild(op); } }
      else { inp = el('input'); inp.type = (p.type === 'integer' || p.type === 'number') ? 'number' : 'text'; }
      lab.appendChild(inp); pbox.appendChild(lab); inputs[p.name] = inp;
    }
    btn.addEventListener('click', () => runAction(a, inputs, btn));
    head.appendChild(btn);
    head.appendChild(el('span', 'tag ' + (RISK[a.tier] || 'tag-sev-info'), a.tier));
    if (a.description) head.appendChild(el('span', 'muted small', a.description));
    wrap.appendChild(head);
    if ((a.params || []).length) wrap.appendChild(pbox);
    return wrap;
  }

  async function runAction(a, inputs, btn) {
    if (a.requires_confirm && !(await window.mpComputerConfirm({ title: 'Run "' + a.display_name + '" on this computer now?', body: a.description || '',
          ok: 'Run', danger: a.tier === 'destructive', opener: btn }))) return;
    const params = {}; for (const k in inputs) params[k] = inputs[k].value;
    btn.disabled = true;
    showOutput(a.display_name, 'Sending…', false);
    let d;
    try {
      const r = await fetch('tools_action.php', {
        method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ csrf: CSRF, action: 'run', action_id: a.id, agent_id: AGENT, confirm: a.requires_confirm ? '1' : '0', params: JSON.stringify(params) })
      });
      d = await r.json();
    } catch (e) { d = { ok: false, error: 'Network error.' }; }
    btn.disabled = false;
    if (d && d.ok) { watch(d.job_id, a.display_name, d.notice); }
    else { showOutput(a.display_name, (d && d.error) ? d.error : 'Action failed.', true); }
  }

  const queuedText = "Waiting for this computer's next check-in.";
  function watch(jobId, title, notice = '') {
    activeJob = jobId;
    if (timer) clearTimeout(timer);
    showOutput(title, notice || 'Running…', false);
    pollJob(jobId, title, notice);
  }

  async function pollJob(jobId, title, notice) {
    if (!activeJob || activeJob !== jobId) return;
    try {
      const r = await fetch('agent_jobs.php?id=' + AGENT + '&job=' + activeJob, { headers: { 'Accept': 'application/json' } });
      const d = await r.json();
      if (activeJob !== jobId) return;
      if (d.ok && d.job) {
        const j = d.job;
        const waiting = j.status === 'queued' && (notice || queuedText);
        showOutput(title || (j.action_name || j.job_type), waiting || j.output || (j.running ? 'Running…' : '(no output)'), j.status === 'error');
        if (j.running) { timer = setTimeout(() => pollJob(jobId, title, notice), 1500); return; }
      }
    } catch (e) { if (activeJob === jobId) timer = setTimeout(() => pollJob(jobId, title, notice), 2500); return; }
    activeJob = null;
  }

  // On load: if the newest job is still running (e.g. an admin raw command after this PRG reload), watch it.
  async function watchLatest() {
    try {
      const r = await fetch('agent_jobs.php?id=' + AGENT, { headers: { 'Accept': 'application/json' } });
      const d = await r.json();
      if (d.ok && (d.jobs || []).length) { const j = d.jobs[0]; if (j.running) watch(j.id, j.action_name || j.job_type, j.status === 'queued' ? queuedText : ''); }
    } catch (e) { /* transient */ }
  }

  loadCatalog();
  watchLatest();
})();
</script>
<?php
};


// ── Active workspace tab: strict literal allowlist; raw $_GET['tab'] is NEVER echoed. ──
$activeTab = in_array($_GET['tab'] ?? '', $WS_TAB_ALLOW, true) ? (string)$_GET['tab'] : 'overview';

if (workspace_enabled()) {
    // Technician Workspace (Phase 5 Tier B): the SAME closures, arranged into tabs. All panels are
    // server-rendered and CSS-hidden (never injected/removed) so app.js's load-time pollers bind.
    require_once __DIR__ . '/../lib/agent_workspace.php';
    require_once __DIR__ . '/../lib/activity_events.php';   // Phase 1.6 R2: the summary consumes the shared events
    render_agent_workspace([
        'id' => $id, 'isAdmin' => $isAdmin, 'toolsOn' => $toolsOn, 'csrf' => $csrf,
        'activeTab' => $activeTab, 'heartbeat' => (int)$agent['heartbeat_secs'],
        // whose status-tile choice the page keeps (the result panel's fold, per person)
        'userId' => (int)($user['id'] ?? 0),
        // Phase 5.1: pure work-summary chips from data this page already loads (plus the bounded
        // per-device alerts read above). Presentation only — no permission or behavior change.
        // Mac: patchOn=false so the summary never shows a misleading "No update scan yet" chip for a
        // platform that has no Windows Update surface.
        // Phase 1.6 R2: rows flow through the SHARED event mappers first — the summary renders the
        // same event the Timeline renders from the same row (no third dialect).
        'summary' => mp_workspace_summary(
            $online,
            array_map('mp_event_from_alert', $alertsOpen),
            $isWindows ? $patch : null,
            patch_enabled() && $isWindows,
            $isWindows ? array_map('mp_event_from_job', $jobRows) : []
        ),
        'windowsSurface' => $isWindows, 'online' => $online,
        'agentVersion' => (string)$agent['agent_version'],
        'pagehead' => $render_pagehead, 'flash' => $render_flash, 'live' => $render_live,
        'perf' => $render_perf, 'patch' => $render_patch, 'winget' => $render_winget,
        'system' => $render_system, 'quickactions' => $render_quickactions, 'runcmd' => $render_runcmd,
        'runscript' => $render_runscript, 'recent' => $render_recent, 'inventory' => $render_inventory,
        'archive' => $render_archive,
        'softwareInventory' => $render_software_inventory,
        // Phase 6.2a: "Security posture" evidence section (Software tab) — the closure itself
        // gates on vuln.enabled and renders nothing while off.
        'vuln' => $render_vuln,
        // The Actions tab's Bitdefender card has its own tenant gate, independent of tools.enabled.
        'bitdefender' => $render_bitdefender,
    ]);
} elseif ($isRestrictedPlatform) {
    // Classic layout, non-Windows device: presence + inventory cards only. The POST allowlist is
    // the authoritative boundary for patching, actions, console, and scripts.
    $render_pagehead();
    $render_flash();
    echo "\r\n";
    $render_live();
    echo "\r\n";
    $render_perf();
    echo "\r\n";
    echo "<div class=\"cols\">\r\n";
    $render_system();
    echo "</div>\r\n";
    echo "\r\n";
    $render_inventory();
    echo "\r\n";
    $render_archive();
} else {
    // Classic layout — byte-identical to the pre-refactor agent.php.
    $render_pagehead();
    $render_flash();
    echo "\r\n";
    $render_live();
    echo "\r\n";
    $render_perf();
    echo "\r\n";
    $render_patch();
    echo "\r\n";
    $render_winget();
    echo "\r\n";
    $render_vuln();
    echo "\r\n";
    echo "<div class=\"cols\">\r\n";
    $render_system();
    echo "\r\n";
    $render_quickactions();
    echo "
";
    $render_bitdefender();
    echo "\r\n";
    $render_runcmd();
    echo "\r\n";
    $render_runscript();
    echo "</div>\r\n";
    echo "\r\n";
    $render_outputcard();
    echo "\r\n";
    $render_recent();
    echo "\r\n";
    $render_inventory();
    echo "\r\n";
    $render_archive();
    echo "\r\n";
    $render_qascript();
}

if ($isWindows) {
    echo '<script src="assets/js/bitdefender-panel.js?v=' . e(MP_ASSET_VER) . '" defer></script>';
}
layout_footer();
