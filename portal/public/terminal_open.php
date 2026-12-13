<?php
/**
 * Milepost — Phase 6.4: real-time terminal session endpoint (fetch POST; JSON).
 *
 * Two actions, both behind the full gate chain:
 *
 *   action=open   Authorize ONE interactive terminal on ONE device (spec §3): validate the device
 *                 is tenant-owned, terminal-capable for its platform, and
 *                 RT-online; audit terminal_open; mint the short-lived grant + ticket; hand the
 *                 grant to the RT backend (POST /svc-term-open over the existing service-signed
 *                 channel); and only then return the browser ticket + WSS URL. The browser's
 *                 term_hello presents the ticket; the backend pairs it with the session via the
 *                 shared session nonce. "Agent offline" is answered BEFORE any ticket is minted
 *                 (spec §6).
 *
 *   action=close  Record the terminal_close audit (reason + duration — NEVER content, spec §3).
 *                 Sent by assets/js/terminal.js when a session ends for any reason, including a
 *                 best-effort keepalive POST on page unload.
 *
 * Gate order (the established fetch-endpoint contract):
 *   enforce_https → current_user (401) → admin/tech (403) → POST (405) → csrf_check
 *   → action (400) → [open: mode known (400) → role may open that mode (403; the SYSTEM shell is
 *   admin-only) → realtime on (503) → device owned + not archived (404) → typed confirmation
 *   matches the computer's name (400) → platform readiness (409) → RT-online (409) → audit
 *   → mint (Windows v1/v2 or Linux v3 only) → backend open
 *   → v2/v3: verify the signed answer (else /svc-term-close, 502) → audit terminal_opened]
 *   / [close: device (404) → audit]
 *   Modes and roles: docs/TERMINAL_USER_SHELL_DESIGN.md.
 *
 * LEAK POLICY: term_in/term_out bytes NEVER touch MySQL or logs (spec §3) — this file contains no
 * error_log()/file_put_contents() call at all, and the audit-detail helpers cannot receive content.
 */
declare(strict_types=1);
require_once __DIR__ . '/../lib/auth.php';
require_once __DIR__ . '/../lib/tenancy.php';   // Phase 7 / T-1: the scoping seam
require_once __DIR__ . '/../lib/realtime.php';
require_once __DIR__ . '/../lib/capabilities.php';
require_once __DIR__ . '/../lib/terminal_grant.php';
require_once __DIR__ . '/../lib/rt_hello.php';

enforce_https();
$user = current_user();
if (!$user) json_err('Unauthorized', 401);
$role = (string)($user['role'] ?? '');
if (!in_array($role, ['admin', 'tech'], true)) json_err('Forbidden — the terminal is available only to authorized support staff.', 403);
if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') json_err('POST required', 405);
csrf_check();

// Every field must be a plain string (an array is a 400, never cast to "Array" or to 1).
$action  = mp_term_post_string($_POST, 'action');
$agentId = mp_term_post_id($_POST, 'agent_id');
if ($action === null || $agentId === null) json_err('Malformed terminal request.', 400);
$uid     = (int)$user['id'];

// Device boundary: ownership, not existence — through the seam via `clients`, so T-2's tenant
// predicate lands here unedited, and a client-less device fails closed.
function mp_term_open_find_agent(int $tenantId, int $agentId): ?array
{
    $st = tenant_prepare(
        db(),
        'SELECT a.* FROM agents a JOIN clients c ON c.id = a.client_id AND c.tenant_id = ?
          WHERE a.id = ? AND a.is_archived = 0 AND a.tenant_id = ?'
    );
    $st->execute([$tenantId, $agentId, $tenantId]);
    return $st->fetch() ?: null;
}

if ($action === 'close') {
    // Only someone who may open a shell can record a close, and only for a session they opened: THE
    // terminal_open row of theirs on this computer that carries this session's reference, within the
    // 2-hour session cap (plus a margin). Not "their latest open": with two sessions on one computer
    // the latest row could belong to the other one.
    if (mp_term_allowed_modes($role) === []) json_err('Forbidden', 403);
    $tenantId = tenant_require();
    if (mp_term_open_find_agent($tenantId, $agentId) === null) json_err('Not found', 404);
    // audit_log inherits its tenant rather than joining the seam (lib/tenancy.php), so the tenant
    // predicate is written out here, as compliance.php does. The mode comes from that open row,
    // never from the browser.
    $ref = mp_term_post_string($_POST, 'ref');
    if ($ref === null || !mp_term_session_ref_ok($ref)) json_err('Malformed terminal request.', 400);
    // The reference is 16 hex characters (checked above), so the LIKE pattern has no wildcard of its own.
    $opened = db()->prepare(
        "SELECT detail FROM audit_log WHERE tenant_id = ? AND user_id = ? AND agent_id = ? AND action = 'terminal_open'
            AND created_at >= ? AND detail LIKE ? ORDER BY id DESC LIMIT 1");
    $opened->execute([$tenantId, $uid, $agentId, gmdate('Y-m-d H:i:s', time() - MP_TERM_MAX_AGE_SECS - 600), '% ref=' . $ref]);
    $openDetail = $opened->fetchColumn();
    if ($openDetail === false) json_err('No terminal session of yours is open on this computer.', 409);
    $closeMode = preg_match('/^mode=(system|user) /', (string)$openDetail, $m) === 1 ? $m[1] : 'unknown';
    $reason    = mp_term_post_string($_POST, 'reason') ?? '';
    $duration  = (int)(mp_term_post_id($_POST, 'duration_secs') ?? 0);
    // The helper normalizes the mode and the reason against their closed lists and clamps the
    // duration — the audit can never carry content (it cannot receive any).
    audit($uid, $agentId, 'terminal_close', mp_term_audit_close_detail($closeMode, $reason, $duration));
    json_out(['ok' => true]);
}

if ($action !== 'open') json_err('Unsupported terminal action.', 400);

/* ── open ─────────────────────────────────────────────────────────────────────────────────────── */

// The shell mode and who may open it (Frank, 2026-11-15: only admins open the admin shell). This
// is the decision itself, not the button: it runs before anything is looked up, audited or minted.
$mode = mp_term_post_string($_POST, 'mode');
if ($mode === null || !array_key_exists($mode, mp_term_mode_roles())) json_err('Choose which shell to open.', 400);
if (!mp_term_role_may_open($role, $mode)) {
    json_err('Only administrators can open the admin shell on a computer.', 403);
}

if (!rt_enabled()) json_err('The real-time channel is not configured on this Milepost installation.', 503);

$tenantId = tenant_require();
$agent = mp_term_open_find_agent($tenantId, $agentId);
if ($agent === null) json_err('Not found', 404);

// The typed confirmation is checked here, not only in the dialog: the computer's name must match.
$confirm = mp_term_post_string($_POST, 'confirm');
if ($confirm === null || !mp_term_confirm_matches($agent, $confirm)) {
    json_err('Type the computer\'s name to confirm which computer you are opening the shell on.', 400);
}

$isLinux = mp_agent_platform($agent) === 'linux';
if ($isLinux && !mp_term_linux_enabled()) json_err('Linux terminals are turned off for this portal.', 409);
$termKey    = mp_term_agent_key($agent);
if ($isLinux) {
    if ($mode !== 'system') json_err('Choose the administrator shell on this Linux computer.', 400);
    if (!mp_term_linux_ready($agent)) {
        if (!empty($agent['last_seen_at'])) require_once __DIR__ . '/../lib/render.php';
        $online = !empty($agent['last_seen_at']) && agent_is_online($agent);
        json_err(mp_term_linux_status_text($agent, $online), 409);
    }
    if (!mp_term_linux_holds_key($agent, $termKey)) json_err('Wait for this computer’s next check-in, then try opening the terminal again.', 409);
    $signedOpen = true;
} else {
    if (!mp_agent_supports_capability($agent, 'terminal')) {
        json_err('This agent is too old for the terminal (needs agent 1.24.0 or newer).', 409);
    }
    $signedOpen = $termKey !== '' && mp_agent_supports_capability($agent, 'terminal_v2')
        && mp_token_rotated($agent['capabilities_json'] ?? null);
}
if ($mode !== 'system' && !$signedOpen) {
    json_err('This agent cannot open that shell — update the Milepost agent first.', 409);
}

// §6: "agent offline" is answered BEFORE any ticket is minted.
if (!rt_agent_online($agentId, $tenantId)) {
    json_err('This device is offline — no live real-time connection.', 409);
}

$cols = mp_term_post_id($_POST, 'cols') ?: 80;   // absent, zero or malformed → the default
$rows = mp_term_post_id($_POST, 'rows') ?: 24;
$cols = max(20, min(500, $cols));
$rows = max(5, min(200, $rows));

$secret = mp_term_service_secret();
if ($secret === '') json_err('The terminal is not configured on this Milepost installation.', 503);

// Spec §3 order: audit the open (user + agent + geometry only) → mint.
// The session nonce is drawn first so the open row can carry its one-way reference (a close is
// matched to its own open by it); nothing is minted from it until after the audit.
$snonce = mp_term_new_snonce();
$ref    = mp_term_session_ref($snonce);
audit($uid, $agentId, 'terminal_open', mp_term_audit_open_detail($mode, $cols, $rows, $ref));

$now    = time();
if ($isLinux) {
    try {
        $authority = cfg('native_agent_management', []);
        $grant = mp_term_mint_grant_v3($termKey, $agentId, $uid, $tenantId, $mode, $role, $snonce, $now,
            is_array($authority) ? $authority : [], dirname(__DIR__));
        if ($grant === '') $ticket = '';
        else $ticket = mp_term_mint_ticket($secret, $agentId, $tenantId, $snonce, $now);
    } catch (Throwable) {
        $ticket = '';
    }
    if ($ticket === '') {
        audit($uid, $agentId, 'terminal_close', mp_term_audit_close_detail($mode, 'error', 0));
        json_err('Terminal signing is unavailable. Ask your portal administrator to check the signing configuration.', 503);
    }
} else {
    $grant = $signedOpen
        ? mp_term_mint_grant_v2($termKey, $agentId, $uid, $tenantId, $mode, $role, $snonce, $now)
        : mp_term_mint_grant((string) ($agent['auth_token_hash'] ?? ''), $agentId, $uid, $tenantId, $snonce, $now);
    $ticket = mp_term_mint_ticket($secret, $agentId, $tenantId, $snonce, $now);
    if ($grant === '' || $ticket === '') json_err('Could not mint the terminal session grant.', 500);
}

// Hand the grant to the backend over the existing service-signed channel (spec §4). The backend
// resolves the agent's live socket, emits term_open, and answers after term_open_ack (10 s cap) —
// so this call waits 12 s and never reports failure for an open the backend is still waiting on.
$res = rt_call('POST', '/svc-term-open', [
    'agent_id' => $agentId,
    'grant'    => $grant,
    'cols'     => $cols,
    'rows'     => $rows,
], '', 12000);

if ($res === null || empty($res['ok'])) {
    // The open failed AFTER the audit — close the pair honestly with the reason, duration 0.
    $reason = is_array($res) ? (string)($res['reason'] ?? ($res['error'] ?? '')) : '';
    if ($res === null) $reason = 'error';
    if (!in_array($reason, mp_term_close_reasons(), true)) $reason = 'error';
    audit($uid, $agentId, 'terminal_close', mp_term_audit_close_detail($mode, $reason, 0));
    $map = [
        'agent_offline' => 'This device is offline — no live real-time connection.',
        'busy'          => 'This device already has 2 terminal sessions open.',
        'unsupported'   => $isLinux ? 'The root terminal is unavailable on this Linux computer.' : 'This agent is too old for the terminal (needs agent 1.24.0 or newer).',
        'grant_invalid' => 'The session grant was rejected — reopen the terminal.',
        'conpty_failed' => $isLinux ? 'This Linux computer could not start its root shell.' : 'The device could not start a console session.',
        'no_user_session'   => 'Nobody is signed in to this computer.',
        'ambiguous_session' => 'Several people are signed in to this computer and none is at its screen, so no shell was opened.',
        'user_is_admin'     => 'The person signed in to this computer is an administrator, so only an administrator can open their shell.',
        'user_token_failed' => 'The computer could not start a shell as the signed-in person.',
        'mode_unsupported'  => 'This agent cannot open that shell — update the Milepost agent first.',
    ];
    $msg = $map[$reason] ?? 'The real-time backend could not open the session.';
    json_err($msg, $reason === 'error' ? 502 : 409);
}

// The agent's signed answer (design §6): the browser reaches only a shell whose mode the agent
// itself signed for. A missing, wrong or other-mode answer closes the session on the backend and
// no ticket is handed out. An older agent (v1) cannot sign, and can only have been asked for SYSTEM.
$proved = null;
if ($signedOpen) {
    $proved = mp_term_verify_ack($termKey, $snonce, $mode, $res);
    if ($proved === null) {
        $closed = rt_call('POST', '/svc-term-close', [
            'agent_id' => $agentId,
            'sid'      => (string)($res['sid'] ?? ''),
            'reason'   => 'ack_invalid',
        ]);
        audit($uid, $agentId, 'terminal_close', mp_term_audit_close_detail($mode, 'ack_invalid', 0));
        // If the backend did not confirm the close, say so in the audit trail. The backend also
        // closes any session no browser joined within the ticket's 60 s, so it cannot hold a slot.
        if (!is_array($closed) || empty($closed['ok'])) {
            audit($uid, $agentId, 'terminal_close_unconfirmed', 'reason=ack_invalid');
        }
        json_err('The computer\'s answer could not be checked, so the session was closed.', 502);
    }
}
audit($uid, $agentId, 'terminal_opened', mp_term_audit_opened_detail(
    $mode, (int)($proved['session'] ?? 0), (string)($proved['user'] ?? ''), $proved !== null));

json_out([
    'ok'           => true,
    'mode'         => $mode,
    'session_ref'  => $ref,
    'ticket'       => $ticket,
    'ws_url'       => mp_term_ws_url(),
    'agent_id'     => $agentId,
    'cols'         => $cols,
    'rows'         => $rows,
    'idle_secs'    => MP_TERM_IDLE_SECS,
    'max_age_secs' => MP_TERM_MAX_AGE_SECS,
]);
