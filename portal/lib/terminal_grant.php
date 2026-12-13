<?php
/**
 * Portal terminal grants, browser tickets and signed open acknowledgments.
 *
 * The legacy Windows construction below and grant v2 are documented in docs/TERMINAL_USER_SHELL_DESIGN.md.
 * Linux v3 adds the native authority's Ed25519 signature. Its byte layout is in docs/LINUX_TERMINAL.md.
 *
 *   - the GRANT (≤120 s) goes to the RT backend in the portal's POST /svc-term-open body; the
 *     backend forwards it as term_open.d.grant; the AGENT verifies HMAC+expiry before any ConPTY
 *     work. It binds {agent_id, user_id, tenant_id} plus the session nonce.
 *   - the TICKET (≤60 s) is handed to the browser, which presents it as term_hello.d.ticket on the
 *     /term WSS route; the BACKEND verifies HMAC+expiry locally (it never calls the portal per
 *     keystroke). It binds {agent_id, tenant_id} plus the SAME session nonce, which is how the
 *     backend pairs a browser socket with the session the grant opened.
 *
 * PINNED CONSTRUCTION (the backend and agent slices must match this byte-for-byte):
 *
 * The two tokens use DIFFERENT keys, because each verifier must hold the keying secret:
 *
 *   GRANT (agent-verified — the agent never sees service_secret, so the grant is rooted in
 *   the agent's own bearer credential, whose SHA-256 the portal stores as
 *   agents.auth_token_hash):
 *
 *     digest    = the raw 32 bytes of agents.auth_token_hash (hex-decoded)
 *     grant_key = HMAC-SHA256(key: digest, message: 'milepost-terminal-grant-v1')
 *     payload   = 'v1.<agent_id>.<user_id>.<tenant_id>.<snonce>.<exp>'  (decimal integers,
 *                 exp = unix seconds, minted TTL exactly 120 s)
 *     sig       = lowercase-hex HMAC-SHA256(key: grant_key, message: ASCII payload)
 *     grant     = payload + '.' + sig
 *
 *   The snonce rides INSIDE the grant signature so a grant is bound to the one browser
 *   ticket carrying the same nonce. The backend (a service-secret-guarded, portal-only
 *   caller) parses the grant's shape for routing/pairing but does NOT verify its HMAC —
 *   the agent is the cryptographic verifier, and fails closed before any ConPTY work.
 *
 *   TICKET (backend-verified — the backend already shares service_secret with the portal):
 *
 *     key    = HMAC-SHA256(key: the raw service_secret config string bytes — the same string
 *              the portal⇄backend X-Milepost-* signer uses, NOT hex-decoded,
 *              message: 'milepost-terminal-v1') — 32 raw bytes.
 *     ticket = b64url(json) + '.' + b64url(HMAC-SHA256(key: derived key, message: the exact
 *              json payload bytes)) — the same envelope shape as the immutable install tickets
 *              (portal/lib/installer_delivery.php). b64url = RFC 4648 URL-safe, NO padding.
 *     json   = JSON_UNESCAPED_SLASHES, keys in the fixed insertion order:
 *              {"v":1,"purpose":"term_ticket","agent_id":N,"tenant_id":N,
 *               "snonce":"…","iat":T,"exp":T+60}
 *     verify = exact key set (no missing/extra fields), v===1, exact purpose, positive-int
 *              ids/iat/exp, snonce shape, 0 < exp-iat ≤ TTL cap, now < exp (exclusive),
 *              iat ≤ now+30 s skew. The HMAC is recomputed over the EXACT received payload
 *              bytes, so reordered/re-encoded payloads fail.
 *
 *   snonce = b64url(16 random bytes) — 22 chars, generated once per session open and embedded
 *            in BOTH tokens (the spec's "session_nonce"). The backend's registry keys pending
 *            browser attachment on it; the agent treats it as opaque (shape-checked only).
 *
 * No keystroke or output byte ever passes through here: this file mints authorization ONLY, and
 * its audit-detail helpers BY CONSTRUCTION cannot receive terminal content.
 *
 * This file is standalone-loadable (no top-level requires): cfg() is resolved at CALL time, so the
 * hermetic test can require it (plus a bootstrap copy) in a private fixture.
 */
declare(strict_types=1);

const MP_TERM_VERSION       = 1;
const MP_TERM_KEY_CONTEXT   = 'milepost-terminal-v1';
const MP_TERM_GRANT_KEY_CONTEXT = 'milepost-terminal-grant-v1';
const MP_TERM_TICKET_PURPOSE = 'term_ticket';
const MP_TERM_GRANT_TTL     = 120;   // spec §3: grant exp ≤ 120 s
const MP_TERM_TICKET_TTL    = 60;    // spec §3: ticket exp ≤ 60 s
const MP_TERM_CLOCK_SKEW    = 30;    // seconds of issuer/verifier clock skew tolerated on iat
const MP_TERM_NONCE_BYTES   = 16;    // 128-bit session nonce → 22 URL-safe chars
const MP_TERM_GRANT_MAX_FUTURE = 150; // grant exp - now ceiling (mint ≤ 120 s; slack only). Same as the agent's MaxGrantFutureSecs.
const MP_TERM_GRANT_MAX_LEN = 512;   // mirrors the agent's MaxGrantLength

/** Spec §1/§2 session limits, surfaced honestly in the UI (the agent enforces them). */
const MP_TERM_IDLE_SECS     = 900;   // 15 min without term_in → agent closes reason:"idle"
const MP_TERM_MAX_AGE_SECS  = 7200;  // 2 h hard cap → reason:"max_age"
const MP_TERM_MAX_SESSIONS  = 2;     // concurrent sessions per device → "busy" beyond

/** The service_secret the portal already shares with the RT backend, or '' when unusable. */
function mp_term_service_secret(): string
{
    $secret = (string) cfg('service_secret', '');
    // The shipped placeholder can never mint — same fail-closed rule as rt_call() (lib/realtime.php).
    if ($secret === '' || $secret === 'CHANGE_ME_64_HEX') return '';
    return $secret;
}

/**
 * The raw 32-byte derived HMAC key (see the header for the pinned derivation), or '' for an
 * unusable secret. Raw binary output is deliberate: callers must never log or display it.
 */
function mp_term_derive_key(string $serviceSecret): string
{
    if ($serviceSecret === '') return '';
    return hash_hmac('sha256', MP_TERM_KEY_CONTEXT, $serviceSecret, true);
}

/* ── URL-safe base64 (no padding) — mirrors installer_delivery.php byte-for-byte. ─────────────── */

function mp_term_b64url_encode(string $bin): string
{
    return rtrim(strtr(base64_encode($bin), '+/', '-_'), '=');
}

/** Strict decode: rejects any character outside the URL-safe alphabet. Returns null on malformed input. */
function mp_term_b64url_decode(string $s): ?string
{
    if ($s === '' || !preg_match('/^[A-Za-z0-9_-]+$/', $s)) return null;
    $pad = strlen($s) % 4;
    if ($pad === 1) return null; // never a valid base64 length
    $b64 = strtr($s, '-_', '+/') . str_repeat('=', $pad ? 4 - $pad : 0);
    $bin = base64_decode($b64, true);
    return $bin === false ? null : $bin;
}

/* ── Generic sign / open (INTERNAL — not purpose-aware) ───────────────────────────────────────── */

/** Sign a payload array. Returns `<b64url(json)>.<b64url(hmac)>`. Key order = insertion order. */
function mp_term_sign(string $derivedKey, array $payload): string
{
    $json = json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
    $sig  = hash_hmac('sha256', $json, $derivedKey, true);
    return mp_term_b64url_encode($json) . '.' . mp_term_b64url_encode($sig);
}

/**
 * Verify and decode a token's envelope. INTERNAL: it does NOT inspect the purpose, so it cannot be
 * used as a "decode any token" primitive that enables purpose confusion. The HMAC is recomputed
 * over the exact received payload bytes; returns the decoded array or null.
 */
function mp_term_open(string $derivedKey, string $token): ?array
{
    if ($token === '' || substr_count($token, '.') !== 1) return null;
    [$p, $s] = explode('.', $token, 2);
    $json = mp_term_b64url_decode($p);
    $sig  = mp_term_b64url_decode($s);
    if ($json === null || $sig === null || strlen($sig) !== 32) return null;
    $expect = hash_hmac('sha256', $json, $derivedKey, true);
    if (!hash_equals($expect, $sig)) return null;
    $data = json_decode($json, true);
    return is_array($data) ? $data : null;
}

/** True only when $arr's keys are EXACTLY $keys (no missing, no unknown/extra fields). */
function mp_term_keys_exact(array $arr, array $keys): bool
{
    if (count($arr) !== count($keys)) return false;
    foreach ($keys as $k) { if (!array_key_exists($k, $arr)) return false; }
    return true;
}

function mp_term_is_pos_int($v): bool
{
    return is_int($v) && $v > 0;
}

/* ── Mint ─────────────────────────────────────────────────────────────────────────────────────── */

/** A fresh session nonce: b64url of MP_TERM_NONCE_BYTES random bytes (22 chars). */
function mp_term_new_snonce(): string
{
    return mp_term_b64url_encode(random_bytes(MP_TERM_NONCE_BYTES));
}

/* ── Grant (agent-verified; rooted in the agent's token digest — see the header) ──────────────── */

/**
 * The raw 32-byte grant key derived from the agent's token digest (hex, exactly as stored in
 * agents.auth_token_hash), or '' when the digest is not 64 lowercase hex chars. Raw binary
 * output is deliberate: callers must never log or display it.
 */
function mp_term_grant_key(string $tokenDigestHex): string
{
    if (preg_match('/^[a-f0-9]{64}$/D', $tokenDigestHex) !== 1) return '';
    return hash_hmac('sha256', MP_TERM_GRANT_KEY_CONTEXT, hex2bin($tokenDigestHex), true);
}

/**
 * Mint the session grant (spec §3) binding {agent_id, user_id, tenant_id, snonce} with
 * exp = now + 120 s, signed under the agent's grant key. Returns the token string, or ''
 * when the digest/snonce inputs are unusable.
 */
function mp_term_mint_grant(string $tokenDigestHex, int $agentId, int $userId, int $tenantId,
                            string $snonce, int $now): string
{
    $key = mp_term_grant_key($tokenDigestHex);
    if ($key === '' || $agentId <= 0 || $userId <= 0 || $tenantId <= 0) return '';
    if (preg_match('/^[A-Za-z0-9_-]{22}$/D', $snonce) !== 1) return '';
    $payload = 'v1.' . $agentId . '.' . $userId . '.' . $tenantId . '.' . $snonce . '.'
        . ($now + MP_TERM_GRANT_TTL);
    return $payload . '.' . hash_hmac('sha256', $payload, $key); // hash_hmac hex is lowercase
}

/**
 * Verify a grant exactly as the agent does (used by the harness; production verification is
 * the agent's). Returns {agent_id,user_id,tenant_id,snonce,exp} or null. Fail-closed: 7 dot
 * parts, v1, positive-decimal ids/exp, snonce shape, 64-lower-hex sig, now < exp ≤ now+300,
 * then a constant-time HMAC compare over the exact payload string.
 */
function mp_term_verify_grant(string $tokenDigestHex, string $grant, int $now): ?array
{
    $key = mp_term_grant_key($tokenDigestHex);
    if ($key === '' || $grant === '' || strlen($grant) > MP_TERM_GRANT_MAX_LEN) return null;
    $parts = explode('.', $grant);
    if (count($parts) !== 7 || $parts[0] !== 'v1') return null;
    [$v, $agentId, $userId, $tenantId, $snonce, $exp, $sig] = $parts;
    foreach ([$agentId, $userId, $tenantId, $exp] as $n) {
        if (preg_match('/^[0-9]{1,18}$/D', $n) !== 1 || (int) $n <= 0) return null;
    }
    if (preg_match('/^[A-Za-z0-9_-]{22}$/D', $snonce) !== 1) return null;
    if (preg_match('/^[a-f0-9]{64}$/D', $sig) !== 1) return null;
    $expN = (int) $exp;
    if ($expN <= $now) return null;                          // expired (exclusive boundary)
    if ($expN - $now > MP_TERM_GRANT_MAX_FUTURE) return null; // absurd future; mint is ≤ 120 s
    $payload = 'v1.' . $agentId . '.' . $userId . '.' . $tenantId . '.' . $snonce . '.' . $exp;
    if (!hash_equals(hash_hmac('sha256', $payload, $key), $sig)) return null;
    return [
        'agent_id'  => (int) $agentId,
        'user_id'   => (int) $userId,
        'tenant_id' => (int) $tenantId,
        'snonce'    => $snonce,
        'exp'       => $expN,
    ];
}

/* ── Grant v2 + the agent's signed open answer (docs/TERMINAL_USER_SHELL_DESIGN.md §5–§6) ─────── */
//
//   term_key  = lowercase-hex HMAC-SHA256(key: config terminal.key_secret (string bytes),
//                 msg: 'milepost-term-v2|' + agent_id + '|' + agents.auth_token_hash)
//   key_id    = first 16 lowercase hex of SHA-256('milepost-term-key-id|' + term_key)
//   payload   = 'v2.<agent_id>.<user_id>.<tenant_id>.<mode>.<role>.<snonce>.<exp>'
//   grant     = payload + '.' + lowercase-hex HMAC-SHA256(raw term_key, ASCII payload)
//   proof     = lowercase-hex HMAC-SHA256(raw term_key,
//                 'ack.v2.<snonce>.<mode>.<session>.<b64url(UTF-8 user)>')
//
// The RT backend receives the agent's raw token in its hello, so anything derived from the token
// alone (the v1 grant key) is something the backend could derive too. term_key is rooted in a
// portal-only secret the backend never sees; it reaches the agent only in its bearer-authenticated
// HTTPS heartbeat response, and it rotates with the agent token. The mode and role ride inside
// the signature, so a technician's user-shell grant can never be rewritten into a SYSTEM shell,
// and the proof is computed by the AGENT over what it actually started.

const MP_TERM_GRANT_V2_KEY_CONTEXT = 'milepost-term-v2|';
const MP_TERM_KEY_ID_CONTEXT = 'milepost-term-key-id|';
const MP_TERM_USER_MAX_CHARS = 64;

/** The shell modes a grant may name (whether a role may open one is mp_term_mode_roles()). */
function mp_term_grant_modes(): array { return ['system', 'user']; }

/** The opener roles a grant may name. */
function mp_term_grant_roles(): array { return ['admin', 'tech']; }

/** The portal-only terminal key secret, or '' when unset: then no v2 grant and no key is ever issued. */
function mp_term_key_secret(): string
{
    $t = cfg('terminal', []);
    $secret = is_array($t) ? (string)($t['key_secret'] ?? '') : '';
    if (strlen($secret) < 32 || $secret === 'CHANGE_ME_64_HEX') return '';
    return $secret;
}

/** PURE: one agent's term_key (64 lowercase hex), or '' for unusable inputs. */
function mp_term_key_hex(string $keySecret, int $agentId, string $tokenDigestHex): string
{
    if ($keySecret === '' || $agentId <= 0 || preg_match('/^[a-f0-9]{64}$/D', $tokenDigestHex) !== 1) return '';
    return hash_hmac('sha256', MP_TERM_GRANT_V2_KEY_CONTEXT . $agentId . '|' . $tokenDigestHex, $keySecret);
}

/** The term_key for an agents row under the configured secret, or '' when there is none. */
function mp_term_agent_key(array $agent): string
{
    return mp_term_key_hex(mp_term_key_secret(), (int)($agent['id'] ?? 0), (string)($agent['auth_token_hash'] ?? ''));
}

/** PURE: the one-way label an agent reports to show which term_key it holds. Never the key. */
function mp_term_key_id(string $termKeyHex): string
{
    if (preg_match('/^[a-f0-9]{64}$/D', $termKeyHex) !== 1) return '';
    return substr(hash('sha256', MP_TERM_KEY_ID_CONTEXT . $termKeyHex), 0, 16);
}

/**
 * PURE: the heartbeat's terminal-key step. Given the agent's sanitized capability list, the key id
 * it reported (or anything else it sent) and its current term_key ('' when no secret is set, or
 * when the agent does not carry the token-rotation marker):
 *
 *   - 'terminal_v2_capable' is the agent saying "I can hold a terminal key". It is what makes the
 *     portal SEND a key, so a new agent can get its first one (it cannot advertise 'terminal_v2'
 *     before it holds a key). It proves nothing and is never what a v2 grant is minted on.
 *   - 'terminal_v2' is stored only while the agent reports the id of its CURRENT term_key
 *     (hash_equals). That stored capability, with the rotation marker, is what v2 minting needs.
 *
 *   no key ('')            -> both capabilities stripped, nothing sent (no v2 can be minted);
 *   not capable            -> nothing sent; a bare 'terminal_v2' claim without a matching id is stripped;
 *   matching key id        -> capabilities kept as claimed, nothing sent;
 *   missing or wrong id    -> both stripped (a stale or rotated key never gets a v2 grant) and the
 *                             current key is sent, so the next heartbeat can report the right id.
 * Returns [capabilities, key to send or ''].
 */
function mp_term_heartbeat_key(array $caps, $reportedId, string $termKeyHex, string $platform): array
{
    $windows = ['terminal_v2', 'terminal_v2_capable'];
    $linux = ['linux_terminal', 'linux_terminal_key'];
    $accepted = match ($platform) { 'windows' => $windows, 'linux' => $linux, default => [] };
    $caps = array_values(array_diff($caps, array_diff(array_merge($windows, $linux), $accepted)));
    if (!array_intersect($accepted, $caps)) return [$caps, ''];
    $expected = mp_term_key_id($termKeyHex);
    if (is_string($reportedId) && $expected !== '' && hash_equals($expected, $reportedId)) {
        if ($platform === 'linux' && in_array('linux_terminal', $caps, true)) $caps[] = MP_LINUX_TERM_KEY_RECEIPT . $expected;
        return [$caps, ''];
    }
    return [array_values(array_diff($caps, $accepted)), $expected !== '' ? $termKeyHex : ''];
}

function mp_term_linux_enabled(): bool
{
    $terminal = cfg('terminal', []);
    return is_array($terminal) && (!array_key_exists('linux_enabled', $terminal)
        || in_array($terminal['linux_enabled'], [true, 1, '1', 'true'], true));
}

/** Only a confirmed Linux terminal advertisement can offer the root shell. */
function mp_term_linux_ready(array $agent): bool
{
    return mp_term_linux_enabled() && mp_agent_supports_capability($agent, 'linux_terminal')
        && mp_agent_supports_capability($agent, 'linux_realtime_ws')
        && mp_token_rotated($agent['capabilities_json'] ?? null);
}

/** Display only. Mirror readiness with the supplied switch so this reads no configuration. */
function mp_term_linux_status(array $agent, bool $online, bool $portalEnabled, bool $liveServiceReady, ?array $lastRefusal, bool $updateActive): array
{
    if ($portalEnabled && $online && $liveServiceReady && mp_agent_supports_capability($agent, 'linux_terminal')
        && mp_agent_supports_capability($agent, 'linux_realtime_ws') && mp_token_rotated($agent['capabilities_json'] ?? null)) {
        return ['state' => 'ready', 'text' => ''];
    }
    if (!$portalEnabled) {
        return ['state' => 'portal_off', 'text' => "Terminal: switched off for Linux computers in this portal's settings."];
    }
    $version = trim((string)($agent['agent_version'] ?? ''));
    if (!mp_version_sends_hello_v2($version, 'linux')) {
        $reported = $version === '' ? 'not reported its version' : $version;
        return ['state' => 'old_version', 'text' => "Terminal: needs Milepost agent 0.3.0 or later. This computer has $reported. Update the agent, then check again after its next check-in."];
    }
    if (!$online) {
        return ['state' => 'offline', 'text' => 'Terminal: this computer is offline. The terminal is available when it checks in again.'];
    }
    if (mp_agent_supports_capability($agent, 'linux_terminal_off')) {
        return ['state' => 'turned_off', 'text' => 'Terminal: turned off on this computer. The computer\'s owner controls this. To turn it on, someone with root access on the computer sets "allow_terminal": true in /etc/milepost-agent/terminal-policy.json. The terminal is offered here a few minutes later.'];
    }
    if ($lastRefusal !== null) {
        $reason = mp_rotation_refusal_text((string)($lastRefusal['reason'] ?? ''));
        return ['state' => 'reinstall', 'text' => "Terminal: this computer needs to be reinstalled. $reason Everything else keeps working. To use the terminal, reinstall Milepost on it with a current enrollment key for this client."];
    }
    if ($updateActive) {
        return ['state' => 'updating', 'text' => 'Terminal: the agent is updating. Check again in a few minutes.'];
    }
    if (mp_agent_supports_capability($agent, 'linux_terminal_blocked')) {
        return ['state' => 'cannot_start', 'text' => 'Terminal: it can\'t start on this computer. On the computer, check that the Milepost helper service is running and that the system is Debian 11, Ubuntu 20.04 or later. The agent guide lists the checks under "Terminal not available".'];
    }
    if (!$liveServiceReady) {
        return ['state' => 'live_service', 'text' => "Terminal: the portal's live connection service is not set up."];
    }
    return ['state' => 'not_ready_yet', 'text' => 'Terminal: not ready yet. It usually becomes available within a few minutes of an install, update or restart. If this message is still here after 15 minutes, restart the Milepost services on the computer.'];
}

/** The page's recent history can omit the newest update. Include both manual and automatic jobs. */
function mp_term_linux_update_active(PDO $pdo, int $tenantId, array $agent): bool
{
    require_once __DIR__ . '/native_auto_update.php';
    $params = [$tenantId, (int)$agent['id'], (int)$agent['client_id']];
    $automatic = native_auto_update_storage_ready($pdo);
    $st = tenant_prepare($pdo,
        "SELECT j.status, j.id AS update_id FROM native_job_requests r JOIN jobs j ON j.id=r.job_id AND j.agent_id=r.agent_id
         WHERE r.tenant_id=? AND r.agent_id=? AND r.client_id=? AND r.operation='agent_update'"
        . ($automatic ? " UNION ALL SELECT j.status, j.id FROM agent_auto_updates u JOIN jobs j ON j.id=u.job_id AND j.agent_id=u.agent_id
                          WHERE u.tenant_id=? AND u.agent_id=? AND u.client_id=?" : '')
        . ' ORDER BY update_id DESC LIMIT 1');
    $st->execute($automatic ? array_merge($params, $params) : $params);
    return in_array($st->fetchColumn(), ['queued', 'running'], true);
}

/** A rotation race is transient. The latest other outcome wins, even within the same second. */
function mp_term_linux_last_refusal(PDO $pdo, int $tenantId, int $agentId): ?array
{
    $st = $pdo->prepare("SELECT action, detail, created_at FROM audit_log
        WHERE tenant_id=? AND agent_id=?
          AND (action IN ('enroll', 'enroll_reattach') OR (action=? AND COALESCE(detail, '') <> 'reason=state_changed'))
        ORDER BY id DESC LIMIT 1");
    $st->execute([$tenantId, $agentId, MP_ROTATION_REFUSED_ACTION]);
    $row = $st->fetch(PDO::FETCH_ASSOC);
    if (!$row || $row['action'] !== MP_ROTATION_REFUSED_ACTION
        || $row['created_at'] < gmdate('Y-m-d H:i:s', time() - MP_ROTATION_REFUSED_SHOW_SECS)) return null;
    return ['reason' => mp_rotation_refusal_reason_from_detail($row['detail'])];
}

/** Only for a Linux administrator after the button or open has already been refused. */
function mp_term_linux_status_text(array $agent, bool $online): string
{
    $enabled = mp_term_linux_enabled();
    $live = rt_enabled() && mp_term_ws_url() !== '';
    $status = mp_term_linux_status($agent, $online, $enabled, $live, null, false);
    if (!in_array($status['state'], ['cannot_start', 'live_service', 'not_ready_yet'], true)) return $status['text'];

    try {
        $tenantId = tenant_require();
        $pdo = db();
        $last = mp_term_linux_last_refusal($pdo, $tenantId, (int)$agent['id']);
        $active = $last === null && mp_term_linux_update_active($pdo, $tenantId, $agent);
    } catch (Throwable $e) {
        return $status['text'];
    }
    return mp_term_linux_status($agent, $online, $enabled, $live, $last, $active)['text'];
}

/** A config key change between heartbeats invalidates the old receipt immediately. */
function mp_term_linux_holds_key(array $agent, string $termKeyHex): bool
{
    $id = mp_term_key_id($termKeyHex);
    $caps = json_decode((string)($agent['capabilities_json'] ?? ''), true);
    return $id !== '' && is_array($caps) && in_array(MP_LINUX_TERM_KEY_RECEIPT . $id, $caps, true);
}

/** The raw 32-byte v2 signing key from a term_key, or '' when it is not 64 lowercase hex chars. */
function mp_term_grant_key_v2(string $termKeyHex): string
{
    if (preg_match('/^[a-f0-9]{64}$/D', $termKeyHex) !== 1) return '';
    return (string)hex2bin($termKeyHex);
}

/** Mint a v2 grant (exp = now + 120 s). '' when any input is unusable. */
function mp_term_mint_grant_v2(string $termKeyHex, int $agentId, int $userId, int $tenantId,
                               string $mode, string $role, string $snonce, int $now): string
{
    $key = mp_term_grant_key_v2($termKeyHex);
    if ($key === '' || $agentId <= 0 || $userId <= 0 || $tenantId <= 0) return '';
    if (!in_array($mode, mp_term_grant_modes(), true) || !in_array($role, mp_term_grant_roles(), true)) return '';
    if (preg_match('/^[A-Za-z0-9_-]{22}$/D', $snonce) !== 1) return '';
    $payload = 'v2.' . $agentId . '.' . $userId . '.' . $tenantId . '.' . $mode . '.' . $role . '.'
        . $snonce . '.' . ($now + MP_TERM_GRANT_TTL);
    return $payload . '.' . hash_hmac('sha256', $payload, $key);
}

/**
 * Verify a v2 grant exactly as the agent does (harness only; production verification is the
 * agent's). Returns {agent_id,user_id,tenant_id,mode,role,snonce,exp} or null.
 */
function mp_term_verify_grant_v2(string $termKeyHex, string $grant, int $now): ?array
{
    $key = mp_term_grant_key_v2($termKeyHex);
    if ($key === '' || $grant === '' || strlen($grant) > MP_TERM_GRANT_MAX_LEN) return null;
    $parts = explode('.', $grant);
    if (count($parts) !== 9 || $parts[0] !== 'v2') return null;
    [, $agentId, $userId, $tenantId, $mode, $role, $snonce, $exp, $sig] = $parts;
    foreach ([$agentId, $userId, $tenantId, $exp] as $n) {
        if (preg_match('/^[0-9]{1,18}$/D', $n) !== 1 || (int) $n <= 0) return null;
    }
    if (!in_array($mode, mp_term_grant_modes(), true) || !in_array($role, mp_term_grant_roles(), true)) return null;
    if (preg_match('/^[A-Za-z0-9_-]{22}$/D', $snonce) !== 1) return null;
    if (preg_match('/^[a-f0-9]{64}$/D', $sig) !== 1) return null;
    $expN = (int) $exp;
    if ($expN <= $now || $expN - $now > MP_TERM_GRANT_MAX_FUTURE) return null;
    $payload = implode('.', array_slice($parts, 0, 8));
    if (!hash_equals(hash_hmac('sha256', $payload, $key), $sig)) return null;
    return [
        'agent_id' => (int) $agentId, 'user_id' => (int) $userId, 'tenant_id' => (int) $tenantId,
        'mode' => $mode, 'role' => $role, 'snonce' => $snonce, 'exp' => $expN,
    ];
}

/** Linux uses the exact v2 HMAC preimage and a second signature that only the portal can issue. */
function mp_term_mint_grant_v3(string $termKeyHex, int $agentId, int $userId, int $tenantId,
                               string $mode, string $role, string $snonce, int $now, array $authority, string $portalRoot): string
{
    $key = mp_term_grant_key_v2($termKeyHex);
    if ($key === '' || $mode !== 'system' || $role !== 'admin' || $now <= 0
        || max($agentId, $userId, $tenantId) > 9007199254740991 || $now > 9007199254740991 - MP_TERM_GRANT_TTL) return '';
    $fields = implode('.', [$agentId, $userId, $tenantId, $mode, $role, $snonce, $now + MP_TERM_GRANT_TTL]);
    $payload = 'v2.' . $fields;
    try {
        require_once __DIR__ . '/native_update.php';
        $signature = MpNativeAuthority::linuxTerminal($payload, $authority, $portalRoot);
    } catch (Throwable) {
        return '';
    }
    return 'v3.' . $fields . '.' . hash_hmac('sha256', $payload, $key) . '.' . $signature;
}

/** Reference verifier for the combined agent and helper checks. The helper supplies its own trusted ID. */
function mp_term_verify_grant_v3(string $termKeyHex, string $publicKey, string $grant, int $expectedAgentId, int $now): ?array
{
    if (strlen($grant) > MP_TERM_GRANT_MAX_LEN || strlen($publicKey) !== 32 || !function_exists('sodium_crypto_sign_verify_detached')) return null;
    $parts = explode('.', $grant);
    if (count($parts) !== 10 || $parts[0] !== 'v3' || preg_match('/^[a-f0-9]{128}$/D', $parts[9]) !== 1) return null;
    require_once __DIR__ . '/native_update.php';
    $payload = 'v2.' . implode('.', array_slice($parts, 1, 7));
    if (preg_match(MpNativeAuthority::TERMINAL_PAYLOAD, $payload) !== 1) return null;
    $claims = mp_term_verify_grant_v2($termKeyHex, $payload . '.' . $parts[8], $now);
    if ($claims === null || $claims['agent_id'] !== $expectedAgentId
        || max($claims['agent_id'], $claims['user_id'], $claims['tenant_id'], $claims['exp']) > 9007199254740991) return null;
    return sodium_crypto_sign_verify_detached(hex2bin($parts[9]), MpNativeAuthority::TERMINAL_CONTEXT . $payload, $publicKey) ? $claims : null;
}

/** True for a Windows user name the audit may hold: [A-Za-z0-9 ._@\-] and backslash, 1–64 chars. */
function mp_term_user_name_ok(string $user): bool
{
    return preg_match('/^[A-Za-z0-9 ._@\\\\-]{1,' . MP_TERM_USER_MAX_CHARS . '}$/D', $user) === 1;
}

/** The proof the agent signs over what it started (see the construction above). '' on bad input. */
function mp_term_ack_proof(string $termKeyHex, string $snonce, string $mode, int $session, string $user): string
{
    $key = mp_term_grant_key_v2($termKeyHex);
    if ($key === '' || !in_array($mode, mp_term_grant_modes(), true) || $session < 0) return '';
    return hash_hmac('sha256', 'ack.v2.' . $snonce . '.' . $mode . '.' . $session . '.'
        . mp_term_b64url_encode($user), $key);
}

/**
 * Check the agent's signed open answer, as relayed by the RT backend's /svc-term-open reply.
 * Returns {mode, session, user} only when the answer names the mode that was asked for, has the
 * right shape for it (a SYSTEM shell has session 0 and no user; a user shell has a real session and
 * an audit-safe user name), and its proof matches under this agent's key. Otherwise null.
 */
function mp_term_verify_ack(string $termKeyHex, string $snonce, string $mode, array $res): ?array
{
    $ackMode = $res['mode'] ?? null;
    $session = $res['session'] ?? null;
    $user    = $res['user'] ?? null;
    $proof   = $res['proof'] ?? null;
    if (!is_string($ackMode) || $ackMode !== $mode) return null;
    if (!is_int($session) || $session < 0 || $session > 2147483647) return null;
    if (!is_string($user) || !is_string($proof) || preg_match('/^[a-f0-9]{64}$/D', $proof) !== 1) return null;
    if ($mode === 'system' && ($session !== 0 || $user !== '')) return null;
    if ($mode === 'user' && ($session === 0 || !mp_term_user_name_ok($user))) return null;
    $expect = mp_term_ack_proof($termKeyHex, $snonce, $mode, $session, $user);
    if ($expect === '' || !hash_equals($expect, $proof)) return null;
    return ['mode' => $mode, 'session' => $session, 'user' => $user];
}

/**
 * Mint the browser ticket (spec §3) binding {agent_id, tenant_id, snonce} with exp = now + 60 s.
 * Deliberately carries no user_id: the browser is already the portal session holder, and the
 * grant (backend-held) is the user-binding half of the pair. Returns '' on unusable input.
 */
function mp_term_mint_ticket(string $serviceSecret, int $agentId, int $tenantId,
                             string $snonce, int $now): string
{
    $key = mp_term_derive_key($serviceSecret);
    if ($key === '' || $agentId <= 0 || $tenantId <= 0 || $snonce === '') return '';
    return mp_term_sign($key, [
        'v'         => MP_TERM_VERSION,
        'purpose'   => MP_TERM_TICKET_PURPOSE,
        'agent_id'  => $agentId,
        'tenant_id' => $tenantId,
        'snonce'    => $snonce,
        'iat'       => $now,
        'exp'       => $now + MP_TERM_TICKET_TTL,
    ]);
}

/* ── Verify (ticket) ────────────────────────────────────────────────────────────────────────── */

/**
 * Structural verification of the b64url-JSON envelope (the ticket; the grant uses the
 * dot-field format above). Returns the decoded payload or null. Rejects: bad HMAC/encoding/
 * JSON, wrong key set, wrong version/purpose, non-int or non-positive ids/iat/exp, malformed
 * snonce, non-positive or over-cap lifetime, expired tokens, and future-issued tokens beyond skew.
 */
function mp_term_verify_payload(string $serviceSecret, string $token, int $now,
                                string $purpose, array $idKeys, int $maxTtl): ?array
{
    $key = mp_term_derive_key($serviceSecret);
    if ($key === '') return null;
    $d = mp_term_open($key, $token);
    if ($d === null) return null;
    if (!mp_term_keys_exact($d, array_merge(['v', 'purpose'], $idKeys, ['snonce', 'iat', 'exp']))) return null;
    if ($d['v'] !== MP_TERM_VERSION) return null;
    if ($d['purpose'] !== $purpose) return null;
    foreach ($idKeys as $k) { if (!mp_term_is_pos_int($d[$k])) return null; }
    if (!mp_term_is_pos_int($d['iat']) || !mp_term_is_pos_int($d['exp'])) return null;
    // snonce must be the exact shape the minter emits: 22 URL-safe chars decoding to 16 bytes.
    if (!is_string($d['snonce']) || !preg_match('/^[A-Za-z0-9_-]{22}$/D', $d['snonce'])) return null;
    $nb = mp_term_b64url_decode($d['snonce']);
    if ($nb === null || strlen($nb) !== MP_TERM_NONCE_BYTES) return null;
    $life = $d['exp'] - $d['iat'];
    if ($life <= 0 || $life > $maxTtl) return null;             // excessive or non-positive lifetime
    if ($now >= $d['exp']) return null;                         // expired (exclusive boundary)
    if ($d['iat'] > $now + MP_TERM_CLOCK_SKEW) return null;     // future-issued beyond skew
    return $d;
}

/** Verify a ticket at time $now. Returns the payload ({agent_id,tenant_id,snonce,…}) or null. */
function mp_term_verify_ticket(string $serviceSecret, string $token, int $now): ?array
{
    return mp_term_verify_payload($serviceSecret, $token, $now, MP_TERM_TICKET_PURPOSE,
        ['agent_id', 'tenant_id'], MP_TERM_TICKET_TTL);
}

/* ── Audit detail helpers (no-content BY CONSTRUCTION) ────────────────────────────────────────── */

/** Closed close-reason vocabulary for the terminal_close audit (spec §1/§2 reasons + browser-side). */
function mp_term_close_reasons(): array
{
    return [
        'user_close',      // the operator clicked Close or left the page
        'shell_exited',    // the ConPTY shell exited (agent, §2)
        'socket_lost',     // the agent's RT socket dropped (agent, §2)
        'idle',            // 15 min without input (agent, §2)
        'max_age',         // 2 h hard cap (agent, §2)
        'busy',            // 2 sessions already open (§6)
        'unsupported',     // agent too old for ConPTY (§6)
        'grant_invalid',   // grant expired/invalid at open (§6)
        'conpty_failed',   // the console could not be spawned (§4)
        'agent_offline',   // no live RT socket (§6)
        'ticket_invalid',  // browser ticket rejected (backend close 4401)
        // User shell refusals from the agent (design §7) and the portal's own proof check (§6).
        'no_user_session',   // nobody is signed in
        'ambiguous_session', // several signed in, none on the console
        'user_is_admin',     // the signed-in user is an admin and the opener may not use that
        'user_token_failed', // the user's token or host process could not be started
        'mode_unsupported',  // the agent cannot run the requested mode
        'ack_invalid',       // the agent's signed answer was missing, wrong, or for another mode
        'error',           // anything else, honestly unnamed
    ];
}

/**
 * PURE: the line written after the agent's answer is checked. A user shell records the Windows
 * session and the signed-in user name (ruled acceptable 2026-11-15; charset and length limited);
 * proof=signed when the agent signed it (v2), proof=none for an older agent (v1, SYSTEM only).
 */
function mp_term_audit_opened_detail(string $mode, int $session, string $user, bool $signed): string
{
    if (!in_array($mode, mp_term_grant_modes(), true)) $mode = 'unknown';
    $line = 'mode=' . $mode;
    if ($mode === 'user') {
        // base64url so a name with spaces stays one unambiguous field (review of #968, item 4)
        $line .= ' session=' . max(0, $session) . ' user=' . (mp_term_user_name_ok($user) ? mp_term_b64url_encode($user) : 'unknown');
    }
    return $line . ' proof=' . ($signed ? 'signed' : 'none');
}

/* ── Shell modes and who may open them (docs/TERMINAL_USER_SHELL_DESIGN.md §2–§3) ────────────── */

/**
 * Each shell mode and the portal roles that may open it. Frank's ruling (2026-11-15): "only admins
 * can access the admin shell and techs can access the non-admin". 'system' is the SYSTEM shell the
 * agent runs today. The non-admin user shell ('user') is deferred (Frank, 2026-11-15: "Admin shell
 * only for now"), so it is not in this list and no technician can open any shell.
 */
function mp_term_mode_roles(): array
{
    return [
        'system' => ['admin'],
    ];
}

/** True only when $role may open a shell in $mode. Unknown modes and roles are refused. */
function mp_term_role_may_open(string $role, string $mode): bool
{
    $roles = mp_term_mode_roles()[$mode] ?? [];
    return in_array($role, $roles, true);
}

/** The modes $role may open, in display order (the page and the endpoint share this). */
function mp_term_allowed_modes(string $role): array
{
    $out = [];
    foreach (mp_term_mode_roles() as $mode => $roles) {
        if (in_array($role, $roles, true)) $out[] = $mode;
    }
    return $out;
}

/**
 * PURE: a POST field that must be a plain string. '' when absent, null when present but not a
 * string (an array, say): the caller answers 400 instead of PHP casting it to "Array".
 */
function mp_term_post_string(array $post, string $key): ?string
{
    if (!array_key_exists($key, $post)) return '';
    return is_string($post[$key]) ? $post[$key] : null;
}

/**
 * PURE: a POST field that must be a non-negative decimal integer (an id, a size, a duration).
 * 0 when absent; null when present but not 1–9 digits, so an array never becomes 1.
 */
function mp_term_post_id(array $post, string $key): ?int
{
    if (!array_key_exists($key, $post)) return 0;
    $v = $post[$key];
    if (!is_string($v) || preg_match('/^[0-9]{1,9}$/D', $v) !== 1) return null;
    return (int)$v;
}

/**
 * PURE: the typed confirmation. The person types the computer's name; it matches its display
 * name or its hostname, ignoring case and surrounding spaces. An empty name never matches.
 */
function mp_term_confirm_matches(array $agent, string $typed): bool
{
    $typed = mb_strtolower(trim($typed));
    if ($typed === '') return false;
    foreach (['display_name', 'hostname'] as $k) {
        $name = mb_strtolower(trim((string)($agent[$k] ?? '')));
        if ($name !== '' && hash_equals($name, $typed)) return true;
    }
    return false;
}

/**
 * PURE: a session's public reference: a one-way label of its session nonce (16 lowercase hex),
 * or '' for a malformed nonce. It ties a close to the one open it belongs to; it is not the nonce
 * and cannot be turned back into it or into a ticket.
 */
function mp_term_session_ref(string $snonce): string
{
    if (preg_match('/^[A-Za-z0-9_-]{22}$/D', $snonce) !== 1) return '';
    return substr(hash('sha256', 'milepost-term-ref|' . $snonce), 0, 16);
}

/** PURE: true for a well-formed session reference. */
function mp_term_session_ref_ok(string $ref): bool
{
    return preg_match('/^[a-f0-9]{16}$/D', $ref) === 1;
}

/**
 * PURE: the open audit detail line. Records ONLY the shell mode, the console geometry and the
 * session reference — user and agent ride the audit row's own columns, and terminal content can
 * never appear: the mode is normalized against the closed mode list, the sizes are integers, and
 * the reference is 16 hex characters or 'none'.
 */
function mp_term_audit_open_detail(string $mode, int $cols, int $rows, string $ref): string
{
    if (!array_key_exists($mode, mp_term_mode_roles())) $mode = 'unknown';
    return 'mode=' . $mode . ' cols=' . max(1, $cols) . ' rows=' . max(1, $rows)
        . ' ref=' . (mp_term_session_ref_ok($ref) ? $ref : 'none');
}

/**
 * PURE: the close audit detail line. An unknown reason is normalized to 'error' (never echoed
 * raw), the duration is clamped to the 2 h hard cap, and content is unrepresentable.
 */
function mp_term_audit_close_detail(string $mode, string $reason, int $durationSecs): string
{
    if (!in_array($mode, mp_term_grant_modes(), true)) $mode = 'unknown';
    if (!in_array($reason, mp_term_close_reasons(), true)) $reason = 'error';
    $durationSecs = max(0, min(MP_TERM_MAX_AGE_SECS, $durationSecs));
    return 'mode=' . $mode . ' reason=' . $reason . ' duration=' . $durationSecs;
}

/* ── Browser endpoint configuration ───────────────────────────────────────────────────────────── */

/**
 * The WSS URL the browser connects to for /term. Config key realtime.term_ws_url; when absent it
 * derives from realtime.agent_ws_url by swapping the trailing /agent for /term (both are the same
 * backend origin). '' when real-time is disabled or nothing is configured — the page then shows
 * the honest "not configured" state instead of a button that can only fail.
 */
function mp_term_ws_url(): string
{
    $rt = cfg('realtime', []);
    if (!is_array($rt) || empty($rt['enabled'])) return '';
    $explicit = trim((string)($rt['term_ws_url'] ?? ''));
    if ($explicit !== '') return $explicit;
    $agent = trim((string)($rt['agent_ws_url'] ?? ''));
    if ($agent !== '' && substr($agent, -6) === '/agent') return substr($agent, 0, -6) . '/term';
    return '';
}

/** The wss:// origin (scheme + host[:port]) of a terminal WS URL for CSP connect-src, or ''. */
function mp_term_ws_origin(string $wsUrl): string
{
    if (preg_match('#^(wss://[A-Za-z0-9.-]+(?::[0-9]{1,5})?)(?:/|$)#', $wsUrl, $m) !== 1) return '';
    return $m[1];
}
