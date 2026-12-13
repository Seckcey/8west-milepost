'use strict';

/**
 * Interactive terminal relay between browser and agent over milepost.v1.
 *
 * Adds the browser-facing side of the terminal to the RT backend:
 *  - grant shape checks and cryptographic verification of the portal's browser ticket,
 *  - the /term browser connection (term_hello auth, then term_in/term_resize in,
 *    term_ready/term_out/term_close out),
 *  - a bounded queue for prompts and banners between open acknowledgment and browser attach,
 *  - the session registry {sid → session}, in-memory only (source-of-truth principle),
 *  - the portal-facing open flow used by POST /svc-term-open (term_open → term_open_ack),
 *  - the spec limits: max 2 concurrent sessions per agent, 15 min idle (no term_in),
 *    2 h absolute cap, honest teardown when either socket dies.
 *
 * ── Grant/ticket construction — pinned by portal/lib/terminal_grant.php, matched here
 * byte-for-byte (that file's header is the cross-slice contract) ─────────────────────
 *
 * The two tokens use DIFFERENT keys, because each verifier must hold the keying secret:
 *
 *  - GRANT (agent-verified; the agent never sees service_secret, so the grant is rooted in
 *    the agent's own bearer credential — SHA-256(raw token), stored by the portal as
 *    agents.auth_token_hash):
 *      grant_key = HMAC-SHA256(key: digest, message: 'milepost-terminal-grant-v1')
 *      grant     = 'v1.<agent_id>.<user_id>.<tenant_id>.<snonce>.<exp>' + '.' +
 *                  lowercase-hex HMAC-SHA256(key: grant_key, message: ASCII payload)
 *    The snonce rides INSIDE the grant signature, binding it to the one ticket carrying
 *    the same nonce. The backend only PARSES the grant (shape checks below) for routing
 *    and pairing: POST /svc-term-open is service-sign-guarded (portal-only), so the
 *    cryptographic check is the agent's — it fails closed before any ConPTY work, and a
 *    forged-but-well-formed grant surfaces honestly as the agent's grant_invalid ack.
 *  - TICKET (backend-verified under the shared service_secret, unchanged):
 *      key    = HMAC-SHA256(key: the raw service_secret string bytes, NOT hex-decoded,
 *               message: TERM_SUBKEY_CONTEXT) — 32 raw bytes.
 *      ticket = b64url(json) + "." + b64url(HMAC-SHA256(key: derived, message: the exact
 *               json payload bytes)); b64url = RFC 4648 URL-safe, NO padding.
 *      json   = compact UTF-8, no slash escaping (PHP JSON_UNESCAPED_SLASHES ≡
 *               JSON.stringify); the HMAC covers the carried bytes, so key order is
 *               interop-neutral (the portal emits the insertion order below).
 *      ticket = {"v":1,"purpose":"term_ticket","agent_id":N,"tenant_id":N,
 *                "snonce":"…","iat":T,"exp":T+≤60}
 *  - snonce = b64url(16 random bytes), 22 chars, minted once per open and embedded in
 *             BOTH tokens — the backend pairs a browser socket to the pending session
 *             on it (and cross-checks the ticket's agent_id/tenant_id).
 *  - Grant shapes have 7 (v1), 9 (v2) or 10 (v3) dot-separated parts.
 *    Each requires now < exp ≤ now + 150 s. The v3 domain and frame contract are in docs/LINUX_TERMINAL.md.
 *  - ticket verify = exact key set, v===1, exact purpose, positive-int ids/iat/exp, snonce
 *             shape, 0 < exp-iat ≤ the TTL cap, now < exp (exclusive),
 *             iat ≤ now + 30 s clock skew.
 */

const crypto = require('crypto');

const { decode, makeEnvelope, encode, uuid, nowSec } = require('./protocol');

const TERM_SUBKEY_CONTEXT = 'milepost-terminal-v1';
const TERM_GRANT_KEY_CONTEXT = 'milepost-terminal-grant-v1';
// Grant v2 (docs/TERMINAL_USER_SHELL_DESIGN.md §5): mode + role inside the signature, signed with a
// per-agent term_key rooted in a portal-only secret this backend never sees. The backend routes and
// shape-checks only. Hello v2 sends a derived credential to this service.
const TERM_GRANT_V2_KEY_CONTEXT = 'milepost-term-v2|';
const GRANT_MODES = ['system', 'user'];
const GRANT_ROLES = ['admin', 'tech'];
const V3_OPEN_REASONS = new Set(['unsupported', 'grant_invalid', 'busy', 'conpty_failed', 'error']);
const V3_CLOSE_REASONS = new Set(['user_close', 'shell_exited', 'socket_lost', 'idle', 'max_age', 'error']);
// The agent's signed open answer (§6), relayed to the portal untouched after a shape check.
const ACK_USER_RE = /^[A-Za-z0-9 ._@\\-]{1,64}$/;
const ACK_SESSION_MAX = 2147483647;
const TERM_TOKEN_VERSION = 1;
const TERM_PURPOSE_GRANT = 'term_grant';
const TERM_PURPOSE_TICKET = 'term_ticket';
const GRANT_MAX_TTL_SECS = 120; // spec §3: grant exp ≤ 120 s
const GRANT_MAX_FUTURE_SECS = 150; // grant exp - now ceiling at parse (mint ≤ 120 s; slack only). Same as the portal and the agent.
const TICKET_MAX_TTL_SECS = 60; // spec §3: ticket exp ≤ 60 s
const CLOCK_SKEW_SECS = 30; // tolerated issuer/verifier clock drift on iat
const SNONCE_B64URL_RE = /^[A-Za-z0-9_-]{22}$/; // 16 random bytes, base64url no padding
const SNONCE_BYTES = 16;
const MAX_IN_BYTES = 32768; // term_in decoded cap (mirrors the agent's 32 KB term_out chunking)
const MAX_TOKEN_CHARS = 4096;
const PREATTACH_MAX_CHARS = 87384; // Base64 characters per session (two 32 KiB frames).
const PREATTACH_MAX_FRAMES = 256; // Frames per session, including tiny base64 strings.
const PREATTACH_TOTAL_MAX_CHARS = 4194304; // Base64 characters across all sessions.
const GRANT_MAX_CHARS = 512; // mirrors the agent's MaxGrantLength
const POS_DECIMAL_RE = /^[0-9]{1,18}$/;
const LOWER_HEX_64_RE = /^[a-f0-9]{64}$/;

// Browser-side close codes (spec §1 error row + PROTOCOL §7 vocabulary).
const TERM_CLOSE = {
  NORMAL: 1000,
  PROTOCOL: 1002,
  UNSUPPORTED_DATA: 1003,
  INTERNAL: 1011,
  AUTH_FAILED: 4401, // bad/expired ticket (or no term_hello)
  AGENT_OFFLINE: 4404, // no live session/agent for a valid ticket
  BUSY: 4409, // session already has a browser attached
};

/** Derive the raw terminal subkey from the shared service secret. */
function deriveTermKey(serviceSecret) {
  return crypto.createHmac('sha256', String(serviceSecret)).update(TERM_SUBKEY_CONTEXT, 'utf8').digest();
}

function b64urlEncode(buf) {
  return Buffer.from(buf).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/** Strict decode: mirrors mp_term_b64url_decode (alphabet + impossible-length rejection). */
function b64urlDecode(str) {
  if (typeof str !== 'string' || !/^[A-Za-z0-9_-]+$/.test(str) || str.length % 4 === 1) return null;
  try {
    return Buffer.from(str.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
  } catch (e) {
    return null;
  }
}

/**
 * HMAC-verify a token and decode its payload (mirrors mp_term_open: no claim checks
 * here — the typed verifiers own those). Returns the payload object or null.
 */
function openToken(key, token) {
  if (typeof token !== 'string' || token.length > MAX_TOKEN_CHARS) return null;
  const dot = token.indexOf('.');
  if (dot === -1 || dot !== token.lastIndexOf('.')) return null;
  const json = b64urlDecode(token.slice(0, dot));
  const sig = b64urlDecode(token.slice(dot + 1));
  if (!json || !sig || sig.length !== 32) return null;
  const expect = crypto.createHmac('sha256', key).update(json).digest();
  if (!crypto.timingSafeEqual(expect, sig)) return null;
  let data;
  try {
    data = JSON.parse(json.toString('utf8'));
  } catch (e) {
    return null;
  }
  return data && typeof data === 'object' && !Array.isArray(data) ? data : null;
}

/** Exact key-set match (no missing, no extra) — same discipline as mp_term_keys_exact. */
function keysExact(obj, keys) {
  const got = Object.keys(obj);
  return got.length === keys.length && keys.every((k) => Object.prototype.hasOwnProperty.call(obj, k));
}

function isPosInt(n) {
  return Number.isInteger(n) && n > 0;
}

/**
 * Shared structural verification (mirrors mp_term_verify_payload). One failure class
 * on purpose — the caller maps every rejection to the same honest error, no oracle.
 */
function verifyPayload(key, token, now, purpose, idKeys, maxTtl) {
  const d = openToken(key, token);
  if (!d) return null;
  if (!keysExact(d, ['v', 'purpose', ...idKeys, 'snonce', 'iat', 'exp'])) return null;
  if (d.v !== TERM_TOKEN_VERSION || d.purpose !== purpose) return null;
  for (const k of idKeys) {
    if (!isPosInt(d[k])) return null;
  }
  if (!isPosInt(d.iat) || !isPosInt(d.exp)) return null;
  if (typeof d.snonce !== 'string' || !SNONCE_B64URL_RE.test(d.snonce)) return null;
  const nb = b64urlDecode(d.snonce);
  if (!nb || nb.length !== SNONCE_BYTES) return null;
  const life = d.exp - d.iat;
  if (life <= 0 || life > maxTtl) return null; // excessive or non-positive lifetime
  if (now >= d.exp) return null; // expired (exclusive boundary)
  if (d.iat > now + CLOCK_SKEW_SECS) return null; // future-issued beyond skew
  return d;
}

/**
 * Parse a portal grant → { ok:true, grant:{agent_id,user_id,tenant_id,snonce,exp} }.
 * SHAPE ONLY by design: the backend is a service-sign-guarded portal-only caller, and the
 * agent is the cryptographic verifier (it rejects a forged-but-well-formed grant with its
 * own grant_invalid ack). The mirror of the agent's ValidateGrant minus the HMAC, which the
 * backend has no key for. One failure class on purpose — no oracle.
 */
function parseGrant(token, now) {
  if (typeof token !== 'string' || token.length > GRANT_MAX_CHARS) return { ok: false };
  const parts = token.split('.');
  let agentId, userId, tenantId, snonce, exp, sig;
  let version = 1, mode = 'system', role = 'admin';
  if (parts.length === 7 && parts[0] === 'v1') {
    [, agentId, userId, tenantId, snonce, exp, sig] = parts;
  } else if (parts.length === 9 && parts[0] === 'v2') {
    [, agentId, userId, tenantId, mode, role, snonce, exp, sig] = parts;
    version = 2;
    if (!GRANT_MODES.includes(mode) || !GRANT_ROLES.includes(role)) return { ok: false };
  } else if (parts.length === 10 && parts[0] === 'v3') {
    [, agentId, userId, tenantId, mode, role, snonce, exp, sig] = parts;
    version = 3;
    if (mode !== 'system' || role !== 'admin' || !/^[a-f0-9]{128}$/.test(parts[9])) return { ok: false };
    // v3 has a single encoding for every ID and 16-byte nonce.
    if ([agentId, userId, tenantId, exp].some(n => n.startsWith('0')) || !/[AQgw]$/.test(snonce)) return { ok: false };
  } else {
    return { ok: false };
  }
  for (const n of [agentId, userId, tenantId, exp]) {
    if (!POS_DECIMAL_RE.test(n)) return { ok: false };
  }
  if (!SNONCE_B64URL_RE.test(snonce)) return { ok: false };
  if (!LOWER_HEX_64_RE.test(sig)) return { ok: false };
  const grant = {
    agent_id: Number(agentId),
    user_id: Number(userId),
    tenant_id: Number(tenantId),
    snonce,
    exp: Number(exp),
  };
  if (!Number.isSafeInteger(grant.agent_id) || grant.agent_id <= 0
      || !Number.isSafeInteger(grant.user_id) || grant.user_id <= 0
      || !Number.isSafeInteger(grant.tenant_id) || grant.tenant_id <= 0
      || !Number.isSafeInteger(grant.exp) || grant.exp <= 0) return { ok: false };
  if (grant.exp <= now) return { ok: false }; // expired (exclusive boundary)
  if (grant.exp - now > GRANT_MAX_FUTURE_SECS) return { ok: false }; // absurd future
  // v1 keeps its historical shape. Later versions carry an explicit mode and role.
  if (version >= 2) Object.assign(grant, { version, mode, role });
  return { ok: true, grant };
}

/**
 * Shape-check the agent's signed answer to a v2 open (design §6) and return just its four fields,
 * or null. The portal verifies the proof with the agent's key; the backend cannot, but it refuses
 * an answer that does not even name the grant's mode or has the wrong shape for it.
 */
function parseAckProof(d, grantMode) {
  if (!d || typeof d !== 'object') return null;
  const { mode, session, user, proof } = d;
  if (mode !== grantMode) return null;
  if (!Number.isInteger(session) || session < 0 || session > ACK_SESSION_MAX) return null;
  if (typeof user !== 'string' || typeof proof !== 'string' || !LOWER_HEX_64_RE.test(proof)) return null;
  if (mode === 'system' && (session !== 0 || user !== '')) return null;
  if (mode === 'user' && (session === 0 || !ACK_USER_RE.test(user))) return null;
  return { mode, session, user, proof };
}

/** Verify a browser ticket → { ok:true, ticket:{agent_id,tenant_id,snonce,iat,exp} }. */
function verifyTicket(key, token, now) {
  const d = verifyPayload(key, token, now, TERM_PURPOSE_TICKET, ['agent_id', 'tenant_id'], TICKET_MAX_TTL_SECS);
  return d ? { ok: true, ticket: d } : { ok: false };
}

/* ── Mint helpers. The backend never mints in production (the portal does); these are
   exported so tests (and the cross-language contract) build byte-identical tokens. ── */
function signPayload(key, payload) {
  const json = JSON.stringify(payload);
  const sig = crypto.createHmac('sha256', key).update(json, 'utf8').digest();
  return b64urlEncode(Buffer.from(json, 'utf8')) + '.' + b64urlEncode(sig);
}

/**
 * Mint a grant exactly as the portal does — rooted in the agent's token digest (raw 32-byte
 * Buffer), never in service_secret. The backend never mints in production (the portal does);
 * this is exported so tests (and the cross-language contract) build byte-identical tokens.
 */
function mintGrant(tokenDigest, { agentId, userId, tenantId, snonce, exp }) {
  const grantKey = crypto.createHmac('sha256', tokenDigest).update(TERM_GRANT_KEY_CONTEXT, 'utf8').digest();
  const payload = `v1.${agentId}.${userId}.${tenantId}.${snonce}.${exp}`;
  const sig = crypto.createHmac('sha256', grantKey).update(payload, 'ascii').digest('hex');
  return `${payload}.${sig}`;
}

/**
 * Test/contract helper ONLY: an agent's term_key (64 lowercase hex) as the portal derives it. In
 * production the backend never has keySecret, so it can never call this meaningfully.
 */
function termKeyHex(keySecret, agentId, tokenDigestHex) {
  return crypto.createHmac('sha256', Buffer.from(keySecret, 'utf8'))
    .update(TERM_GRANT_V2_KEY_CONTEXT + agentId + '|' + tokenDigestHex, 'utf8').digest('hex');
}

/** Test/contract helper: mint a v2 grant exactly as the portal does, under a term_key (hex). */
function mintGrantV2(termKey, { agentId, userId, tenantId, mode, role, snonce, exp }) {
  const payload = `v2.${agentId}.${userId}.${tenantId}.${mode}.${role}.${snonce}.${exp}`;
  const sig = crypto.createHmac('sha256', Buffer.from(termKey, 'hex')).update(payload, 'ascii').digest('hex');
  return `${payload}.${sig}`;
}

/** Test/contract helper: the proof an agent signs over what it started, under its term_key (hex). */
function ackProof(termKey, { snonce, mode, session, user }) {
  const msg = `ack.v2.${snonce}.${mode}.${session}.${b64urlEncode(Buffer.from(user, 'utf8'))}`;
  return crypto.createHmac('sha256', Buffer.from(termKey, 'hex')).update(msg, 'ascii').digest('hex');
}

function mintTicket(key, { agentId, tenantId, snonce, iat, exp }) {
  return signPayload(key, {
    v: TERM_TOKEN_VERSION,
    purpose: TERM_PURPOSE_TICKET,
    agent_id: agentId,
    tenant_id: tenantId,
    snonce,
    iat,
    exp,
  });
}

function newSnonce() {
  return b64urlEncode(crypto.randomBytes(SNONCE_BYTES));
}

/**
 * TerminalManager — the session registry + broker. One per server; wired into the
 * agent connection (inbound term_* frames, disconnect teardown) and the /term route.
 */
class TerminalManager {
  /**
   * @param {object} ctx { cfg, log, hub }
   */
  constructor(ctx) {
    this.cfg = ctx.cfg;
    this.log = ctx.log;
    this.hub = ctx.hub;
    this.key = deriveTermKey(this.cfg.MILEPOST_SERVICE_SECRET);

    this.maxSessions = this.cfg.TERM_MAX_SESSIONS_PER_AGENT || 2;
    this.idleSecs = this.cfg.TERM_IDLE_TIMEOUT_SECS || 900;
    this.maxAgeSecs = this.cfg.TERM_MAX_SESSION_SECS || 7200;
    this.openTimeoutSecs = this.cfg.TERM_OPEN_TIMEOUT_SECS || 10;
    // An opened session that no browser joins is closed once the browser ticket can no longer be
    // presented (its 60 s lifetime + slack), so an orphan never holds one of the agent's slots.
    this.attachTimeoutSecs = this.cfg.TERM_ATTACH_TIMEOUT_SECS || TICKET_MAX_TTL_SECS + 5;
    this.maxPendingChars = PREATTACH_TOTAL_MAX_CHARS;
    this.pendingChars = 0;

    this.sessions = new Map(); // sid → session
    this.bySnonce = new Map(); // session snonce → sid (ticket correlation)
    this.byAgent = new Map(); // agentId → Set<sid> (cap + teardown)
  }

  countForAgent(agentId) {
    const set = this.byAgent.get(agentId);
    return set ? set.size : 0;
  }

  /**
   * Portal-initiated open (POST /svc-term-open). Verifies the grant, resolves the
   * agent's live socket, enforces the per-agent cap, emits term_open, and resolves
   * when term_open_ack arrives (or the open timeout fires).
   *
   * @returns {Promise<{status:'opened', sid:string}|{status:'refused', reason:string}>}
   *   reason ∈ grant_invalid | agent_offline | busy | conpty_failed (ack timeout) |
   *   the agent's own term_open_ack reason (unsupported|grant_invalid|busy|conpty_failed).
   *   All values are in the portal's close-reason vocabulary (terminal_grant.php).
   */
  open(agentId, grantToken, cols, rows) {
    const v = parseGrant(grantToken, nowSec());
    if (!v.ok || v.grant.agent_id !== agentId) {
      this.log.warn('term open refused: grant_invalid', { agent_id: agentId });
      return Promise.resolve({ status: 'refused', reason: 'grant_invalid' });
    }
    const conn = this.hub.current(agentId);
    if (!conn || conn.state !== 'online') {
      return Promise.resolve({ status: 'refused', reason: 'agent_offline' });
    }
    if (v.grant.version === 3 && (conn.helloVersion !== 2 || conn.tenantId !== v.grant.tenant_id)) {
      return Promise.resolve({ status: 'refused', reason: 'grant_invalid' });
    }
    if (this.countForAgent(agentId) >= this.maxSessions || this.bySnonce.has(v.grant.snonce)) {
      return Promise.resolve({ status: 'refused', reason: 'busy' });
    }

    const sid = uuid();
    const session = {
      sid,
      agentId,
      userId: v.grant.user_id,
      tenantId: v.grant.tenant_id,
      grantVersion: v.grant.version || 1,
      mode: v.grant.mode || 'system',
      snonce: v.grant.snonce,
      grantExp: v.grant.exp,
      state: 'pending', // pending → open → closed
      conn,
      browser: null,
      pending: [],
      pendingChars: 0,
      cols,
      rows,
      openedAt: Date.now(),
      lastInputAt: Date.now(),
      openId: uuid(),
      ackWaiter: null,
      idleTimer: null,
      maxAgeTimer: null,
    };
    this.sessions.set(sid, session);
    this.bySnonce.set(session.snonce, sid);
    if (!this.byAgent.has(agentId)) this.byAgent.set(agentId, new Set());
    this.byAgent.get(agentId).add(sid);

    return new Promise((resolve) => {
      session.ackWaiter = {
        resolve,
        timer: setTimeout(() => {
          this.log.warn('term_open ack timeout', { agent_id: agentId, sid });
          this._finishOpen(session, { status: 'refused', reason: 'conpty_failed' }, { toAgent: session.grantVersion === 3 });
        }, this.openTimeoutSecs * 1000),
      };
      if (session.ackWaiter.timer.unref) session.ackWaiter.timer.unref();

      const sent = conn.send(
        makeEnvelope('term_open', { sid, cols, rows, grant: grantToken }, { id: session.openId })
      );
      if (!sent) {
        this._finishOpen(session, { status: 'refused', reason: 'agent_offline' });
      }
    });
  }

  /** Resolve the ack waiter exactly once and settle the session accordingly. */
  _finishOpen(session, result, opts = {}) {
    if (!session.ackWaiter) return;
    clearTimeout(session.ackWaiter.timer);
    const resolve = session.ackWaiter.resolve;
    session.ackWaiter = null;

    if (result.status === 'opened') {
      session.state = 'open';
      this._armTimers(session);
      if (!session.browser) {
        session.attachTimer = setTimeout(() => {
          if (session.state === 'open' && !session.browser) {
            this.log.info('term session never attached', { agent_id: session.agentId, sid: session.sid });
            this.closeSession(session.sid, 'error');
          }
        }, this.attachTimeoutSecs * 1000);
        if (session.attachTimer.unref) session.attachTimer.unref();
      }
      if (session.browser) session.browser.sendReady();
      this.log.info('term session open', { agent_id: session.agentId, sid: session.sid, user_id: session.userId });
    } else {
      // Refused/timed-out open: tell an early-attached browser honestly, then drop.
      const reason = result.reason || 'error';
      // A bad proof or a lost v3 ack can leave a shell running. Cancel that open on its owner.
      this.closeSession(session.sid, reason, { toAgent: opts.toAgent === true });
    }
    resolve(result);
  }

  _armTimers(session) {
    session.idleTimer = setTimeout(() => {
      this.log.info('term session idle timeout', { agent_id: session.agentId, sid: session.sid });
      this.closeSession(session.sid, 'idle');
    }, this.idleSecs * 1000);
    if (session.idleTimer.unref) session.idleTimer.unref();

    session.maxAgeTimer = setTimeout(() => {
      this.log.info('term session max age reached', { agent_id: session.agentId, sid: session.sid });
      this.closeSession(session.sid, 'max_age');
    }, this.maxAgeSecs * 1000);
    if (session.maxAgeTimer.unref) session.maxAgeTimer.unref();
  }

  /** Idle (no term_in) timer reset — spec: ONLY stdin counts as activity. */
  touchInput(session) {
    session.lastInputAt = Date.now();
    if (session.idleTimer && session.state === 'open') {
      session.idleTimer.refresh();
    }
  }

  takePending(session, count = session.pending.length) {
    const frames = session.pending.splice(0, count);
    for (const data of frames) {
      session.pendingChars -= data.length;
      this.pendingChars -= data.length;
    }
    return frames;
  }

  /** Inbound terminal frames from an agent socket (connection.js routes them here). */
  onAgentMessage(conn, env) {
    const d = env.d || {};
    const session = typeof d.sid === 'string' ? this.sessions.get(d.sid) : undefined;
    // Ownership: the frame must arrive on the socket that owns the session.
    if (!session || session.conn !== conn) {
      this.log.debug('term frame for unknown/foreign sid', { agent_id: conn.agentId, t: env.t });
      return;
    }

    switch (env.t) {
      case 'term_open_ack':
        // ref must bind the ack to OUR term_open id (spec §1).
        if (session.state !== 'pending' || env.ref !== session.openId) return;
        if (d.accepted === true) {
          if (session.grantVersion >= 2) {
            // A signed open must carry the agent's signed answer for the grant's mode. Without one
            // the session is torn down on both sides and the portal is told ack_invalid.
            const ack = parseAckProof(d, session.mode);
            if (!ack) {
              this.log.warn('term_open_ack without a valid proof', { agent_id: session.agentId, sid: session.sid });
              this._finishOpen(session, { status: 'refused', reason: 'ack_invalid' }, { toAgent: true });
              return;
            }
            this._finishOpen(session, { status: 'opened', sid: session.sid, ack });
            return;
          }
          this._finishOpen(session, { status: 'opened', sid: session.sid });
        } else {
          const reason = session.grantVersion === 3 && !V3_OPEN_REASONS.has(d.reason) ? 'error' : String(d.reason || 'conpty_failed');
          this._finishOpen(session, { status: 'refused', reason });
        }
        break;
      case 'term_out':
        if (session.state !== 'open' || typeof d.data !== 'string') return;
        if (session.browser) {
          session.browser.sendOut(d.data);
        } else if (d.data.length > PREATTACH_MAX_CHARS) {
          this.takePending(session);
        } else if (d.data.length && this.pendingChars + d.data.length <= this.maxPendingChars) {
          session.pending.push(d.data);
          session.pendingChars += d.data.length;
          this.pendingChars += d.data.length;
          while (session.pendingChars > PREATTACH_MAX_CHARS || session.pending.length > PREATTACH_MAX_FRAMES) {
            this.takePending(session, 1);
          }
        }
        break;
      case 'term_close':
        this.closeSession(session.sid, session.grantVersion === 3 && !V3_CLOSE_REASONS.has(d.reason) ? 'error' : String(d.reason || 'error'), {
          toAgent: false,
          exitCode: Number.isInteger(d.exit_code) ? d.exit_code : undefined,
        });
        break;
      default:
        break; // unreachable through connection.js routing; ignore (forward-compat)
    }
  }

  /** Every session on a dead agent socket closes honestly (spec: no orphan shells). */
  onAgentDisconnect(agentId) {
    const set = this.byAgent.get(agentId);
    if (!set) return;
    for (const sid of [...set]) {
      this.closeSession(sid, 'socket_lost', { toAgent: false });
    }
  }

  /** Ticket lookup for a browser term_hello (snonce pairing + id cross-check). */
  sessionForTicket(ticket) {
    const sid = this.bySnonce.get(ticket.snonce);
    const session = sid !== undefined ? this.sessions.get(sid) : undefined;
    if (!session || session.state === 'closed') return undefined;
    if (session.agentId !== ticket.agent_id || session.tenantId !== ticket.tenant_id) {
      return undefined;
    }
    return session;
  }

  /** True when this browser may attach (single-attach, v1: no multi-user attach). */
  attachBrowser(session, browserConn) {
    if (session.browser && session.browser !== browserConn) return false;
    session.browser = browserConn;
    if (session.attachTimer) { clearTimeout(session.attachTimer); session.attachTimer = null; }
    return true;
  }

  /**
   * Honest teardown, idempotent: both sides get term_close (spec §4).
   * @param {object} [opts] { toAgent=true, toBrowser=true, exitCode }
   */
  closeSession(sid, reason, opts = {}) {
    const session = this.sessions.get(sid);
    if (!session || session.state === 'closed') return;
    session.state = 'closed';
    this.takePending(session);
    const { toAgent = true, toBrowser = true, exitCode } = opts;

    if (session.idleTimer) clearTimeout(session.idleTimer);
    if (session.maxAgeTimer) clearTimeout(session.maxAgeTimer);
    if (session.attachTimer) clearTimeout(session.attachTimer);
    if (session.ackWaiter) {
      // Open still pending (e.g. browser gave up early, or socket lost mid-open).
      clearTimeout(session.ackWaiter.timer);
      const resolve = session.ackWaiter.resolve;
      session.ackWaiter = null;
      resolve({ status: 'refused', reason });
    }

    this.sessions.delete(sid);
    this.bySnonce.delete(session.snonce);
    const set = this.byAgent.get(session.agentId);
    if (set) {
      set.delete(sid);
      if (set.size === 0) this.byAgent.delete(session.agentId);
    }

    if (toAgent && session.conn && session.conn.state === 'online') {
      session.conn.send(makeEnvelope('term_close', { sid, reason }, { id: null }));
    }
    if (toBrowser && session.browser) {
      session.browser.sendClose(reason, exitCode);
    }
    this.log.info('term session closed', { agent_id: session.agentId, sid, reason });
  }

  /**
   * Portal-initiated close (POST /svc-term-close): the portal found the agent's signed answer wrong
   * after the open. Closes only a session that belongs to that agent; true when one was closed.
   */
  closeForPortal(agentId, sid, reason) {
    const session = typeof sid === 'string' ? this.sessions.get(sid) : undefined;
    if (!session || session.agentId !== agentId || session.state === 'closed') return false;
    this.closeSession(sid, reason);
    return true;
  }

  /** Server shutdown: tear everything down (agents also get a socket close anyway). */
  closeAll(reason) {
    for (const sid of [...this.sessions.keys()]) {
      this.closeSession(sid, reason);
    }
  }
}

/**
 * BrowserTermConnection — one /term WebSocket. Auth via term_hello{ticket}, then a
 * dumb pipe for the one session the ticket is bound to. Mirrors AgentConnection's
 * framing discipline (text-only, one JSON envelope per frame, §3/§7 close rules).
 */
class BrowserTermConnection {
  constructor(ws, mgr) {
    this.ws = ws;
    this.mgr = mgr;
    this.cfg = mgr.cfg;
    this.log = mgr.log;

    this.state = 'hello'; // hello → attached → closed
    this.session = null;
    this._helloTimer = null;
    this._wired = false;
  }

  start() {
    if (this._wired) return;
    this._wired = true;
    this.ws.on('message', (data, isBinary) => this._onMessage(data, isBinary));
    this.ws.on('close', () => this._onClose());
    this.ws.on('error', () => {});
    this._helloTimer = setTimeout(() => {
      if (this.state === 'hello') this.close(TERM_CLOSE.AUTH_FAILED, 'no term_hello');
    }, this.cfg.HELLO_TIMEOUT_SECS * 1000);
    if (this._helloTimer.unref) this._helloTimer.unref();
  }

  send(env) {
    if (this.ws.readyState !== 1 /* OPEN */) return false;
    try {
      this.ws.send(encode(env));
      return true;
    } catch (e) {
      return false;
    }
  }

  sendError(code, msg, ref) {
    this.send(makeEnvelope('error', { code, msg }, { ref: ref || null }));
  }

  /** term_ready after the agent accepted the open (spec §1). */
  sendReady() {
    if (!this.session) return;
    this.send(
      makeEnvelope('term_ready', {
        sid: this.session.sid,
        cols: this.session.cols,
        rows: this.session.rows,
      })
    );
  }

  sendOut(data) {
    if (!this.session) return;
    this.send(makeEnvelope('term_out', { sid: this.session.sid, data }, { id: null }));
  }

  /** Session ended (any origin): deliver term_close, then close the socket normally. */
  sendClose(reason, exitCode) {
    if (!this.session) return;
    const d = { sid: this.session.sid, reason };
    if (exitCode !== undefined) d.exit_code = exitCode;
    this.send(makeEnvelope('term_close', d, { id: null }));
    this.close(TERM_CLOSE.NORMAL, 'session closed');
  }

  _onMessage(data, isBinary) {
    if (this.state === 'closed') return;
    if (isBinary) {
      this.sendError('bad_message', 'binary frames not supported');
      return this.close(TERM_CLOSE.UNSUPPORTED_DATA, 'binary');
    }
    const res = decode(data);
    if (!res.ok) {
      this.sendError(res.code, res.msg);
      return this.close(TERM_CLOSE.PROTOCOL, res.msg);
    }
    const env = res.env;

    try {
      if (this.state === 'hello') {
        if (env.t !== 'term_hello') {
          this.sendError('not_authenticated', 'term_hello required first', env.id);
          return; // the hello timer closes if term_hello never comes
        }
        return this._onHello(env);
      }
      switch (env.t) {
        case 'term_in':
          return this._onTermIn(env);
        case 'term_resize':
          return this._onTermResize(env);
        case 'term_close':
          // Explicit browser close (page unload): the session dies with it.
          if (this._ownsSid(env)) this.mgr.closeSession(this.session.sid, 'user_close');
          return;
        default:
          this.log.debug('ignoring unknown browser message type', { t: env.t });
      }
    } catch (e) {
      this.log.error('browser handler error', { t: env.t, err: e.message });
      this.sendError('bad_message', 'handler error', env.id);
    }
  }

  _onHello(env) {
    const ticket = env.d && env.d.ticket;
    const v = verifyTicket(this.mgr.key, ticket, nowSec());
    if (!v.ok) {
      this.sendError('not_authenticated', 'bad or expired ticket', env.id);
      return this.close(TERM_CLOSE.AUTH_FAILED, 'bad ticket');
    }
    const session = this.mgr.sessionForTicket(v.ticket);
    if (!session) {
      // Valid ticket but nothing to attach to: agent offline / open never happened.
      this.sendError('not_authenticated', 'agent offline', env.id);
      return this.close(TERM_CLOSE.AGENT_OFFLINE, 'agent offline');
    }
    if (!this.mgr.attachBrowser(session, this)) {
      return this.close(TERM_CLOSE.BUSY, 'session already attached');
    }
    this.session = session;
    this.state = 'attached';
    if (this._helloTimer) {
      clearTimeout(this._helloTimer);
      this._helloTimer = null;
    }
    // Open already acked → ready now; otherwise sendReady fires from _finishOpen.
    if (session.state === 'open') {
      const pending = this.mgr.takePending(session);
      this.sendReady();
      for (const data of pending) this.sendOut(data);
    }
  }

  _ownsSid(env) {
    // Unknown sid / a session this browser doesn't own → protocol violation (spec §1).
    if (!this.session || !env.d || env.d.sid !== this.session.sid) {
      this.sendError('bad_message', 'unknown sid', env.id);
      this.close(TERM_CLOSE.PROTOCOL, 'unknown sid');
      return false;
    }
    return true;
  }

  _onTermIn(env) {
    if (!this._ownsSid(env)) return;
    const data = env.d.data;
    const ok =
      typeof data === 'string' &&
      data.length <= ((MAX_IN_BYTES + 2) / 3) * 4 &&
      /^[A-Za-z0-9+/]*={0,2}$/.test(data) &&
      Buffer.from(data, 'base64').length <= MAX_IN_BYTES;
    if (!ok) {
      this.sendError('bad_message', 'bad term_in data', env.id);
      return this.close(TERM_CLOSE.PROTOCOL, 'bad data');
    }
    if (this.session.state === 'open' && this.session.conn.state === 'online') {
      this.session.conn.send(
        makeEnvelope('term_in', { sid: this.session.sid, data }, { id: null })
      );
    }
    this.mgr.touchInput(this.session);
  }

  _onTermResize(env) {
    if (!this._ownsSid(env)) return;
    const { cols, rows } = env.d;
    if (!isPosInt(cols) || !isPosInt(rows) || cols > 1000 || rows > 1000) {
      this.sendError('bad_message', 'bad term_resize', env.id);
      return this.close(TERM_CLOSE.PROTOCOL, 'bad resize');
    }
    this.session.cols = cols;
    this.session.rows = rows;
    if (this.session.state === 'open' && this.session.conn.state === 'online') {
      this.session.conn.send(
        makeEnvelope('term_resize', { sid: this.session.sid, cols, rows }, { id: null })
      );
    }
  }

  close(code, reason) {
    if (this.state === 'closed') return;
    this.state = 'closed';
    if (this._helloTimer) {
      clearTimeout(this._helloTimer);
      this._helloTimer = null;
    }
    try {
      this.ws.close(code, (reason || '').slice(0, 120));
    } catch (e) {
      try {
        this.ws.terminate();
      } catch (e2) {
        /* ignore */
      }
    }
  }

  _onClose() {
    const wasAttached = !!this.session;
    this.state = 'closed';
    if (this._helloTimer) {
      clearTimeout(this._helloTimer);
      this._helloTimer = null;
    }
    // Browser tab died: reconnect does NOT resume — close the paired session.
    if (wasAttached) this.mgr.closeSession(this.session.sid, 'user_close', { toBrowser: false });
  }
}

module.exports = {
  TERM_SUBKEY_CONTEXT,
  TERM_GRANT_KEY_CONTEXT,
  TERM_GRANT_V2_KEY_CONTEXT,
  TERM_TOKEN_VERSION,
  TERM_PURPOSE_GRANT,
  TERM_PURPOSE_TICKET,
  GRANT_MAX_TTL_SECS,
  GRANT_MAX_FUTURE_SECS,
  TICKET_MAX_TTL_SECS,
  PREATTACH_MAX_CHARS,
  PREATTACH_MAX_FRAMES,
  PREATTACH_TOTAL_MAX_CHARS,
  TERM_CLOSE,
  deriveTermKey,
  b64urlEncode,
  b64urlDecode,
  parseGrant,
  parseAckProof,
  verifyTicket,
  mintGrant,
  mintGrantV2,
  termKeyHex,
  ackProof,
  mintTicket,
  newSnonce,
  TerminalManager,
  BrowserTermConnection,
};
