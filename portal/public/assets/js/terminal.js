/**
 * Milepost — Phase 6.4: real-time terminal client (spec docs/PHASE_6_4_REALTIME_TERMINAL.md §5).
 *
 * Vanilla JS, no build step. Speaks EXACTLY this contract:
 *
 *   1. POST terminal_open.php (action=open, CSRF) → {ok, ticket, ws_url, cols, rows, idle_secs,
 *      max_age_secs} — the portal has already audited, minted the grant, and opened the session
 *      on the backend; on failure it answers an honest error and nothing here runs.
 *   2. WSS to the returned ws_url, subprotocol 'milepost.v1'; the FIRST frame is term_hello
 *      {ticket} — never in the URL (same rule as the agent hello, PROTOCOL §2).
 *   3. Envelope per PROTOCOL §3: {t, id:null, ts, d}; byte payloads are base64 in d.data.
 *      Browser→backend: term_hello, term_in, term_resize. Backend→browser: term_ready, term_out,
 *      term_close, error. Output chunks are written as raw bytes (xterm handles split UTF-8
 *      sequences across chunks); input is UTF-8 encoded before base64.
 *   4. Close honesty (spec §6): every close surfaces the REAL reason (idle / max_age / busy /
 *      unsupported / grant_invalid / socket_lost / …) or the PROTOCOL §7 close code
 *      (4401 bad ticket, 4404 agent offline, 4409 busy). A dropped socket NEVER silently
 *      reconnects — a closed session is reported closed, and reopening starts a NEW session.
 *   5. Nothing persists: no storage, no logging, no transcript. The only records are the
 *      portal's open/close audit pair (user, agent, duration, reason — never content); the close
 *      audit is posted here on every end path, best-effort keepalive on page unload.
 */
(function () {
  'use strict';

  var root = document.getElementById('mp-term');
  if (!root) return;
  var sessionCard = document.getElementById('mp-term-session');
  var screenEl = document.getElementById('mp-term-screen');
  var deviceEl = document.getElementById('mp-term-device');
  var stateEl = document.getElementById('mp-term-state');
  var statusEl = document.getElementById('mp-term-status');
  var idleEl = document.getElementById('mp-term-idle');
  var lifeEl = document.getElementById('mp-term-life');
  var closeBtn = document.getElementById('mp-term-close');

  var CSRF = root.getAttribute('data-csrf') || '';
  var IDLE_SECS = parseInt(root.getAttribute('data-idle-secs') || '900', 10);
  var MAX_AGE_SECS = parseInt(root.getAttribute('data-max-age-secs') || '7200', 10);

  var term = null, fitAddon = null;
  var S = null;            // the one live session: {agentId, ws, sid, startedAt, lastInput, closed, closeAudited}
  var clockTimer = null, resizeTimer = null, lastSentCols = 0, lastSentRows = 0;

  function setState(txt) { if (stateEl) stateEl.textContent = txt; }
  function setStatus(txt) { if (statusEl) statusEl.textContent = txt || ''; }
  function setButtonsDisabled(disabled) {
    var btns = root.querySelectorAll('[data-term-open]');
    for (var i = 0; i < btns.length; i++) btns[i].disabled = disabled;
  }

  /* ── base64 over BYTES (d.data is base64 of raw bytes, spec §1) ─────────────────────────── */
  function bytesToB64(bytes) {
    var bin = '';
    for (var i = 0; i < bytes.length; i += 0x8000) {
      bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    }
    return btoa(bin);
  }
  function b64ToBytes(b64) {
    var bin = atob(b64);
    var bytes = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes;
  }
  var encoder = typeof TextEncoder !== 'undefined' ? new TextEncoder() : null;
  function encodeInput(s) {
    if (encoder) return encoder.encode(s);
    // TextEncoder is universal on the browsers this portal targets; the fallback keeps an
    // ancient browser honest (ASCII-only) rather than corrupting multibyte input.
    var bytes = new Uint8Array(s.length);
    for (var i = 0; i < s.length; i++) bytes[i] = s.charCodeAt(i) & 0x7f;
    return bytes;
  }

  /* ── envelope (PROTOCOL §3): fire-and-forget frames carry id:null ────────────────────────── */
  function frame(t, d) {
    return JSON.stringify({ t: t, id: null, ts: Math.floor(Date.now() / 1000), d: d || {} });
  }
  function send(t, d) {
    if (!S || !S.ws || S.ws.readyState !== 1) return;
    S.ws.send(frame(t, d));
  }

  /* ── close-reason honesty (spec §6) ──────────────────────────────────────────────────────── */
  function closeReasonText(reason, exitCode) {
    switch (reason) {
      case 'shell_exited':  return 'The shell exited' + (typeof exitCode === 'number' ? ' (code ' + exitCode + ')' : '') + '.';
      case 'socket_lost':   return 'The connection to the device dropped — the session was closed and cannot be resumed.';
      case 'idle':          return 'Closed after 15 minutes without input.';
      case 'max_age':       return 'Closed at the 2-hour session limit.';
      case 'busy':          return 'The device already has 2 terminal sessions open.';
      case 'unsupported':   return S && S.platform === 'linux' ? 'The root terminal is unavailable on this Linux computer.' : 'This agent is too old for the terminal (needs agent 1.24.0 or newer).';
      case 'grant_invalid': return 'The session grant expired — reopen the terminal.';
      case 'conpty_failed': return S && S.platform === 'linux' ? 'This Linux computer could not start its root shell.' : 'The device could not start a console session.';
      case 'agent_offline': return 'The device is offline — no live real-time connection.';
      case 'user_close':    return 'You closed the session.';
      default: {
        var clean = String(reason || 'error').replace(/[^a-z_]/g, '');
        return 'Session closed (' + (clean || 'error') + ').';
      }
    }
  }
  function closeCodeText(code) {
    if (code === 4401) return 'The session ticket was rejected or expired — reopen the terminal.';
    if (code === 4404) return 'The device went offline.';
    if (code === 4409) return 'The device already has the maximum number of terminal sessions.';
    return 'The connection closed before the session ended.';
  }
  function auditReasonFromCode(code) {
    if (code === 4401) return 'ticket_invalid';
    if (code === 4404) return 'agent_offline';
    if (code === 4409) return 'busy';
    return 'error';
  }

  /* ── the close audit pair (reason + duration — never content, spec §3) ───────────────────── */
  function auditClose(reason, keepalive) {
    if (!S || S.closeAudited) return;
    S.closeAudited = true;
    var duration = S.startedAt ? Math.max(0, Math.round((Date.now() - S.startedAt) / 1000)) : 0;
    var body = new URLSearchParams({
      csrf: CSRF, action: 'close', ref: S.ref, agent_id: String(S.agentId),
      reason: reason, duration_secs: String(duration)
    });
    try {
      fetch('terminal_open.php', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        credentials: 'same-origin',
        keepalive: !!keepalive,
        body: body
      });
    } catch (e) { /* best-effort — the open audit stands on its own */ }
  }

  /* ── visible idle / lifetime state (the AGENT enforces both; this only mirrors) ──────────── */
  function fmtClock(secs) {
    secs = Math.max(0, secs);
    var h = Math.floor(secs / 3600), m = Math.floor((secs % 3600) / 60), s = secs % 60;
    var mm = (m < 10 ? '0' : '') + m, ss = (s < 10 ? '0' : '') + s;
    return h > 0 ? h + ':' + mm + ':' + ss : mm + ':' + ss;
  }
  function tickClocks() {
    if (!S || S.closed || !S.startedAt) return;
    var now = Date.now();
    var idleLeft = IDLE_SECS - Math.floor((now - S.lastInput) / 1000);
    var lifeLeft = MAX_AGE_SECS - Math.floor((now - S.startedAt) / 1000);
    if (idleEl) idleEl.textContent = idleLeft > 0 ? 'Idle close in ' + fmtClock(idleLeft) : 'Idle limit reached — closing…';
    if (lifeEl) lifeEl.textContent = lifeLeft > 0 ? 'Hard close in ' + fmtClock(lifeLeft) : '2-hour limit reached — closing…';
  }
  function startClocks() {
    stopClocks();
    clockTimer = setInterval(tickClocks, 1000);
    tickClocks();
  }
  function stopClocks() { if (clockTimer) { clearInterval(clockTimer); clockTimer = null; } }

  /* ── xterm lifecycle ─────────────────────────────────────────────────────────────────────── */
  var PASTE_CONFIRM_CHARS = 2000;

  function copySelection(term) {
    if (!term.hasSelection()) return false;
    var text = term.getSelection();
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      navigator.clipboard.writeText(text).then(function () {
        if (term.getSelection() === text) term.clearSelection();
        if (typeof window.mpToast === 'function') window.mpToast('Copied');
      }, function () { setStatus('Clipboard access was denied. Use the browser menu to copy.'); });
    }
    return true;
  }

  function needsPasteConfirmation(text) {
    return text.length > PASTE_CONFIRM_CHARS || /[\r\n]/.test(text);
  }

  function guardedPaste(term, text) {
    if (!text || !S || !S.sid || S.closed) return;
    if (!needsPasteConfirmation(text)) { term.paste(text); return; }
    // Each break ends a line. Only count another line if text follows the last break.
    var session = S, lines = /[\r\n]$/.test(text) ? 0 : 1, breaks = /\r\n?|\n/g;
    while (breaks.test(text)) lines++;
    var preview = text.slice(0, 500).split(/\r\n?|\n/, 5).join('\n');
    window.mpConfirm({
      title: 'Paste ' + lines + (lines === 1 ? ' line' : ' lines') + ' into the terminal?',
      body: preview.replace(/[\x00-\x08\x0b-\x1f\x7f]/g, '�') + (preview.length < text.length ? '…' : ''),
      ok: 'Paste', danger: true
    }).then(function (yes) {
      if (yes === true && S === session && !session.closed) term.paste(text);
    });
  }

  function ensureTerm() {
    if (term) return true;
    if (typeof Terminal === 'undefined' || typeof FitAddon === 'undefined') {
      setStatus('The terminal assets failed to load — reload the page.');
      return false;
    }
    term = new Terminal({
      rightClickSelectsWord: false,
      cursorBlink: true,
      scrollback: 5000,
      fontSize: 13,
      fontFamily: 'Consolas, "Cascadia Mono", ui-monospace, monospace',
      theme: { background: '#0c0c0c' }
    });
    fitAddon = new FitAddon.FitAddon();
    term.loadAddon(fitAddon);
    term.open(screenEl);
    term.attachCustomKeyEventHandler(function (event) {
      if (event.type !== 'keydown' || !event.ctrlKey || event.altKey || event.metaKey) return true;
      var key = event.key.toLowerCase();
      if (key === 'v') return false; // Leave the browser's native paste shortcut intact.
      if (key !== 'c' || !copySelection(term)) return true;
      if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') event.preventDefault();
      return false;
    });
    // xterm consumes paste on its textarea and element before the event can bubble here.
    screenEl.addEventListener('paste', function (event) {
      var text = event.clipboardData && event.clipboardData.getData('text/plain');
      if (!text || !needsPasteConfirmation(text)) return;
      event.preventDefault();
      event.stopPropagation();
      guardedPaste(term, text);
    }, true);
    screenEl.addEventListener('contextmenu', function (event) {
      if (event.shiftKey || !navigator.clipboard) return;
      if (term.hasSelection()) {
        if (typeof navigator.clipboard.writeText === 'function') {
          event.preventDefault();
          copySelection(term);
        }
        return;
      }
      if (typeof navigator.clipboard.readText !== 'function') return;
      event.preventDefault();
      var session = S;
      navigator.clipboard.readText().then(function (text) {
        if (S === session) guardedPaste(term, text);
      }, function () { setStatus('Clipboard access was denied. Use Ctrl+V or Shift+right-click to paste.'); });
    }, true);
    term.onData(function (s) {
      if (!S || S.closed || !S.sid) return;
      send('term_in', { sid: S.sid, data: bytesToB64(encodeInput(s)) });
      S.lastInput = Date.now();
    });
    if (typeof ResizeObserver !== 'undefined') {
      new ResizeObserver(function () {
        if (resizeTimer) clearTimeout(resizeTimer);
        resizeTimer = setTimeout(fitAndAnnounce, 120);
      }).observe(screenEl);
    }
    return true;
  }
  function fitAndAnnounce() {
    if (!term || !fitAddon || sessionCard.hidden) return;
    try { fitAddon.fit(); } catch (e) { return; }
    if (!S || S.closed || !S.sid) return;
    if (term.cols !== lastSentCols || term.rows !== lastSentRows) {
      lastSentCols = term.cols; lastSentRows = term.rows;
      send('term_resize', { sid: S.sid, cols: term.cols, rows: term.rows });
    }
  }

  /* ── session end (every path funnels here; idempotent) ───────────────────────────────────── */
  function endSession(stateText, statusText, auditReason) {
    if (!S) return;
    if (!S.closed) {
      S.closed = true;
      try { if (S.ws && S.ws.readyState <= 1) S.ws.close(1000); } catch (e) {}
    }
    stopClocks();
    setState(stateText);
    setStatus(statusText);
    if (idleEl) idleEl.textContent = 'Session ended';
    if (lifeEl) lifeEl.textContent = 'reopen starts a new session';
    auditClose(auditReason, false);
    setButtonsDisabled(false);
    var dead = S;
    S = null;
    if (dead.ws) { dead.ws.onopen = dead.ws.onmessage = dead.ws.onclose = dead.ws.onerror = null; }
  }

  function userClose() {
    if (!S) { sessionCard.hidden = true; return; }
    endSession('closed', closeReasonText('user_close'), 'user_close');
  }

  /* ── the wire ────────────────────────────────────────────────────────────────────────────── */
  function connect(openResp) {
    var ws;
    try {
      ws = new WebSocket(openResp.ws_url, 'milepost.v1');
    } catch (e) {
      endSession('error', 'Could not open the secure channel to the real-time backend.', 'error');
      return;
    }
    S.ws = ws;
    setStatus('Channel open — presenting the session ticket…');

    ws.onopen = function () {
      ws.send(frame('term_hello', { ticket: openResp.ticket }));   // first frame, never in the URL
    };
    ws.onmessage = function (ev) {
      if (!S || S.ws !== ws) return;
      var m;
      try { m = JSON.parse(String(ev.data)); } catch (e) { return; }
      if (!m || typeof m.t !== 'string' || !m.d) return;
      var d = m.d;
      if (m.t === 'term_ready') {
        S.sid = String(d.sid || '');
        S.startedAt = Date.now();
        S.lastInput = Date.now();
        term.reset();
        if (d.cols > 0 && d.rows > 0 && (d.cols !== term.cols || d.rows !== term.rows)) {
          try { term.resize(d.cols, d.rows); } catch (e) {}
        }
        lastSentCols = term.cols; lastSentRows = term.rows;
        setState('live');
        setStatus('');
        startClocks();
        try { term.focus(); } catch (e) {}
        return;
      }
      if (m.t === 'term_out') {
        if (!S.sid || d.sid !== S.sid || typeof d.data !== 'string') return;
        term.write(b64ToBytes(d.data));
        return;
      }
      if (m.t === 'term_close') {
        if (S.sid && d.sid && d.sid !== S.sid) return;   // a session this browser doesn't own
        var reason = String(d.reason || 'error').replace(/[^a-z_]/g, '') || 'error';
        endSession('closed', closeReasonText(reason, typeof d.exit_code === 'number' ? d.exit_code : null), reason);
        return;
      }
      if (m.t === 'error') {
        setStatus('Backend: ' + String(d.msg || d.code || 'error').slice(0, 200));
        return;
      }
      // Unknown t values are ignored (PROTOCOL §3 forward-compatibility).
    };
    ws.onclose = function (ev) {
      if (!S || S.ws !== ws || S.closed) return;          // already ended through another path
      var text = closeCodeText(ev.code);
      endSession('closed', text, auditReasonFromCode(ev.code));
    };
    ws.onerror = function () { /* onclose follows and reports honestly */ };
  }

  /* ── open ────────────────────────────────────────────────────────────────────────────────── */
  // The typed confirmation, in the shared in-page dialog (assets/js/confirm.js). terminal_open.php checks
  // the typed name again and refuses a mismatch, so this only asks.
  function askThenOpen(agentId, name, platform) {
    if (S || typeof window.mpConfirm !== 'function') return;
    window.mpConfirm({
      title: 'Open the admin shell on ' + name + '?',
      body: platform === 'linux' ? 'This opens a root shell on this Linux computer. Commands have full control of the computer.'
        : 'This opens PowerShell as SYSTEM. Commands have full control of the computer.',
      ok: 'Open admin shell',
      danger: true,
      field: { label: 'Type the computer name to continue', value: '' }
    }).then(function (typed) {
      if (typeof typed !== 'string') return;
      openSession(agentId, name, typed, platform);
    });
  }

  function openSession(agentId, name, typed, platform) {
    if (S) return;
    sessionCard.hidden = false;
    deviceEl.textContent = name;
    setState('connecting');
    setButtonsDisabled(true);
    if (!ensureTerm()) { setButtonsDisabled(false); return; }
    term.reset();
    fitAndAnnounceSilent();
    var cols = term.cols || 80, rows = term.rows || 24;
    setStatus('Requesting authorization…');

    S = { agentId: agentId, mode: 'system', platform: platform, ref: '', ws: null, sid: '', startedAt: 0, lastInput: 0, closed: false, closeAudited: false };
    fetch('terminal_open.php', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      credentials: 'same-origin',
      body: new URLSearchParams({ csrf: CSRF, action: 'open', mode: S.mode, confirm: typed, agent_id: String(agentId), cols: String(cols), rows: String(rows) })
    })
      .then(function (r) { return r.json(); })
      .then(function (d) {
        if (!S || S.closed) return;
        if (!d || !d.ok) {
          var msg = (d && d.error) ? String(d.error) : 'The session could not be opened.';
          endSession('error', msg, 'error');
          return;
        }
        S.ref = typeof d.session_ref === 'string' ? d.session_ref : '';   // names this session when its close is recorded
        connect(d);
      })
      .catch(function () {
        if (!S || S.closed) return;
        endSession('error', 'The authorization request failed — the portal session may have expired. Reload and try again.', 'error');
      });
  }
  function fitAndAnnounceSilent() {
    if (!term || !fitAddon) return;
    try { fitAddon.fit(); } catch (e) {}
  }

  /* ── wiring ──────────────────────────────────────────────────────────────────────────────── */
  var openBtns = root.querySelectorAll('[data-term-open]');
  for (var i = 0; i < openBtns.length; i++) {
    (function (btn) {
      btn.addEventListener('click', function () {
        askThenOpen(parseInt(btn.getAttribute('data-term-open'), 10), btn.getAttribute('data-name') || 'device', btn.getAttribute('data-platform'));
      });
    })(openBtns[i]);
  }
  if (closeBtn) closeBtn.addEventListener('click', userClose);
  window.addEventListener('pagehide', function () {
    if (S && !S.closed) {
      try { if (S.ws) S.ws.close(1000); } catch (e) {}
      auditClose('user_close', true);                    // keepalive — best effort on unload
      S.closed = true;
    }
  });
})();
