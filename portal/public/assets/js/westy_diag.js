/* Milepost — Phase 6.3: Westy Remote Diagnostics session driver (spec docs/PHASE_6_3_WESTY_DIAGNOSTICS.md §4).
 *
 * The ONLY network call this file makes is POST api/assistant_diag.php (actions start / poll /
 * approve / deny / abort / followup). Nothing is stored in the browser: the session lives
 * server-side in westy_diag_sessions / westy_diag_probes / westy_diag_followups, so a refresh
 * RESUMES by polling ?session=NNN rather than reconstructing from local state — an approval card
 * that survived in browser storage could be approved against a stale script, which is exactly the
 * failure spec §4 step 4 rules out.
 *
 * The per-action approval card shows the EXACT script body (textContent, never innerHTML — a
 * script must render as text, never as markup) and posts the script's sha256 back; the server
 * re-validates the hash, so a script mutated after display cannot be approved. Westy never acts
 * from this file on its own: approve/deny/abort/followup fire only from the human's own click, and
 * the exact Approve and run button is the deliberate approval action. Follow-ups
 * (spec §10) are answers from the closed session's evidence — they never dispatch work. */
(function () {
  'use strict';
  var root = document.getElementById('westy-diag');
  if (!root) return;

  var startCard = document.getElementById('wd-start-card');
  var startForm = document.getElementById('wd-start-form');
  var agentSel = document.getElementById('wd-agent');
  var problemIn = document.getElementById('wd-problem');
  var startBtn = document.getElementById('wd-start');
  var sessionCard = document.getElementById('wd-session-card');
  var statusTag = document.getElementById('wd-status');
  var agentLine = document.getElementById('wd-agent-line');
  var feed = document.getElementById('wd-feed');
  var approvalSlot = document.getElementById('wd-approval');
  var reportSlot = document.getElementById('wd-report');
  var memorySlot = document.getElementById('wd-memory');
  var memoryShown = '';   // what the memory test card shows, so a check-in does not draw it again under a click
  var memoryOpen = false;
  var memoryState = '';   // the state the memory card last showed: the card only "arrives" when it changes
  var approvalShown = 0;  // the approval last shown: the card is drawn again at every check-in, it arrives once
  var actionErr = document.getElementById('wd-action-err');
  var actionErrProbe = 0;   // the approval the message is about; 0 = Stop
  var abortBtn = document.getElementById('wd-abort');
  var resumeIn = document.getElementById('wd-resume');
  var levelSel = document.getElementById('wd-level');
  var yoloBanner = document.getElementById('wd-yolo-banner');
  var startErr = document.getElementById('wd-start-err');
  var workflowStatus = document.getElementById('wd-workflow-status');
  var alertId = parseInt(root.getAttribute('data-alert') || '0', 10) || 0;
  var workflowMode = root.getAttribute('data-workflow') === '1';
  var readOnly = root.getAttribute('data-readonly') === '1';
  var followupsWrap = document.getElementById('wd-followups');
  var followupFeed = document.getElementById('wd-followup-feed');
  var followupForm = document.getElementById('wd-followup-form');
  var followupQ = document.getElementById('wd-followup-q');
  var followupSend = document.getElementById('wd-followup-send');
  var followupLeft = document.getElementById('wd-followup-left');
  var followupErr = document.getElementById('wd-followup-err');
  /* The follow-ups migration flag comes from the SERVER-rendered page (root data-followups), never
   * from a guess: when it is absent the composer stays hidden and the API would refuse anyway. */
  var followupsEnabled = (root.getAttribute('data-followups') || '') === '1';

  var sessionId = parseInt(root.getAttribute('data-session') || '0', 10) || 0;
  var timer = null;
  var acting = 0;        // clicks still waiting for their answer; no check-in redraws the page under them
  var stopped = false;   // terminal status reached, or the server said stop — polling halts

  var STATUS_LABEL = {
    active: 'working', awaiting_approval: 'needs your approval',
    done: 'report ready', aborted: 'stopped', error: 'needs a technician'
  };
  var STATUS_CLASS = {
    active: 'tag-running', awaiting_approval: 'tag-queued',
    done: 'tag-done', aborted: 'tag-error', error: 'tag-error'
  };
  var CLASS_LABEL = { read_only: 'read-only', mutating: 'may change the device', unknown: 'unverified — treated as mutating' };
  var DECISION_LABEL = { auto: 'authorized automatically', approved: 'you approved', denied: 'you denied', pending: 'waiting on you' };
  var EXECUTION_LABEL = {
    queued: 'queued', running: 'start recorded', done: 'completed', error: 'reported error',
    expired: 'expired — no confirmed completion', unknown: 'execution outcome unknown', unavailable: 'execution record unavailable'
  };

  function el(tag, cls, text) {
    var d = document.createElement(tag);
    if (cls) d.className = cls;
    if (text !== undefined && text !== null) d.textContent = text;
    return d;
  }

  /* Small line pictures, drawn here so no file or library is needed. Fixed shapes only: never server text. */
  var SVG_NS = 'http://www.w3.org/2000/svg';
  var ICONS = {
    ram: ['M3 7.5h18v8.5H3z', 'M6.5 10.25h2.5v3H6.5zM10.75 10.25h2.5v3h-2.5zM15 10.25h2.5v3H15z', 'M6 16v2M9 16v2M12 16v2M15 16v2M18 16v2'],
    restart: ['M19.5 12a7.5 7.5 0 1 1-2.2-5.3', 'M17.5 3v4h-4'],
    found: ['M10.5 4.5a6 6 0 1 0 0 12a6 6 0 0 0 0-12z', 'M15 15l4.5 4.5', 'M8 10.6l1.8 1.8l3-3.2'],
    alert: ['M12 4.5l8.5 15h-17z', 'M12 10v4', 'M12 16.9v.01'],
    none: ['M12 3.5a8.5 8.5 0 1 0 0 17a8.5 8.5 0 0 0 0-17z', 'M8 12h8'],
    script: ['M4.5 5.5h15a1 1 0 0 1 1 1v11a1 1 0 0 1-1 1h-15a1 1 0 0 1-1-1v-11a1 1 0 0 1 1-1z', 'M7.5 10l2.5 2.2l-2.5 2.3', 'M12.5 14.5h4']
  };
  function icon(name) {
    var s = document.createElementNS(SVG_NS, 'svg');
    s.setAttribute('class', 'mp-ico');
    s.setAttribute('viewBox', '0 0 24 24');
    s.setAttribute('aria-hidden', 'true');
    s.setAttribute('focusable', 'false');
    ICONS[name].forEach(function (d) {
      var p = document.createElementNS(SVG_NS, 'path');
      p.setAttribute('d', d);
      p.setAttribute('pathLength', '1');   // lets the result picture be drawn in (approval.css)
      s.appendChild(p);
    });
    return s;
  }

  /* How each state of the memory test looks. done = steps finished, now = the next one is in progress.
   * There is no "done" where Milepost can not know how far it got. */
  var MEMORY_STEPS = ['Schedule', 'Restart', 'Result'];
  var MEMORY_LOOK = {
    sending: { kind: 'work', icon: 'ram', done: 0, now: true },
    checking: { kind: 'work', icon: 'ram', done: 0, now: true },
    waiting: { kind: 'wait', icon: 'restart', done: 1, now: true },
    reading: { kind: 'work', icon: 'ram', done: 2, now: true },
    canceling: { kind: 'work', icon: 'ram' },
    passed: { kind: 'clear', icon: 'found', done: 3 },
    errors: { kind: 'errors', icon: 'alert', done: 3, bad: true },
    stopped: { kind: 'none', icon: 'none', done: 2 },
    incomplete: { kind: 'none', icon: 'none', done: 2 },
    not_found: { kind: 'none', icon: 'none', done: 2 }
  };
  var MEMORY_OVER = { kind: 'none', icon: 'none' };   // expired, canceled, not scheduled, no longer followed

  /* One POST helper. A deliberate error answer is JSON; an edge/proxy error page is not — a
   * non-JSON reply means "answered but unavailable", NEVER "you are offline" (field lesson
   * 2026-07-29, same contract as westy.js). */
  function post(action, params) {
    var body = new URLSearchParams();
    body.set('csrf', root.getAttribute('data-csrf') || '');
    body.set('action', action);
    Object.keys(params || {}).forEach(function (k) { body.set(k, String(params[k])); });
    return fetch('api/assistant_diag.php', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: body.toString(),
      credentials: 'same-origin'
    }).then(function (r) {
      return r.json().then(function (j) { return { http: r.status, j: j }; },
        function () { return { http: r.status, j: null }; });
    });
  }

  function showError(msg, slot) {
    var target = slot || approvalSlot;
    target.innerHTML = '';
    target.appendChild(el('div', 'alert', msg));
  }

  /* A click can wait a few seconds for Westy's background work. The button says so until its answer is here. */
  function waitOn(button, label) {
    var was = button.textContent;
    acting++;
    button.disabled = true;
    button.setAttribute('aria-busy', 'true');   // approval.css draws the turning ring from this
    button.textContent = label;
    return function () { acting--; button.disabled = false; button.removeAttribute('aria-busy'); button.textContent = was; };
  }

  /* An answer to Approve, Decline or Stop. It never replaces the approval card: the person still needs it. */
  function showActionError(msg, probeId) {
    showError(msg, actionErr);
    actionErrProbe = probeId || 0;
  }

  function renderProbe(p) {
    var turn = el('div', 'wd-turn');
    turn.appendChild(el('div', 'wd-hypothesis',
      'Probe ' + (p.seq || '?') + ' — Westy’s hypothesis: ' + (p.hypothesis || '')));
    if (p.explanation) turn.appendChild(el('div', 'muted small', p.explanation));
    if (p.script) {
      var det = el('details', 'wd-script');
      det.appendChild(el('summary', null, 'The exact probe script'));
      var pre = el('pre', 'mp-code');
      pre.appendChild(el('code', null, p.script));
      det.appendChild(pre);
      turn.appendChild(det);
    }
    var tags = el('div', 'wd-tags');
    if (p.class) {
      var cls = el('span', 'tag ' + (p.class === 'read_only' ? 'tag-done' : 'tag-sev-warning'),
        CLASS_LABEL[p.class] || p.class);
      tags.appendChild(cls);
    }
    if (p.decision) tags.appendChild(el('span', 'tag', DECISION_LABEL[p.decision] || p.decision));
    if (p.execution) {
      var execution = p.execution;
      var outcome = EXECUTION_LABEL[execution.status] || 'execution outcome unknown';
      if (execution.found_nothing) outcome = 'completed · nothing found';
      else if (typeof execution.exit_code === 'number') outcome += ' · exit ' + execution.exit_code;
      tags.appendChild(el('span', 'tag', outcome));
    }
    turn.appendChild(tags);
    if (p.result_excerpt) {
      turn.appendChild(el('div', 'wd-result-label muted small', 'Result (excerpt):'));
      turn.appendChild(el('pre', 'mp-code wd-result', p.result_excerpt));
    }
    return turn;
  }

  /* The per-action approval card (spec §4): exact script body, approve/deny. Approve carries the
   * displayed script's sha256 — the server refuses if the stored script differs. */
  function renderApproval(pend) {
    approvalSlot.innerHTML = '';
    // The one approval card (assets/css/approval.css), the same as on the alert queue page.
    var card = el('div', 'card danger wd-approval-card mp-approval');
    // The card is drawn again at every check-in. It only arrives once for each approval.
    if (approvalShown !== pend.probe_id) { card.classList.add('is-new'); approvalShown = pend.probe_id; }
    var head = el('div', 'mp-approval-head mp-approval-head-pic');
    var pic = el('span', 'mp-approval-ico');
    pic.appendChild(icon('script'));
    head.appendChild(pic);
    var headline = el('div', 'mp-approval-headline');
    headline.appendChild(el('span', 'tag tag-queued', 'Needs your approval'));
    headline.appendChild(el('h3', null,
      pend.memory_test ? 'Westy wants to schedule a memory test' : pend.class === 'read_only' ? 'Westy wants your approval for this check' : pend.class === 'unknown'
        ? 'Westy wants to run a script it could not prove is read-only'
        : 'Westy wants to run a script that changes this computer'));
    head.appendChild(headline);
    card.appendChild(head);
    if (pend.hypothesis || pend.explanation) {
      var facts = el('dl');
      if (pend.hypothesis) { facts.appendChild(el('dt', null, 'Why')); facts.appendChild(el('dd', null, pend.hypothesis)); }
      if (pend.explanation) { facts.appendChild(el('dt', null, 'What happens')); facts.appendChild(el('dd', null, pend.explanation)); }
      card.appendChild(facts);
    }
    card.appendChild(el('p', 'muted small',
      'The exact script is below. Approving runs exactly this script, once, as you, and the run appears in the computer’s job history.'));
    var pre = el('pre', 'mp-code');
    pre.appendChild(el('code', null, pend.script || ''));
    pre.tabIndex = 0;   // a long script scrolls in its own box: the keyboard must reach it
    pre.setAttribute('aria-label', 'The exact script');
    card.appendChild(pre);

    var row = el('div', 'westy-card-actions mp-approval-actions');
    var approve = el('button', 'btn-primary', pend.memory_test ? 'Approve and schedule' : 'Approve and run');
    approve.type = 'button';
    var deny = el('button', 'btn-ghost', 'Decline');
    deny.type = 'button';
    approve.addEventListener('click', function () {
      actionErr.textContent = '';
      var answered = waitOn(approve, 'Approving…');
      deny.disabled = true;
      post('approve', {
        session_id: sessionId, probe_id: pend.probe_id, script_sha256: pend.script_sha256
      }).then(function (res) {
        answered(); deny.disabled = false;
        if (res.http === 200 && res.j && res.j.ok) { render(res.j); pollSoon(0); }
        else showActionError((res.j && res.j.error) ? res.j.error : 'Approve did not go through. Try again.', pend.probe_id);
      }, function () {
        answered(); deny.disabled = false;
        showActionError('Westy could not reach Milepost — check your connection and try again.', pend.probe_id);
      });
    });
    deny.addEventListener('click', function () {
      actionErr.textContent = '';
      var answered = waitOn(deny, 'Declining…');
      approve.disabled = true;
      post('deny', { session_id: sessionId, probe_id: pend.probe_id }).then(function (res) {
        answered(); approve.disabled = false;
        if (res.http === 200 && res.j && res.j.ok) { render(res.j); pollSoon(0); }
        else showActionError((res.j && res.j.error) ? res.j.error : 'Decline did not go through. Try again.', pend.probe_id);
      }, function () {
        answered(); approve.disabled = false;
        showActionError('Westy could not reach Milepost — check your connection and try again.', pend.probe_id);
      });
    });
    row.appendChild(approve);
    row.appendChild(deny);
    card.appendChild(row);
    approvalSlot.appendChild(card);
  }

  /* The Windows memory test of this session: where it stands, then the result. The server writes the words. */
  function renderMemory(m) {
    var now = JSON.stringify(m || null);
    memoryOpen = !!m && m.step !== 'ended';
    if (now === memoryShown) return;
    memoryShown = now;
    var hadFocus = memorySlot.contains(document.activeElement);
    memorySlot.innerHTML = '';
    if (!m) { memoryState = ''; return; }
    var card = el('div', 'card wd-memory-card');
    card.dataset.outcome = m.outcome || m.step;
    var look = MEMORY_LOOK[card.dataset.outcome] || MEMORY_OVER;
    card.dataset.look = look.kind;
    if (card.dataset.outcome !== memoryState) card.classList.add('is-new');
    memoryState = card.dataset.outcome;
    var head = el('div', 'wd-memory-head');
    var tile = el('span', 'wd-memory-tile');
    tile.appendChild(icon(look.icon));
    head.appendChild(tile);
    var words = el('div', 'wd-memory-words');
    var title = el('h3', null, m.title);
    words.appendChild(title);
    words.appendChild(el('p', null, m.text));
    head.appendChild(words);
    card.appendChild(head);
    // The three steps, only where it is known how far the test got.
    if (typeof look.done === 'number') {
      var track = el('ol', 'wd-memory-track');
      track.setAttribute('aria-label', 'Steps of the memory test');
      MEMORY_STEPS.forEach(function (name, i) {
        var state = i < look.done ? 'done' : (i === look.done && look.now) ? 'now' : 'off';
        var step = el('li', 'is-' + state + (look.bad && i === 2 ? ' is-bad' : ''), name);
        step.appendChild(el('span', 'sr-only', state === 'done' ? ', done' : state === 'now' ? ', in progress' : ', not reached'));
        track.appendChild(step);
      });
      card.appendChild(track);
    }
    var facts = el('dl', 'wd-memory-times');
    [['Approved', m.scheduled_at], ['Canceled if not restarted by', m.cancels_at], ['Ended', m.ended_at]].forEach(function (pair) {
      if (!pair[1]) return;
      facts.appendChild(el('dt', null, pair[0]));
      facts.appendChild(el('dd', null, new Date(pair[1]).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' })));
    });
    if (facts.childNodes.length) card.appendChild(facts);
    if (m.can_cancel) {
      var err = el('div'); err.setAttribute('role', 'alert');
      var actions = el('div', 'wd-memory-actions');
      var cancel = el('button', 'btn-sm btn-ghost', 'Cancel the memory test');
      cancel.type = 'button';
      cancel.addEventListener('click', function () {
        err.textContent = '';
        var answered = waitOn(cancel, 'Canceling…');
        post('memory_test_cancel', { session_id: sessionId, memory_test_id: m.id }).then(function (res) {
          answered();
          if (res.http === 200 && res.j && res.j.ok) { renderMemory(res.j.memory_test); pollMemory(); }
          else showError((res.j && res.j.error) ? res.j.error : 'Cancel did not go through. Try again.', err);
        }, function () {
          answered();
          showError('Westy could not reach Milepost — check your connection and try again.', err);
        });
      });
      actions.appendChild(cancel);
      card.appendChild(actions);
      card.appendChild(err);
    }
    memorySlot.appendChild(card);
    // The button that had the focus is gone with the old card, so the new title takes it, without a jump.
    if (hadFocus) { title.tabIndex = -1; title.focus({ preventScroll: true }); }
  }

  /* The case can be over long before somebody restarts the computer. Then only this card is kept up to date. */
  function pollMemory() {
    if (!stopped || !memoryOpen || !sessionId) return;
    if (timer) clearTimeout(timer);
    timer = setTimeout(function () {
      if (acting) { pollMemory(); return; }
      post('snapshot', { session_id: sessionId }).then(function (res) {
        if (res.http === 200 && res.j && res.j.ok && !acting) renderMemory(res.j.memory_test);
        if (res.http === 200 || res.http >= 500) pollMemory();
      }, pollMemory);
    }, 30000);
  }

  function renderReport(text, inconclusive) {
    reportSlot.innerHTML = '';
    var card = el('div', 'card wd-report-card');
    card.appendChild(el('h3', null, 'Westy’s report'));
    card.appendChild(el('div', 'wd-report-body', text));
    card.appendChild(el('p', 'muted small',
      inconclusive
        ? 'The report is saved, but these checks did not all return a successful result. These diagnostic results do not establish whether a repair or recovery occurred.'
        : workflowMode
        ? 'Review the recorded checks and approved changes above. Safeharbor closes only after fresh monitoring verifies recovery; billing is reviewed in Coastmark.'
        : 'Review the recorded checks, changes and remaining issues above. Completed commands alone do not prove that the problem is fixed.'));
    reportSlot.appendChild(card);
  }

  /* One follow-up Q&A card (spec §10). Question and answer render via textContent — the answer is
   * provider text, never markup. */
  function renderFollowup(f) {
    var turn = el('div', 'wd-turn wd-followup-turn');
    turn.appendChild(el('div', 'wd-followup-q-line', 'You asked: ' + (f.question || '')));
    turn.appendChild(el('div', 'wd-report-body', f.answer || ''));
    return turn;
  }

  function render(j) {
    if (j.workflow) workflowMode = true;
    var inconclusive = j.status === 'done' && j.diagnostic_outcome === 'inconclusive';
    if (j.status) {
      statusTag.textContent = inconclusive ? 'diagnosis inconclusive' : (STATUS_LABEL[j.status] || j.status);
      statusTag.className = 'tag ' + (inconclusive ? 'tag-sev-warning' : (STATUS_CLASS[j.status] || ''));
    }
    if (j.agent && j.agent.name) agentLine.textContent = 'Diagnosing: ' + j.agent.name;
    if (j.permission) {
      yoloBanner.hidden = !!j.workflow || workflowMode || j.permission !== 'yolo';
      if (levelSel && levelSel.value !== j.permission) levelSel.value = j.permission;
    }
    feed.innerHTML = '';
    var probes = Array.isArray(j.probes) ? j.probes : [];
    for (var i = 0; i < probes.length; i++) feed.appendChild(renderProbe(probes[i]));
    if (!probes.length && j.status === 'active') {
      feed.appendChild(el('p', 'muted small', 'Westy is forming its first hypothesis…'));
    }
    if (j.pending) renderApproval(j.pending); else approvalSlot.innerHTML = '';
    renderMemory(j.memory_test);
    if (j.report) renderReport(j.report, inconclusive); else reportSlot.innerHTML = '';
    var claimRefused = j.workflow && (j.workflow.state === 'ticket_handled' || j.workflow.state === 'claim_conflict');
    if (workflowStatus) {
      workflowStatus.textContent = '';
      if (j.workflow) {
        var w = j.workflow;
        var labels = {
          unclaimed: 'Waiting for Safeharbor to confirm the ticket.',
          ticket_handled: 'Safeharbor did not give this ticket to Westy. The ticket is already closed, or a person or another Westy case has it. Westy did not start work on this alert.',
          claim_conflict: "Safeharbor refused Westy's ticket claim because its records for this alert do not match Milepost's. An administrator needs to check the ticket and the client link in Safeharbor. Westy did not start work on this alert.",
          retired: 'This is a historical handoff retired by an administrator. It is not a new diagnosis. No repair or recovery is claimed.',
          reset: 'This is saved history from a ticket handoff reset. Original session evidence is retained. No repair or recovery is claimed.',
          continued: 'This is saved history. The same ticket continued in a new session after an assignee grant. These old commands were never dispatched. No repair or recovery is claimed.',
          working: inconclusive
            ? 'Diagnostic report is inconclusive. These checks do not verify a repair or recovery. Review the saved checks below.'
            : j.status === 'done'
              ? (j.diagnostic_outcome === 'completed' ? 'Report ready. Waiting for fresh monitoring to verify recovery.' : 'Report ready. Recovery has not been verified.')
              : 'Westy owns the Safeharbor ticket.',
          needs_human: 'A technician needs to continue this ticket. Westy sends no new commands; a command already sent may finish.',
          human_owned: 'A technician took over this ticket. Westy sends no new commands; a command already sent may finish.',
          closed_no_action: 'The read-only check found that the service is available on demand. Safeharbor closed the ticket without a repair charge.',
          closed_self_recovered: 'The alert cleared on its own. Westy changed nothing and Safeharbor closed the ticket without a repair charge.',
          resolved: 'Monitoring verified recovery and Safeharbor closed the ticket. Review approved time and billing in Coastmark.'
        };
        workflowStatus.appendChild(el('p', 'alert alert-info', !claimRefused && w.needs_operator
          ? 'The ticket handoff needs an administrator. No new command will run until it is reconciled.'
          : (labels[w.state] || 'Ticket status unavailable.')));
        workflowStatus.appendChild(el('p', 'muted small', w.approval_policy));
        if (w.ticket_url && /^https:\/\/safeharbor\.8westit\.com\/ticket\.php\?id=[1-9][0-9]*$/.test(w.ticket_url)) {
          var ticketLink = el('a', 'btn-sm btn-ghost', 'Open Safeharbor ticket');
          ticketLink.href = w.ticket_url;
          workflowStatus.appendChild(ticketLink);
        }
        if (w.state === 'needs_human' || w.state === 'human_owned' || w.state === 'resolved' || w.state === 'closed_no_action' || w.state === 'closed_self_recovered' || w.needs_operator) {
          approvalSlot.textContent = '';
        }
      }
    }
    /* Follow-ups (spec §10): the Q&A ledger re-renders from EVERY snapshot, so a refresh over
     * ?session=NNN restores the conversation. The composer opens only on a done session with the
     * migration live, and closes itself when the per-session budget is spent. */
    var fus = Array.isArray(j.followups) ? j.followups : [];
    followupFeed.innerHTML = '';
    for (var fi = 0; fi < fus.length; fi++) followupFeed.appendChild(renderFollowup(fus[fi]));
    var showFollowups = followupsEnabled && j.status === 'done';
    followupsWrap.hidden = readOnly || !showFollowups;
    if (showFollowups) {
      var left = (typeof j.followups_left === 'number') ? j.followups_left : null;
      var spent = (left !== null && left <= 0);
      followupSend.disabled = spent;
      followupQ.disabled = spent;
      followupLeft.textContent = left === null ? '' :
        (left > 0 ? left + ' follow-up' + (left === 1 ? '' : 's') + ' left in this session.'
                  : 'This session’s follow-up budget is spent — start a new session to keep investigating.');
    }
    var terminal = (j.status === 'done' || j.status === 'aborted' || j.status === 'error');
    abortBtn.hidden = readOnly || terminal;
    // The message goes when what it was about is over.
    if (terminal || (actionErrProbe && (!j.pending || j.pending.probe_id !== actionErrProbe))) actionErr.textContent = '';
    if (j.status === 'aborted') {
      feed.appendChild(el('p', 'muted small',
        'Session stopped. A command already sent may finish; Westy will send no new commands.'));
    }
    if (claimRefused) approvalSlot.textContent = '';
    else if (j.status === 'error' && j.error) showError(j.error);
    if (terminal) stopped = !(j.workflow && !j.workflow.needs_operator
      && (j.workflow.handoff_pending || j.workflow.state === 'working' || j.workflow.state === 'unclaimed'));
    pollMemory();
  }

  function pollSoon(ms) {
    if (stopped || !sessionId) return;
    if (timer) clearTimeout(timer);
    timer = setTimeout(poll, ms === undefined ? 2500 : ms);
  }

  function poll() {
    if (stopped || !sessionId) return;
    if (acting) { pollSoon(); return; }
    var params = { session_id: sessionId };
    (readOnly ? post('snapshot', params) : post('poll', params)).then(function (res) {
      if (res.http === 200 && res.j && res.j.ok) {
        if (!acting) render(res.j);
        pollSoon();
        return;
      }
      /* Westy's own background work holds the session for a moment. Nothing was refused: come back. */
      if (res.http === 409 && res.j && res.j.reason === 'busy') { pollSoon(); return; }
      /* A refused poll (403 stale assistant approval, 404 unknown session, a 429 breather) is a
       * stop, not a retry loop — the reason is shown and a refresh resumes from server state. */
      stopped = true;
      showError((res.j && res.j.error) ? res.j.error : 'Westy is unavailable right now — try refreshing to resume the session.');
    }).catch(function () {
      stopped = true;
      showError('Westy could not reach Milepost — check your connection, then refresh to resume the session.');
    });
  }

  function enterSession(id) {
    sessionId = id;
    stopped = false;
    startCard.hidden = true;
    sessionCard.hidden = false;
    if (resumeIn) resumeIn.value = String(id);
    try {
      if (window.history && history.replaceState) {
        history.replaceState(null, '', 'westy_diag.php?session=' + id);
      }
    } catch (e) {}
  }

  startForm.addEventListener('submit', function (ev) {
    ev.preventDefault();
    var agentId = parseInt(agentSel.value || '0', 10) || 0;
    var problem = (problemIn.value || '').trim();
    if (!agentId || !problem) return;
    startErr.textContent = '';
    var answered = waitOn(startBtn, 'Starting…');
    post('start', { agent_id: agentId, problem: problem, alert_id: alertId }).then(function (res) {
      answered();
      if (res.http === 200 && res.j && res.j.ok && res.j.session_id) {
        enterSession(parseInt(res.j.session_id, 10));
        render(res.j);
        pollSoon();
        return;
      }
      showError((res.j && res.j.error) ? res.j.error : 'Westy is unavailable right now — try again in a minute.', startErr);
      if (res.http === 409 && res.j && Number.isSafeInteger(res.j.historical_session_id) && res.j.historical_session_id > 0) {
        var historyLink = el('a', '', 'View the historical session');
        historyLink.href = '/westy_diag.php?session=' + res.j.historical_session_id;
        startErr.appendChild(document.createTextNode(' ')); startErr.appendChild(historyLink);
      }
    }, function () {
      answered();
      showError('Westy could not reach Milepost — check your connection and try again.', startErr);
    });
  });

  abortBtn.addEventListener('click', function () {
    if (!sessionId) return;
    actionErr.textContent = '';
    var answered = waitOn(abortBtn, 'Stopping…');
    post('abort', { session_id: sessionId }).then(function (res) {
      answered();
      if (res.http === 200 && res.j && res.j.ok) { stopped = true; render(res.j); }
      else showActionError((res.j && res.j.error) ? res.j.error : 'Stop did not go through. Try again.');
    }, function () {
      answered();
      showActionError('Westy could not reach Milepost — check your connection and try again.');
    });
  });

  /* Follow-up ask (spec §10): human-initiated only, on done sessions. The answer arrives as a
   * normal snapshot and renders through the same single path as every other action. */
  followupForm.addEventListener('submit', function (ev) {
    ev.preventDefault();
    var q = (followupQ.value || '').trim();
    if (!q || !sessionId) return;
    followupErr.textContent = '';
    var answered = waitOn(followupSend, 'Asking…');
    post('followup', { session_id: sessionId, question: q }).then(function (res) {
      answered();
      if (res.http === 200 && res.j && res.j.ok) { followupQ.value = ''; render(res.j); }
      else showError((res.j && res.j.error) ? res.j.error : 'That follow-up did not go through — try again.', followupErr);
    }, function () {
      answered();
      showError('Westy could not reach Milepost — check your connection and try again.', followupErr);
    });
  });

  /* Resume: the page renders with data-session when reloaded mid-session (or after the inline
   * permission flip's POST-redirect). The server holds all state; we just re-attach the poll. */
  if (sessionId > 0) {
    sessionCard.hidden = false;
    startCard.hidden = true;
    pollSoon(0);
  }
})();
