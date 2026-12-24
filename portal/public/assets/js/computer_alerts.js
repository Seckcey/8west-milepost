/* Open alerts on this computer.
 *
 * The block at the top of the Activity panel on the computer page (agent.php) and of the Activity tab on
 * the Mac and Linux page (native_device.php). It closes an alert where the fix happens.
 *
 * - Reads alerts_data.php?status=active&agent_id=N: the list the Alerts page reads, narrowed on the server
 *   to this computer, so a busy workspace cannot crowd this computer's alerts out of it.
 * - "I'm on it" and "Mark resolved" post to alerts_action.php with the same fields the Alerts page sends.
 *   Nothing here decides who may press them: the server does, as it does there.
 * - Everything on screen is built with createElement and textContent; nothing from the server is HTML.
 * - With no open alert the block is not shown at all.
 * - After every press the list is read again, whether or not the press was accepted, and focus goes to the
 *   same row's next control, or the next row, or the heading under the block when the block empties.
 */
(function () {
  'use strict';
  var box = document.querySelector('[data-open-alerts]');
  if (!box) return;
  var agentId = Number(box.getAttribute('data-agent-id'));
  var csrf = box.getAttribute('data-csrf') || '';
  var list = box.querySelector('[data-oa-list]');
  var problem = box.querySelector('[data-oa-problem]');
  var more = box.querySelector('[data-oa-more]');
  var afterBlock = document.querySelector('[data-oa-after]');
  var loading = false, queued = null, targetShown = false, anchorShown = false;

  function el(tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined && text !== null) node.textContent = text;
    return node;
  }
  function toast(message) {
    if (typeof window.mpToast === 'function') window.mpToast(message);   // a polite live region (role="status")
  }
  var SEVERITY = { critical: ['tag-sev-critical', 'Urgent'], warning: ['tag-sev-warning', 'Can wait'], info: ['tag-sev-info', 'For information'] };

  /** How this person reads a clock: their time zone and 12 or 24 hours, from their 8 West ID preferences,
      which the layout puts on <html>. The rules Audit trail and the history under this block use, so one
      moment reads as one time. A zone the browser does not know is not used: its own zone is. */
  function clockPrefs() {
    var prefs = document.documentElement.dataset, lang = document.documentElement.lang || undefined, zone;
    var named = prefs.timeZone || '';
    if (/^[A-Za-z0-9_+\/-]{1,64}$/.test(named) && named !== 'system') {
      try { new Intl.DateTimeFormat('en-US', { timeZone: named }); zone = named; } catch (e) { zone = undefined; }
    }
    try { new Intl.DateTimeFormat(lang); } catch (e) { lang = undefined; }
    var format = prefs.timeFormat || 'locale';
    return { zone: zone, lang: lang, h24: format === '24h' || (format === 'locale' && lang === 'en-GB') };
  }
  function clockParts(at, clock) {
    var out = {};
    new Intl.DateTimeFormat('en-US', { timeZone: clock.zone, year: 'numeric', month: 'numeric', day: 'numeric',
                                      hour: 'numeric', minute: 'numeric', hourCycle: 'h23' })
      .formatToParts(at).forEach(function (part) { if (part.type !== 'literal') out[part.type] = parseInt(part.value, 10); });
    return out;
  }
  /** "Opened today, 9:12 am" or "Opened Nov 6, 2:40 pm" ("14:40" for a person who reads 24 hours). */
  function opened(alert) {
    var at = alert.opened_at ? new Date(String(alert.opened_at).replace(' ', 'T') + 'Z') : null;
    if (!at || isNaN(at.getTime())) return 'Opened: time unavailable';
    var clock = clockPrefs(), then = clockParts(at, clock), today = clockParts(new Date(), clock);
    var minute = (then.minute < 10 ? '0' : '') + then.minute;
    var time = clock.h24 ? (then.hour < 10 ? '0' : '') + then.hour + ':' + minute
                         : (then.hour % 12 || 12) + ':' + minute + (then.hour < 12 ? ' am' : ' pm');
    if (then.year === today.year && then.month === today.month && then.day === today.day) return 'Opened today, ' + time;
    var options = { timeZone: clock.zone, month: 'short', day: 'numeric' };
    if (then.year !== today.year) options.year = 'numeric';
    return 'Opened ' + new Intl.DateTimeFormat(clock.lang, options).format(at) + ', ' + time;
  }

  /** "Open, nobody assigned", "Open, assigned to Maya Reyes", "Being reviewed by Maya Reyes". */
  function stateLine(alert, users) {
    var owner = '';
    for (var i = 0; i < users.length; i++) if (Number(users[i].id) === Number(alert.assigned_user_id || 0)) owner = String(users[i].name || '');
    var line;
    if (alert.status === 'acked') line = alert.acked_by ? 'Being reviewed by ' + alert.acked_by : 'Being reviewed';
    else line = owner !== '' ? 'Open, assigned to ' + owner : 'Open, nobody assigned';
    if (alert.is_ignored) line += '. Ignored on Needs attention';
    if (alert.is_muted) line += '. Notifications muted';
    return line;
  }

  function post(params) {
    params.csrf = csrf;
    return fetch('alerts_action.php', {
      method: 'POST', credentials: 'same-origin',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams(params)
    }).then(function (r) { return r.json(); }).catch(function () { return { ok: false }; });
  }

  /** One press. Whatever the server answers, the list is read again: a press that changed nothing usually
      means someone else got there first, and the row on screen is then out of date. */
  function act(button, params, alert, done) {
    var row = button.closest('.oa-row');
    var index = row ? [].indexOf.call(list.children, row) : 0;
    [].forEach.call(list.querySelectorAll('button'), function (b) { b.disabled = true; });
    post(params).then(function (result) {
      if (result && result.ok) {
        toast(done);
        load({ after: true, focus: { id: Number(alert.id), index: index, label: null } });
      } else {
        load({ after: true, failed: { id: Number(alert.id), status: alert.status }, focus: { id: Number(alert.id), index: index, label: button.textContent } });
      }
    });
  }

  function row(alert, users, first) {
    var sev = SEVERITY[alert.severity] || ['tag-sev-info', 'For information'];
    var item = el('li', 'oa-row');
    item.id = 'alert-' + Number(alert.id);
    item.appendChild(el('span', 'tag ' + sev[0] + ' oa-severity', sev[1]));
    var copy = el('div', 'oa-copy');
    var head = el('div', 'oa-head');
    head.appendChild(el('span', 'oa-title', alert.display_title || alert.message || 'A monitoring rule needs review'));
    head.appendChild(el('span', 'oa-when', opened(alert)));
    copy.appendChild(head);
    if (alert.display_summary) copy.appendChild(el('p', 'oa-summary', alert.display_summary));
    var technical = el('details', 'oa-technical');
    technical.appendChild(el('summary', null, 'Technical details'));
    technical.appendChild(el('p', null, alert.technical_detail || alert.message || 'No original reading available.'));
    copy.appendChild(technical);
    var foot = el('div', 'oa-foot');
    foot.appendChild(el('span', 'oa-state', stateLine(alert, users)));
    var actions = el('span', 'oa-actions');
    if (alert.page_url) {
      var page = el('a', 'btn-sm btn-ghost', 'Open threat');
      page.href = alert.page_url;
      actions.appendChild(page);
    }
    var westy = el('a', 'btn-sm btn-ghost', 'Troubleshoot with Westy');
    westy.href = 'westy_diag.php?alert_id=' + Number(alert.id);
    actions.appendChild(westy);
    if (alert.status === 'open') {
      var mine = el('button', 'btn-sm btn-ghost', "I'm on it");
      mine.type = 'button';
      mine.addEventListener('click', function () { act(mine, { action: alert.ack_action || 'ack', id: alert.id }, alert, "Marked: you're on it"); });
      actions.appendChild(mine);
    }
    if (alert.can_resolve && (alert.status === 'open' || alert.status === 'acked')) {
      var resolve = el('button', first ? 'btn-sm btn-primary' : 'btn-sm btn-ghost', 'Mark resolved');
      resolve.type = 'button';
      resolve.addEventListener('click', function () { act(resolve, { action: 'resolve', id: alert.id }, alert, 'Marked resolved'); });
      actions.appendChild(resolve);
    }
    foot.appendChild(actions);
    copy.appendChild(foot);
    item.appendChild(copy);
    return item;
  }

  /** The row a link pointed at (#alert-<id>) is brought into view and outlined for two seconds, once. A link to
      the block itself (#open-alerts, or #device-alerts on the Mac and Linux page) brings the block into view:
      it is hidden until it has a row, so the browser could not go there by itself. */
  function showTarget() {
    var hash = window.location.hash || '';
    if (!anchorShown && box.id && hash === '#' + box.id) { anchorShown = true; box.scrollIntoView({ block: 'start' }); }
    if (targetShown) return;
    var match = /^#alert-([0-9]+)$/.exec(hash);
    var target = match ? document.getElementById('alert-' + match[1]) : null;
    if (!target || !box.contains(target)) return;
    targetShown = true;
    target.scrollIntoView({ block: 'center' });
    target.classList.add('is-target');
    window.setTimeout(function () { target.classList.remove('is-target'); }, 2000);
  }

  /** After a press the list was rebuilt, so the button that had focus is gone. Focus goes to the same row's
      next control; if the row left the block, to the row now in its place; if the block is empty, to the
      heading under it. A press that did not save goes back to the same button. */
  function focusAfter(focus) {
    var rowNow = document.getElementById('alert-' + focus.id), target = null;
    if (rowNow && box.contains(rowNow)) {
      if (focus.label) [].forEach.call(rowNow.querySelectorAll('.oa-actions button'), function (b) { if (!target && b.textContent === focus.label) target = b; });
      target = target || rowNow.querySelector('.oa-actions button') || rowNow.querySelector('.oa-actions a');
    } else if (list.children.length) {
      var next = list.children[Math.min(focus.index, list.children.length - 1)];
      target = next.querySelector('.oa-actions button') || next.querySelector('.oa-actions a');
    }
    target = target || afterBlock;
    if (target) target.focus();
  }

  function render(data, plan) {
    var users = Array.isArray(data.workflow_users) ? data.workflow_users : [];
    var mine = (data.alerts || []).filter(function (a) {
      return Number(a.agent_id) === agentId && (a.status === 'open' || a.status === 'acked');
    });
    list.textContent = '';
    var first = true;
    mine.forEach(function (alert) {
      var resolvable = alert.can_resolve && first;   // one filled button: Mark resolved on the first alert that can be resolved
      list.appendChild(row(alert, users, resolvable));
      if (resolvable) first = false;
    });
    if (problem) problem.hidden = true;
    // The server says how many this computer has in all. If that is more than could be listed, say so.
    var total = Number(data.agent_alert_total);
    var missing = isFinite(total) && total > mine.length;
    if (more) more.hidden = !missing;
    box.setAttribute('data-oa-count', String(mine.length));
    box.hidden = mine.length === 0 && !missing;
    if (!box.hidden) showTarget();

    if (plan && plan.failed) {
      var now = null;
      mine.forEach(function (a) { if (Number(a.id) === plan.failed.id) now = a; });
      toast(!now || now.status !== plan.failed.status ? 'Someone else already handled this.' : 'That did not save. Try again.');
    }
    if (plan && plan.focus) focusAfter(plan.focus);
  }

  /** What a second read must still do when it was asked for while one was running. */
  function merge(a, b) {
    if (!a) return b || {};
    if (!b) return a;
    return { after: Boolean(a.after || b.after), failed: b.failed || a.failed || null, focus: b.focus || a.focus || null };
  }

  function load(plan) {
    if (loading) { queued = merge(queued, plan); return; }
    loading = true;
    fetch('alerts_data.php?status=active&agent_id=' + encodeURIComponent(String(agentId)), { credentials: 'same-origin', headers: { 'Accept': 'application/json' } })
      .then(function (r) { if (!r.ok) throw new Error('alerts ' + r.status); return r.json(); })
      .then(function (data) {
        if (!data || data.ok !== true || !Array.isArray(data.alerts)) throw new Error('alerts unavailable');
        render(data, plan);
        // After a press, the history under the block is read again, so a resolved alert shows there as resolved.
        if (plan && plan.after) document.dispatchEvent(new CustomEvent('mp:open-alerts-changed'));
      })
      .catch(function () {
        // What is on screen may be out of date: say so, and let the buttons be pressed again.
        if (problem) { problem.hidden = false; box.hidden = false; }
        [].forEach.call(list.querySelectorAll('button'), function (b) { b.disabled = false; });
        if (plan && plan.failed) toast('That did not save. Try again.');
      })
      .then(function () {
        loading = false;
        if (queued) { var next = queued; queued = null; load(next); }
      });
  }

  // The computer page opens its Activity panel without a page load: it asks for the block the first time
  // that panel is shown. The Mac and Linux page renders the tab on the server, so the block loads at once.
  var started = false;
  function start() { if (started) return; started = true; load(null); }
  document.addEventListener('mp:activity-open', start);
  if (box.hasAttribute('data-oa-auto') || box.hasAttribute('data-oa-wanted')) start();
  document.addEventListener('click', function (ev) {
    if (started && ev.target instanceof Element && ev.target.closest('[data-tl-refresh]')) load(null);
  });
})();
