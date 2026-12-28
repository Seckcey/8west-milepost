/* Staff-selected queue. DOM text only: device/model evidence is never HTML. */
(function () {
  'use strict';
  var root = document.getElementById('westy-queue');
  if (!root) return;
  var current = null, sequence = 0, reading = null, writing = null;
  // How far the server's clock is ahead of this browser's, in milliseconds, read from the Date of the
  // server's latest answer. Times left are worked out on the server's clock, not this computer's.
  var serverAhead = 0;
  var approvalTemplate = document.getElementById('westy-queue-approval');
  var approvalHost = document.createElement('div');
  approvalTemplate.replaceWith(approvalHost);
  var error = document.getElementById('westy-queue-error');
  // The click an error message is about. It stays through the status reads until the next click, or until its button is gone.
  var clickError = null;
  function node(tag, text, className) {
    var el = document.createElement(tag); el.textContent = text;
    if (className) el.className = className; return el;
  }
  function button(label, action, id) {
    var b = node('button', label, 'btn-sm btn-ghost'); b.type = 'button';
    b.dataset.command = action; b.dataset.item = id; return b;
  }
  function targetName(item) {
    return (item.client_name || 'Client #' + item.client_id) + ' · ' + item.device_name + ' (computer #' + item.agent_id + ')';
  }
  // How long an approval has left, in words. Whether it HAS expired is the server's word and only the
  // server's (approval.expired): a browser whose clock runs fast must never say "Expired" beside an
  // Approve button that still works. While the server says it is live, the least this says is "less
  // than a minute", whatever this computer's clock thinks.
  function timeLeft(approval) {
    if (approval.expired) return 'Expired. Westy will ask again.';
    var until = Date.parse(String(approval.expires_at).replace(' ', 'T') + 'Z') - (Date.now() + serverAhead);
    var minutes = Math.floor(until / 60000);
    if (!(minutes >= 1)) return 'Expires in less than a minute';
    if (minutes < 60) return 'Expires in ' + minutes + (minutes === 1 ? ' minute' : ' minutes');
    var hours = Math.floor(minutes / 60);
    return 'Expires in ' + hours + (hours === 1 ? ' hour' : ' hours');
  }
  // A queue item's state in plain words. A state this page does not know is shown as stored.
  function itemState(item, waitingForYou) {
    if (item.status === 'active' && waitingForYou) return ['Waiting for you', 'tag tag-queued'];
    var known = { active: ['Working', 'tag tag-running'], draining: ['Finishing', 'tag tag-running'], pending: ['Waiting its turn', 'tag'],
      deferred: ['Put aside', 'tag'], skipped: ['Skipped', 'tag'], completed: ['Done', 'tag tag-done'], done: ['Done', 'tag tag-done'] };
    return known[item.status] || [String(item.status).replaceAll('_', ' '), 'tag'];
  }
  function sameButton(command, item, approval) {
    return Array.from(root.querySelectorAll('button[data-command]')).find(function (b) { return b.dataset.command === command && b.dataset.item === item && b.dataset.approval === approval; });
  }
  function render(data) {
    var focused = document.activeElement && document.activeElement.closest('button[data-command]');
    var focusCommand = focused && focused.dataset.command, focusItem = focused && focused.dataset.item, focusApproval = focused && focused.dataset.approval;
    current = data;
    var q = data.queue, a = data.approval;
    document.getElementById('westy-queue-state').textContent = 'Queue ' + q.status;
    document.getElementById('westy-queue-message').textContent = a && a.status === 'approved' && q.status === 'running' && q.reason !== 'schedule_wait' ? 'Approved. Westy will recheck the current conditions before sending this action.' : q.message;
    root.querySelector('[data-command="pause"]').hidden = q.status !== 'running';
    root.querySelector('[data-command="resume"]').hidden = q.status !== 'paused';
    root.querySelector('[data-command="stop"]').hidden = ['running', 'paused'].indexOf(q.status) < 0;
    var list = document.getElementById('westy-queue-items'); list.replaceChildren();
    data.items.forEach(function (item) {
      var li = node('li', '', String(item.id) === String(q.active_item_id) ? 'is-active' : '');
      li.append(node('h4', item.position + '. ' + targetName(item)));
      li.append(node('p', item.alert_message));
      var waitingForYou = (data.approvals || (a ? [a] : [])).some(function (p) { return String(p.item_id) === String(item.id) && p.status === 'pending' && !p.expired; });
      var state = itemState(item, waitingForYou), line = node('p', '', 'mp-item-state');
      line.append(node('span', state[0], state[1])); line.append(node('span', item.message, 'muted small'));
      li.append(line);
      var controls = node('div', '', 'westy-queue-controls');
      if (item.session_id) {
        var link = node('a', 'View saved session', 'btn-sm btn-ghost');
        link.href = 'westy_diag.php?session=' + encodeURIComponent(item.session_id); controls.append(link);
      }
      if (item.status === 'deferred' && !item.session_id && ['stopping','stopped'].indexOf(q.status) < 0) controls.append(button('Retry this alert', 'retry', item.id));
      if (['active','pending','deferred'].indexOf(item.status) >= 0) controls.append(button('Skip', 'skip', item.id));
      li.append(controls); list.append(li);
    });
    approvalHost.replaceChildren();
    (data.approvals || (a ? [a] : [])).forEach(function (a, index) {
      var card = approvalTemplate.cloneNode(true); card.hidden = false;
      function field(id) { return card.querySelector('#' + id); }
      var target = data.items.find(function (i) { return String(i.id) === String(a.item_id); });
      field('westy-approval-target').textContent = target ? targetName(target) : 'Target unavailable';
      field('westy-approval-alert').textContent = target ? target.alert_message : 'Unavailable';
      field('westy-approval-reason').textContent = a.reason;
      field('westy-approval-impact').textContent = a.impact;
      field('westy-approval-script').textContent = a.script;
      var expiry = field('westy-approval-expiry');
      // The tag and the line under the script say why Approve is or is not available, in the same order
      // the button's own rule uses: already approved, expired, the queue not running, or waiting for you.
      var waiting = a.status === 'pending' && !a.expired;
      var held = waiting && q.status !== 'running';
      expiry.textContent = timeLeft(a) + (held ? (q.status === 'paused' ? ' · Resume the queue to approve.' : ' · This queue is no longer running.') : '');
      expiry.title = a.expires_at + ' UTC';
      expiry.classList.toggle('is-expired', !!a.expired);
      var state = field('westy-approval-state');
      state.textContent = a.status === 'approved' ? 'Approved' : a.expired ? 'Expired'
        : q.status === 'paused' ? 'Queue paused' : q.status !== 'running' ? 'Queue ' + String(q.status).replaceAll('_', ' ') : 'Needs your approval';
      state.className = a.status === 'approved' ? 'tag tag-done' : waiting && !held ? 'tag tag-queued' : 'tag';
      card.querySelector('[data-command="approve"]').disabled = a.expired || a.status !== 'pending' || q.status !== 'running';
      card.querySelector('[data-command="deny"]').disabled = a.status !== 'pending';
      field('westy-approval-title').textContent = a.status === 'approved' ? 'Approved — waiting for revalidation' : 'Review this action';
      card.querySelectorAll('button[data-command]').forEach(function (b) { b.dataset.approval = a.id; b.dataset.item = a.item_id; });
      if (index) {
        card.querySelectorAll('[id]').forEach(function (el) { el.id += '-' + a.id; });
        card.id += '-' + a.id; card.setAttribute('aria-labelledby', 'westy-approval-title-' + a.id);
      }
      approvalHost.append(card);
    });
    if (focusCommand && focusItem) {
      var replacement = sameButton(focusCommand, focusItem, focusApproval);
      if (replacement) replacement.focus({ preventScroll: true });
    }
    if (clickError) {
      var about = sameButton(clickError.command, clickError.item, clickError.approval);
      if (!about || about.hidden) { clickError = null; error.hidden = true; }
    }
  }
  async function request(action, extra, clicked) {
    var snapshot = action === 'snapshot';
    var safety = ['pause', 'stop', 'skip', 'deny'].includes(action);
    if (snapshot && (reading || writing)) return;
    if (!snapshot && writing && (!safety || writing.action === action)) return;
    // A safety click must never wait for, or disappear behind, a slow status read.
    // A later control also supersedes a pending approval response in this browser.
    if (!snapshot && reading) { reading.abort(); reading = null; }
    var controller = new AbortController(), id = ++sequence;
    if (snapshot) reading = controller; else { writing = { id: id, action: action }; clickError = null; error.hidden = true; }
    var timeout = setTimeout(function () { controller.abort(); }, 20000);
    var body = new URLSearchParams(Object.assign({ action: action, queue_id: root.dataset.queue, csrf: root.dataset.csrf }, extra || {}));
    try {
      var response = await fetch('api/assistant_queue.php', { method: 'POST', credentials: 'same-origin', body: body, signal: controller.signal });
      var data = await response.json();
      if (id !== sequence) return;
      var answered = Date.parse(response.headers.get('Date') || '');
      if (answered) serverAhead = answered - Date.now();
      if (!response.ok || !data.ok) throw new Error(data.error || 'Westy could not confirm the request.');
      if (!clickError) error.hidden = true;
      render(data);
    } catch (e) {
      if (id !== sequence || (snapshot && clickError)) return;
      if (!snapshot) clickError = clicked;
      error.textContent = e.name === 'AbortError' ? 'The request timed out. Saved work remains tracked; refresh its status before retrying.' : e.message;
      error.hidden = false;
    } finally {
      clearTimeout(timeout);
      if (reading === controller) reading = null;
      if (writing && writing.id === id) writing = null;
    }
  }
  root.addEventListener('click', function (event) {
    var b = event.target.closest('button[data-command]'); if (!b || !current || b.getAttribute('aria-busy') === 'true') return;
    var action = b.dataset.command, extra = {};
    if (action === 'skip-current') { action = 'skip'; extra.item_id = b.dataset.item; }
    if (b.dataset.item) extra.item_id = b.dataset.item;
    if (action === 'approve' || action === 'deny') {
      var approval = (current.approvals || (current.approval ? [current.approval] : [])).find(function (a) { return String(a.id) === b.dataset.approval; });
      if (!approval) return;
      extra.approval_id = approval.id; extra.script_sha256 = approval.script_sha256;
    }
    // The button says it is working until its answer is here. It stays focusable, and every other button stays usable.
    var label = b.textContent;
    b.setAttribute('aria-busy', 'true'); b.textContent = 'Working…';
    request(action, extra, { command: b.dataset.command, item: b.dataset.item, approval: b.dataset.approval }).then(function () {
      b.removeAttribute('aria-busy'); b.textContent = label;
    });
  });
  request('snapshot');
  setInterval(function () {
    // Preserve keyboard focus and the exact card currently being reviewed. Server checks expiry.
    if (document.visibilityState === 'visible' && !(window.getSelection() && window.getSelection().type === 'Range')) request('snapshot');
  }, 5000);
}());
