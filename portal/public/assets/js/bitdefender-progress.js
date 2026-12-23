// Poll and display installation progress until the deployment finishes.
(function () {
  'use strict';
  const root = document.querySelector('[data-progress-url]');
  const status = document.getElementById('bd-status');
  const detail = document.getElementById('bd-detail');
  const open = document.getElementById('bd-open');
  const steps = document.getElementById('bd-steps');
  const history = document.getElementById('bd-history');
  const started = Date.now();
  let reading = false;
  let missing = false;

  function line(list, text) {
    const row = document.createElement('li');
    row.textContent = text;
    list.append(row);
    return row;
  }
  function showMissing() {
    if (missing && Date.now() - started >= 30000) {
      status.textContent = 'No installation request has been saved yet. The page you came from says what happened.';
    }
    // The page behind this window gives up long before this, so nothing is still on its way.
    if (missing && Date.now() - started >= 300000) clearInterval(timer);
  }
  function render(data) {
    missing = !data.found;
    steps.replaceChildren();
    history.replaceChildren();
    history.parentElement.hidden = true;
    detail.textContent = '';
    open.hidden = true;
    if (missing) {
      status.textContent = 'Waiting for the installation request…';
      showMissing();
      return;
    }
    const deployment = data.deployment;
    if (deployment.final) clearInterval(timer);
    status.textContent = deployment.state_text;
    status.classList.toggle('failed', deployment.failed);
    const notes = [];
    if (deployment.package_name) notes.push('Package: ' + deployment.package_name);
    if (deployment.reason_text) notes.push(deployment.reason_text);
    if (deployment.waiting) notes.push('Milepost tries again by itself. Other work on this computer continues.');
    if (deployment.state === 'failed') notes.push('Milepost will not install again by itself. Open the computer in Milepost for the next step.');
    if (deployment.state === 'pending_verification') notes.push('No new installation can start until this is settled. Open the computer in Milepost to see what it needs.');
    else if (!deployment.final && !data.computer.online) {
      notes.push('This computer is offline.' + (['requested', 'authorized'].includes(deployment.state) ? ' The installation starts when it checks in.' : ''));
      if (data.computer.last_seen_at) notes.push('Last seen ' + data.computer.last_seen_at + ' UTC');
    }
    if (deployment.state === 'installing') notes.push('Installing can take up to 30 minutes.');
    if (!deployment.final) {
      const seconds = data.step_seconds;
      const duration = seconds < 60 ? seconds + (seconds === 1 ? ' second' : ' seconds')
        : Math.floor(seconds / 60) + ' min ' + (seconds % 60) + ' sec';
      notes.push('Time on this step: ' + duration);
    }
    detail.textContent = notes.join('\n');
    open.hidden = !['pending_verification', 'failed'].includes(deployment.state);
    for (const step of data.steps) {
      if (step.key === 'protected' && deployment.state !== 'succeeded') continue;
      const row = line(steps, step.label);
      row.className = step.status;
      if (step.status === 'current') row.setAttribute('aria-current', 'step');
      const marker = document.createElement('span');
      marker.textContent = { done: 'Done', current: deployment.state === 'pending_verification' ? 'Needs a check' : 'In progress',
        failed: 'Stopped', pending: 'Pending', skipped: 'Not reported' }[step.status];
      row.append(marker);
    }
    for (const event of data.events) line(history, event.at + ' UTC · ' + event.text + ' (' + event.source + ')');
    history.parentElement.hidden = !data.events.length;
  }
  async function poll() {
    if (reading) return;
    reading = true;
    try {
      const response = await fetch(root.dataset.progressUrl, { cache: 'no-store', credentials: 'same-origin', redirect: 'error' });
      if ([401, 403, 404].includes(response.status)) {
        clearInterval(timer);
        missing = false;
        status.textContent = response.status === 401 ? 'Reload this window to sign in again.' : 'Installation progress is unavailable.';
        return;
      }
      if (!response.ok) throw new Error();
      render(await response.json());
    } catch {
      missing = false;
      status.textContent = 'Could not read installation progress. Trying again…';
    } finally {
      reading = false;
    }
  }
  const timer = setInterval(poll, 3000);
  setTimeout(showMissing, 30000);
  poll();
})();
