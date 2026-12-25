/** The page is complete without this. It asks for newer status in the background and shows it when that disturbs nobody. */
(() => {
  'use strict';
  const root = document.querySelector('[data-bd-saved]');
  if (!root) return;
  const tab = root.dataset.bdTab;
  const note = root.querySelector('[data-bd-saved-note]');
  const checkNow = root.querySelector('[data-bd-check-now]');
  const showNew = root.querySelector('[data-bd-show-new]');
  const RUNNING_WAIT_MS = 5000;
  const RUNNING_TRIES = 20;   // longer than one check may take
  const FOLLOW_MS = 30000;
  // Detections come from the Security Gateway, which has them already. Nobody asks Bitdefender for them.
  const detections = tab === 'detections';
  const LOST = "Milepost couldn't refresh the detections.";
  const ASKING = detections ? 'Checking for newer detections…' : 'Asking Bitdefender…';
  const FAILED = (detections ? LOST : 'Bitdefender could not be asked just now.') + ' The results below are from the last check.';
  const SAID = { saved: 'Results updated.', failed: (detections ? LOST : 'Not everything could be checked.') + ' See the note below.', recent: 'Checked a moment ago. These are the newest results.',
    running: 'A check is still running. Try again in a minute.', queued: 'This check takes a while, so it runs in the background. Look again in 5 to 10 minutes.',
    partly: 'This check takes a while, so part of it runs in the background. Look again in 5 to 10 minutes.',
    no_client: 'This client has no Bitdefender connection to check yet.', off: 'Bitdefender checks are switched off.' };
  let busy = false;
  let pressed = false;
  let waiting = null;   // new results that nobody has looked at yet, and what came of their check
  let lost = 0;         // computers someone ticked that new results took away
  let message = '';     // what the note says besides that
  const results = () => root.querySelector('[data-bd-saved-results]');
  const pause = ms => new Promise(resolve => setTimeout(resolve, ms));
  // A check that ends later says so beside the lost ticks. They are told until that person ticks again or presses Check now.
  const say = text => {
    message = text;
    note.textContent = text + (lost === 0 ? '' : ` ${lost} ${lost === 1 ? 'computer' : 'computers'} you ticked can no longer be chosen.`);
  };

  async function request(address, options, ms) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), ms);
    try {
      const response = await fetch(address, { credentials: 'same-origin', mode: 'same-origin', redirect: 'error', cache: 'no-store', signal: controller.signal, ...options });
      if (!response.ok) throw new Error('Unexpected answer');
      return { headers: response.headers, body: await response.text() };
    } finally {
      clearTimeout(timer);
    }
  }

  async function ask(now) {
    const body = new URLSearchParams({ csrf: root.dataset.bdCsrf, tab, client_id: root.dataset.bdClient });
    if (now) body.set('now', '1');
    let waited = false;
    for (let i = 0; i < RUNNING_TRIES; i++) {
      const { result } = JSON.parse((await request('bitdefender_refresh.php', { method: 'POST', body, headers: { Accept: 'application/json' } }, 70000)).body);
      if (result !== 'running') return waited && result === 'recent' ? 'saved' : result;
      // Another page or the background job is asking the same thing. Wait for its answer.
      waited = true;
      body.delete('now');
      await pause(RUNNING_WAIT_MS);
    }
    return 'running';
  }

  async function load() {
    const { headers, body } = await request(root.dataset.bdSrc, { headers: { Accept: 'text/html' } }, 30000);
    if (headers.get('X-Milepost-Fragment') !== 'bitdefender-' + tab) throw new Error('Unexpected answer');
    const fresh = new DOMParser().parseFromString(body, 'text/html').body.firstElementChild;
    if (!fresh || !fresh.matches('[data-bd-saved-results]') || fresh.nextElementSibling) throw new Error('Missing results');
    return fresh;
  }

  function changed(field) {
    if (field.matches('select')) return field.selectedIndex !== Math.max(0, Array.from(field.options).findIndex(option => option.defaultSelected));
    return field.matches('[type="checkbox"], [type="radio"]') ? field.checked !== field.defaultChecked : field.value !== field.defaultValue;
  }

  function inUse() {
    const now = results();
    const selection = document.getSelection();
    // data-bd-open: open from the start, so not opened by anyone.
    return now.contains(document.activeElement) || now.querySelector('details[open]:not([data-bd-open])') !== null
      || Array.from(now.querySelectorAll('input, select, textarea')).some(changed)
      || (selection !== null && !selection.isCollapsed && now.contains(selection.anchorNode));
  }

  /** Computers someone ticked stay ticked, as far as they can still be chosen. */
  function show(fresh) {
    const ticked = Array.from(results().querySelectorAll('[name="agent_ids[]"]:checked'), box => fresh.querySelector(`[name="agent_ids[]"][value="${box.value}"]`));
    const left = ticked.filter(Boolean);
    for (const box of left) box.checked = true;
    lost += ticked.length - left.length;
    results().replaceWith(fresh);
    if (left.length) picked(fresh.querySelector('#bd-group'));
    fresh.dispatchEvent(new CustomEvent('bd-results-shown', { bubbles: true }));
    waiting = null;
    showNew.hidden = true;
  }

  /** now: a person waits for this one, so it says what came of it. */
  async function check(now) {
    results().setAttribute('aria-busy', 'true');
    if (now) say(ASKING);
    try {
      const result = await ask(now);
      const said = SAID[result] || FAILED;
      if (result === 'saved' || result === 'partly' || result === 'failed' || now) {
        const fresh = await load();
        if (inUse()) {
          waiting = { fresh, said };
          showNew.hidden = false;
          say('Newer results are ready.');
          return;
        }
        show(fresh);
      }
      if (now) say(said);
    } catch {
      // A visit that could not ask leaves the page as it was: it already says how old its results are.
      if (now) {
        say(FAILED);
        if (waiting) waiting.said = FAILED;   // still true when those results are shown
      }
    } finally {
      results().removeAttribute('aria-busy');
    }
  }

  /** An installation goes on without this page, so its row does too. This asks Milepost only. */
  async function follow() {
    const idle = () => !document.hidden && !waiting && !inUse();
    if (!idle() || !results().querySelector('[data-bd-state="installing"]')) return;
    try {
      const fresh = await load();
      if (idle()) show(fresh);
    } catch { /* The next time may bring an answer. */ }
  }

  /** One thing at a time. Check now, pressed during another one, has its turn right after that. */
  async function turn(work) {
    if (busy) return;
    busy = true;
    await work?.();
    if (pressed) {
      await check(true);
      pressed = false;
      checkNow.removeAttribute('aria-disabled');
    }
    busy = false;
  }

  function press() {
    if (pressed) return;
    pressed = true;
    checkNow.setAttribute('aria-disabled', 'true');
    lost = 0;
    say(ASKING);
    turn();
  }

  /** The computers ticked for one installation: how many, and whether that many can be installed at once. */
  function picked(form) {
    const count = results().querySelectorAll('[name="agent_ids[]"]:checked').length;
    const most = Number(form.dataset.bdMax);
    form.querySelector('[data-bd-picked]').textContent = count === 0 ? 'Tick at least one computer first.'
      : count + (count === 1 ? ' computer chosen' : ' computers chosen') + (count > most ? `. At most ${most} can be installed at once, so untick ${count - most}.` : '');
    // The one blue button only once it has something to do.
    const button = form.querySelector('button');
    button.classList.toggle('btn-primary', count > 0);
    button.classList.toggle('btn-ghost', count === 0);
    return count > 0 && count <= most;
  }

  showNew.addEventListener('click', () => {
    if (!waiting) return;
    const { fresh, said } = waiting;
    show(fresh);
    say(pressed ? ASKING : said);   // Check now says itself what came of it
    // The button is gone, so the keyboard goes to the results.
    const place = results().querySelector('[data-bd-computer-count]') || root.querySelector('h2');
    place.tabIndex = -1;
    place.focus({ preventScroll: true });
  });
  root.addEventListener('change', event => {
    if (!event.target.matches('[name="agent_ids[]"]')) return;
    if (lost !== 0) {
      lost = 0;
      say(message);
    }
    picked(event.target.form);
  });
  root.addEventListener('submit', event => {
    if (event.target.id === 'bd-group' && !picked(event.target)) event.preventDefault();
  });
  if (checkNow) {
    checkNow.hidden = false;
    checkNow.addEventListener('click', press);
    // A row's own Check now asks about the whole client, as this button does.
    root.addEventListener('click', event => {
      if (!event.target.closest('[data-bd-check-row]')) return;
      event.preventDefault();
      checkNow.focus();
      press();
    });
  }
  if (checkNow && location.hash === '#check-now') {
    // Check now in the list of all clients leads here. A reload is an ordinary visit again.
    const heading = root.querySelector('h2');
    history.replaceState(history.state, '', '#' + heading.id);
    heading.scrollIntoView();
    press();
  } else {
    turn(() => check(false));
  }
  setInterval(() => turn(follow), FOLLOW_MS);
})();
