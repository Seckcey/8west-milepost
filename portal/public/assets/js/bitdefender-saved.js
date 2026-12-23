/** The page is complete without this. It asks for newer status in the background and shows it when that disturbs nobody. */
(() => {
  'use strict';
  const root = document.querySelector('[data-bd-saved]');
  if (!root) return;
  const note = root.querySelector('[data-bd-saved-note]');
  const checkNow = root.querySelector('[data-bd-check-now]');
  const showNew = root.querySelector('[data-bd-show-new]');
  const RUNNING_WAIT_MS = 5000;
  const RUNNING_TRIES = 20;   // longer than one check may take
  const FAILED = 'Bitdefender could not be asked just now. The results below are from the last check.';
  let busy = false;
  let waiting = null;
  const results = () => root.querySelector('[data-bd-saved-results]');
  const pause = ms => new Promise(resolve => setTimeout(resolve, ms));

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
    const body = new URLSearchParams({ csrf: root.dataset.bdCsrf, tab: 'computers', client_id: root.dataset.bdClient });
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
    if (headers.get('X-Milepost-Fragment') !== 'bitdefender-computers') throw new Error('Unexpected answer');
    const fresh = new DOMParser().parseFromString(body, 'text/html').body.firstElementChild;
    if (!fresh || !fresh.matches('[data-bd-saved-results]') || fresh.nextElementSibling) throw new Error('Missing results');
    return fresh;
  }

  function inUse() {
    const now = results();
    const selection = document.getSelection();
    const search = now.querySelector('input[type="search"]');
    return now.contains(document.activeElement) || now.querySelector('details[open]') !== null
      || (search !== null && search.value !== search.defaultValue)
      || (selection !== null && !selection.isCollapsed && now.contains(selection.anchorNode));
  }

  function show(fresh) {
    results().replaceWith(fresh);
    waiting = null;
    showNew.hidden = true;
  }

  async function check(now) {
    if (busy) return;
    busy = true;
    if (checkNow) checkNow.setAttribute('aria-disabled', 'true');
    if (now) note.textContent = 'Asking Bitdefender…';
    try {
      const result = await ask(now);
      if (result === 'saved' || result === 'failed' || now) {
        const fresh = await load();
        if (inUse()) {
          waiting = fresh;
          showNew.hidden = false;
          note.textContent = 'Newer results are ready.';
          return;
        }
        show(fresh);
      }
      const said = { saved: 'Results updated.', failed: 'Bitdefender did not answer. See the note below.', recent: 'Checked a moment ago. These are the newest results.',
        running: 'A check is still running. Try again in a minute.', off: 'Bitdefender checks are switched off.' };
      note.textContent = now ? said[result] || FAILED : '';
    } catch {
      // A visit that could not ask leaves the page as it was: it already says how old its results are.
      note.textContent = now ? FAILED : '';
    } finally {
      busy = false;
      if (checkNow) checkNow.removeAttribute('aria-disabled');
    }
  }

  showNew.addEventListener('click', () => {
    if (!waiting) return;
    show(waiting);
    note.textContent = 'Results updated.';
    const count = results().querySelector('[data-bd-computer-count]');
    if (count) {
      count.tabIndex = -1;
      count.focus({ preventScroll: true });
    }
  });
  if (checkNow) {
    checkNow.hidden = false;
    checkNow.addEventListener('click', () => check(true));
  }
  check(false);
})();
