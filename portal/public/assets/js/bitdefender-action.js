(function () {
  'use strict';
  // One section of the page that Bitdefender has to answer for: loaded after the page, and again while a change is on its way.
  const announce = document.querySelector('[data-bd-announce]');
  let source = '';
  let failures = 0;

  function section() { return document.querySelector('[data-bd-action-src], [data-bd-again]'); }

  function say(card, text) {
    let status = card.querySelector('[data-bd-status]');
    if (!status) {
      status = document.createElement('p');
      status.className = 'bd-notice';
      status.dataset.bdStatus = '';
      card.prepend(status);
    }
    status.textContent = text;
    if (announce) announce.textContent = text;
  }

  function again(seconds) { window.setTimeout(load, seconds * 1000); }

  async function load() {
    const card = section();
    if (!card) return;
    source = card.dataset.bdActionSrc || source;
    // Nobody is looking, or someone is about to press a button or is typing.
    if (document.hidden || card.querySelector('[data-bd-sent], input:focus')) return again(5);
    const controller = new AbortController();
    const timer = window.setTimeout(() => controller.abort(), 100000);
    try {
      const response = await fetch(source, {
        mode: 'same-origin', credentials: 'same-origin', redirect: 'error', cache: 'no-store',
        headers: { Accept: 'text/html' }, signal: controller.signal
      });
      if (!(response.headers.get('X-Milepost-Fragment') || '').startsWith('bitdefender-') || (response.status !== 200 && response.status !== 503)) throw new Error('Unexpected answer');
      if (card.querySelector('details[open] form')) return again(30);   // someone reads it before pressing its button
      const parsed = new DOMParser().parseFromString(await response.text(), 'text/html');
      const next = parsed.body.firstElementChild;
      if (!next || next.id !== card.id || next.nextElementSibling) throw new Error('Missing section');
      // The first answer may be a refusal. A later one keeps what is shown and asks once more.
      if (response.status === 503 && card.dataset.bdAgain) throw new Error('No answer');
      if (card.querySelector('[data-bd-sent]')) return;
      const focused = card.contains(document.activeElement) ? document.activeElement.id : '';
      const before = card.querySelector('[role="status"], h2');
      const said = before ? before.textContent : '';
      card.replaceWith(next);
      failures = 0;
      if (focused) (document.getElementById(focused) || next).focus();
      const now = next.querySelector('[role="status"], [role="alert"], h2');
      if (announce && now && now.textContent !== said) announce.textContent = now.textContent;
      if (next.dataset.bdAgain) again(Number(next.dataset.bdAgain));
    } catch {
      failures += 1;
      if (card.dataset.bdAgain && failures < 5) return again(15);
      say(card, 'Milepost could not read this from Bitdefender just now. Reload the page to try again.');
    } finally {
      window.clearTimeout(timer);
    }
  }

  // One press is one request. Bitdefender may take a minute, so the button says that it is working.
  document.addEventListener('submit', (event) => {
    const form = event.target;
    if (event.defaultPrevented || !form.matches('[data-bd-action-form]')) return;
    if (form.dataset.bdSent !== undefined) { event.preventDefault(); return; }
    form.dataset.bdSent = '';
    const button = form.querySelector('button[type="submit"]');
    if (button) { button.setAttribute('aria-disabled', 'true'); button.textContent = 'Asking Bitdefender…'; }
    if (announce) announce.textContent = 'Asking Bitdefender. This can take a minute.';
  });
  // Coming back with the browser's Back button must not leave a dead button.
  window.addEventListener('pageshow', (event) => { if (event.persisted) window.location.reload(); });

  if (section()) load();
})();
