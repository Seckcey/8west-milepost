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

  // What a person should hear about a section: its state, and what it says about it.
  function words(card) {
    return [...card.querySelectorAll('h2, [role="status"], [role="alert"]')].map((part) => part.textContent.trim().replace(/[.]$/, '')).join('. ');
  }

  // Someone is about to press a button, is typing, or has typed something that is not sent yet.
  function busy(card) {
    return card.querySelector('[data-bd-sent], input:focus') || [...card.querySelectorAll('input:not([type="hidden"])')].some((input) => input.value !== input.defaultValue);
  }

  function again(seconds) { window.setTimeout(load, seconds * 1000); }

  async function load() {
    const card = section();
    if (!card) return;
    source = card.dataset.bdActionSrc || source;
    // Nobody is looking, or it would take something away.
    if (document.hidden || busy(card)) return again(5);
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
      // A refusal is shown when there is no answer yet. Later it keeps what is shown and asks once more, unless the change itself is over.
      const refused = response.status === 503;
      if (refused && next.dataset.bdAgain && !card.querySelector('[data-bd-status], [role="alert"]')) throw new Error('No answer');
      if (card.querySelector('[data-bd-sent]')) return;
      // Someone began to type while the answer was on its way.
      if (busy(card)) return again(5);
      const focused = card.contains(document.activeElement) ? document.activeElement.id : '';
      const said = words(card);
      card.replaceWith(next);
      failures = refused ? failures + 1 : 0;
      if (focused) {
        next.tabIndex = -1;   // for when the button that had the keyboard is gone
        (document.getElementById(focused) || next).focus();
      }
      if (announce && words(next) !== said) announce.textContent = words(next);
      if (next.dataset.bdAgain && failures < 5) again(refused ? 15 : Number(next.dataset.bdAgain));
    } catch {
      failures += 1;
      if (card.dataset.bdAgain && failures < 5) return again(15);
      card.querySelector('[data-bd-progress]')?.remove();   // it may have by now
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
