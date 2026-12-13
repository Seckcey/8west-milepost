(function () {
  'use strict';

  function init() {
    const card = document.querySelector('[data-bd-panel-src]');
    if (!card) return;
    const status = card.querySelector('[aria-live]');
    const checking = status.textContent;
    const retry = document.createElement('button');
    retry.type = 'button';
    retry.className = 'btn';
    retry.textContent = 'Try again';
    retry.addEventListener('click', load);

    async function load() {
      if (card.getAttribute('aria-busy') === 'true') return;
      card.setAttribute('aria-busy', 'true');
      retry.setAttribute('aria-disabled', 'true');
      status.textContent = checking;
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 60000);
      try {
        const response = await fetch(card.dataset.bdPanelSrc, {
          mode: 'same-origin', credentials: 'same-origin', redirect: 'error', cache: 'no-store',
          headers: { Accept: 'text/html' }, signal: controller.signal
        });
        if ((response.status !== 200 && response.status !== 503)
            || response.headers.get('X-Milepost-Fragment') !== 'bitdefender-panel') {
          throw new Error('Unexpected Bitdefender response');
        }
        if (response.status === 503) throw new Error('Report unavailable');
        const parsed = new DOMParser().parseFromString(await response.text(), 'text/html');
        const panel = parsed.body.firstElementChild;
        if (!panel || !panel.matches('section#bitdefender-deploy') || panel.nextElementSibling) {
          throw new Error('Missing Bitdefender panel');
        }
        const unavailable = panel.querySelector('[data-bd-unavailable] [data-bd-why]');
        if (unavailable) {
          status.textContent = 'Cannot tell · ' + unavailable.textContent;
          retry.removeAttribute('aria-disabled');
          if (!retry.isConnected) status.after(retry);
          return;
        }

        // The workspace adds this return tab to forms that were present at page load.
        if (card.closest('[data-ws-panel="actions"]')) {
          for (const form of panel.querySelectorAll('form')) {
            const tab = document.createElement('input');
            tab.type = 'hidden';
            tab.name = 'tab';
            tab.value = 'actions';
            form.append(tab);
          }
        }
        const hadFocus = document.activeElement === retry;
        card.replaceWith(panel);
        if (hadFocus) {
          panel.tabIndex = -1;
          panel.focus({ preventScroll: true });
        }
        if (location.hash === '#bitdefender-deploy') {
          const tab = document.getElementById('ws-tab-actions');
          if (tab && tab.getAttribute('aria-selected') === 'false') {
            tab.click();
            // The workspace tab switch updates the query and clears the hash.
            history.replaceState(history.state, '', '#bitdefender-deploy');
          }
          panel.scrollIntoView({ block: 'start' });
        }
      } catch {
        status.textContent = 'Cannot tell · ' + card.dataset.bdFailure.replace('{time}', new Date().toISOString().slice(11, 16));
        retry.removeAttribute('aria-disabled');
        if (!retry.isConnected) status.after(retry);
      } finally {
        clearTimeout(timer);
        card.removeAttribute('aria-busy');
      }
    }
    load();
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init, { once: true });
  else init();
})();
