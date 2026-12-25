(function () {
  'use strict';

  // The computer confirmation dialog intercepts the first submit during capture.
  document.addEventListener('submit', function (event) {
    const id = event.target.dataset.bdInstallForm;
    if (event.defaultPrevented || !id || !/^[1-9][0-9]*$/.test(id)) return;
    const since = event.target.dataset.bdSince;
    const start = /^[1-9][0-9]*$/.test(since) && Number.isSafeInteger(Number(since)) ? '&since=' + since : '';
    try {
      window.open('bitdefender_progress_view.php?id=' + id + start,
        'mp-bd-progress-' + id, 'width=520,height=680');
    } catch {
      // The installation still submits when the browser blocks new windows.
    }
  });

  function init() {
    const card = document.querySelector('[data-bd-panel-src]');
    if (!card) return;
    // The computer page has one panel, the Protection page another. Each comes from its own address and names itself.
    const kind = card.dataset.bdPanel || 'bitdefender-panel';
    const status = card.querySelector('[aria-live]');
    // The page of a threat keeps the words here: without a script nobody is asking.
    const checking = status.dataset.bdChecking || status.textContent;
    const tag = document.createElement('span');
    tag.className = 'tag';
    tag.textContent = "Can't tell";
    const retry = document.createElement('button');
    retry.type = 'button';
    retry.className = 'btn-ghost btn-sm cp-gap-8';
    retry.textContent = 'Try again';
    retry.addEventListener('click', load);

    async function load() {
      if (card.getAttribute('aria-busy') === 'true') return;
      card.setAttribute('aria-busy', 'true');
      retry.setAttribute('aria-disabled', 'true');
      tag.remove();
      status.textContent = checking;
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 60000);
      try {
        const response = await fetch(card.dataset.bdPanelSrc, {
          mode: 'same-origin', credentials: 'same-origin', redirect: 'error', cache: 'no-store',
          headers: { Accept: 'text/html' }, signal: controller.signal
        });
        if ((response.status !== 200 && response.status !== 503)
            || response.headers.get('X-Milepost-Fragment') !== kind) {
          throw new Error('Unexpected Bitdefender response');
        }
        if (response.status === 503) throw new Error('Report unavailable');
        const parsed = new DOMParser().parseFromString(await response.text(), 'text/html');
        const panel = parsed.body.firstElementChild;
        if (!panel || panel.id !== card.id || panel.nextElementSibling) {
          throw new Error('Missing Bitdefender panel');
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
        // What the last try said still counts.
        const notice = card.querySelector('[data-bd-notice]');
        if (notice) panel.prepend(notice);
        const hadFocus = document.activeElement === retry;
        card.replaceWith(panel);
        const announce = document.querySelector('[data-bd-announce]');
        if (announce) announce.textContent = announce.dataset.bdAnnounce;
        document.dispatchEvent(new Event('bd-panel-shown'));
        if (hadFocus) {
          panel.tabIndex = -1;
          panel.focus({ preventScroll: true });
        }
        if (location.hash === '#' + card.id) {
          const tab = document.getElementById('ws-tab-actions');
          if (tab && tab.getAttribute('aria-selected') === 'false') {
            tab.click();
            // The workspace tab switch updates the query and clears the hash.
            history.replaceState(history.state, '', '#' + card.id);
          }
          panel.scrollIntoView({ block: 'start' });
        }
      } catch {
        // The computer page has no other status. The Protection page shows the one from the last check.
        if (kind === 'bitdefender-panel') status.before(tag);
        status.textContent = card.dataset.bdFailure.replace('{time}', new Date().toISOString().slice(11, 16));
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
