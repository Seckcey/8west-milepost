(function () {
  'use strict';

  // While Westy works on a threat, its card asks how far it is. Without this script a reload shows the same.
  function init() {
    let card = document.getElementById('westy-threat');
    if (!card || !card.dataset.westySrc) return;
    // It stays while the card is replaced: a line that comes with its text already in it is not read out.
    const said = document.createElement('p');
    said.className = 'sr-only';
    said.setAttribute('aria-live', 'polite');
    card.after(said);
    let timer = 0;
    let failures = 0;
    let asking = false;
    let leaving = false;
    let held = null;       // a newer card that waits until the hand is off the list
    let news = false;      // Bitdefender said something, and the card has not heard of it yet
    let again = false;

    const moving = () => 'westyPoll' in card.dataset;
    const now = panel => {
      const line = panel.querySelector('[data-westy-now]');
      return line ? line.textContent.replace(/\s+/g, ' ').trim() : '';
    };

    function plan() {
      clearTimeout(timer);
      if (leaving || !(moving() || news)) return;
      const wait = document.hidden ? 15000 : 5000;
      timer = setTimeout(ask, Math.min(wait * 2 ** Math.max(0, failures - 2), 60000));
    }

    function show(panel) {
      const before = now(card);
      const focused = card.contains(document.activeElement) ? document.activeElement : null;
      for (const part of card.querySelectorAll('details[id]')) {
        const same = panel.querySelector('#' + part.id);
        if (same) same.open = part.open;
      }
      // A computer that was chosen stays chosen while it is still offered.
      for (const list of card.querySelectorAll('select[id]')) {
        const same = panel.querySelector('#' + list.id);
        if (same && [...same.options].some(option => option.value === list.value)) same.value = list.value;
      }
      card.replaceWith(panel);
      card = panel;
      if (focused) {
        const name = focused.id || (focused.matches('summary') ? focused.parentElement.id : '');
        const same = name ? document.getElementById(name) : null;
        const target = same && card.contains(same) ? (same.matches('details') ? same.querySelector('summary') : same) : card;
        if (target === card) card.tabIndex = -1;
        target.focus({ preventScroll: true });
      }
      if (now(card) !== before) said.textContent = now(card);
    }

    async function ask() {
      if (asking || leaving) return;
      asking = true;
      again = false;
      const controller = new AbortController();
      const limit = setTimeout(() => controller.abort(), 20000);
      try {
        const response = await fetch(card.dataset.westySrc, {
          mode: 'same-origin', credentials: 'same-origin', redirect: 'error', cache: 'no-store',
          headers: { Accept: 'text/html' }, signal: controller.signal
        });
        if (response.status !== 200 || response.headers.get('X-Milepost-Fragment') !== 'westy-threat') throw new Error('Unexpected answer');
        const panel = new DOMParser().parseFromString(await response.text(), 'text/html').body.firstElementChild;
        if (!panel || panel.id !== card.id || panel.nextElementSibling) throw new Error('Missing card');
        const lost = failures >= 3;
        failures = 0;
        if (!again) news = false;
        // Someone is choosing a computer: the list must not close under their hand.
        const choosing = document.activeElement && document.activeElement.matches('#westy-threat select');
        const changed = lost || panel.dataset.westyMark !== card.dataset.westyMark;
        held = changed && choosing ? panel : null;
        if (!leaving && !choosing && changed) show(panel);
        // It stays until the hand is off the list, but a button that is gone in the new card does nothing any more.
        const start = card.querySelector('#westy-threat-start');
        if (start) start.disabled = !panel.querySelector('#westy-threat-start') && card !== panel;
      } catch {
        if (moving() || news) failures++;
        if (failures === 3 && !leaving) {
          const line = document.createElement('p');
          line.className = 'alert alert-warning';
          line.textContent = moving() ? "Milepost can't check how far Westy is just now. Reload the page to see it."
            : "Milepost can't update this part just now. Reload the page before you ask Westy.";
          card.querySelector('h2').after(line);
          said.textContent = line.textContent;
        }
      } finally {
        clearTimeout(limit);
        asking = false;
        if (again && !leaving) setTimeout(ask);
        else plan();
      }
    }

    // The page is about to be replaced by the answer to a click.
    document.addEventListener('submit', event => {
      if (event.defaultPrevented || !card.contains(event.target)) return;
      leaving = true;
      clearTimeout(timer);
    });
    // The list has let go: what came meanwhile is shown without asking again. A click on the button that took the focus comes first.
    document.addEventListener('focusout', event => {
      if (!held || !event.target.matches('#westy-threat select')) return;
      setTimeout(() => {
        if (!held || leaving || document.activeElement?.matches('#westy-threat select')) return;
        const panel = held;
        held = null;
        show(panel);
        plan();
      }, 300);
    });
    // Bitdefender has answered the page. What it said can change what Westy can do.
    document.addEventListener('bd-panel-shown', () => {
      news = true;
      // The card stays while a hand is on its list. Until it knows better, its button starts nothing.
      const start = card.querySelector('#westy-threat-start');
      if (start && document.activeElement && document.activeElement.matches('#westy-threat select')) start.disabled = true;
      if (asking) again = true;
      else ask();
    });
    // Back from the browser's memory, the click is long over.
    window.addEventListener('pageshow', event => {
      if (!event.persisted) return;
      leaving = false;
      ask();
    });
    document.addEventListener('visibilitychange', () => {
      if (!document.hidden) ask();
      else plan();
    });
    plan();
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init, { once: true });
  else init();
})();
