(() => {
  'use strict';
  const root = document.querySelector('.bd-workspace');
  if (!root) return;
  const filters = Array.from(root.querySelectorAll('[data-bd-filter]'));
  const packages = Array.from(root.querySelectorAll('[data-bd-modules]'));
  const count = root.querySelector('[data-bd-filter-count]');
  const empty = root.querySelector('[data-bd-no-packages]');
  function filterPackages() {
    const selected = filters.filter(input => input.checked).map(input => input.dataset.bdFilter);
    let visible = 0;
    packages.forEach(pkg => {
      const modules = pkg.dataset.bdModules.split(' ');
      pkg.hidden = !selected.every(module => modules.includes(module));
      if (!pkg.hidden) visible++;
    });
    if (count) count.textContent = `${visible} ${visible === 1 ? 'package' : 'packages'} match`;
    if (empty) empty.hidden = visible !== 0;
  }
  filters.forEach(input => input.addEventListener('change', filterPackages));

  // The list of computers: one protection state at a time, and a search by computer or client. The
  // rows are all on the page, so without this script nothing is hidden and nothing is lost.
  const computerTools = root.querySelector('[data-bd-computer-tools]');
  const stateButtons = Array.from(root.querySelectorAll('[data-bd-state-filter]'));
  const computerRows = Array.from(root.querySelectorAll('[data-bd-computer-row]'));
  if (computerTools && stateButtons.length && computerRows.length) {
    const computerSearch = root.querySelector('[data-bd-computer-search]');
    const computerCount = root.querySelector('[data-bd-computer-count]');
    const noComputers = root.querySelector('[data-bd-no-computers]');
    const indexed = computerRows.map(row => ({ row, text: (row.dataset.bdSearch || '').toLocaleLowerCase() }));
    let shown = (stateButtons.find(button => button.classList.contains('is-on')) || stateButtons[0]).dataset.bdStateFilter;
    function filterComputers() {
      const search = computerSearch ? computerSearch.value.trim().toLocaleLowerCase() : '';
      let visible = 0;
      indexed.forEach(({ row, text }) => {
        row.hidden = (shown !== 'all' && row.dataset.bdState !== shown) || !text.includes(search);
        if (!row.hidden) visible++;
      });
      stateButtons.forEach(button => {
        const on = button.dataset.bdStateFilter === shown;
        button.classList.toggle('is-on', on);
        button.setAttribute('aria-pressed', on ? 'true' : 'false');
      });
      if (computerCount) computerCount.textContent = `${visible} of ${computerRows.length} ${computerRows.length === 1 ? 'computer' : 'computers'} shown`;
      if (noComputers) noComputers.hidden = visible !== 0;
    }
    function show(state) {
      if (!stateButtons.some(button => button.dataset.bdStateFilter === state)) return;
      shown = state;
      filterComputers();
    }
    stateButtons.forEach(button => button.addEventListener('click', () => show(button.dataset.bdStateFilter)));
    if (computerSearch) computerSearch.addEventListener('input', filterComputers);
    // A count is a way in: choosing a tile shows that state's computers.
    root.querySelectorAll('[data-bd-state-tile]').forEach(tile => {
      const state = tile.dataset.bdStateTile;
      if (!stateButtons.some(button => button.dataset.bdStateFilter === state)) return;
      tile.setAttribute('role', 'button');
      tile.tabIndex = 0;
      tile.classList.add('is-link');
      const open = () => { show(state); computerTools.scrollIntoView({ block: 'nearest' }); };
      tile.addEventListener('click', open);
      tile.addEventListener('keydown', event => {
        if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); open(); }
      });
    });
    computerTools.hidden = false;
    filterComputers();

    const progress = root.querySelector('[data-bd-progress]');
    if (progress) {
      const retries = root.querySelector('[data-bd-retries]');
      const tags = JSON.parse(progress.dataset.bdTags);
      const noAv = root.querySelector('[data-bd-no-av]');
      const tiles = Array.from(root.querySelectorAll('[data-bd-state-tile]'));
      const order = stateButtons.map(button => button.dataset.bdStateFilter);
      const groups = new Map();
      const unread = new Set();
      const retried = new Set();
      const retryDelayMs = 5000;
      const queue = [];
      let active = 0;
      const first = root.querySelector('[data-bd-state="pending"] [data-bd-verdict]');
      const checking = first.querySelector('.tag').textContent;
      const reading = first.querySelector('small').textContent;
      const unknownTile = root.querySelector('[data-bd-state-tile="unknown"]');
      const unknown = unknownTile.querySelector('.mp-stat-label').textContent;
      const unknownNote = unknownTile.querySelector('.bd-tile-note');
      const defaultNote = unknownNote.textContent;
      for (const row of computerRows) {
        if (row.dataset.bdState !== 'pending') continue;
        const client = row.dataset.bdClient;
        if (!groups.has(client)) groups.set(client, []);
        groups.get(client).push(row);
        row.querySelectorAll('[data-bd-verdict] [hidden]').forEach(el => { el.hidden = false; });
      }
      progress.hidden = false;
      function recount() {
        const counts = { all: computerRows.length };
        for (const row of computerRows) {
          const key = row.dataset.bdState;
          counts[key] = (counts[key] || 0) + 1;
        }
        const failedRows = computerRows.filter(row => unread.has(row.dataset.bdClient)).length;
        unknownNote.textContent = failedRows ? failedRows + ' not read' : defaultNote;
        const checked = computerRows.length - (counts.pending || 0) - failedRows;
        noAv.textContent = computerRows.filter(row => row.dataset.bdAv === 'none_seen').length + ' with no antivirus seen';
        for (const tile of tiles) {
          const key = tile.dataset.bdStateTile;
          const value = tile.querySelector('.mp-stat-val');
          value.textContent = (counts[key] || 0) - (key === 'unknown' ? failedRows : 0);
          const meter = tile.querySelector('progress');
          if (meter) {
            const detail = document.createElement('small');
            detail.textContent = ' of ' + checked + ' checked';
            value.append(detail);
            meter.hidden = checked === 0;
            meter.max = Math.max(1, checked);
            meter.value = counts[key] || 0;
          }
        }
        for (const button of stateButtons) {
          button.querySelector('small').textContent = counts[button.dataset.bdStateFilter] || 0;
        }
        const done = Array.from(groups.values()).filter(rows => rows.every(row => row.dataset.bdState !== 'pending')).length;
        progress.textContent = 'Read ' + (done - unread.size) + ' of ' + groups.size + (groups.size === 1 ? ' client.' : ' clients.')
          + (unread.size ? ' ' + unread.size + ' could not be read.' : '');
        if (!counts.pending) {
          // Keep alphabetical order within each group. Only explicit warnings sort first.
          const body = computerRows[0].parentNode;
          const rank = row => order.indexOf(row.dataset.bdState) * 2 + Number(row.dataset.bdAv !== 'none_seen');
          [...computerRows].sort((a, b) => rank(a) - rank(b)).forEach(row => body.append(row));
        }
        filterComputers();
      }
      function display(row, item) {
        const cell = row.querySelector('[data-bd-verdict]');
        const tag = document.createElement('span');
        tag.className = ('tag ' + (tags[item.key] || '')).trim();
        tag.textContent = item.label;
        cell.replaceChildren(tag);
        const why = document.createElement('small');
        why.textContent = item.why;
        cell.append(why);
        if (item.av_status === 'none_seen') {
          const warning = document.createElement('strong');
          warning.className = 'tag tag-st-open';
          warning.textContent = progress.dataset.bdWarning;
          cell.append(warning);
        }
        for (const line of item.notes) {
          const text = document.createElement('small');
          text.textContent = line;
          cell.append(text);
        }
        row.dataset.bdState = item.key;
        row.dataset.bdAv = item.av_status || '';
        if (item.next) {
          const link = document.createElement('a');
          link.href = item.next.href;
          link.textContent = item.next.text;
          if (item.next.text === 'Install protection') link.className = 'btn-ghost btn-sm';
          row.querySelector('[data-bd-next]').replaceChildren(link);
        }
      }
      function offerRetry(client, rows) {
        unread.add(client);
        const retry = document.createElement('button');
        retry.type = 'button';
        retry.className = 'btn-ghost btn-sm';
        retry.textContent = rows[0].cells[1].textContent + ' · Try again';
        retry.addEventListener('click', () => {
          retry.remove();
          unread.delete(client);
          for (const row of rows) display(row, { key: 'pending', label: checking, why: reading, notes: [] });
          recount();
          queue.push(client);
          pump();
        }, { once: true });
        retries.append(retry);
      }
      async function load(client) {
        const rows = groups.get(client);
        const controller = new AbortController();
        const timeout = setTimeout(() => controller.abort(), 30000);
        try {
          const response = await fetch('bitdefender_status.php?client_id=' + encodeURIComponent(client), {
            credentials: 'same-origin', mode: 'same-origin', redirect: 'error', cache: 'no-store',
            headers: { Accept: 'application/json' }, signal: controller.signal
          });
          if (!response.ok) throw new Error('Report unavailable');
          const result = await response.json();
          if (String(result.client_id) !== client || !result.report || !Array.isArray(result.computers)) throw new Error('Invalid group');
          const byId = new Map(result.computers.map(item => [String(item.agent_id), item]));
          if (byId.size !== result.computers.length) throw new Error('Duplicate computer');
          const failed = result.report.state === 'unavailable';
          for (const row of rows) {
            const item = byId.get(row.dataset.bdAgent);
            if (!item || !Object.hasOwn(tags, item.key) || !Array.isArray(item.notes)
                || !/^(?:agent|bitdefender)\.php\?/.test(item.next?.href)) throw new Error('Invalid computer');
          }
          if (failed && result.report.retry === true && !retried.has(client)) {
            retried.add(client);
            setTimeout(() => {
              queue.push(client);
              pump();
            }, retryDelayMs);
            return;
          }
          for (const row of rows) display(row, byId.get(row.dataset.bdAgent));
          if (failed) offerRetry(client, rows);
        } catch {
          const why = progress.dataset.bdFailure.replace('{time}', new Date().toISOString().slice(11, 16));
          for (const row of rows) display(row, { key: 'unknown', label: unknown, why, notes: [] });
          offerRetry(client, rows);
        } finally {
          clearTimeout(timeout);
          recount();
        }
      }
      function pump() {
        while (active < 1 && queue.length) {
          active++;
          load(queue.shift()).finally(() => { active--; pump(); });
        }
      }
      queue.push(...groups.keys());
      recount();
      pump();
    }
  }

  const clientFilters = root.querySelector('[data-bd-client-filters]');
  const clientSearch = root.querySelector('[data-bd-client-search]');
  const clientStatus = root.querySelector('[data-bd-client-status]');
  const clientRows = Array.from(root.querySelectorAll('[data-bd-client-row]'));
  const clientCount = root.querySelector('[data-bd-client-count]');
  const noClients = root.querySelector('[data-bd-no-clients]');
  if (clientFilters && clientSearch && clientStatus) {
    const indexedRows = clientRows.map(row => ({ row, text: [
      row.querySelector('[data-bd-client-name]')?.textContent || '',
      row.querySelector('[data-bd-company-name]')?.textContent || ''
    ].join(' ').toLocaleLowerCase() }));
    function filterClients() {
      const search = clientSearch.value.trim().toLocaleLowerCase();
      const status = clientStatus.value;
      let visible = 0;
      indexedRows.forEach(({ row, text }) => {
        const connected = row.dataset.bdConnection === 'connected';
        row.hidden = !text.includes(search) || (status === 'connected' && !connected)
          || (status === 'needs_setup' && connected);
        if (!row.hidden) visible++;
      });
      if (clientCount) clientCount.textContent = `${visible} of ${clientRows.length} clients shown`;
      if (noClients) noClients.hidden = visible !== 0 || clientRows.length === 0;
    }
    clientSearch.addEventListener('input', filterClients);
    clientStatus.addEventListener('change', filterClients);
    clientFilters.hidden = false;
    filterClients();
  }
})();
