/* Progressive enhancement. Server forms remain usable without JavaScript. */
(() => {
  'use strict';
  const one = (selector, root = document) => root.querySelector(selector);
  const all = (selector, root = document) => [...root.querySelectorAll(selector)];
  all('[data-sr-time]').forEach(el => {
    const date = new Date(el.dateTime);
    if (!Number.isNaN(date.valueOf())) el.textContent = new Intl.DateTimeFormat(undefined, {
      dateStyle: 'medium', timeStyle: 'long'
    }).format(date);
  });
  const selection = one('[data-sr-selection]');
  if (selection) {
    const rows = all('[data-sr-choice]', selection);
    const selectAll = one('[data-sr-select-all]', selection);
    const boxes = () => all('input[name="computers[]"]', selection);
    const update = () => {
      const search = (one('[data-sr-search]', selection)?.value || '').toLocaleLowerCase();
      const presence = one('[data-sr-presence]', selection)?.value || '';
      rows.forEach(row => { row.hidden = !row.dataset.search.toLocaleLowerCase().includes(search) || (presence !== '' && row.dataset.online !== presence); });
      const visible = rows.filter(row => !row.hidden).map(row => one('input[name="computers[]"]', row));
      const checked = visible.filter(box => box.checked).length;
      selectAll.checked = visible.length > 0 && checked === visible.length;
      selectAll.indeterminate = checked > 0 && checked < visible.length;
      const count = boxes().filter(box => box.checked).length;
      one('[data-sr-count]', selection).textContent = `${count} selected; ${visible.length} matching computers. Hidden selections stay selected. Maximum 500.`;
    };
    one('[data-sr-search]', selection).addEventListener('input', update);
    one('[data-sr-presence]', selection).addEventListener('change', update);
    boxes().forEach(box => box.addEventListener('change', update));
    selectAll.addEventListener('change', () => { rows.filter(row => !row.hidden).forEach(row => { one('input[name="computers[]"]', row).checked = selectAll.checked; }); update(); });
    one('[data-sr-clear]', selection).addEventListener('click', () => { boxes().forEach(box => { box.checked = false; }); update(); });
    update();
  }
  const computers = one('[data-sr-computers]');
  if (computers) {
    const boxes = all('[data-sr-computers-choice]');
    const update = () => {
      const selected = boxes.filter(box => box.checked);
      const clients = new Set(selected.map(box => box.dataset.client));
      one('[data-sr-computers-count]', computers).textContent = `${selected.length} selected across ${clients.size} clients. Choose one client per run.`;
    };
    boxes.forEach(box => box.addEventListener('change', update));
    one('[data-sr-computers-clear]', computers).addEventListener('click', () => { boxes.forEach(box => { box.checked = false; }); update(); });
    update();
  }
  const create = one('[data-sr-create]');
  if (create) {
    const status = document.createElement('p'); status.setAttribute('role', 'status'); status.setAttribute('aria-live', 'polite'); create.after(status);
    create.addEventListener('submit', async event => {
      event.preventDefault();
      const button = one('button', create); button.disabled = true; status.textContent = 'Saving this run…';
      try {
        // Not create.action: this form's field named "action" hides it.
        const response = await fetch(create.getAttribute('action'), { method: 'POST', body: new FormData(create), credentials: 'same-origin', headers: { Accept: 'application/json' }, signal: AbortSignal.timeout(20000) });
        const data = await response.json().catch(() => ({ error: response.status === 403
          ? 'Your sign-in or form expired. Reload the review.' : 'Could not confirm this request.' }));
        if (!response.ok || !data.ok) throw new Error(data.error || 'Could not confirm this request.');
        window.location.assign(data.url);
      } catch (error) {
        status.textContent = `${error.message || 'Could not confirm this request.'} You can retry this same button; an accepted request will open the same run.`;
        button.disabled = false;
      }
    });
  }
  const run = one('[data-script-run]');
  if (run) {
    const id = run.dataset.scriptRun;
    const body = one('[data-sr-results]', run);
    const filter = one('[data-sr-result-filter]', run);
    const search = one('[data-sr-result-search]', run);
    let active = run.dataset.active === '1'; let busy = false; let timer;
    const filterRows = () => {
      let count = 0;
      all('[data-sr-result]', body).forEach(row => {
        row.hidden = (filter.value !== 'all' && row.dataset.category !== filter.value)
          || !row.dataset.search.toLocaleLowerCase().includes(search.value.toLocaleLowerCase());
        if (!row.hidden) count++;
      });
      one('[data-sr-empty]', run).hidden = count !== 0;
      const link = one('[data-sr-export]', run);
      link.href = `script_run_export.php?${new URLSearchParams({ id, filter: filter.value, search: search.value })}`;
      link.textContent = filter.value === 'all' && !search.value ? 'Export all results' : 'Export matching results';
    };
    filter.addEventListener('change', filterRows); search.addEventListener('input', filterRows);
    const cell = (row, label) => {
      const td = document.createElement('td'); td.dataset.label = label; row.append(td); return td;
    };
    const render = data => {
      if (!Array.isArray(data.rows) || !data.totals || !data.epoch || !Number.isInteger(data.revision)
          || !data.confirmations || ['resume', 'release'].some(action => typeof data.confirmations[action] !== 'string')) throw new Error('Invalid refresh');
      // Reuse rows and output links so keyboard focus survives every refresh.
      data.rows.forEach(item => {
        let row = one(`[data-agent="${Number(item.agent_id)}"]`, body);
        if (!row) {
          row = document.createElement('tr'); row.dataset.srResult = ''; row.dataset.agent = String(item.agent_id);
          ['Computer', 'Client', 'Result', 'Exit', 'Output'].forEach(label => cell(row, label)); body.append(row);
        }
        row.dataset.category = item.category; row.dataset.search = `${item.name} ${item.client}`;
        row.cells[0].textContent = item.name || 'Computer'; row.cells[1].textContent = item.client;
        let state = one('.sr-state', row.cells[2]); let reason = one('.sr-reason', row.cells[2]);
        if (!state) { state = document.createElement('span'); reason = document.createElement('span'); reason.className = 'sr-reason'; row.cells[2].replaceChildren(state, reason); }
        state.className = `sr-state sr-${item.category}`; state.textContent = item.label; reason.textContent = item.reason;
        row.cells[3].textContent = item.exit === null ? '—' : String(item.exit);
        const output = row.cells[4];
        if (item.output_available) {
          let link = one('a', output);
          if (!link) { link = document.createElement('a'); link.className = 'btn-sm btn-ghost'; link.textContent = 'View output'; output.replaceChildren(link); }
          link.href = `script_run_output.php?${new URLSearchParams({ id, computer: item.agent_id })}`;
        } else output.textContent = item.sent_at ? 'Output no longer available' : '—';
      });
      for (const [key, value] of Object.entries(data.totals)) { const el = one(`[data-sr-total="${key}"]`, run); if (el) el.textContent = String(value); }
      one('[data-sr-status]', run).textContent = data.status;
      one('[data-sr-admission-name]', run).textContent = data.admission_name;
      one('[data-sr-pilot]', run).hidden = !data.pilot;
      one('[data-sr-pilot-wait]', run).hidden = !data.pilot_waiting;
      if (data.pilot) {
        one('[data-sr-pilot-name]', run).textContent = data.pilot.name;
        one('[data-sr-pilot-result]', run).textContent = data.pilot.label;
        one('[data-sr-pilot-reason]', run).textContent = data.pilot.reason;
        const output = one('[data-sr-pilot-output]', run);
        output.hidden = !data.pilot.output_available;
        output.href = `script_run_output.php?${new URLSearchParams({ id, computer: data.pilot.agent_id })}`;
      }
      one('[data-sr-pause-note]', run).hidden = !data.paused;
      one('[data-sr-epoch]', run).textContent = `Since the last review: ${data.epoch.failed} failed, ${data.epoch.unknown} unknown, ${data.epoch.received} results received.`;
      if (data.floor > 0) one('[data-sr-floor]', run).textContent = `Sending pauses again after 3 new unknown results, or after ${data.floor} failed or unknown results meet the pause threshold.`;
      all('[data-sr-control]', run).forEach(form => {
        const action = form.dataset.srControl;
        form.hidden = !data[`can_${action}`];
        if (action === 'resume' || action === 'release') form.dataset.confirm = data.confirmations[action];
      });
      one('[data-sr-latest]', run).hidden = !data.can_latest;
      all('input[name="revision"]', run).forEach(input => { input.value = String(data.revision); });
      active = data.active; filterRows();
    };
    const refresh = async () => {
      clearTimeout(timer);
      if (busy) return;
      if (document.hidden) { timer = setTimeout(refresh, 60000); return; }
      busy = true;
      try {
        const response = await fetch(`api/script_runs.php?id=${encodeURIComponent(id)}`, { credentials: 'same-origin', headers: { Accept: 'application/json' }, cache: 'no-store', signal: AbortSignal.timeout(15000) });
        if (!response.ok) throw new Error('Refresh unavailable');
        render(await response.json());
        one('[data-sr-refresh-status]', run).textContent = `Results updated at ${new Date().toLocaleTimeString()}.`;
      } catch {
        one('[data-sr-refresh-status]', run).textContent = 'Could not refresh. The last successful results are still shown. Use Refresh results to retry.';
      } finally { busy = false; timer = setTimeout(refresh, active ? 5000 : 60000); }
    };
    one('[data-sr-refresh]', run).addEventListener('click', refresh);
    document.addEventListener('visibilitychange', () => { if (!document.hidden) refresh(); });
    filterRows(); timer = setTimeout(refresh, active ? 5000 : 60000);
  }
  one('[data-sr-copy]')?.addEventListener('click', async () => {
    try { await navigator.clipboard.writeText(one('[data-sr-output-text]').textContent); one('[data-sr-copy-status]').textContent = ' Output copied.'; }
    catch { one('[data-sr-copy-status]').textContent = ' Could not copy. Select the output and copy it.'; }
  });
})();
