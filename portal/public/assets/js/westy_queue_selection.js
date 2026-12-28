(function () {
  'use strict';
  var panel = document.getElementById('westy-selection'); if (!panel) return;
  var boxes = Array.from(document.querySelectorAll('.westy-alert-select'));
  var selected = [], requestKey = '', pending = false;
  var storageKey = 'westy-selection:' + panel.dataset.scope;
  var start = document.getElementById('westy-start-queue');
  var error = document.getElementById('westy-selection-error');
  function persist() { try { sessionStorage.setItem(storageKey, JSON.stringify({ ids: selected, request: requestKey })); } catch (e) {} }
  function render() {
    boxes.forEach(function (b) { b.checked = selected.includes(Number(b.value)); });
    document.getElementById('westy-selected-count').textContent = selected.length + ' selected';
    var list = document.getElementById('westy-selection-list'); list.replaceChildren();
    selected.forEach(function (id) {
      var box = boxes.find(function (b) { return Number(b.value) === id; });
      var li = document.createElement('li'); li.textContent = box.dataset.summary; list.append(li);
    });
    start.disabled = pending || selected.length === 0; start.textContent = pending ? 'Starting…' : 'Start Westy'; persist();
  }
  function change(next) {
    if (pending) return;
    if (next.length > 50) { error.textContent = 'Choose up to 50 alerts for this queue.'; error.hidden = false; return; }
    selected = next; requestKey = ''; render();
  }
  try {
    var saved = JSON.parse(sessionStorage.getItem(storageKey) || 'null');
    if (saved && Array.isArray(saved.ids)) {
      selected = saved.ids.filter(function (id, index, all) { return Number.isInteger(id) && all.indexOf(id) === index && boxes.some(function (b) { return Number(b.value) === id; }); }).slice(0, 50);
      requestKey = selected.length === saved.ids.length && typeof saved.request === 'string' ? saved.request : '';
    }
  } catch (e) {}
  boxes.forEach(function (box) { box.addEventListener('change', function () {
    var id = Number(box.value);
    change(box.checked ? selected.concat([id]) : selected.filter(function (v) { return v !== id; }));
    render();
  }); });
  document.getElementById('westy-select-visible').addEventListener('click', function () {
    var next = selected.slice();
    boxes.forEach(function (box) {
      var row = box.closest('tr');
      if (row && getComputedStyle(row).display !== 'none' && !row.hidden && !next.includes(Number(box.value))) next.push(Number(box.value));
    }); change(next);
  });
  document.getElementById('westy-clear-selection').addEventListener('click', function () { change([]); });
  start.addEventListener('click', async function () {
    if (pending || !selected.length) return;
    requestKey = requestKey || crypto.randomUUID(); pending = true; error.hidden = true; render();
    try {
      var response = await fetch('api/assistant_queue.php', { method: 'POST', credentials: 'same-origin', body: new URLSearchParams({ action: 'start', csrf: panel.dataset.csrf, request_key: requestKey, alert_ids: JSON.stringify(selected) }) });
      var data = await response.json();
      if (!response.ok || !data.ok) throw new Error(data.error || 'Westy could not confirm the queue.');
      sessionStorage.removeItem(storageKey);
      window.location.assign('westy_queue.php?id=' + encodeURIComponent(data.queue.id));
    } catch (e) { error.textContent = e.message; error.hidden = false; pending = false; render(); }
  });
  render();
}());
