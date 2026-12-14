(() => {
  'use strict';
  // An old agent starts with inert forms. Keep the same controls and listeners across polls.
  const template = document.querySelector('#ft-forms');
  const cards = (template?.content || document).querySelector('.ft-cards');
  const find = selector => document.querySelector(selector) || cards.querySelector(selector);
  const { agent, csrf } = find('#ft-files').dataset;
  const endpoint = 'file_transfer_api.php';
  const send = find('#ft-send'), get = find('#ft-get'), input = find('#ft-file');
  const history = find('#ft-history'), body = history.querySelector('tbody');
  const unavailable = "File transfer isn't available on this server right now.";
  const browserError = "This browser couldn't check the file. Try another browser.";
  const badName = "That file name can't be used on Windows. Rename the file and try again.";
  const unreadable = "Your browser couldn't read that file. Choose it again, or pick another.";
  const signedOut = "You've been signed out. Sign in again to continue.";
  const reasons = {
    too_large: 'the file is larger than 100 MB.',
    not_found: 'no file at that path.',
    not_a_file: 'that path is a folder, a device or an online-only file.',
    is_a_link: "that path is a shortcut, link or alternate name. Type the file's real full path.",
    protected_path: 'that file is a password or key store. Milepost never fetches those.',
    access_denied: "Windows wouldn't let Milepost read it (no permission, encrypted, or locked by a program).",
    no_space: "the computer doesn't have enough free disk space.",
    write_failed: "the computer couldn't save the file in the Transfers folder.",
    hash_mismatch: 'the file changed or was damaged on the way, so it was thrown away.',
    download_failed: 'the connection between the computer and Milepost dropped.',
    timed_out: 'it stopped making progress for too long.',
    disabled: 'file transfer was turned off or unavailable.',
    requester_inactive: 'your administrator access changed.',
    unsupported_agent: "the computer's agent is too old.",
  };
  reasons.upload_failed = reasons.download_failed;
  reasons.stalled = reasons.timed_out;
  reasons.storage_unavailable = reasons.disabled;
  const failure = reason => "Didn't work: " + (Object.prototype.hasOwnProperty.call(reasons, reason) ? reasons[reason] : 'something went wrong. Try again.');
  const active = row => ['uploading', 'queued', 'delivering', 'receiving'].includes(row.state);
  const mb = bytes => Number((bytes / 1048576).toFixed(2));
  const byteCount = bytes => bytes === 1 ? '1 byte' : bytes + ' bytes';
  const size = bytes => bytes > 0 && bytes < 10486 ? byteCount(bytes) : mb(bytes) + ' MB';
  const clock = date => date.toLocaleTimeString('en-US', { hour: 'numeric', minute: '2-digit' });
  let snapshot, upload, checked, busy = false, unavailableList = false, hashOK = false;
  let pollTimer, generation = 0;
  let loggedOut = false;

  function digest(bytes) {
    const hash = new Sha256Stream();
    hash.update(bytes);
    return hash.hex();
  }

  try {
    hashOK = typeof fetch === 'function' && !!crypto.subtle?.digest && !!Blob.prototype.arrayBuffer && !!Blob.prototype.slice
      && !!new AbortController().signal && !!new XMLHttpRequest().upload && !!FormData.prototype.append
      && digest(new Uint8Array()) === 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
      && digest(new TextEncoder().encode('abc')) === 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
      && digest(new Uint8Array(1000000).fill(97)) === 'cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0';
  } catch { hashOK = false; }
  if (!hashOK) find('#ft-send-error').textContent = browserError;

  function controls() {
    const unavailableComputer = loggedOut || !snapshot || !snapshot.computer.online || !snapshot.computer.ready;
    const blocked = unavailableComputer || unavailableList || busy || !!upload || snapshot.transfers.some(active);
    send.querySelector('button').disabled = blocked || !hashOK || !checked;
    get.querySelector('button').disabled = blocked;
    input.disabled = unavailableComputer || busy || !!upload || !hashOK;
    for (const field of cards.querySelectorAll('input[type=text]')) field.disabled = unavailableComputer;
  }

  async function checkFile() {
    const file = input.files[0];
    checked = null;
    controls();
    const error = find('#ft-send-error');
    error.textContent = hashOK ? '' : browserError;
    if (!file || !hashOK) return;
    const name = file.name.replace(/[\p{Cc}\p{Cf}]/gu, '').trim().replace(/[. ]+$/, '');
    if (!name || new TextEncoder().encode(file.name).length > 120 || /[<>:"|?*\\/]/.test(name)
        || /^(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:LPT|COM)[0-9¹²³])(?:\.|$)/iu.test(name)) {
      error.textContent = badName;
      return;
    }
    if (file.size > snapshot.limits.max_bytes) {
      error.textContent = failure('too_large');
      return;
    }
    let first;
    try {
      first = await readBlock(file, 0, snapshot.limits.chunk_bytes);
    } catch {
      if (file === input.files[0]) {
        error.textContent = unreadable;
        input.value = '';
      }
      return;
    }
    try {
      const native = new Uint8Array(await crypto.subtle.digest('SHA-256', first));
      if (file !== input.files[0]) return;
      hashOK = digest(first) === Array.from(native, n => n.toString(16).padStart(2, '0')).join('');
      if (hashOK) checked = file;
    } catch {
      if (file !== input.files[0]) return;
      hashOK = false;
    }
    if (!hashOK) error.textContent = browserError;
    controls();
  }

  function signOut() {
    loggedOut = true;
    clearTimeout(pollTimer);
    render();
  }

  function message(error) {
    if (error.status === 401) return '';
    if (error.problem === 'format') return 'Use a full path to one file, like C:\\Folder\\file.txt.';
    if (error.problem === 'protected') return failure('protected_path');
    if (error.problem === 'confirm') return "That isn't this computer's name.";
    if (error.status === 413) return failure('too_large');
    if (error.status === 429) return 'Too many transfers are waiting for your company. Finish or cancel one first.';
    if (!error.status || error.status >= 500) return unavailable;
    return failure();
  }

  function formData(action, fields) {
    const data = new FormData();
    for (const [key, value] of Object.entries({ action, csrf, ...fields })) data.append(key, value);
    return data;
  }

  async function request(action, fields, signal) {
    const options = { cache: 'no-store', signal };
    if (action) {
      options.method = 'POST';
      options.body = formData(action, fields);
    }
    const response = await fetch(action ? endpoint : endpoint + '?agent=' + agent, options)
      .catch(() => { throw { status: 0 }; });
    if (response.status === 401) signOut();
    const data = await response.json().catch(error => {
      if (response.ok) throw error;
      return {};
    });
    if (!response.ok || !data.ok) throw { ...data, status: response.status };
    return data;
  }

  function status(row) {
    switch (row.state) {
      case 'uploading':
        if (!row.mine) return 'Uploading to Milepost…';
        if (upload?.id !== row.id) return 'An earlier upload did not finish';
        if (upload.paused) return 'Upload interrupted';
        return 'Uploading to Milepost… ' + (row.bytes < 10486
          ? upload.offset + ' of ' + byteCount(row.bytes) : mb(upload.offset) + ' of ' + mb(row.bytes) + ' MB');
      case 'queued': return 'Waiting for the computer to pick it up (usually under a minute).';
      case 'delivering': return 'Sending to the computer…';
      case 'receiving': return 'Receiving from the computer… ' + size(row.stored_bytes) + ' so far';
      case 'done': return 'Delivered. Saved as ' + snapshot.limits.send_dir + '\\' + row.name + ' (' + size(row.bytes) + ').';
      case 'ready':
      case 'downloaded': {
        const until = new Date(row.expires_at);
        const now = new Date();
        const tomorrow = new Date(now.getFullYear(), now.getMonth(), now.getDate() + 1);
        const day = until.toDateString() === now.toDateString() ? ' today'
          : until.toDateString() === tomorrow.toDateString() ? ' tomorrow' : ' on ' + until.toLocaleDateString('en-US');
        return 'Ready: ' + row.name + ' (' + size(row.bytes) + '). Kept until ' + clock(until) + day + '.';
      }
      case 'expired': return 'Deleted after 24 hours.';
      default:
        if (row.reason === 'cancelled') return 'Cancelled.';
        if (row.reason === 'cancelled_after_pickup') return 'Cancelled. Check the folder on the computer; a copy may have arrived.';
        return failure(row.reason);
    }
  }

  function element(tag, text, className) {
    const node = document.createElement(tag);
    if (tag === 'tr' || tag === 'td') node.setAttribute('role', tag === 'tr' ? 'row' : 'cell');
    if (text) node.textContent = text;
    if (className) node.className = className;
    return node;
  }

  // Create the target only on submit so Forward cannot restore a refused POST.
  const target = element('iframe');
  target.hidden = true;
  target.name = 'ft-download';
  target.title = 'File download';
  window.addEventListener('pagehide', () => { find('#ft-action-error').textContent = ''; });
  target.addEventListener('load', () => {
    if (target.contentDocument?.URL === 'about:blank') return;
    const code = Number(target.contentDocument?.body?.textContent);
    target.remove();
    if (code === 401) {
      signOut();
      find('#ft-status').scrollIntoView({ block: 'nearest' });
    } else {
      const error = find('#ft-action-error');
      error.textContent = "Milepost couldn't download this file.";
      error.scrollIntoView({ block: 'nearest' });
      refresh();
    }
  });

  function download(id) {
    const form = element('form');
    form.method = 'post';
    form.action = endpoint;
    form.target = target.name;
    form.onsubmit = () => {
      find('#ft-action-error').textContent = '';
      if (!target.isConnected) history.append(target);
    };
    for (const [name, value] of Object.entries({ action: 'download', csrf, transfer: id, frame: 1 })) {
      const field = element('input');
      field.type = 'hidden';
      field.name = name;
      field.value = value;
      form.append(field);
    }
    form.append(element('button', 'Download', 'btn-sm btn-ghost'));
    return form;
  }

  function renderRow(row) {
    const tr = element('tr');
    tr.dataset.transfer = row.id;
    const file = element('td');
    file.append(element('strong', row.name), element('small', (row.direction === 'push' ? 'Send' : 'Get')
      + (row.bytes === null ? '' : ' · ' + size(row.bytes))));
    if (row.mine && row.path) file.append(element('small', row.path));
    const who = element('td', row.requester_name);
    const date = new Date(row.created_at);
    const day = date.toDateString() === new Date().toDateString() ? '' : date.toLocaleDateString('en-US', { month: 'short', day: 'numeric' }) + ' ';
    who.append(element('small', day + clock(date)));
    const state = element('td');
    const label = status(row);
    state.append(element('span', label, label.startsWith("Didn't work") ? 'ft-failed' : ''));
    const action = element('td');
    if (row.mine && active(row)) {
      const local = upload?.id === row.id;
      const buttons = element('div', '', 'ft-actions');
      const stop = element('button', row.state === 'uploading' && !local ? 'Clear it' : 'Cancel', 'btn-sm btn-ghost');
      stop.onclick = event => {
        if (event.detail > 1) return;
        focusTitle();
        cancel(row.id);
      };
      buttons.append(stop);
      if (local) {
        const progress = element('progress');
        progress.max = row.bytes || 1;
        progress.value = upload.offset;
        progress.setAttribute('aria-label', 'Uploading to Milepost');
        state.append(progress);
        if (upload.paused) {
          const retry = element('button', 'Try again', 'btn-sm btn-primary');
          retry.onclick = event => {
            if (!upload?.paused || upload.id !== row.id) return;
            focusTitle();
            // The second press lands on the cell after the button disappears.
            if (event.detail === 1) document.addEventListener('mousedown', next => {
              if (next.detail === 2 && document.activeElement === find('#ft-title')) next.preventDefault();
            }, { once: true });
            runUpload(upload, true);
          };
          buttons.append(retry);
        }
      }
      action.append(buttons);
    } else if (row.mine && ['ready', 'downloaded'].includes(row.state)) {
      action.append(download(row.id));
    }
    tr.append(file, who, state, action);
    return tr;
  }

  const focusTitle = () => find('#ft-title').focus({ preventScroll: true });

  function renderRows(rows) {
    const old = new Map(Array.from(body.rows, tr => [tr.dataset.transfer, tr]));
    const focused = document.activeElement;
    const announcements = [];
    for (const [index, row] of rows.entries()) {
      const next = renderRow(row);
      const current = old.get(String(row.id));
      const outcome = active(row) ? '' : row.state === 'downloaded' ? 'ready' : row.state;
      if (outcome && history.hasAttribute('data-loaded') && current?.dataset.outcome !== outcome) {
        announcements.push(row.name + '. ' + status(row));
      }
      const tr = current || next;
      tr.dataset.outcome = outcome;
      if (current) {
        old.delete(current.dataset.transfer);
        // Keep selected text and focused controls in cells that did not change.
        Array.from(next.cells).forEach((cell, i) => {
          if (!current.cells[i].isEqualNode(cell)) current.cells[i].replaceWith(cell);
        });
      }
      if (body.rows[index] !== tr) body.insertBefore(tr, body.rows[index] || null);
    }
    for (const tr of old.values()) tr.remove();
    if (!focused.isConnected) focusTitle();
    if (announcements.length) find('#ft-outcome').textContent = announcements.join(' ');
  }

  function render() {
    controls();
    const notice = find('#ft-status');
    let text = loggedOut ? signedOut : unavailableList ? unavailable : '';
    if (snapshot) {
      const { computer, transfers } = snapshot;
      const other = transfers.find(row => !row.mine && active(row));
      const tooOld = computer.state === 'too_old';
      if (tooOld) cards.remove();
      else if (!cards.isConnected) history.before(cards);
      if (!text && tooOld) {
        text = 'This computer needs Milepost agent 1.32.0 or newer. It has ' + (computer.agent_version || 'no version reported') + '.';
      }
      if (!text && !computer.online) text = 'This computer is offline. Try again when it is online.';
      if (!text && computer.state === 'not_reported') {
        text = "This computer's agent hasn't said it can transfer files yet. Try again in a few minutes.";
      }
      if (!text && other) text = other.requester_name + ' is transferring a file with this computer. One at a time.';
      find('#ft-files .mp-crumbs li:last-child a').textContent = computer.name;
      find('#ft-presence').classList.toggle('is-online', computer.online);
      find('#ft-presence span').textContent = computer.online ? 'Online' : 'Offline';
      const rows = upload ? [upload.row, ...transfers.filter(row => row.id !== upload.id)].slice(0, 20) : transfers;
      find('#ft-empty').hidden = !!rows.length;
      history.querySelector('table').hidden = !rows.length;
      renderRows(rows);
      history.dataset.loaded = '';
    }
    if (notice.textContent !== text) {
      if (loggedOut) {
        const link = element('a', 'Sign in again');
        link.href = 'login.php';
        notice.replaceChildren("You've been signed out. ", link, ' to continue.');
      } else notice.textContent = text;
    }
  }

  function schedule() {
    clearTimeout(pollTimer);
    if (document.hidden || loggedOut) return;
    const fast = snapshot?.transfers.some(row => row.mine && ['queued', 'delivering', 'receiving'].includes(row.state));
    pollTimer = setTimeout(refresh, fast ? 2000 : 15000);
  }

  async function refresh() {
    clearTimeout(pollTimer);
    if (loggedOut) return;
    const current = ++generation;
    try {
      const data = await request();
      if (current !== generation) return;
      snapshot = data;
      if (upload?.paused && !data.transfers.some(row => row.id === upload.id && row.state === 'uploading')) upload = null;
      unavailableList = false;
    } catch {
      if (current !== generation) return;
      unavailableList = true;
    }
    render();
    schedule();
  }

  async function cancel(id) {
    if (busy) return;
    busy = true;
    const task = upload;
    if (task?.id === id) {
      task.controller.abort();
      upload = null;
    }
    controls();
    const error = find('#ft-action-error');
    error.textContent = '';
    try { await request('cancel', { transfer: id }); }
    catch (e) { error.textContent = message(e); }
    await refresh();
    busy = false;
    controls();
  }

  async function readBlock(file, start, end) {
    try { return new Uint8Array(await file.slice(start, end).arrayBuffer()); }
    catch { throw new Error(unreadable); }
  }

  // The digest follows the file, even if the server asks for an earlier or later offset.
  async function nextChunk(task, signal) {
    while (task.hashed < task.offset) {
      const end = Math.min(task.hashed + task.chunk, task.offset);
      const bytes = await readBlock(task.file, task.hashed, end);
      if (signal.aborted) return;
      task.hash.update(bytes);
      task.hashed = end;
    }
    if (task.offset === task.file.size) return null;
    const bytes = await readBlock(task.file, task.offset, task.offset + task.chunk);
    if (signal.aborted) return;
    const end = task.offset + bytes.length;
    if (task.hashed < end) {
      task.hash.update(bytes.subarray(task.hashed - task.offset));
      task.hashed = end;
    }
    return new Blob([bytes]);
  }

  // Fetch has no upload progress events. Count new bytes in flight, never repeated retries.
  function postChunk(task, chunk, signal, progress) {
    return new Promise((resolve, reject) => {
      const xhr = new XMLHttpRequest();
      xhr.open('POST', endpoint);
      xhr.responseType = 'json';
      xhr.upload.onprogress = event => progress(task.offset + Math.min(chunk.size, event.loaded));
      xhr.onload = () => {
        if (xhr.status === 200 && xhr.response?.ok) resolve(xhr.response.bytes);
        else reject({ ...xhr.response, status: xhr.status });
      };
      xhr.onerror = xhr.onabort = () => reject({ status: 0 });
      const abort = () => xhr.abort();
      signal.addEventListener('abort', abort);
      xhr.onloadend = () => signal.removeEventListener('abort', abort);
      xhr.send(formData('send_chunk', { transfer: task.id, offset: task.offset, chunk }));
    });
  }

  async function runUpload(task, resume = false) {
    const controller = new AbortController();
    task.controller = controller;
    const { signal } = controller;
    let timer, sent = task.offset;
    function interrupt() {
      if (upload !== task || signal.aborted) return;
      controller.abort();
      task.paused = true;
      render();
    }
    function watch() {
      clearTimeout(timer);
      timer = setTimeout(interrupt, 300000);
    }
    function progress(bytes) {
      if (bytes <= sent || signal.aborted) return;
      sent = bytes;
      watch();
    }
    try {
      task.paused = false;
      render();
      watch();
      await transfer(task, signal, resume, progress, watch);
    } catch (e) {
      if (signal.aborted) return;
      if (e?.message === unreadable) {
        find('#ft-send-error').textContent = unreadable;
        await cancel(task.id);
      } else interrupt();
      return;
    } finally {
      clearTimeout(timer);
    }
    if (signal.aborted) return;
    upload = null;
    if (loggedOut) render();
    await refresh();
  }

  async function transfer(task, signal, resume, progress, watch) {
    let high = task.offset, delay = 1000;
    while (!signal.aborted) {
      let next;
      const chunk = resume ? null : await nextChunk(task, signal);
      if (signal.aborted) return;
      try {
        if (resume) {
          const current = await request(null, null, signal);
          const row = current.transfers.find(row => row.id === task.id && row.mine);
          if (row?.state !== 'uploading') return;
          next = row.stored_bytes;
          resume = false;
          if (next === task.offset) continue;
        } else if (chunk) {
          next = await postChunk(task, chunk, signal, progress);
        } else {
          await request('send_finish', { transfer: task.id, sha256: task.hash.hex() }, signal);
          return;
        }
      } catch (e) {
        if (signal.aborted) return;
        if (e.status === 409 && Number.isInteger(e.bytes)) {
          next = e.bytes;
        } else if (e.status === 409 && !chunk && !resume) {
          // A lost finish reply can race pickup. Read the committed state before retrying.
          resume = true;
        } else if (e.status && e.status < 500) {
          if (e.status === 401) signOut();
          if (e.status !== 410) find('#ft-send-error').textContent = message(e);
          return;
        } else if (e.status === undefined) throw e;
      }
      if (signal.aborted) return;
      if (Number.isInteger(next) && next >= 0 && next <= task.file.size && next !== task.offset) {
        if (next > high) { high = next; watch(); delay = 1000; }
        task.offset = next;
        render();
        continue;
      }
      await new Promise(resolve => setTimeout(resolve, delay));
      delay = Math.min(delay * 2, 30000);
    }
  }

  function showTransfer(id) {
    if (!matchMedia('(max-width: 640px)').matches) return;
    const behavior = matchMedia('(prefers-reduced-motion: reduce)').matches ? 'instant' : 'smooth';
    body.querySelector('[data-transfer="' + id + '"]')?.scrollIntoView({ block: 'nearest', behavior });
  }

  async function start(event) {
    event.preventDefault();
    const sending = event.currentTarget === send;
    if (event.currentTarget.querySelector('button').disabled) return;
    busy = true;
    controls();
    const form = sending ? send : get;
    const error = form.querySelector('[role=alert]');
    error.textContent = '';
    find('#ft-action-error').textContent = '';
    const confirm = form.querySelector('input[id$="-confirm"]').value;
    try {
      if (sending) {
        const file = checked;
        const { transfer } = await request('send_begin', { agent, confirm, name: file.name, bytes: file.size });
        upload = { id: transfer, file, offset: 0, hashed: 0, hash: new Sha256Stream(),
          chunk: snapshot.limits.chunk_bytes,
          row: { id: transfer, name: file.name, bytes: file.size, direction: 'push', state: 'uploading',
            mine: true, requester_name: 'You', created_at: new Date().toISOString() } };
        checked = null;
        form.reset();
        runUpload(upload);
        showTransfer(transfer);
      } else {
        const { transfer } = await request('get_request', { agent, confirm, path: find('#ft-path').value });
        form.reset();
        await refresh();
        showTransfer(transfer);
      }
    } catch (e) {
      error.textContent = sending && e.status === 400 && (!e.problem || e.problem === 'name') ? badName : message(e);
      await refresh();
    } finally {
      busy = false;
      controls();
    }
  }

  send.addEventListener('submit', start);
  get.addEventListener('submit', start);
  input.addEventListener('change', checkFile);
  window.addEventListener('beforeunload', event => {
    if (upload) { event.preventDefault(); event.returnValue = true; }
  });
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) clearTimeout(pollTimer);
    else refresh();
  });
  controls();
  refresh();
})();
