(() => {
  'use strict';
  const find = selector => document.querySelector(selector);
  const { agent, csrf } = find('#ft-files').dataset;
  const endpoint = 'file_transfer_api.php';
  const send = find('#ft-send'), get = find('#ft-get'), input = find('#ft-file');
  const history = find('#ft-history'), body = history.querySelector('tbody');
  const unavailable = "File transfer isn't available on this server right now.";
  const browserError = "This browser couldn't check the file. Try another browser.";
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
  const failure = reason => "Didn't work: " + (Object.hasOwn(reasons, reason) ? reasons[reason] : 'something went wrong. Try again.');
  const active = row => ['uploading', 'queued', 'delivering', 'receiving'].includes(row.state);
  const mb = bytes => Number((bytes / 1048576).toFixed(2));
  const size = bytes => bytes > 0 && bytes < 10486 ? bytes + ' bytes' : mb(bytes) + ' MB';
  const clock = date => date.toLocaleTimeString('en-US', { hour: 'numeric', minute: '2-digit' });
  let snapshot, upload, checked, busy = false, unavailableList = false, hashOK = false;
  let pollTimer, generation = 0;

  function digest(bytes) {
    const hash = new Sha256Stream();
    hash.update(bytes);
    return hash.hex();
  }

  try {
    hashOK = !!crypto.subtle && digest(new Uint8Array()) === 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
      && digest(new TextEncoder().encode('abc')) === 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
      && digest(new Uint8Array(1000000).fill(97)) === 'cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0';
  } catch { hashOK = false; }
  if (!hashOK) find('#ft-send-error').textContent = browserError;

  function controls() {
    const blocked = !snapshot || unavailableList || busy || !!upload || !snapshot.computer.online
      || !snapshot.computer.ready || snapshot.transfers.some(active);
    send.querySelector('button').disabled = blocked || !hashOK || !checked;
    get.querySelector('button').disabled = blocked;
    input.disabled = !snapshot || busy || !!upload || !hashOK;
  }

  async function checkFile() {
    const file = input.files[0];
    checked = null;
    controls();
    const error = find('#ft-send-error');
    error.textContent = '';
    if (!file) return;
    if (file.size > snapshot.limits.max_bytes) {
      error.textContent = failure('too_large');
      return;
    }
    try {
      const first = new Uint8Array(await file.slice(0, snapshot.limits.chunk_bytes).arrayBuffer());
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

  function message(error) {
    if (error.problem === 'format') return 'Use a full path to one file, like C:\\Folder\\file.txt.';
    if (error.problem === 'protected') return failure('protected_path');
    if (error.problem === 'confirm') return "That isn't this computer's name.";
    if (error.status === 413) return failure('too_large');
    if (error.status === 429) return 'Too many transfers are waiting for your company. Finish or cancel one first.';
    if (!error.status || error.status >= 500) return unavailable;
    return failure();
  }

  async function request(action, fields, signal) {
    const options = { cache: 'no-store', signal };
    if (action) {
      options.method = 'POST';
      options.body = new FormData();
      for (const [key, value] of Object.entries({ action, csrf, ...fields })) options.body.append(key, value);
    }
    const response = await fetch(action ? endpoint : endpoint + '?agent=' + agent, options);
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
          ? upload.offset + ' of ' + row.bytes + ' bytes' : mb(upload.offset) + ' of ' + mb(row.bytes) + ' MB');
      case 'queued': return 'Waiting for the computer to pick it up (usually under a minute).';
      case 'delivering': return 'Sending to the computer…';
      case 'receiving': return 'Receiving from the computer… ' + size(row.stored_bytes) + ' so far';
      case 'done': return 'Delivered. Saved as ' + snapshot.limits.send_dir + '\\' + row.name + ' (' + size(row.bytes) + ').';
      case 'ready':
      case 'downloaded': {
        const until = new Date(row.expires_at);
        const day = until.toDateString() === new Date().toDateString() ? ' today' : ' tomorrow';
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
    if (text) node.textContent = text;
    if (className) node.className = className;
    return node;
  }

  function download(id) {
    const form = element('form');
    form.method = 'post';
    form.action = endpoint;
    for (const [name, value] of Object.entries({ action: 'download', csrf, transfer: id })) {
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
    who.append(element('small', date.toDateString() === new Date().toDateString() ? clock(date) : 'Yesterday ' + clock(date)));
    const state = element('td');
    const label = status(row);
    state.append(element('span', label, label.startsWith("Didn't work") ? 'ft-failed' : ''));
    const action = element('td');
    if (row.mine && active(row)) {
      const local = upload?.id === row.id;
      const buttons = element('div', '', 'ft-actions');
      if (local) {
        const progress = element('progress');
        progress.max = row.bytes || 1;
        progress.value = upload.offset;
        progress.setAttribute('aria-label', 'Uploading to Milepost');
        state.append(progress);
        if (upload.paused) {
          const retry = element('button', 'Try again', 'btn-sm btn-primary');
          retry.onclick = () => runUpload(upload, true);
          buttons.append(retry);
        }
      }
      const stop = element('button', row.state === 'uploading' && !local ? 'Clear it' : 'Cancel', 'btn-sm btn-ghost');
      stop.onclick = () => cancel(row.id);
      buttons.append(stop);
      action.append(buttons);
    } else if (row.mine && ['ready', 'downloaded'].includes(row.state)) {
      action.append(download(row.id));
    }
    tr.append(file, who, state, action);
    return tr;
  }

  function render() {
    controls();
    const notice = find('#ft-status');
    let text = unavailableList ? unavailable : '';
    if (snapshot) {
      const { computer, transfers } = snapshot;
      const other = transfers.find(row => !row.mine && active(row));
      if (!text && !computer.online) text = 'This computer is offline. Try again when it is online.';
      if (!text && !computer.ready) text = 'This computer needs Milepost agent 1.32.0 or newer. It has ' + (computer.agent_version || 'no version reported') + '.';
      if (!text && other) text = other.requester_name + ' is transferring a file with this computer. One at a time.';
      find('#ft-name').textContent = computer.name;
      find('#ft-presence').classList.toggle('is-online', computer.online);
      find('#ft-presence span').textContent = computer.online ? 'Online' : 'Offline';
      const rows = upload ? [upload.row, ...transfers.filter(row => row.id !== upload.id)].slice(0, 20) : transfers;
      find('#ft-empty').hidden = !!rows.length;
      history.querySelector('table').hidden = !rows.length;
      const focused = document.activeElement;
      const id = focused.closest('[data-transfer]')?.dataset.transfer;
      body.replaceChildren(...rows.map(renderRow));
      if (id) {
        const buttons = body.querySelectorAll('[data-transfer="' + id + '"] button');
        Array.from(buttons).find(button => button.textContent === focused.textContent)?.focus({ preventScroll: true });
      }
      history.dataset.loaded = '';
    }
    notice.hidden = !text;
    notice.textContent = text;
  }

  function schedule() {
    clearTimeout(pollTimer);
    if (document.hidden) return;
    const fast = snapshot?.transfers.some(row => row.mine && ['queued', 'delivering', 'receiving'].includes(row.state));
    pollTimer = setTimeout(refresh, fast ? 2000 : 15000);
  }

  async function refresh() {
    clearTimeout(pollTimer);
    const current = ++generation;
    try {
      const data = await request();
      if (current !== generation) return;
      snapshot = data;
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

  // The digest follows the file, even if the server asks for an earlier or later offset.
  async function nextChunk(task) {
    while (task.hashed < task.offset && upload === task) {
      const end = Math.min(task.hashed + task.chunk, task.offset);
      task.hash.update(new Uint8Array(await task.file.slice(task.hashed, end).arrayBuffer()));
      task.hashed = end;
    }
    if (task.offset === task.file.size || upload !== task) return null;
    const bytes = new Uint8Array(await task.file.slice(task.offset, task.offset + task.chunk).arrayBuffer());
    const end = task.offset + bytes.length;
    if (task.hashed < end) {
      task.hash.update(bytes.subarray(task.hashed - task.offset));
      task.hashed = end;
    }
    return new Blob([bytes]);
  }

  async function runUpload(task, resume = false) {
    task.paused = false;
    render();
    let progress = Date.now(), high = task.offset, delay = 1000;
    while (upload === task) {
      const left = 300000 - (Date.now() - progress);
      if (left <= 0) {
        task.paused = true;
        render();
        return;
      }
      const signal = AbortSignal.any([task.controller.signal, AbortSignal.timeout(Math.min(30000, left))]);
      let next;
      try {
        if (resume) {
          const current = await request(null, null, signal);
          const row = current.transfers.find(row => row.id === task.id && row.mine);
          if (row?.state !== 'uploading') break;
          next = row.stored_bytes;
          resume = false;
          if (next === task.offset) continue;
        } else {
          const chunk = await nextChunk(task);
          if (upload !== task) return;
          if (!chunk) {
            await request('send_finish', { transfer: task.id, sha256: task.hash.hex() }, signal);
            break;
          }
          next = (await request('send_chunk', { transfer: task.id, offset: task.offset, chunk }, signal)).bytes;
        }
      } catch (e) {
        if (upload !== task) return;
        if (e.status === 409 && Number.isInteger(e.bytes)) {
          next = e.bytes;
        } else if (e.status && e.status < 500) {
          if (e.status !== 410) find('#ft-send-error').textContent = message(e);
          break;
        }
      }
      if (upload !== task) return;
      if (Number.isInteger(next) && next >= 0 && next <= task.file.size && next !== task.offset) {
        if (next > high) { high = next; progress = Date.now(); delay = 1000; }
        task.offset = next;
        render();
        continue;
      }
      await new Promise(resolve => setTimeout(resolve, Math.min(delay, Math.max(0, progress + 300000 - Date.now()))));
      delay = Math.min(delay * 2, 30000);
    }
    if (upload !== task) return;
    upload = null;
    await refresh();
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
          controller: new AbortController(), chunk: snapshot.limits.chunk_bytes,
          row: { id: transfer, name: file.name, bytes: file.size, direction: 'push', state: 'uploading',
            mine: true, requester_name: 'You', created_at: new Date().toISOString() } };
        checked = null;
        form.reset();
        runUpload(upload);
      } else {
        await request('get_request', { agent, confirm, path: find('#ft-path').value });
        form.reset();
        await refresh();
      }
    } catch (e) {
      error.textContent = message(e);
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
