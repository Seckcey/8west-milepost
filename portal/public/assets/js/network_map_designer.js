(function () {
  'use strict';

  const root = document.getElementById('nm-designer');
  if (!root) return;
  const palette = root.querySelector('#nm-palette');
  const inspector = root.querySelector('#nm-inspector');
  const status = root.querySelector('#nm-designer-status');
  const connect = root.querySelector('#nm-connect');
  const lock = root.querySelector('#nm-lock');
  const types = new Map(Array.from(palette.querySelectorAll('[data-nm-palette-type]'),
    button => [button.dataset.nmPaletteType, button.textContent.trim()]));
  const media = Object.entries(JSON.parse(root.dataset.media));
  let canvas = root.querySelector('#nm-designer-canvas');
  const { clientId, mapVersion } = canvas.dataset;
  let svg, names, links, fitBox, nodes, paths;
  let selected = null;
  let connecting = false;
  let first = null;
  let drag = null;
  let keyboard = null;
  let stopped = false;
  let queue = Promise.resolve();
  let pending = 0;
  const moves = new Map();

  function element(tag, text) {
    const el = document.createElement(tag);
    el.textContent = text;
    return el;
  }

  function button(label, action) {
    const el = element('button', label);
    el.type = 'button';
    el.addEventListener('click', action);
    return el;
  }

  function setStatus(state, text) {
    status.dataset.state = state;
    status.textContent = text;
    if (state === 'conflict') status.append(button('Reload', () => location.reload()));
  }

  function conflict() {
    stopped = true;
    if (keyboard) clearTimeout(keyboard.timer);
    keyboard = null;
    setStatus('conflict', 'The network changed while you were designing. Reload to see the latest.');
  }

  // Keep the original version for every queued request. A refreshed map may itself reveal a rebuild.
  function saveEdit(action, fields = {}) {
    if (stopped) return Promise.resolve();
    if (action !== 'save_positions') flushKeys();
    const selection = selected;
    pending++;
    setStatus('saving', 'Saving…');
    queue = queue.then(async () => {
      if (stopped) { pending--; return; }
      let written = false;
      let failure = 'Could not save. Check the connection and try again.';
      try {
        const response = await fetch('network_map_edit.php', {
          method: 'POST', credentials: 'same-origin', headers: { Accept: 'application/json' },
          body: new URLSearchParams({ ...fields, csrf: root.dataset.csrf, client_id: clientId,
            map_version: mapVersion, action, format: 'json' })
        });
        if (response.status === 409) return conflict();
        failure = 'Reload the page and try again. You may be asked to sign in.';
        const result = await response.json();
        if (!response.ok || result?.ok !== true) {
          if (typeof result?.error === 'string' && result.error.trim()) failure = result.error;
          throw new Error('Edit refused');
        }
        written = true;
        failure = 'Change saved. Reload to see the updated map. You may be asked to sign in.';
        if (selection === selected && result.node) selected = { node: result.node };
        await refreshCanvas();
        if (!stopped && action === 'add_link' && selection === selected) {
          // The server stores the endpoints in key order. Select the new manual line even
          // when a discovered line already joins the same pair.
          for (const [link, path] of paths) {
            const { nmFrom, nmTo } = path.dataset;
            if (links[link].manual && ((nmFrom === fields.from && nmTo === fields.to) ||
                (nmFrom === fields.to && nmTo === fields.from))) {
              selected = { link };
              showSelection();
              break;
            }
          }
        }
        if (!stopped && pending === 1 && !keyboard) setStatus('saved', 'All changes saved');
        return true;
      } catch {
        if (!stopped) {
          if (!written && selection === selected && action !== 'save_positions') showSelection();
          setStatus('error', failure);
        }
        return written ? null : false;
      } finally {
        pending--;
      }
    });
    return queue;
  }

  async function refreshCanvas() {
    const response = await fetch('network_map_designer.php?id=' + clientId + '&part=canvas',
      { credentials: 'same-origin', cache: 'no-store' });
    if (response.status === 409) return conflict();
    if (!response.ok) throw new Error('Map unavailable');
    const doc = new DOMParser().parseFromString(await response.text(), 'text/html');
    const next = doc.body.firstElementChild;
    if (doc.body.childElementCount !== 1 || next.id !== 'nm-designer-canvas' ||
        next.dataset.clientId !== clientId || !next.querySelector('svg.nm-svg') || next.querySelector('script')) {
      throw new Error('Unexpected map response');
    }
    if (next.dataset.mapVersion !== mapVersion) return conflict();
    // Keep pointer capture alive through the end of a drag started during this request.
    if (drag) await drag.finished;
    const box = svg.getAttribute('viewBox');
    const refocus = canvas.contains(document.activeElement);
    canvas.replaceWith(next);
    canvas = next;
    bindCanvas();
    svg.setAttribute('viewBox', box);
    for (const [key, xy] of moves) if (nodes.has(key)) place(key, xy);
    showSelection();
    if (refocus) selectedElement()?.focus({ preventScroll: true });
  }

  function bindCanvas() {
    svg = canvas.querySelector('svg.nm-svg');
    fitBox = svg.getAttribute('viewBox');
    names = JSON.parse(canvas.dataset.names);
    links = JSON.parse(canvas.dataset.links);
    lock.textContent = canvas.dataset.locked === '1' ? 'Unlock layout' : 'Lock layout';
    nodes = new Map();
    paths = new Map();
    for (const node of svg.querySelectorAll('a[data-nm-key]')) {
      nodes.set(node.dataset.nmKey, node);
      node.setAttribute('role', 'button');
      node.setAttribute('tabindex', '0');
    }
    for (const path of svg.querySelectorAll('path[data-link]')) {
      const { link, nmFrom, nmTo } = path.dataset;
      paths.set(link, path);
      path.parentElement.removeAttribute('aria-hidden');
      path.setAttribute('role', 'button');
      path.setAttribute('tabindex', '0');
      path.setAttribute('aria-label', names[nmFrom] + ' to ' + names[nmTo]);
      // Give even a dotted line a continuous, wider target without changing its visible pattern.
      const target = document.createElementNS('http://www.w3.org/2000/svg', 'path');
      target.setAttribute('d', path.getAttribute('d'));
      target.setAttribute('class', 'nm-link-target');
      target.dataset.targetLink = link;
      target.setAttribute('aria-hidden', 'true');
      path.before(target);
    }
    svg.addEventListener('wheel', event => {
      event.preventDefault();
      zoom(event.deltaY < 0 ? 0.85 : 1 / 0.85, point(event));
    }, { passive: false });
    svg.addEventListener('pointerdown', beginDrag);
    svg.addEventListener('pointermove', moveDrag);
    svg.addEventListener('pointerup', finishDrag);
    svg.addEventListener('pointercancel', finishDrag);
    svg.addEventListener('lostpointercapture', finishDrag);
    svg.addEventListener('click', choose);
    svg.addEventListener('dragstart', event => event.preventDefault());
    svg.addEventListener('dragover', event => {
      if (paletteType && !stopped) {
        event.preventDefault();
        event.dataTransfer.dropEffect = 'copy';
      }
    });
    svg.addEventListener('drop', event => {
      event.preventDefault();
      if (paletteType) addNode(paletteType, point(event));
      paletteType = null;
    });
  }

  function selectedElement() {
    if (!selected) return null;
    return selected.node ? nodes.get(selected.node) : paths.get(selected.link);
  }

  function picker(label, options, value, onChange) {
    const field = element('label', label);
    const select = document.createElement('select');
    for (const [key, text] of options) select.add(new Option(text, key));
    select.value = value;
    select.addEventListener('change', () => onChange(select.value));
    field.append(select);
    inspector.append(field);
  }

  function inspectNode(el) {
    const node = el.dataset.nmKey;
    const manual = el.dataset.nmManual === '1';
    inspector.append(element('h2', manual ? 'Manual device' : 'Device'));
    const field = element('label', 'Name');
    const input = document.createElement('input');
    input.value = names[node];
    input.maxLength = Number(root.dataset.labelLimit);
    input.addEventListener('change', () => {
      if (input.value !== names[node]) saveEdit('rename', { node, label: input.value });
    });
    input.addEventListener('keydown', event => {
      if (event.key === 'Enter') { event.preventDefault(); input.blur(); }
    });
    field.append(input);
    inspector.append(field);
    picker('Type', [['auto', 'Original type'], ...types], el.dataset.nmType,
      type => saveEdit('set_type', { node, type }));
    inspector.append(button('Hide device', () => saveEdit('hide', { node })));
    if (manual) {
      inspector.append(button('Remove device', async () => {
        if (await window.mpConfirm({ title: 'Remove device?',
          body: 'This removes the device, its manual links and its saved connection types from the map.',
          ok: 'Remove device', danger: true })) saveEdit('remove_node', { node });
      }));
    }
    inspector.append(element('p', 'Drag to move, or use the arrow keys. Hold Shift for larger steps.'));
  }

  function inspectLink(path) {
    const { link, nmFrom: from, nmTo: to } = path.dataset;
    const info = links[link];
    inspector.append(element('h2', 'Link'), element('p', names[from] + ' ↔ ' + names[to]));
    picker('Media', media, info.media, value => saveEdit('set_link_media', { from, to, media: value }));
    if (info.class === 'inferred') {
      inspector.append(button('Confirm link', () => saveEdit('confirm_link', { link })),
        button('Reject link', () => saveEdit('reject_link', { link })));
    } else if (info.manual) {
      inspector.append(button('Remove link', () => saveEdit('remove_link', { link })));
    } else if (info.confirmed) {
      inspector.append(button('Undo confirmation', () => saveEdit('undo_link', { link })));
    }
  }

  function showSelection() {
    svg.querySelectorAll('.is-selected').forEach(el => el.classList.remove('is-selected'));
    const el = selectedElement();
    if (el) el.classList.add('is-selected');
    else selected = null;
    connect.setAttribute('aria-pressed', String(connecting));
    inspector.replaceChildren();
    if (connecting) {
      inspector.append(element('h2', 'Connect devices'), element('p', first
        ? 'Choose another device to connect to ' + names[first] + '.' : 'Choose the first device.'));
    } else if (selected?.node) inspectNode(el);
    else if (selected?.link) inspectLink(el);
    else inspector.append(element('h2', 'Details'), element('p', 'Select a device or link to edit it. Drag the background to pan.'));
  }

  function choose(event) {
    event.preventDefault();
    if (stopped || skipClick) return;
    const node = event.target.closest('[data-nm-key]');
    const link = event.target.dataset.link || event.target.dataset.targetLink;
    if (connecting && !node) return;
    flushKeys();
    if (node) {
      const key = node.dataset.nmKey;
      selected = { node: key };
      node.focus({ preventScroll: true });
      if (connecting && first && first !== key) {
        const from = first;
        connecting = false;
        first = null;
        saveEdit('add_link', { from, to: key });
      } else if (connecting) first = key;
    } else {
      selected = link ? { link } : null;
      if (link) paths.get(link).focus({ preventScroll: true });
    }
    showSelection();
  }

  connect.addEventListener('click', () => {
    if (stopped) return;
    connecting = !connecting;
    first = selected = null;
    showSelection();
  });
  lock.addEventListener('click', () => saveEdit(canvas.dataset.locked === '1' ? 'unlock' : 'lock'));
  root.querySelector('#nm-reset').addEventListener('click', async () => {
    if (stopped) return;
    if (await window.mpConfirm({ title: 'Reset layout?',
      body: 'This discards every saved position on this map and restores the automatic layout.',
      ok: 'Reset layout', danger: true })) saveEdit('reset_positions');
  });
  root.querySelector('#nm-review').addEventListener('click', () => saveEdit('mark_reviewed'));

  function point(event, inverse = svg.getScreenCTM().inverse()) {
    return new DOMPoint(event.clientX, event.clientY).matrixTransform(inverse);
  }

  function zoom(factor, centre) {
    const box = svg.viewBox.baseVal;
    const base = Number(fitBox.split(' ')[2]);
    const scale = Math.min(base * 8, Math.max(base / 32, box.width * factor)) / box.width;
    const x = centre?.x ?? box.x + box.width / 2;
    const y = centre?.y ?? box.y + box.height / 2;
    svg.setAttribute('viewBox', [x + (box.x - x) * scale, y + (box.y - y) * scale,
      box.width * scale, box.height * scale].join(' '));
  }

  root.querySelector('#nm-zoom-in').addEventListener('click', () => zoom(0.8));
  root.querySelector('#nm-zoom-out').addEventListener('click', () => zoom(1.25));
  root.querySelector('#nm-fit').addEventListener('click', () => svg.setAttribute('viewBox', fitBox));

  const clamp = n => Math.max(0, Math.min(4000, Math.round(n)));
  let paletteType = null;
  const pendingAdds = new Set();

  // Reserve the centre until its new device arrives in the refreshed drawing, even on a rapid second click.
  function centrePosition(w, h) {
    const box = svg.viewBox.baseVal;
    const x = clamp(box.x + (box.width - w) / 2), y = clamp(box.y + (box.height - h) / 2);
    const occupied = [...Array.from(nodes.values(), position), ...pendingAdds];
    const free = (u, v) => !occupied.some(([a, b]) => Math.abs(a - u) < w && Math.abs(b - v) < h);
    if (free(x, y)) return [x, y];
    for (let step = 1; step <= 4000 / h; step++) {
      const dx = step * (w + 12), dy = step * (h + 12);
      for (const [u, v] of [[x + dx, y], [x - dx, y], [x, y + dy], [x, y - dy]]) {
        if (u === clamp(u) && v === clamp(v) && free(u, v)) return [u, v];
      }
    }
    return [x, y];
  }

  function addNode(type, at) {
    const w = Number(svg.dataset.nmNodeW), h = Number(svg.dataset.nmNodeH);
    const xy = at ? [clamp(at.x - w / 2), clamp(at.y - h / 2)] : centrePosition(w, h);
    pendingAdds.add(xy);
    saveEdit('add_node', { type, label: types.get(type), x: xy[0], y: xy[1] })
      .finally(() => pendingAdds.delete(xy));
  }
  palette.addEventListener('dragstart', event => {
    paletteType = event.target.closest('[data-nm-palette-type]')?.dataset.nmPaletteType;
    if (!paletteType) return;
    event.dataTransfer.effectAllowed = 'copy';
    event.dataTransfer.setData('text/plain', paletteType);
  });
  palette.addEventListener('dragend', () => { paletteType = null; });
  palette.addEventListener('click', event => {
    const item = event.target.closest('[data-nm-palette-type]');
    if (!item) return;
    addNode(item.dataset.nmPaletteType);
  });

  function position(node) {
    return moves.get(node.dataset.nmKey) || [Number(node.dataset.nmX), Number(node.dataset.nmY)];
  }

  // Intersect the centre-to-centre line with each box, just as the server does for saved positions.
  function place(key, xy) {
    const node = nodes.get(key);
    moves.set(key, xy);
    node.setAttribute('transform', 'translate(' + (xy[0] - node.dataset.nmX) + ' ' + (xy[1] - node.dataset.nmY) + ')');
    const w = Number(svg.dataset.nmNodeW), h = Number(svg.dataset.nmNodeH);
    for (const path of paths.values()) {
      const { nmFrom: from, nmTo: to } = path.dataset;
      if (from !== key && to !== key) continue;
      const [x, y] = position(nodes.get(from));
      const [u, v] = position(nodes.get(to));
      const dx = u - x, dy = v - y;
      const ratio = 0.5 / (Math.max(Math.abs(dx) / w, Math.abs(dy) / h) || 1);
      const d = 'M' + (x + w / 2 + dx * ratio) + ' ' + (y + h / 2 + dy * ratio)
        + ' L' + (u + w / 2 - dx * ratio) + ' ' + (v + h / 2 - dy * ratio);
      path.setAttribute('d', d);
      const target = path.previousElementSibling;
      target.setAttribute('d', d);
      if (target.previousElementSibling?.classList.contains('network-topology-halo')) {
        target.previousElementSibling.setAttribute('d', d);
      }
    }
  }

  function savePosition(key) {
    const xy = moves.get(key);
    saveEdit('save_positions', { positions: JSON.stringify({ [key]: xy }) }).then(saved => {
      if (stopped || saved === null || moves.get(key) !== xy) return;
      const node = nodes.get(key);
      if (!saved && node) place(key, [Number(node.dataset.nmX), Number(node.dataset.nmY)]);
      moves.delete(key);
    });
  }

  let skipClick = false;
  function beginDrag(event) {
    if (drag || event.button !== 0 || !event.isPrimary) return;
    skipClick = false;
    const node = event.target.closest('[data-nm-key]');
    if (event.target !== svg && (!node || connecting || stopped)) return;
    if (node) event.preventDefault(); // Keep the SVG anchor's native link drag from taking the pointer.
    const inverse = svg.getScreenCTM().inverse();
    const box = svg.viewBox.baseVal;
    drag = { node, inverse, start: point(event, inverse), id: event.pointerId, moved: false,
      origin: node ? position(node) : [box.x, box.y, box.width, box.height] };
    drag.finished = new Promise(resolve => { drag.release = resolve; });
    (node || svg).setPointerCapture(event.pointerId);
  }

  function moveDrag(event) {
    if (!drag || event.pointerId !== drag.id) return;
    const p = point(event, drag.inverse);
    const dx = p.x - drag.start.x, dy = p.y - drag.start.y;
    if (!drag.moved && Math.hypot(dx, dy) < 3) return;
    const [x, y, w, h] = drag.origin;
    if (drag.node) {
      if (stopped) return;
      const key = drag.node.dataset.nmKey;
      if (!drag.moved) {
        flushKeys();
        selected = { node: key };
        showSelection();
      }
      place(key, [clamp(x + dx), clamp(y + dy)]);
    } else {
      svg.setAttribute('viewBox', [x - dx, y - dy, w, h].join(' '));
    }
    drag.moved = true;
  }

  function finishDrag(event) {
    if (!drag || event.pointerId !== drag.id) return;
    const current = drag;
    drag = null;
    current.release();
    skipClick = current.moved;
    if (!current.moved || !current.node) return;
    const key = current.node.dataset.nmKey;
    if (event.type === 'pointerup' && !stopped) savePosition(key);
    else place(key, current.origin);
  }

  function flushKeys() {
    if (!keyboard) return;
    clearTimeout(keyboard.timer);
    const key = keyboard.key;
    keyboard = null;
    savePosition(key);
  }

  root.addEventListener('keydown', event => {
    if (event.key === 'Escape' && connecting) {
      connect.click();
      return;
    }
    if (stopped || !svg.contains(event.target)) return;
    if (event.key === 'Enter' || event.key === ' ') {
      skipClick = false;
      choose(event);
      return;
    }
    if (connecting || drag || event.altKey || event.ctrlKey || event.metaKey) return;
    const delta = { ArrowLeft: [-1, 0], ArrowRight: [1, 0], ArrowUp: [0, -1], ArrowDown: [0, 1] }[event.key];
    const key = event.target.closest('[data-nm-key]')?.dataset.nmKey;
    if (!delta || !key) return;
    event.preventDefault();
    if (keyboard && keyboard.key !== key) flushKeys();
    if (selected?.node !== key) {
      selected = { node: key };
      showSelection();
    }
    const step = event.shiftKey ? 40 : 10;
    const [x, y] = position(nodes.get(key));
    place(key, [clamp(x + delta[0] * step), clamp(y + delta[1] * step)]);
    if (keyboard) clearTimeout(keyboard.timer);
    keyboard = { key, timer: setTimeout(flushKeys, 600) };
    setStatus('saving', 'Saving…');
  });

  bindCanvas();
})();
