/**
 * Run with NODE_PATH=<dir>/node_modules node portal/tests/network_map_designer_browser_test.mjs.
 * Real PHP page, SVG, edit planner and browser assets. The database and version fence are simulated.
 */
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const { chromium } = createRequire(import.meta.url)('playwright');
const here = dirname(fileURLToPath(import.meta.url));
const origin = 'https://milepost.example.test';
const designer = '/network_map_designer.php';
const endpoint = '/network_map_edit.php';
const canvas = '#nm-designer-canvas';
const svg = canvas + ' svg.nm-svg:visible';
const palette = '#nm-palette button[data-nm-palette-type="switch"]';
const device = key => svg + ' [data-nm-key="' + key + '"]';
const link = svg + ' path[data-nm-from="agent:1"][data-nm-to="agent:2"]';
const browser = await chromium.launch({ headless: true });
let passed = 0, failed = 0;
const fixture = input => JSON.parse(execFileSync('php', [join(here, 'network_map_page_fixture.php'),
  Buffer.from(JSON.stringify({ page: designer.slice(1), id: 30, role: 'admin', ...input })).toString('base64')], { encoding: 'utf8' }));

async function check(name, run, width = 1440, inferred = false) {
  const context = await browser.newContext({ viewport: { width, height: 900 } });
  const page = await context.newPage();
  page.setDefaultTimeout(8000);
  const errors = [];
  const state = { posts: [], edits: [], version: 4, hold: null };
  page.on('pageerror', error => errors.push(error.message));
  await page.route('**/*', async route => {
    const request = route.request();
    const url = new URL(request.url());
    try {
      assert.equal(url.origin, origin);
      if (url.pathname === designer && request.method() === 'GET') {
        assert.equal(url.searchParams.get('id'), '30');
        const fragment = url.searchParams.get('part') === 'canvas';
        const result = fixture({ fragment, version: state.version, edits: state.edits, inferred });
        return await route.fulfill({ status: result.status, contentType: 'text/html', body: result.body });
      }
      if (url.pathname === endpoint && request.method() === 'POST') {
        const post = Object.fromEntries(new URLSearchParams(request.postData()));
        state.posts.push(post);
        assert.equal(post.csrf, 'map-test-token');
        assert.equal(post.client_id, '30');
        assert.equal(post.format, 'json');
        assert.equal(post.map_version, await page.locator(canvas).getAttribute('data-map-version'));
        if (state.hold) await state.hold;
        if (Number(post.map_version) !== state.version) {
          return await route.fulfill({ status: 409, json: { ok: false, error: 'Reload and try again.' } });
        }
        if (state.failure) {
          const failure = state.failure;
          state.failure = null;
          return failure === 'abort' ? await route.abort('failed') : await route.fulfill(failure);
        }
        if (state.refusal) {
          const error = state.refusal;
          state.refusal = null;
          return await route.fulfill({ status: 422, json: { ok: false, error } });
        }
        const ops = fixture({ post, edits: state.edits, inferred });
        const result = { ok: true, written: ops.length, message: 'Saved.' };
        for (const op of ops) {
          state.edits = state.edits.filter(row => row.kind !== op.kind || row.subject !== op.subject);
          if (op.op === 'set') {
            state.edits.push({ kind: op.kind, subject: op.subject, value: op.value, revision: 1, updated_by: 3,
              created_at: '2026-12-20 10:00:00', updated_at: '2026-12-20 10:00:00' });
            if (op.kind === 'manual_node') result.node = op.subject;
          }
        }
        return await route.fulfill({ json: result });
      }
      if (/^\/assets\/(css|js)\/[\w.-]+\.(css|js)$/.test(url.pathname)) {
        return await route.fulfill({ path: join(here, '../public', url.pathname) });
      }
      // Optional pictures, fonts and the favicon are absent in this fixture.
      return await route.fulfill({ status: 404 });
    } catch (err) {
      errors.push(err.message);
      await route.abort().catch(() => {});
    }
  });
  try {
    const response = await page.goto(origin + designer + '?id=30');
    assert.equal(response.status(), 200, 'designer must be implemented (HTTP ' + response.status() + ')');
    await page.locator('body.experience-shell > header.topbar').waitFor({ state: 'attached' });
    await page.locator('main.container#main-content > #nm-designer').waitFor();
    await page.locator(svg).waitFor();
    await run(page, state);
    assert.deepEqual(errors, []);
    passed++;
    console.log('ok ' + name);
  } catch (error) {
    failed++;
    console.error('FAIL ' + name + ': ' + error.message, ...errors);
  } finally {
    await context.close();
  }
}

async function structural(page, state, action, gesture) {
  const old = await page.locator(canvas).elementHandle();
  const count = state.posts.length;
  await gesture();
  await old.waitForElementState('hidden');
  assert.equal(await old.evaluate(el => el.isConnected), false, 'old canvas replaced');
  await page.locator(svg).waitFor();
  assert.equal(state.posts.length, count + 1);
  assert.equal(state.posts[count].action, action);
  return state.posts[count];
}

async function addByKey(page, state) {
  const post = await structural(page, state, 'add_node', () => page.locator(palette).press('Enter'));
  assert.equal(post.type, 'switch');
  const key = state.edits.filter(row => row.kind === 'manual_node').at(-1)?.subject;
  assert.match(key, /^man:[0-9a-f]{16}$/);
  await page.locator(device(key)).waitFor({ state: 'attached' });
  return key;
}

async function connect(page, state, key) {
  const post = await structural(page, state, 'add_link', async () => {
    await page.getByRole('button', { name: /^Connect$/i }).click();
    await page.locator(device('agent:1')).click();
    await page.locator(device(key)).click();
  });
  assert.deepEqual([post.from, post.to].sort(), ['agent:1', key].sort());
  assert.equal(await page.locator(svg + ' path[data-nm-from="' + key + '"], ' + svg + ' path[data-nm-to="' + key + '"]').count(), 1);
}

async function dragDevice(page) {
  const node = page.locator(device('agent:1'));
  await node.scrollIntoViewIfNeeded();
  const b = await node.boundingBox();
  await page.mouse.move(b.x + b.width / 2, b.y + b.height / 2);
  await page.mouse.down();
  await page.mouse.move(b.x + b.width / 2 + 35, b.y + b.height / 2 + 38, { steps: 8 });
}

const viewBox = page => page.locator(svg).getAttribute('viewBox');
const control = (page, name) => page.getByRole('button', { name, exact: true });
const inspector = page => page.locator('#nm-inspector');

async function clickLine(page, selector) {
  const point = await page.locator(selector).evaluate(path => {
    const p = path.getPointAtLength(path.getTotalLength() / 2).matrixTransform(path.getScreenCTM());
    return { x: p.x, y: p.y };
  });
  await page.mouse.click(point.x, point.y);
}

try {
  await check('palette drop places one switch at the drop point', async (page, state) => {
    const area = page.locator(svg);
    const target = await area.evaluate(el => {
      const box = el.getBoundingClientRect();
      const x = Math.round(box.width * 0.65), y = Math.round(box.height * 0.75);
      const point = new DOMPoint(box.left + x, box.top + y).matrixTransform(el.getScreenCTM().inverse());
      return { x, y, mapX: point.x, mapY: point.y, w: +el.dataset.nmNodeW, h: +el.dataset.nmNodeH };
    });
    const post = await structural(page, state, 'add_node', () => page.locator(palette).dragTo(area,
      { targetPosition: { x: target.x, y: target.y } }));
    assert.equal(post.type, 'switch');
    for (const [value, point, size] of [[post.x, target.mapX, target.w], [post.y, target.mapY, target.h]]) {
      assert.match(value, /^\d+$/);
      assert.ok(+value <= 4000 && +value <= point + 2 && point <= +value + size + 2, 'drop lands inside the new box');
    }
    assert.equal(await page.locator(svg + ' [data-nm-key^="man:"]').count(), 1);
  });

  await check('Enter adds a palette device', addByKey);

  await check('a palette click after Enter places the second device beside the first', async (page, state) => {
    await addByKey(page, state);
    const next = await structural(page, state, 'add_node', () => page.locator(palette).click());
    const first = state.posts[0];
    const size = await page.locator(svg).evaluate(el => [+el.dataset.nmNodeW, +el.dataset.nmNodeH]);
    assert.ok(Math.abs(next.x - first.x) >= size[0] || Math.abs(next.y - first.y) >= size[1]);
    assert.equal(await page.locator(svg + ' [data-nm-key^="man:"]').count(), 2);
  });

  await check('arrows move 10 or 40, clamp, and save just the selection 600 ms after the last key', async (page, state) => {
    const node = page.locator(device('agent:1'));
    await node.click();
    const position = () => node.evaluate(el => {
      const rect = el.querySelector('.nm-node-box');
      const p = new DOMPoint(rect.x.baseVal.value, rect.y.baseVal.value).matrixTransform(el.getScreenCTM())
        .matrixTransform(el.ownerSVGElement.getScreenCTM().inverse());
      return [Math.round(p.x), Math.round(p.y)];
    });
    const [x, y] = await position();
    assert.ok(y < 40, 'first row is within one Shift step of the top');
    const now = new Date('2026-12-20T12:00:00Z');
    await page.clock.install({ time: now });
    await page.clock.pauseAt(new Date(+now + 10000));
    await page.keyboard.press('ArrowRight');
    assert.deepEqual(await position(), [x + 10, y]);
    await page.clock.runFor(400);
    await page.keyboard.press('Shift+ArrowRight');
    assert.deepEqual(await position(), [x + 50, y]);
    await page.clock.runFor(400);
    await page.keyboard.press('Shift+ArrowUp');
    assert.deepEqual(await position(), [x + 50, 0]);
    await page.clock.runFor(599);
    assert.equal(state.posts.length, 0);
    const saved = page.waitForResponse(r => new URL(r.url()).pathname === endpoint);
    await page.clock.runFor(1);
    assert.equal((await saved).status(), 200);
    await page.clock.runFor(1000);
    assert.equal(state.posts.length, 1);
    assert.equal(state.posts[0].action, 'save_positions');
    assert.deepEqual(JSON.parse(state.posts[0].positions), { 'agent:1': [x + 50, 0] });
  });

  await check('rename saves the selected device and redraws its name', async (page, state) => {
    await page.locator(device('agent:1')).click();
    const field = inspector(page).getByRole('textbox', { name: 'Name' });
    await field.fill('North office');
    const post = await structural(page, state, 'rename', () => field.press('Enter'));
    assert.equal(post.node, 'agent:1');
    assert.equal(post.label, 'North office');
    assert.match(await page.locator(device('agent:1')).textContent(), /North office/);
    assert.equal(await field.inputValue(), 'North office', 'selection survives refresh');
  });

  await check('changing type saves the selected device and redraws its type', async (page, state) => {
    await page.locator(device('agent:2')).click();
    const post = await structural(page, state, 'set_type', () =>
      inspector(page).getByRole('combobox', { name: 'Type' }).selectOption('printer'));
    assert.equal(post.node, 'agent:2');
    assert.equal(post.type, 'printer');
    assert.equal(await page.locator(device('agent:2')).getAttribute('data-nm-type'), 'printer');
  });

  await check('hide removes the selected discovered device from the canvas', async (page, state) => {
    await page.locator(device('agent:1')).click();
    assert.equal(await inspector(page).getByRole('button', { name: /remove/i }).count(), 0);
    const post = await structural(page, state, 'hide', () => inspector(page).getByRole('button', { name: /hide/i }).click());
    assert.equal(post.node, 'agent:1');
    assert.equal(await page.locator(device('agent:1')).count(), 0);
    assert.equal(await page.locator(device('agent:2')).count(), 1);
  });

  await check('remove a manual link without removing its devices', async (page, state) => {
    const key = await addByKey(page, state);
    await connect(page, state, key);
    const id = state.edits.find(row => row.kind === 'manual_link').subject;
    const manual = svg + ' path[data-link="' + id + '"]';
    await clickLine(page, manual);
    const post = await structural(page, state, 'remove_link', () => inspector(page).getByRole('button', { name: /remove/i }).click());
    assert.equal(post.link, id);
    assert.equal(await page.locator(manual).count(), 0);
    assert.equal(await page.locator(device(key)).count(), 1);
    assert.equal(await page.locator(link).count(), 1);
  });

  for (const [name, action] of [['Confirm', 'confirm_link'], ['Reject', 'reject_link']]) {
    await check(name + ' an inferred link', async (page, state) => {
      await clickLine(page, link);
      const post = await structural(page, state, action, () => inspector(page).getByRole('button', { name: new RegExp(name, 'i') }).click());
      assert.equal(post.link, 'k0000000000000001');
      if (name === 'Confirm') assert.match(await page.locator(link).getAttribute('class'), /nm-link-manual/);
      else assert.equal(await page.locator(link).count(), 0);
    }, 1440, true);
  }

  await check('Lock and Unlock each save once and update the control', async (page, state) => {
    await structural(page, state, 'lock', () => control(page, 'Lock layout').click());
    assert.equal(state.edits.filter(row => row.kind === 'node_position').length, 2);
    await structural(page, state, 'unlock', () => control(page, 'Unlock layout').click());
    await control(page, 'Lock layout').waitFor();
  });
  await check('Reset layout asks before clearing saved positions and only confirmation sends a change', async (page, state) => {
    await addByKey(page, state);
    assert.ok(state.edits.some(row => row.kind === 'node_position'));
    const previous = structuredClone(state.edits);
    const count = state.posts.length;
    const dialog = page.locator('#mp-confirm[open]');
    const ask = () => control(page, 'Reset layout').click();
    await ask();
    await dialog.waitFor();
    assert.equal(await dialog.locator('h2').textContent(), 'Reset layout?');
    assert.equal(await dialog.locator('.mp-confirm-body').textContent(),
      'This discards every saved position on this map and restores the automatic layout.');
    assert.equal(await dialog.locator('.btn-danger').textContent(), 'Reset layout');
    await dialog.getByRole('button', { name: 'Cancel' }).click();
    await dialog.waitFor({ state: 'hidden' });
    assert.equal(state.posts.length, count);
    assert.deepEqual(state.edits, previous);
    await structural(page, state, 'reset_positions', async () => {
      await ask();
      await dialog.getByRole('button', { name: 'Reset layout' }).click();
    });
    assert.ok(!state.edits.some(row => row.kind === 'node_position'));
    assert.deepEqual(state.posts.map(post => post.action), ['add_node', 'reset_positions']);
  });
  await check('Mark reviewed saves once', async (page, state) => {
    await structural(page, state, 'mark_reviewed', () => control(page, 'Mark reviewed').click());
    assert.ok(state.edits.some(row => row.kind === 'reviewed'));
  });
  await check('Fit restores the original viewBox without saving', async (page, state) => {
    const start = await viewBox(page);
    await control(page, 'Zoom out').click();
    assert.ok(+((await viewBox(page)).split(/\s+/)[2]) > +start.split(/\s+/)[2]);
    await control(page, 'Fit').click();
    assert.equal(await viewBox(page), start);
    assert.equal(state.posts.length, 0);
  });

  await check('save progress, success, a 422 and recovery are announced', async (page, state) => {
    const status = page.locator('#nm-designer-status');
    let release;
    state.hold = new Promise(resolve => { release = resolve; });
    const request = page.waitForRequest(r => new URL(r.url()).pathname === endpoint);
    try {
      await control(page, 'Mark reviewed').click();
      await request;
      assert.equal(await status.textContent(), 'Saving…');
    } finally { release(); }
    await status.filter({ hasText: 'All changes saved' }).waitFor();
    const message = 'This test map has too many saved changes.';
    state.refusal = message;
    const refused = page.waitForResponse(r => r.status() === 422);
    await control(page, 'Lock layout').click();
    await refused;
    await status.filter({ hasText: message }).waitFor();
    assert.equal(await status.getAttribute('data-state'), 'error');
    await structural(page, state, 'lock', () => control(page, 'Lock layout').click());
    await status.filter({ hasText: 'All changes saved' }).waitFor();
    assert.deepEqual(state.posts.map(post => post.action), ['mark_reviewed', 'lock', 'lock']);
  });

  const reload = 'Reload the page and try again. You may be asked to sign in.';
  for (const [reason, failure, message] of [
    ['a plain-text 403', { status: 403, contentType: 'text/plain', body: 'Invalid CSRF token.' }, reload],
    ['a sign-in page', { status: 200, contentType: 'text/html', body: '<html><body>Sign in</body></html>' }, reload],
    ['an aborted request', 'abort', 'Could not save. Check the connection and try again.']
  ]) {
    await check(reason + ' shows a plain message and the next edit saves', async (page, state) => {
      state.failure = failure;
      const status = page.locator('#nm-designer-status');
      await control(page, 'Lock layout').click();
      await page.locator('#nm-designer-status[data-state="error"]').waitFor();
      assert.equal(await status.textContent(), message);
      assert.equal(state.edits.length, 0);
      await structural(page, state, 'lock', () => control(page, 'Lock layout').click());
      await control(page, 'Unlock layout').waitFor();
      await status.filter({ hasText: 'All changes saved' }).waitFor();
      assert.deepEqual(state.posts.map(post => post.action), ['lock', 'lock']);
      assert.equal(state.edits.filter(row => row.kind === 'node_position').length, 2);
    });
  }

  await check('a link follows a drag before one position is posted on drop', async (page, state) => {
    const path = page.locator(link);
    const before = await path.getAttribute('d');
    await dragDevice(page);
    await page.waitForFunction(([selector, old]) => [...document.querySelectorAll(selector)].some(el => el.getAttribute('d') !== old),
      ['#nm-designer-canvas path[data-nm-from="agent:1"][data-nm-to="agent:2"]', before]);
    assert.notEqual(await path.getAttribute('d'), before);
    assert.equal(state.posts.length, 0);
    const response = page.waitForResponse(r => new URL(r.url()).pathname === endpoint);
    await page.mouse.up();
    assert.equal((await response).status(), 200);
    await page.waitForTimeout(700);
    assert.equal(state.posts.length, 1);
    assert.equal(state.posts[0].action, 'save_positions');
    const positions = JSON.parse(state.posts[0].positions);
    assert.deepEqual(Object.keys(positions), ['agent:1']);
    assert.equal(positions['agent:1'].length, 2);
    assert.ok(positions['agent:1'].every(n => Number.isInteger(n) && n >= 0 && n <= 4000));
  });

  await check('Fiber is saved for the selected link and appears in the refreshed legend', async (page, state) => {
    const point = await page.locator(link).evaluate(path => {
      const p = path.getPointAtLength(path.getTotalLength() * 0.35).matrixTransform(path.getScreenCTM());
      return { x: p.x, y: p.y };
    });
    await page.mouse.click(point.x, point.y);
    const inspector = page.locator('#nm-inspector');
    await inspector.getByText('Fiber', { exact: true }).first().waitFor({ state: 'attached' });
    const post = await structural(page, state, 'set_link_media', async () => {
      const select = inspector.locator('select:has(option[value="fiber"])');
      if (await select.count()) await select.selectOption('fiber');
      else await inspector.getByText('Fiber', { exact: true }).click();
    });
    assert.equal(post.media, 'fiber');
    assert.deepEqual([post.from, post.to].sort(), ['agent:1', 'agent:2']);
    await page.locator('.nm-legend .is-shown').getByText(/Fiber/).first().waitFor();
  });

  await check('Connect adds one link between the chosen devices', async (page, state) => {
    await connect(page, state, await addByKey(page, state));
    await inspector(page).getByRole('combobox', { name: 'Media' }).waitFor();
  });

  await check('a refused media choice restores the saved value and permits a retry', async (page, state) => {
    await clickLine(page, link);
    const picker = inspector(page).getByRole('combobox', { name: 'Media' });
    state.refusal = 'The link could not be changed.';
    await picker.selectOption('fiber');
    await page.locator('#nm-designer-status').filter({ hasText: 'The link could not be changed.' }).waitFor();
    assert.equal(await picker.inputValue(), 'unknown');
    await structural(page, state, 'set_link_media', () => picker.selectOption('fiber'));
    assert.equal(await picker.inputValue(), 'fiber');
    assert.equal(state.posts.length, 2);
  });

  await check('two additions in quick succession are saved in order with one request in flight', async (page, state) => {
    let release;
    state.hold = new Promise(resolve => { release = resolve; });
    const request = page.waitForRequest(r => new URL(r.url()).pathname === endpoint);
    try {
      await page.locator(palette).press('Enter');
      await request;
      await page.locator('#nm-palette [data-nm-palette-type="printer"]').press('Enter');
      await page.waitForTimeout(200);
      assert.equal(state.posts.length, 1);
    } finally { release(); }
    await page.locator('#nm-designer-status').filter({ hasText: 'All changes saved' }).waitFor();
    assert.deepEqual(state.posts.map(post => post.type), ['switch', 'printer']);
    assert.notDeepEqual([state.posts[0].x, state.posts[0].y], [state.posts[1].x, state.posts[1].y]);
    assert.equal(await page.locator(svg + ' [data-nm-key^="man:"]').count(), 2);
  });

  await check('removing a manual device removes its links', async (page, state) => {
    const key = await addByKey(page, state);
    await connect(page, state, key);
    await page.locator(device(key)).click();
    const post = await structural(page, state, 'remove_node', async () => {
      await page.locator('#nm-inspector').getByRole('button', { name: /remove/i }).click();
      const dialog = page.locator('#mp-confirm[open]');
      await dialog.waitFor();
      assert.equal(await dialog.locator('h2').textContent(), 'Remove device?');
      assert.equal(await dialog.locator('.mp-confirm-body').textContent(),
        'This removes the device, its manual links and its saved connection types from the map.');
      await dialog.getByRole('button', { name: 'Remove device' }).click();
    });
    assert.equal(post.node, key);
    assert.equal(await page.locator(device(key)).count(), 0);
    assert.equal(await page.locator(canvas + ' [data-nm-from="' + key + '"], ' + canvas + ' [data-nm-to="' + key + '"]').count(), 0);
    assert.equal(await page.locator(link).count(), 1);
  });

  await check('a rebuild during drag stops queued and subsequent saves but the earlier edit survives reload', async (page, state) => {
    const key = await addByKey(page, state);
    await dragDevice(page);
    state.version++;
    let release;
    state.hold = new Promise(resolve => { release = resolve; });
    const request = page.waitForRequest(r => new URL(r.url()).pathname === endpoint);
    await page.mouse.up();
    await request;
    try {
      await page.locator(palette).press('Enter');
      await page.waitForTimeout(200);
      assert.equal(state.posts.length, 2, 'only one request in flight');
      assert.equal(state.posts[1].action, 'save_positions');
    } finally { release(); }
    await page.locator('#nm-designer-status').filter({
      hasText: 'The network changed while you were designing. Reload to see the latest.'
    }).waitFor();
    await page.locator(palette).press('Enter');
    await page.waitForTimeout(800);
    assert.equal(state.posts.length, 2, 'no queued or later requests after conflict');
    await page.getByRole('button', { name: /^Reload$/ }).click();
    await page.locator(canvas + '[data-map-version="5"]').waitFor();
    await page.locator(device(key)).waitFor({ state: 'attached' });
    assert.equal(await page.locator(svg + ' [data-nm-key^="man:"]').count(), 1);
  });

  await check('zoom and pan survive a canvas refresh', async (page, state) => {
    const start = await viewBox(page);
    await page.getByRole('button', { name: /zoom in/i }).click();
    const zoomed = await viewBox(page);
    assert.ok(+zoomed.split(/\s+/)[2] < +start.split(/\s+/)[2]);
    const p = await page.locator(svg).evaluate(el => {
      const b = el.getBoundingClientRect();
      for (let y = b.top + 8; y < b.bottom; y += 10) {
        for (let x = b.left + 8; x < b.right; x += 10) {
          if (document.elementFromPoint(x, y) === el) return { x, y };
        }
      }
    });
    assert.ok(p, 'background available for pan');
    await page.mouse.move(p.x, p.y);
    await page.mouse.down();
    await page.mouse.move(p.x + 45, p.y + 35, { steps: 6 });
    await page.mouse.up();
    const panned = await viewBox(page);
    assert.notEqual(panned, zoomed);
    assert.equal(state.posts.length, 0);
    await addByKey(page, state);
    assert.equal(await viewBox(page), panned);
  });

  await check('390px wide has no sideways page scroll', async page => {
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth));
  }, 390);
} finally {
  await browser.close();
}
console.log('Network map designer: ' + passed + ' passed, ' + failed + ' failed');
if (failed) process.exitCode = 1;
