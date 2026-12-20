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
let failed = 0;
const fixture = input => JSON.parse(execFileSync('php', [join(here, 'network_map_page_fixture.php'),
  Buffer.from(JSON.stringify({ page: designer.slice(1), id: 30, role: 'admin', ...input })).toString('base64')], { encoding: 'utf8' }));

async function check(name, run, width = 1440) {
  const context = await browser.newContext({ viewport: { width, height: 900 } });
  const page = await context.newPage();
  page.setDefaultTimeout(8000);
  const errors = [];
  const state = { posts: [], edits: [], version: 4, hold: null };
  page.on('pageerror', error => errors.push(error.message));
  // Accept the shared dialog if the inspector asks before removing a device.
  await page.addInitScript(() => { window.mpConfirm = async () => true; });
  await page.route('**/*', async route => {
    const request = route.request();
    const url = new URL(request.url());
    try {
      assert.equal(url.origin, origin);
      if (url.pathname === designer && request.method() === 'GET') {
        assert.equal(url.searchParams.get('id'), '30');
        const fragment = url.searchParams.get('part') === 'canvas';
        const result = fixture({ fragment, version: state.version, edits: state.edits });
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
        const ops = fixture({ post, edits: state.edits });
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
    await page.locator(svg).waitFor();
    await run(page, state);
    assert.deepEqual(errors, []);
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
  });

  await check('removing a manual device removes its links', async (page, state) => {
    const key = await addByKey(page, state);
    await connect(page, state, key);
    await page.locator(device(key)).click();
    const post = await structural(page, state, 'remove_node', () =>
      page.locator('#nm-inspector').getByRole('button', { name: /remove/i }).click());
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
console.log('Network map designer: ' + (9 - failed) + ' passed, ' + failed + ' failed');
if (failed) process.exitCode = 1;
