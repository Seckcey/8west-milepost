/**
 * Frontera beside RustDesk, in a real browser against the real computer head and the real
 * RustDesk readiness decision. Every request is answered here; nothing leaves the test.
 *
 * What it proves:
 *   - RustDesk stopped: one filled button sends one Frontera request with its exact fields;
 *   - pressing it twice before the next page arrives still sends one, from either button;
 *   - coming back to the page, or cancelling a slow load with Escape, lets the button work again;
 *   - RustDesk running again on refresh: Frontera stays first with RustDesk beside it;
 *   - on a phone the main button is at least 44px high and the page does not scroll sideways.
 *
 * Run: NODE_PATH=<dir>/node_modules node portal/tests/frontera_fallback_browser_test.mjs
 */
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const { chromium } = createRequire(import.meta.url)('playwright');
const view = join(dirname(fileURLToPath(import.meta.url)), 'frontera_fallback_view.php');
const origin = 'https://milepost.example.test';
const target = 'f'.repeat(64);
const render = (rustDesk, frontera = {}) => execFileSync('php', [view, rustDesk, JSON.stringify({
  version: 2, state: 'ready', target, requires_id: false, sign_in_ready: true, request_open: false, ...frontera })]).toString();
const stopped = render('stopped');
const running = render('running');
const browser = await chromium.launch({ headless: true });

async function withPage(html, width, run) {
  const context = await browser.newContext({ viewport: { width, height: 900 } });
  const page = await context.newPage();
  page.setDefaultTimeout(8000);
  const state = { html, posts: [], hold: null, unexpected: [] };
  await page.route('**/*', async (route) => {
    const request = route.request();
    const url = new URL(request.url());
    if (url.origin === origin && url.pathname === '/agent.php') return route.fulfill({ contentType: 'text/html', body: state.html });
    if (url.origin === origin && url.pathname === '/frontera-v2.php' && request.method() === 'POST') {
      state.posts.push(request.postData());
      await state.hold?.promise;
      if (state.noContent) return route.fulfill({ status: 204 });
      return route.fulfill({ contentType: 'text/html', body: '<h1>Frontera viewer</h1>' }).catch(() => {});
    }
    state.unexpected.push(request.method() + ' ' + request.url());
    return route.abort();
  });
  try {
    await page.goto(origin + '/agent.php?id=7');
    await run(page, state);
    assert.deepEqual(state.unexpected, [], 'nothing else is requested');
  } finally {
    state.hold?.resolve();
    await context.close();
  }
}

async function sendsOnce(page, state, button) {
  state.hold = Promise.withResolvers();
  // Both presses happen in this page, before any answer.
  await button.evaluate((element) => { element.click(); element.click(); });
  await button.click({ noWaitAfter: true, timeout: 1500 }).catch(() => {});
  await page.waitForTimeout(300);
  assert.equal(state.posts.length, 1, 'several presses send one request');
  assert.deepEqual(Object.fromEntries(new URLSearchParams(state.posts[0])),
    { csrf: 'sample-csrf', id: '7', target, action: 'open' }, 'with the fields the launch page checks');
  state.hold.resolve();
  await page.getByRole('heading', { name: 'Frontera viewer' }).waitFor();
}

try {
  for (const width of [1280, 390]) {
    await withPage(stopped, width, async (page, state) => {
      const actions = page.locator('.cp-actions');
      const primary = actions.locator('.ep-button-primary');
      assert.equal(await primary.count(), 1, 'one filled button');
      assert.equal((await primary.innerText()).trim(), 'Connect with Frontera');
      assert.ok(await page.getByText("RustDesk isn't ready on this computer").isVisible(), 'and why');
      assert.ok(await page.getByRole('link', { name: 'Repair RustDesk' }).isVisible(), 'with the repair');
      if (width === 390) assert.ok((await primary.boundingBox()).height >= 44, 'a phone-sized button');
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), 'no sideways scroll at ' + width);
      await sendsOnce(page, state, primary);

      await page.goBack();
      state.posts.length = 0;
      await sendsOnce(page, state, page.locator('.cp-actions .ep-button-primary'));

      // Both remain directly accessible after RustDesk recovers.
      await page.goBack();
      state.html = running;
      await page.reload();
      const connect = page.locator('.cp-actions .ep-button-primary');
      assert.equal((await connect.innerText()).trim(), 'Connect with Frontera');
      const fallback = page.locator('.cp-actions').getByRole('link', { name: 'Connect with RustDesk' });
      assert.equal(await fallback.getAttribute('href'), 'remote.php?id=7');
      assert.ok(await fallback.isVisible());
    });

    await withPage(stopped, width, async (page, state) => {
      const button = page.locator('.cp-actions .ep-button-primary');
      // An answer with no content leaves this page in place, as a cancelled load does.
      state.noContent = true;
      const answered = page.waitForResponse((response) => response.status() === 204);
      await button.click({ noWaitAfter: true });
      await answered;
      await button.click({ noWaitAfter: true });
      await page.waitForTimeout(200);
      assert.equal(state.posts.length, 1, 'still one request while the first may be loading');
      state.noContent = false;
      await page.keyboard.press('Escape');
      await button.click();
      await page.getByRole('heading', { name: 'Frontera viewer' }).waitFor();
      assert.equal(state.posts.length, 2, 'after Escape the button works again');
    });

    await withPage(running, width, async (page, state) => {
      await sendsOnce(page, state, page.locator('.cp-actions').getByRole('button', { name: 'Connect with Frontera', exact: true }));
    });

    // Long status and sign-in text on both widths.
    const long = 'Milepost could not confirm that your last Frontera session here ended, and this computer has not finished it. Refresh status in a minute. '
      + 'If this stays, report it.';
    await withPage(render('running', { state: 'waiting', target: null, notice: long }), width, async (page) => {
      assert.ok(await page.getByText(long).isVisible(), 'the whole reason can be read');
      const refresh = page.getByRole('link', { name: 'Refresh status' });
      const box = await refresh.boundingBox();
      assert.ok(box.x >= 0 && box.x + box.width <= width, 'and the next step is on the screen');
      assert.equal(await refresh.getAttribute('href'), 'agent.php?id=7&frontera_check=1');
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), 'no sideways scroll with a long reason at ' + width);
    });
    const factor = 'Sign in through 8 West ID with a second factor, or ask your administrator to enable it for your account.';
    const switches = { pc: { revision: 2, disabled: false }, client: { revision: 3, disabled: true }, global: { revision: 5, disabled: false } };
    await withPage(render('running', { state: 'unavailable', target: null, notice: factor, mfa_required: true, switches }), width, async (page) => {
      assert.equal(await page.locator('#cp-frontera-state').textContent(), factor);
      assert.equal(await page.locator('form[action="/frontera-v2.php"]').count(), 0);
      await page.getByText('Frontera access', { exact: true }).click();
      const forms = page.locator('form[action="/frontera-policy.php"]');
      assert.equal(await forms.count(), 3);
      assert.equal(await forms.getByRole('button', { name: 'Turn off for this PC' }).getAttribute('value'), '1');
      assert.equal(await forms.getByRole('button', { name: 'Turn on for this client' }).getAttribute('value'), '0');
      assert.equal(await forms.getByRole('button', { name: 'Retry shutdown for this client' }).getAttribute('value'), '1');
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), 'the switch menu fits');
    });
    for (const rustDesk of ['stopped', 'running']) {
      await withPage(render(rustDesk, { requires_id: true, notice: 'Windows is locked. You unlock it in the viewer.' }), width, async (page, state) => {
        const button = page.locator('.cp-actions').getByRole('button', { name: 'Connect with Frontera (8 West ID sign-in)' });
        const box = await button.boundingBox();
        assert.ok(box.x >= 0 && box.x + box.width <= width, 'the sign-in label fits at ' + width);
        assert.ok(await button.evaluate((element) => element.scrollWidth <= element.clientWidth + 1), 'and nothing of it is cut off');
        assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), 'no sideways scroll with the sign-in label at ' + width);
        await sendsOnce(page, state, button);
      });
    }
  }
  console.log('PASS: Frontera stays first and sends a single request.');
} finally {
  await browser.close();
}
