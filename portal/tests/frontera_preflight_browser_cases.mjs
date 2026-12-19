import assert from 'node:assert/strict';
import { setTimeout as delay } from 'node:timers/promises';

const unavailable = 'This browser can\u2019t reach the Frontera viewer. Open Milepost in a browser connected to your private network, then try again.';
const script = { status: 200, contentType: 'text/javascript' };

async function withMenu(browser, origin, options, run) {
  const context = await browser.newContext(options);
  const page = await context.newPage();
  page.setDefaultTimeout(6000);
  const order = [];
  const holds = [];
  let head = script;
  let headSeen;
  let remoteReply;
  const chooser = page.locator('.cp-actions > details:has(#cp-frontera-state[role="status"])');
  const summary = chooser.locator('summary');
  const button = chooser.getByRole('button', { name: 'Frontera', exact: true });
  const status = chooser.locator('#cp-frontera-state');
  const submit = () => Promise.all([
    page.waitForResponse(response => response.url() === origin + '/frontera.php' && response.request().method() === 'POST'),
    page.waitForURL(origin + '/frontera.php', { waitUntil: 'load' }),
  ]);

  try {
    await context.addCookies([{ name: 'frontera_fixture_probe', value: 'example-session', url: origin }]);
    await page.addInitScript(() => {
      const fetchPage = window.fetch.bind(window);
      window.fronteraProbeOptions = [];
      window.fetch = (input, options) => {
        if (input === '/frontera/managed.js') {
          const { method, mode, credentials, cache, redirect, referrerPolicy } = options;
          window.fronteraProbeOptions.push({ method, mode, credentials, cache, redirect, referrerPolicy });
        }
        return fetchPage(input, options);
      };
    });
    await page.route('**/*', async route => {
      const request = route.request();
      const address = new URL(request.url());
      if (address.origin !== origin) return route.abort();
      switch (address.pathname) {
        case '/frontera/managed.js': {
          if (request.method() !== 'HEAD' || address.search || request.postData() !== null) {
            order.push('unexpected asset request');
            return route.abort();
          }
          const headers = await request.allHeaders();
          order.push(headers.cookie || headers.authorization || headers.referer ? 'marked HEAD' : 'HEAD');
          headSeen?.resolve();
          const reply = await head;
          // A delayed synthetic response can race the expected browser abort.
          return route.fulfill(reply).catch(error => {
            if (!request.failure() && !page.isClosed()) throw error;
          });
        }
        case '/frontera-preflight-unexpected-redirect':
          order.push('redirect');
          return route.abort();
        case '/remote.php':
          order.push(request.method() === 'GET' && address.search === '?id=31' ? 'RustDesk' : 'unexpected RustDesk request');
          await remoteReply;
          return route.fulfill({ contentType: 'text/html', body: '<p>Synthetic RustDesk link observed.</p>' });
        case '/frontera.php': {
          const fields = new URLSearchParams(request.postData() ?? '');
          const headers = await request.allHeaders();
          order.push(request.method() === 'POST' && !address.search
            && [...fields.keys()].sort().join(',') === 'action,csrf,id,target'
            && fields.get('action') === 'connect' && fields.get('id') === '31'
            && fields.get('csrf') === 'frontera-fixture-csrf' && /^[0-9a-f]{64}$/.test(fields.get('target') ?? '')
            && headers.cookie?.includes('frontera_fixture_probe=example-session') ? 'POST' : 'unexpected submission');
          // Observe the native form without creating any test attempt on the broker.
          return route.fulfill({ contentType: 'text/html', body: '<p>Synthetic Connect submission observed.</p>' });
        }
        default:
          return route.continue();
      }
    });

    async function open() {
      order.length = 0;
      const response = await page.goto(origin + '/fixture-head.php', { waitUntil: 'networkidle' });
      const csp = response.headers()['content-security-policy'] ?? '';
      assert.match(csp, /(?:^|;)\s*connect-src 'self'(?:;|$)/, 'The menu is served with the production connection policy.');
      assert.match(csp, /(?:^|;)\s*script-src [^;]*'unsafe-inline'/, 'The production computer policy admits the scoped handler.');
      assert.deepEqual(order, [], 'Rendering the managed computer page starts no probe, asset GET or Connect.');
      await summary.focus();
      await page.keyboard.press('Enter');
      await button.waitFor({ state: 'visible' });
      assert.equal(await chooser.getByRole('status').isVisible(), true, 'The managed menu has a visible live status.');
      assert.deepEqual(order, [], 'Opening the menu is not a submission.');
    }

    function holdHead() {
      const held = Promise.withResolvers();
      holds.push(held);
      head = held.promise;
      headSeen = Promise.withResolvers();
      const seen = Promise.race([headSeen.promise, delay(5000, null, { ref: false }).then(() => {
        throw new Error('The expected managed HEAD did not arrive.');
      })]);
      void seen.catch(() => {});
      return { seen, release: () => held.resolve(script) };
    }

    await run({ page, button, status, chooser, summary, order, open, submit, holdHead, setHead: reply => { head = reply; }, holdRemote: held => { remoteReply = held; } });
  } finally {
    for (const held of holds) held.resolve(script);
    await context.close();
  }
}

export async function checkManagedViewerPreflight(browser, origin) {
  await withMenu(browser, origin, { viewport: { width: 1440, height: 900 } }, async menu => {
    const { page, button, status, chooser, summary, order, open, submit, holdHead, setHead, holdRemote } = menu;
    await open();
    let refusals = 0;
    for (const response of [{ status: 403 }, { status: 404 }, { status: 410 },
      { status: 200, contentType: 'text/html; charset=utf-8' }]) {
      setHead(response);
      const arrived = page.waitForResponse(reply => reply.request().method() === 'HEAD'
        && reply.url() === origin + '/frontera/managed.js');
      await button.focus();
      await page.keyboard.press('Enter');
      await arrived;
      await status.filter({ hasText: unavailable }).waitFor();
      assert.equal(await chooser.getAttribute('open'), '', 'A refusal leaves the menu open and the button usable.');
      assert.deepEqual(order, Array(++refusals).fill('HEAD'), 'A definite refusal never starts Connect or downloads the module.');
    }
    const options = await page.evaluate(() => window.fronteraProbeOptions);
    assert.deepEqual(options, Array(refusals).fill({
      method: 'HEAD', mode: 'same-origin', credentials: 'omit', cache: 'no-store', redirect: 'error', referrerPolicy: 'no-referrer',
    }), 'Every probe uses the bounded fetch path without credentials, redirects, caching or referrers.');

    setHead(script);
    await Promise.all([submit(), page.keyboard.press('Enter')]);
    assert.deepEqual(order, [...Array(refusals).fill('HEAD'), 'HEAD', 'POST'], 'A fresh keyboard submission retries the probe and continues once.');

    for (const response of [{ status: 405 }, { status: 503 }, { status: 200, contentType: 'application/json' },
      { status: 302, headers: { location: '/frontera-preflight-unexpected-redirect' } }]) {
      setHead(response);
      await open();
      await Promise.all([submit(), button.click()]);
      assert.deepEqual(order, ['HEAD', 'POST'], 'An inconclusive probe continues the normal form without a redirect or another click.');
    }

    await open();
    const awaiting = holdHead();
    await button.dblclick();
    await awaiting.seen;
    assert.deepEqual(order, ['HEAD'], 'A double click starts just one probe.');
    const connected = submit();
    awaiting.release();
    await connected;
    assert.deepEqual(order, ['HEAD', 'POST'], 'A double click submits just one Connect.');

    await open();
    const slow = holdHead();
    const began = performance.now();
    await Promise.all([submit(), button.click()]);
    const elapsed = performance.now() - began;
    assert.ok(elapsed >= 1600 && elapsed < 4300, 'A stalled HEAD gives way to the protected POST at the bounded deadline.');
    slow.release();
    await delay(100);
    assert.deepEqual(order, ['HEAD', 'POST'], 'A late response after the deadline cannot submit another Connect.');

    for (const abandon of [
      () => summary.click(),
      () => page.evaluate(() => window.dispatchEvent(new PageTransitionEvent('pagehide', { persisted: true }))),
    ]) {
      await open();
      const pending = holdHead();
      await button.click();
      await pending.seen;
      await abandon();
      await status.filter({ hasText: 'Connect with Frontera instead.' }).waitFor({ state: 'attached' });
      pending.release();
      await delay(100);
      assert.deepEqual(order, ['HEAD'], 'An abandoned probe cannot submit Connect later.');
    }

    await open();
    const pending = holdHead();
    await button.click();
    await pending.seen;
    // Hold the next page so this one stays active: only the click itself can end the check.
    const remote = Promise.withResolvers();
    holdRemote(remote.promise);
    const arrived = page.waitForURL(origin + '/remote.php?id=31');
    await page.locator('.cp-actions').getByRole('link', { name: 'Connect', exact: true }).click({ noWaitAfter: true });
    while (!order.includes('RustDesk')) await delay(10);
    pending.release();
    await delay(300);
    assert.deepEqual(order, ['HEAD', 'RustDesk'], 'The finished check cannot start Frontera while RustDesk is opening.');
    remote.resolve();
    await arrived;
    assert.deepEqual(order, ['HEAD', 'RustDesk'], 'Switching to RustDesk abandons the probe and follows the normal link.');
  });

  await withMenu(browser, origin, { viewport: { width: 390, height: 844 }, hasTouch: true, isMobile: true }, async menu => {
    await menu.open();
    menu.setHead({ status: 404 });
    await menu.button.tap();
    await menu.status.filter({ hasText: unavailable }).waitFor();
    assert.deepEqual(menu.order, ['HEAD'], 'Phone users can read a refusal without waking the device.');
    menu.setHead(script);
    await Promise.all([menu.submit(), menu.button.tap()]);
    assert.deepEqual(menu.order, ['HEAD', 'HEAD', 'POST'], 'One fresh tap retries and continues normally.');
  });

  await withMenu(browser, origin, { javaScriptEnabled: false }, async menu => {
    await menu.open();
    await Promise.all([menu.submit(), menu.button.click()]);
    assert.deepEqual(menu.order, ['POST'], 'The real form works with JavaScript disabled.');
  });

  console.log('PASS managed Connect preflight refusals, retry, fallback, timeout, duplicate prevention, abandonment, touch and no-script form');
}
