/** The script of the saved Computers list, in a real browser on synthetic markup. Nothing leaves this process. */
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const { chromium } = createRequire(import.meta.url)('playwright');
const here = path.dirname(fileURLToPath(import.meta.url));
const html = JSON.parse(execFileSync('php', [path.join(here, 'bitdefender_saved_view_test.php'), '--html'], { encoding: 'utf8', maxBuffer: 1 << 24 }));
const script = readFileSync(path.join(here, '../public/assets/js/bitdefender-saved.js'), 'utf8');
const base = 'http://milepost.test/';
const browser = await chromium.launch({ headless: true });
const errors = [];

/** answers: what each question to bitdefender_refresh.php returns, in order: a result word or an HTTP status. */
async function open(answers, { which = 'page', fragment = {} } = {}) {
  const page = await browser.newPage();
  page.on('pageerror', error => errors.push(error.message));
  const asked = [];
  const loaded = [];
  let release;
  const gate = new Promise(resolve => { release = resolve; });
  await page.clock.install();
  await page.route('**/*', async route => {
    const request = route.request();
    const url = new URL(request.url());
    if (url.pathname.endsWith('/bitdefender-saved.js')) return route.fulfill({ contentType: 'text/javascript', body: script });
    if (url.pathname === '/bitdefender_refresh.php') {
      asked.push([request.method(), Object.fromEntries(new URLSearchParams(request.postData()))]);
      const answer = answers[Math.min(asked.length, answers.length) - 1];
      if (answer === 'held') { await gate; return route.fulfill({ json: { result: 'saved' } }); }
      return typeof answer === 'number' ? route.fulfill({ status: answer }) : route.fulfill({ json: { result: answer, checked_at: null, failure: '' } });
    }
    if (url.searchParams.get('fragment') === 'computers') {
      loaded.push(url.search);
      return route.fulfill({ contentType: 'text/html', headers: { 'X-Milepost-Fragment': 'bitdefender-computers' }, body: html.fresh, ...fragment });
    }
    return url.pathname === '/list' ? route.fulfill({ contentType: 'text/html', body: '<!doctype html><meta charset="utf-8"><div class="bd-workspace">' + html[which] + '</div>' }) : route.fulfill({ status: 404 });
  });
  await page.goto(base + 'list');
  const note = page.locator('[data-bd-saved-note]');
  const isNew = () => page.getByText('211 computers', { exact: true }).waitFor({ timeout: 5000 });
  const settle = () => page.waitForFunction(() => document.querySelector('[data-bd-check-now]')?.getAttribute('aria-disabled') !== 'true');
  const isOld = async () => assert.equal(await page.getByText('210 computers', { exact: true }).count(), 1, 'the old results are still there');
  return { page, asked, loaded, release, note, isNew, isOld, settle, now: page.getByRole('button', { name: 'Check now' }), offer: page.getByRole('button', { name: 'Show new results' }) };
}

try {
  let t = await open(['saved']);
  await t.isNew();
  assert.deepEqual(t.asked, [['POST', { csrf: 'token"x', tab: 'computers', client_id: '21' }]], 'a visit asks once');
  assert.deepEqual(t.loaded, ['?tab=computers&client_id=21&fragment=computers']);
  assert.equal(await t.note.textContent(), '', 'a visit says nothing');

  t = await open(['recent']);
  await t.settle();
  await t.isOld();
  assert.equal(t.loaded.length, 0, 'recent results are not loaded again');
  await t.now.click();
  await t.isNew();
  assert.equal(t.asked[1][1].now, '1', 'Check now says so');
  await t.page.getByText('Checked a moment ago.', { exact: false }).waitFor();

  for (const answer of [503, 403]) {
    t = await open([answer]);
    await t.settle();
    await t.isOld();
    assert.equal(await t.note.textContent(), '', 'a failed visit leaves the page alone');
    await t.now.click();
    await t.page.getByText('could not be asked just now', { exact: false }).waitFor();
    await t.isOld();
  }

  // The answer of someone else's check is waited for.
  t = await open(['running', 'running', 'recent']);
  for (let i = 0; i < 40 && !t.loaded.length; i++) { await t.page.clock.runFor(1000); await new Promise(r => setTimeout(r, 25)); }
  await t.isNew();
  assert.equal(t.asked.length, 3);

  // Someone is typing: nothing is taken away, and the new results wait for a click.
  t = await open(['held']);
  const search = t.page.getByLabel('Search computers');
  await search.fill('front');
  t.release();
  await t.offer.waitFor();
  await t.isOld();
  assert.equal(await search.inputValue(), 'front');
  await t.offer.click();
  await t.isNew();
  assert.equal(await t.offer.isVisible(), false);
  assert.equal(await t.page.evaluate(() => document.activeElement.hasAttribute('data-bd-computer-count')), true, 'the keyboard stays in the results');

  // A sign-in page or anything else in place of the results is not shown.
  for (const fragment of [{ headers: {} }, { body: '<p>Sign in</p>' }, { body: html.fresh + '<p>more</p>' }, { status: 500 }]) {
    t = await open(['saved'], { fragment });
    await t.settle();
    await t.isOld();
    assert.equal(t.loaded.length, 1);
  }

  t = await open(['saved'], { which: 'all' });
  await t.isNew();
  assert.equal(t.asked[0][1].client_id, '0');
  assert.equal(await t.now.count(), 0, 'all clients cannot be checked at once');
  assert.deepEqual(errors, []);
  console.log('PASS bitdefender saved view in the browser');
} finally {
  await browser.close();
}
