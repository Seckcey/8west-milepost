/** The script of Westy's card in a real browser, on the cards westy_threat_view_test.php draws. Nothing leaves this process. */
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const { chromium } = createRequire(import.meta.url)('playwright');
const here = path.dirname(fileURLToPath(import.meta.url));
const cards = JSON.parse(execFileSync('php', [path.join(here, 'westy_threat_view_test.php'), '--html'], { encoding: 'utf8', maxBuffer: 1 << 24 }));
const base = 'http://milepost.test/';
const browser = await chromium.launch({ headless: true });
const errors = [];
const shell = card => '<!doctype html><html lang="en" data-theme="system"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Threat</title>'
  + '<link rel="stylesheet" href="assets/css/app.css"><link rel="stylesheet" href="assets/css/bitdefender.css"><body style="display:block"><main class="main"><div class="bd-workspace">' + card
  + '</div></main><script src="assets/js/westy-threat.js" defer></script></html>';

/** answers: the cards or HTTP statuses the page gets, in order; the last one stays. */
async function open(first, answers = [], options = {}) {
  const context = await browser.newContext({ viewport: { width: 900, height: 900 }, ...options });
  const page = await context.newPage();
  page.setDefaultTimeout(15000);
  page.on('pageerror', error => errors.push(error.message));
  const asked = [];
  const posted = [];
  const start = Date.UTC(2026, 11, 24, 14, 31);
  await page.clock.install({ time: start });
  await page.clock.pauseAt(start + 1000);
  await page.route('**/*', async route => {
    const request = route.request();
    const url = new URL(request.url());
    if (url.pathname.startsWith('/assets/')) {
      return route.fulfill({ contentType: url.pathname.endsWith('.css') ? 'text/css' : 'text/javascript', body: readFileSync(path.join(here, '../public', url.pathname), 'utf8') });
    }
    if (url.searchParams.get('fragment') === 'diagnosis') {
      asked.push([request.method(), url.pathname + url.search]);
      const answer = answers[Math.min(asked.length, answers.length) - 1];
      if (typeof answer === 'number') return route.fulfill({ status: answer });
      return route.fulfill({ contentType: 'text/html', headers: { 'X-Milepost-Fragment': 'westy-threat' }, body: cards[answer] });
    }
    if (request.method() === 'POST') posted.push([url.pathname, Object.fromEntries(new URLSearchParams(request.postData()))]);
    return request.isNavigationRequest() ? route.fulfill({ contentType: 'text/html', body: shell(cards[first]) }) : route.fulfill({ status: 404 });
  });
  await page.goto(base + 'bitdefender_threat.php');
  const turn = async (ms = 5000) => {
    const before = asked.length;
    await page.clock.runFor(ms);
    for (let i = 0; i < 100 && asked.length === before; i++) await new Promise(resolve => setTimeout(resolve, 10));
    await new Promise(resolve => setTimeout(resolve, 60));   // the answer is read and shown
  };
  return { page, asked, posted, turn, card: page.locator('#westy-threat'), said: page.locator('#westy-threat + p[aria-live]'), close: () => context.close() };
}

try {
  let t = await open('none', ['check2']);
  await t.page.clock.runFor(60000);
  assert.equal(t.asked.length, 0, 'nothing to wait for, nothing asked');
  assert.equal(await t.said.textContent(), '');
  // Someone else asked meanwhile, and this person comes back to the page.
  await t.page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')));
  await t.card.getByText('check 2 of at most 8').waitFor();
  assert.equal(t.asked.length, 1, 'back on the page it asks once');
  await t.turn();
  assert.equal(t.asked.length, 2, 'and follows what goes on now');
  await t.close();

  // From the first click to the end.
  t = await open('waiting', ['waitingLater', 'check2', 'check2', 'check3', 'approval', 'donePending', 'done']);
  assert.equal(await t.said.textContent(), '', 'nothing is read out for a card that was there from the start');
  await t.page.clock.runFor(4999);
  assert.equal(t.asked.length, 0);
  await t.turn(1);
  assert.deepEqual(t.asked, [['GET', '/bitdefender_threat.php?client_id=21&incident=' + new URL(base + t.asked[0][1]).searchParams.get('incident') + '&fragment=diagnosis']], 'one question, to the page itself');
  await t.card.getByText('Westy is on it.').waitFor();
  assert.equal(await t.said.textContent(), '', 'the same card stays, with its notice');
  await t.page.locator('#westy-threat-stop').focus();
  await t.turn();
  await t.card.getByText('check 2 of at most 8').waitFor();
  assert.equal(await t.card.getByText('Westy is on it.').count(), 0, 'the notice is over');
  assert.equal(await t.said.textContent(), 'Westy is looking at PC-5: check 2 of at most 8.', 'the new state is read out');
  assert.equal(await t.page.evaluate(() => document.activeElement.id), 'westy-threat-stop', 'the focus stays on the button');
  await t.page.evaluate(() => { document.getElementById('westy-threat').dataset.same = 'yes'; });
  await t.turn();
  assert.equal(await t.card.getAttribute('data-same'), 'yes', 'an equal card is left alone');
  await t.turn();
  await t.card.getByText('check 3 of at most 8').waitFor();
  await t.turn();
  assert.equal(await t.card.getByRole('link', { name: 'Review and answer the check' }).getAttribute('href'), 'westy_diag.php?session=77');
  await t.turn();
  await t.card.getByText('Milepost is about to send it.', { exact: true }).waitFor();
  assert.match(await t.said.textContent(), /^Westy is done: .+ Email: Milepost is about to send it\.$/);
  assert.equal(await t.page.evaluate(() => document.activeElement.id), 'westy-threat', 'the button is gone: the card has the focus');
  // The person opens two parts and chooses a computer while the email is still on its way.
  await t.card.getByText('Everything Westy wrote').first().click();
  await t.page.locator('#westy-threat-computer').selectOption('6');
  await t.page.locator('#westy-threat-computer').focus();
  await t.turn();
  assert.equal(await t.card.getByText('Milepost is about to send it.', { exact: true }).count(), 1, 'the list does not close under a hand');
  await t.card.locator('summary').first().focus();
  await t.turn();
  await t.card.getByText('Sent at 14:31 UTC.', { exact: true }).first().waitFor();
  assert.match(await t.said.textContent(), / Email: Sent at 14:31 UTC\.$/, 'what became of the email is read out');
  assert.equal(await t.page.locator('#westy-threat-report-41').evaluate(part => part.open), true, 'what was open stays open');
  assert.equal(await t.page.locator('#westy-threat-computer').inputValue(), '6', 'and what was chosen stays chosen');
  assert.equal(await t.page.evaluate(() => document.activeElement.parentElement.id), 'westy-threat-report-41');
  const total = t.asked.length;
  await t.page.clock.runFor(120000);
  assert.equal(t.asked.length, total, 'nothing more can change, nothing more is asked');
  await t.page.locator('#westy-threat-start').click();
  await t.page.waitForLoadState();
  assert.equal(t.posted[0][0], '/westy_threat.php');
  assert.deepEqual([t.posted[0][1].action, t.posted[0][1].agent_id, t.posted[0][1].csrf], ['start', '6', 'token"x'], 'a card that came later still asks');
  await t.close();

  // A list that is open keeps the news back until it lets go, also when nothing else would ask again.
  // What came meanwhile is kept, so it is shown even when the server says nothing more.
  t = await open('choose', ['check2', 500]);
  await t.page.locator('#westy-threat-computer').focus();
  await t.page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')));
  for (let i = 0; i < 100 && !t.asked.length; i++) await new Promise(resolve => setTimeout(resolve, 10));
  await new Promise(resolve => setTimeout(resolve, 60));
  assert.equal(await t.page.locator('#westy-threat-computer').count(), 1, 'the list stays while it has the focus');
  assert.equal(await t.page.locator('#westy-threat-start').isDisabled(), true, 'but its button does nothing any more');
  await t.page.locator('#westy-threat-computer').blur();
  await t.page.clock.runFor(300);
  await t.card.getByText('check 2 of at most 8').waitFor();
  assert.equal(t.asked.length, 1, 'and then it shows what it has, without asking');
  await t.turn();
  await t.card.getByText('check 2 of at most 8').waitFor();
  assert.equal(t.asked.length, 2, 'and goes on as always, also after a failure');
  await t.close();

  // Bitdefender answered the page, and its answer closes the way.
  t = await open('none', ['check2']);
  await t.page.evaluate(() => document.dispatchEvent(new Event('bd-panel-shown')));
  await t.card.getByText('check 2 of at most 8').waitFor();
  assert.equal(t.asked.length, 1, 'the card asks again after the live answer');
  await t.close();

  // The card can't hear of it at first: it asks again by itself, says so, and the button that was drawn before goes at last.
  t = await open('none', [500, 500, 500, 'check2']);
  await t.page.evaluate(() => document.dispatchEvent(new Event('bd-panel-shown')));
  for (let i = 0; i < 100 && !t.asked.length; i++) await new Promise(resolve => setTimeout(resolve, 10));
  await new Promise(resolve => setTimeout(resolve, 60));
  await t.turn();
  await t.turn();
  await t.card.getByText("Milepost can't update this part just now. Reload the page before you ask Westy.").waitFor();
  await t.turn(10000);
  await t.card.getByText('check 2 of at most 8').waitFor();
  assert.equal(t.asked.length, 4, 'and it asks until it knows');
  await t.close();

  // An answer that changes nothing gives the button back, also under a hand.
  t = await open('choose', [500, 'choose']);
  await t.page.locator('#westy-threat-computer').focus();
  await t.page.evaluate(() => document.dispatchEvent(new Event('bd-panel-shown')));
  for (let i = 0; i < 100 && !t.asked.length; i++) await new Promise(resolve => setTimeout(resolve, 10));
  await new Promise(resolve => setTimeout(resolve, 60));
  assert.equal(await t.page.locator('#westy-threat-start').isDisabled(), true, 'off at once, and while nobody answers');
  await t.turn();
  assert.equal(await t.page.locator('#westy-threat-start').isDisabled(), false);
  await t.page.clock.runFor(60000);
  assert.equal(t.asked.length, 2, 'and nothing more is asked');
  await t.close();

  // A tab in the background asks less often.
  t = await open('check2', ['check3']);
  await t.page.evaluate(() => {
    Object.defineProperty(document, 'hidden', { configurable: true, get: () => window.away !== false });
    document.dispatchEvent(new Event('visibilitychange'));
  });
  await t.page.clock.runFor(14999);
  assert.equal(t.asked.length, 0);
  await t.turn(1);
  assert.equal(t.asked.length, 1);
  await t.page.evaluate(() => { window.away = false; document.dispatchEvent(new Event('visibilitychange')); });
  for (let i = 0; i < 100 && t.asked.length < 2; i++) await new Promise(resolve => setTimeout(resolve, 10));
  assert.equal(t.asked.length, 2, 'back in front it asks at once');
  await t.close();

  // Milepost does not answer: the card stays, says so once, and recovers.
  t = await open('check2', [500, 404, 500, 500, 'check2']);
  for (let i = 0; i < 3; i++) await t.turn();
  const lost = t.card.getByText("Milepost can't check how far Westy is just now. Reload the page to see it.");
  await lost.waitFor();
  assert.equal(await t.card.getByText('check 2 of at most 8').count(), 1);
  await t.turn(10000);
  assert.equal(await lost.count(), 1, 'once');
  await t.turn(20000);
  await lost.waitFor({ state: 'detached' });
  await t.close();

  // Every state fits a small screen, in both themes, and what a model wrote is text.
  for (const colorScheme of ['light', 'dark']) for (const name of Object.keys(cards)) {
    t = await open(name, [name], { viewport: { width: 320, height: 700 }, colorScheme });
    await t.page.evaluate(() => document.querySelectorAll('#westy-threat details').forEach(part => { part.open = true; }));
    const seen = await t.page.evaluate(() => ({
      wide: document.documentElement.scrollWidth,
      out: [...document.querySelectorAll('#westy-threat *')].filter(part => !part.closest('.sr-only') && part.getBoundingClientRect().right > innerWidth + 1).map(part => part.outerHTML.slice(0, 120)),
      markup: document.querySelectorAll('#westy-threat img, #westy-threat a[href^="http"]').length,
      dark: matchMedia('(prefers-color-scheme: dark)').matches === /^rgb\((?:\d|[1-7]\d)(?!\d)/.test(getComputedStyle(document.getElementById('westy-threat')).backgroundColor),
      unnamed: [...document.querySelectorAll('#westy-threat select')].filter(part => !part.labels.length).length,
    }));
    assert.deepEqual(seen, { wide: 320, out: [], markup: 0, dark: true, unnamed: 0 }, name + ' ' + colorScheme);
    if (process.env.MP_SHOTS) await t.page.screenshot({ path: path.join(process.env.MP_SHOTS, `${name}-${colorScheme}.png`), fullPage: true });
    await t.close();
  }
  assert.deepEqual(errors, []);
  process.stdout.write('PASS  the card follows Westy, keeps focus and choices, says each state once, and fits a small screen\n');
} finally {
  await browser.close();
}
