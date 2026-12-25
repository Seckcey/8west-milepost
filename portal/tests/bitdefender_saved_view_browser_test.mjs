/** The scripts of the Protection page, in a real browser on synthetic markup. Nothing leaves this process. */
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const { chromium } = createRequire(import.meta.url)('playwright');
const here = path.dirname(fileURLToPath(import.meta.url));
const markup = test => JSON.parse(execFileSync('php', [path.join(here, test), '--html'], { encoding: 'utf8', maxBuffer: 1 << 24 }));
const computers = markup('bitdefender_saved_view_test.php');
const tabs = markup('bitdefender_workspace_test.php');
const base = 'http://milepost.test/';
const browser = await chromium.launch({ headless: true });
const errors = [];

/**
 * answers: what each question to bitdefender_refresh.php returns, in order: a result word or an HTTP status.
 * 'held' before it ('held' alone is saved), or held: true in fragment, waits for release(). After hold() the next one waits again.
 * html can depend on the address.
 */
async function open(answers, { html = '<div class="bd-workspace">' + computers.page + '</div>', fresh = computers.fresh, tab = 'computers', address = 'list', fragment = {}, review = [] } = {}) {
  const page = await browser.newPage();
  page.setDefaultTimeout(30000);
  page.on('pageerror', error => errors.push(error.message));
  const asked = [];
  const loaded = [];
  const visited = [];
  const posted = [];
  let release;
  let gate;
  const hold = () => { gate = new Promise(resolve => { release = resolve; }); };
  hold();
  await page.clock.install();
  await page.route('**/*', async route => {
    const request = route.request();
    const url = new URL(request.url());
    if (url.pathname.startsWith('/assets/css/')) return route.fulfill({ contentType: 'text/css', body: readFileSync(path.join(here, '../public', url.pathname), 'utf8') });
    if (url.pathname.startsWith('/assets/js/')) return route.fulfill({ contentType: 'text/javascript', body: readFileSync(path.join(here, '../public', url.pathname), 'utf8') });
    if (url.pathname === '/bitdefender_refresh.php') {
      asked.push([request.method(), Object.fromEntries(new URLSearchParams(request.postData()))]);
      const [, held, answer] = /^(held ?)?(.*)$/.exec(answers[Math.min(asked.length, answers.length) - 1]);
      if (held) await gate;
      return /^\d+$/.test(answer) ? route.fulfill({ status: Number(answer) }) : route.fulfill({ json: { result: answer || 'saved', checked_at: null, failure: '' } });
    }
    if (url.searchParams.has('fragment')) {
      loaded.push(url.pathname + url.search);
      const { held, ...answer } = (url.pathname === '/bitdefender_review.php' ? review[Math.min(loaded.length, review.length) - 1] : fragment) ?? {};
      if (held) await gate;
      return route.fulfill({ contentType: 'text/html', headers: { 'X-Milepost-Fragment': 'bitdefender-' + tab }, body: fresh, ...answer });
    }
    if (request.isNavigationRequest()) visited.push(url.pathname + url.search);
    if (request.method() === 'POST') posted.push([url.pathname + url.search, Object.fromEntries(new URLSearchParams(request.postData()))]);
    return request.isNavigationRequest() ? route.fulfill({ contentType: 'text/html', body: '<!doctype html><meta charset="utf-8">' + (typeof html === 'function' ? html(url) : html) }) : route.fulfill({ status: 404 });
  });
  await page.goto(base + address);
  const note = page.locator('[data-bd-saved-note]');
  const isNew = () => page.getByText('211 computers', { exact: true }).waitFor();
  const settle = () => page.waitForFunction(() => !document.querySelector('[data-bd-saved-results]').hasAttribute('aria-busy'));
  const isOld = async () => assert.equal(await page.getByText('210 computers', { exact: true }).count(), 1, 'the old results are still there');
  return { page, asked, loaded, visited, posted, hold, release: () => release(), note, isNew, isOld, settle, now: page.getByRole('button', { name: 'Check now' }), offer: page.getByRole('button', { name: 'Show new results' }) };
}

try {
  let t = await open(['saved']);
  await t.isNew();
  assert.deepEqual(t.asked, [['POST', { csrf: 'token"x', tab: 'computers', client_id: '21' }]], 'a visit asks once');
  assert.deepEqual(t.loaded, ['/bitdefender.php?tab=computers&client_id=21&fragment=computers']);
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

  // Detections come from the Security Gateway, so that tab says nothing about Bitdefender.
  const detections = { html: '<div class="bd-workspace">' + computers.page.replace('data-bd-tab="computers"', 'data-bd-tab="detections"') + '</div>', tab: 'detections' };
  for (const [answer, said] of [[503, "Milepost couldn't refresh the detections. The results below are from the last check."],
    ['failed', "Milepost couldn't refresh the detections. See the note below."], ['saved', 'Results updated.']]) {
    t = await open(['recent', 'held ' + answer], detections);
    await t.settle();
    await t.now.click();
    await t.page.getByText('Checking for newer detections…', { exact: true }).waitFor();
    t.release();
    await t.page.getByText(said, { exact: true }).waitFor();
  }

  // Pressed while the page still asks by itself: it says so at once, and asks for the person right after that.
  t = await open(['held', 'recent']);
  await t.now.click();
  await t.page.getByText('Asking Bitdefender…').waitFor();
  await t.now.dispatchEvent('click');
  assert.equal(t.asked.length, 1, 'one question at a time');
  t.release();
  await t.isNew();
  await t.page.getByText('Checked a moment ago.', { exact: false }).waitFor();
  assert.deepEqual(t.asked.map(([, sent]) => sent.now), [undefined, '1'], 'once by itself and once for the person, however often it was pressed');
  assert.equal(await t.now.getAttribute('aria-disabled'), null, 'and the button can be used again');

  // Too much to wait for: a visit says nothing, Check now says when to look again.
  t = await open(['queued']);
  await t.settle();
  assert.deepEqual([t.loaded.length, await t.note.textContent()], [0, '']);
  await t.now.click();
  await t.page.getByText('it runs in the background. Look again in 5 to 10 minutes.', { exact: false }).waitFor();

  // Part of it could be read at once: that part is shown, whoever asked.
  t = await open(['partly', 'partly']);
  await t.isNew();
  assert.equal(await t.note.textContent(), '');
  await t.now.click();
  await t.page.getByText('This check takes a while, so part of it runs in the background. Look again in 5 to 10 minutes.', { exact: true }).waitFor();

  // The answer of someone else's check is waited for.
  t = await open(['running', 'running', 'recent']);
  for (let i = 0; i < 40 && !t.loaded.length; i++) { await t.page.clock.runFor(1000); await new Promise(r => setTimeout(r, 25)); }
  await t.isNew();
  assert.equal(t.asked.length, 3);
  // Should that one get no answer, this page does not call its results new.
  t = await open(['recent', 'running', 'failed']);
  await t.settle();
  await t.now.click();
  for (let i = 0; i < 40 && !t.loaded.length; i++) { await t.page.clock.runFor(1000); await new Promise(r => setTimeout(r, 25)); }
  await t.page.getByText('Not everything could be checked. See the note below.').waitFor();

  t = await open(['no_client']);
  await t.settle();
  await t.now.click();
  await t.page.getByText('This client has no Bitdefender connection to check yet.').waitFor();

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

  // Someone who pressed Check now while typing learns what came of it together with the new results.
  for (const [answer, said] of [['partly', 'This check takes a while, so part of it runs in the background. Look again in 5 to 10 minutes.'],
    ['queued', 'This check takes a while, so it runs in the background. Look again in 5 to 10 minutes.'],
    ['failed', 'Not everything could be checked. See the note below.'], ['saved', 'Results updated.']]) {
    t = await open(['recent', answer]);
    await t.settle();
    await t.page.getByLabel('Search computers').fill('front');
    await t.now.click();
    await t.page.getByText('Newer results are ready.', { exact: true }).waitFor();
    await t.isOld();
    await t.offer.click();
    await t.isNew();
    assert.equal(await t.note.textContent(), said);
  }
  // The last thing that happened is the news. Here the page's own results wait, and then Check now cannot ask.
  t = await open(['held', 503]);
  await t.page.getByLabel('Search computers').fill('front');
  t.release();
  await t.offer.waitFor();
  await t.settle();
  await t.now.click();
  const lost = 'Bitdefender could not be asked just now. The results below are from the last check.';
  await t.page.getByText(lost, { exact: true }).waitFor();
  await t.offer.click();
  await t.isNew();
  assert.equal(await t.note.textContent(), lost, 'newer results do not hide that');
  // And while Check now is still asking, the results that wait do not call it done.
  t = await open(['held', 'running']);
  await t.page.getByLabel('Search computers').fill('front');
  t.release();
  await t.offer.waitFor();
  await t.settle();
  await t.now.click();
  await t.page.getByText('Asking Bitdefender…', { exact: true }).waitFor();
  await t.offer.click();
  await t.isNew();
  assert.equal(await t.note.textContent(), 'Asking Bitdefender…');

  // A sign-in page or anything else in place of the results is not shown.
  for (const fragment of [{ headers: {} }, { body: '<p>Sign in</p>' }, { body: computers.fresh + '<p>more</p>' }, { status: 500 }]) {
    t = await open(['saved'], { fragment });
    await t.settle();
    await t.isOld();
    assert.equal(t.loaded.length, 1);
  }

  // An installation goes on by itself, so its row does too. That asks Milepost only, and disturbs nobody.
  const workspace = part => '<div class="bd-workspace">' + part + '</div>';
  const tick = async (t, seconds) => { await t.page.clock.runFor(seconds * 1000); await new Promise(resolve => setTimeout(resolve, 60)); };
  t = await open(['recent'], { html: workspace(computers.installing), fresh: computers.done });
  await t.settle();
  await tick(t, 29);
  assert.equal(t.loaded.length, 0, 'not all the time');
  await tick(t, 2);
  await t.page.locator('[data-bd-state="protected"]').first().waitFor();
  assert.equal(await t.page.locator('[data-bd-state="installing"]').count(), 0);
  assert.deepEqual([t.loaded.length, t.asked.length], [1, 1], 'Bitdefender was asked for the visit only');
  await tick(t, 120);
  assert.equal(t.loaded.length, 1, 'nothing is installing any more, so nothing is followed');
  t = await open(['recent'], { html: workspace(computers.installing), fragment: { status: 503 } });
  await t.settle();
  for (let i = 1; i <= 3; i++) {
    await tick(t, 30);
    assert.equal(t.loaded.length, i, 'one that gets no answer is asked again');
  }
  assert.equal(await t.note.textContent(), '');
  assert.equal(await t.page.locator('[data-bd-state="installing"]').count(), 1);

  // Choosing several computers for one installation. What is ticked stays ticked.
  t = await open(['recent'], { html: workspace(computers.installing), fresh: computers.done });
  await t.settle();
  const picked = t.page.locator('[data-bd-picked]');
  const together = () => t.page.getByRole('button', { name: 'Review installation' }).click();
  const blue = t => t.page.getByRole('button', { name: 'Review installation' }).evaluate(button => [button.classList.contains('btn-primary'), button.classList.contains('btn-ghost')]);
  await together();
  assert.equal(await picked.textContent(), 'Tick at least one computer first.');
  assert.deepEqual(await blue(t), [false, true], 'nothing to do yet');
  await t.page.getByLabel('Choose <b>front</b>').check();
  assert.equal(await picked.textContent(), '1 computer chosen');
  assert.deepEqual(await blue(t), [true, false]);
  await t.page.getByLabel('Choose <b>front</b>').uncheck();
  assert.deepEqual(await blue(t), [false, true], 'and nothing to do again');
  await t.page.getByLabel('Choose <b>front</b>').check();
  await t.page.getByLabel('Choose till-4').check();
  assert.equal(await picked.textContent(), '2 computers chosen');
  await t.page.evaluate(() => document.activeElement.blur());
  await tick(t, 65);
  assert.equal(t.loaded.length, 0, 'a chosen computer is work in progress');
  assert.equal(t.visited.length, 1);
  await together();
  await t.page.waitForURL(url => url.pathname === '/bitdefender_group.php');
  assert.equal(decodeURIComponent(t.visited[1]), '/bitdefender_group.php?client_id=21&agent_ids[]=1&agent_ids[]=4');
  t = await open(['recent'], { html: workspace(computers.many) });
  await t.settle();
  for (let i = 1; i <= 11; i++) await t.page.getByLabel(`Choose pc-${i}`, { exact: true }).check();
  assert.equal(await t.page.locator('[data-bd-picked]').textContent(), '11 computers chosen. At most 10 can be installed at once, so untick 1.');
  await together();
  await t.page.getByLabel('Choose pc-3', { exact: true }).uncheck();
  assert.equal(t.visited.length, 1, 'eleven are too many');
  assert.equal(await t.page.locator('[data-bd-picked]').textContent(), '10 computers chosen');
  await together();
  await t.page.waitForURL(url => url.pathname === '/bitdefender_group.php');

  // Ticked while newer results are on their way, with Check now pressed as well: every tick stays, also in the new results.
  const until = async done => { for (let i = 0; i < 400 && !done(); i++) await new Promise(resolve => setTimeout(resolve, 25)); };
  const front = t => t.page.getByLabel('Choose <b>front</b>');
  for (const [fresh, chosen, gone] of [[computers.later, '1 computer chosen', '1 computer you ticked can no longer be chosen.'], [computers.last, null, '2 computers you ticked can no longer be chosen.']]) {
    t = await open(['saved', 'recent'], { html: workspace(computers.installing), fresh, fragment: { held: true } });
    await until(() => t.loaded.length === 1);
    await front(t).check();
    await t.page.getByLabel('Choose till-4').check();
    await t.now.click();
    assert.equal(t.asked.length, 1, 'one question at a time');
    t.release();
    await t.page.waitForFunction(() => !document.querySelector('[data-bd-check-now]').hasAttribute('aria-disabled'));
    assert.deepEqual([t.asked.length, t.loaded.length, await t.note.textContent()], [2, 2, 'Newer results are ready.']);
    assert.deepEqual([await front(t).isChecked(), await t.page.getByLabel('Choose till-4').isChecked()], [true, true], 'nothing is taken away');
    await t.offer.click();
    assert.equal(await t.note.textContent(), 'Checked a moment ago. These are the newest results. ' + gone);
    if (chosen === null) assert.equal(await t.page.locator('#bd-group').count(), 0);
    else {
      assert.deepEqual([await front(t).isChecked(), await t.page.getByLabel('Choose till-5').isChecked(), await t.page.locator('[data-bd-picked]').textContent()], [true, false, chosen]);
      assert.deepEqual(await blue(t), [true, false], 'new results start with what is still ticked');
      // Whoever ticks again has read it. The rest of the note stays.
      await t.page.getByLabel('Choose till-5').check();
      assert.deepEqual([await t.note.textContent(), await t.page.locator('[data-bd-picked]').textContent()],
        ['Checked a moment ago. These are the newest results.', '2 computers chosen']);
    }
  }

  // Results shown while Check now is still asking can take a tick away. That stays to be read when the answer comes.
  const one = ' 1 computer you ticked can no longer be chosen.';
  for (const [fresh, answer, said, gone] of [[computers.later, 'held', 'Newer results are ready.', one], [computers.later, 'held 503', lost, one],
    [computers.last, 'held', 'Results updated.', ' 2 computers you ticked can no longer be chosen.']]) {
    t = await open(['saved', answer, 'queued'], { html: workspace(computers.installing), fresh, fragment: { held: true } });
    await until(() => t.loaded.length === 1);
    await front(t).check();
    await t.page.getByLabel('Choose till-4').check();
    t.release();
    await t.offer.waitFor();
    await t.settle();
    t.hold();
    await t.now.click();
    await until(() => t.asked.length === 2);
    await t.offer.click();
    assert.equal(await t.note.textContent(), 'Asking Bitdefender…' + gone);
    await t.page.evaluate(() => document.activeElement.blur());
    t.release();
    await t.page.waitForFunction(() => !document.querySelector('[data-bd-check-now]').hasAttribute('aria-disabled'));
    assert.equal(await t.note.textContent(), said + gone);
    await t.now.click();
    await t.page.waitForFunction(() => !document.querySelector('[data-bd-check-now]').hasAttribute('aria-disabled'));
    assert.ok(!(await t.note.textContent()).includes('no longer'), 'who asks again has read it');
  }

  // The same while an installation is followed: a tick made after that request started stays, and Check now waits its turn.
  t = await open(['recent'], { html: workspace(computers.installing), fresh: computers.done, fragment: { held: true } });
  await t.settle();
  await tick(t, 30);
  await until(() => t.loaded.length === 1);
  await front(t).check();
  await t.now.click();
  assert.equal(t.asked.length, 1, 'one thing at a time');
  t.release();
  await t.page.waitForFunction(() => !document.querySelector('[data-bd-check-now]').hasAttribute('aria-disabled'));
  assert.deepEqual([t.asked.length, t.loaded.length, await t.note.textContent()], [2, 2, 'Newer results are ready.']);
  assert.equal(await front(t).isChecked(), true);

  // On a phone the box is big enough for a finger, and stands beside the name.
  const styles = '<link rel="stylesheet" href="/assets/css/app.css"><link rel="stylesheet" href="/assets/css/bitdefender.css">';
  const styled = part => styles + '<main class="container">' + part + '</main>';   // the page's own column
  t = await open(['recent'], { html: styled(workspace(computers.installing)) });
  await t.page.setViewportSize({ width: 390, height: 800 });
  for (const row of await t.page.locator('[data-bd-computer-row]:has([name="agent_ids[]"])').all()) {
    await row.locator('.bd-device-name').evaluate(name => { name.textContent = 'reception-'.repeat(12); });
    const box = await row.locator('[name="agent_ids[]"]').boundingBox();
    const name = await row.locator('.bd-device-name').boundingBox();
    const line = await row.boundingBox();
    assert.ok(box.width >= 24 && box.height >= 24, `a box of ${box.width} by ${box.height}`);
    const place = await row.locator('[data-bd-pick] label').boundingBox();
    assert.deepEqual([place.width, place.height], [44, 44], 'a finger beside the box still ticks it');
    await row.locator('[data-bd-pick] label').click({ position: { x: 3, y: 3 } });
    assert.equal(await row.locator('[name="agent_ids[]"]').isChecked(), true);
    assert.ok((await row.getByRole('link', { name: 'Install', exact: true }).boundingBox()).height >= 40, 'and its button is as high');
    assert.ok(name.x + name.width <= box.x && box.x + box.width <= line.x + line.width, 'the name ends before the box, and the box within the row');
    assert.ok(box.y >= line.y && box.y < name.y + name.height, 'on the line of the name');
  }
  // The first count is as wide as the two below it.
  const tiles = await t.page.locator('.bd-tiles > .mp-stat').evaluateAll(all => all.map(tile => tile.getBoundingClientRect()).map(({ top, width }) => [Math.round(top), Math.round(width)]));
  assert.ok(tiles[0][1] > 1.9 * tiles[1][1] && tiles[1][0] === tiles[2][0] && tiles[3][0] === tiles[4][0], JSON.stringify(tiles));

  // Ten computers are several screens on a phone. The bar with the button stays in sight, and never covers what the keyboard reaches.
  for (const [width, height] of [[390, 800], [1280, 500]]) {
    for (const ticks of [0, 1]) {
      t = await open(['recent'], { html: styled(workspace(computers.many)) });
      await t.settle();
      await t.page.setViewportSize({ width, height });
      if (ticks) await t.page.getByLabel('Choose pc-1', { exact: true }).check();
      const bar = t.page.locator('#bd-group');
      const last = t.page.getByLabel('Choose pc-11', { exact: true });
      await last.focus();
      assert.equal(Math.round((await bar.boundingBox()).y), 8, `the bar at the top at ${width}`);
      for (let i = 0; i < 25; i++) {
        await t.page.keyboard.press('Shift+Tab');
        const [name, top] = await t.page.evaluate(() => [document.activeElement.closest('.bd-computer-directory') && document.activeElement.textContent, document.activeElement.getBoundingClientRect().top]);
        if (name === null) break;
        const edge = await bar.boundingBox();
        assert.ok(top >= edge.y + edge.height, `${name || 'a box'} at ${top} under a bar that ends at ${edge.y + edge.height}, ${width} wide`);
      }
    }
  }

  // In the dark an empty box has a line around it, as an empty circle has.
  t = await open(['recent'], { html: styled(workspace(computers.many)) });
  const line = () => t.page.getByLabel('Choose pc-1', { exact: true }).evaluate(box => { const style = getComputedStyle(box); return [style.appearance, style.borderTopWidth, style.borderTopLeftRadius, box.offsetWidth]; });
  assert.deepEqual(await line(), ['none', '1px', '4px', 18]);
  await t.page.getByLabel('Choose pc-1', { exact: true }).check();
  assert.deepEqual([(await line())[0], (await line())[3]], ['auto', 18], 'a ticked one is the browser\'s own, and as big');

  // Check now in the list of all clients opens the client and checks it there. A reload after that is an ordinary visit.
  t = await open(['recent', 'held', 'recent'], { html: url => workspace(url.searchParams.get('client_id') === '21' ? computers.page : computers.all) });
  await t.settle();
  await t.page.locator('[data-bd-check-row]').click();
  await until(() => t.asked.length === 2);
  assert.deepEqual(t.asked.map(([, sent]) => [sent.client_id, sent.now]), [['0', undefined], ['21', '1']], 'the click is the check');
  assert.equal(await t.note.textContent(), 'Asking Bitdefender…');
  t.release();
  await t.isNew();
  assert.equal(await t.note.textContent(), 'Results updated.');
  assert.equal(new URL(t.page.url()).hash, '#client-computers');
  await t.page.reload();
  await t.settle();
  assert.equal(t.asked[2][1].now, undefined);

  // A row that needs a check uses the page's own button. Results that arrive meanwhile are not held back by it.
  t = await open(['recent', 'saved']);
  await t.settle();
  await t.page.locator('[data-bd-check-row]').click();
  await t.isNew();
  assert.deepEqual([t.asked.length, t.asked[1][1].now, t.visited.length], [2, '1', 1]);
  assert.equal(await t.page.evaluate(() => document.activeElement.hasAttribute('data-bd-check-now')), true, 'the keyboard goes to that button');

  t = await open(['saved'], { html: computers.all });
  await t.isNew();
  assert.equal(t.asked[0][1].client_id, '0');
  assert.equal(await t.now.count(), 0, 'all clients cannot be checked at once');

  // The other tabs ask for themselves, and their filters work on what a check brings.
  const shown = async (locator, count, message) => assert.equal(await locator.filter({ visible: true }).count(), count, message);
  t = await open(['saved'], { html: tabs.products.page, fresh: tabs.products.fresh, tab: 'products' });
  const packages = t.page.locator('.bd-package-list > details');
  await packages.nth(2).waitFor();
  assert.deepEqual(t.asked, [['POST', { csrf: 'a'.repeat(64), tab: 'products', client_id: '21' }]]);
  assert.deepEqual(t.loaded, ['/bitdefender.php?tab=products&client_id=21&fragment=products']);
  await t.page.getByLabel('EDR sensor').check();
  await shown(packages, 2, 'the filter covers the new packages');
  assert.equal(await t.page.locator('[data-bd-filter-count]').textContent(), '2 packages match');

  // A chosen filter, a chosen company and a chosen connection state are all work in progress.
  t = await open(['held'], { html: tabs.products.page, fresh: tabs.products.fresh, tab: 'products' });
  await t.page.getByLabel('EDR sensor').check();
  await t.page.getByRole('heading', { name: 'Packages and add-ons' }).click();
  t.release();
  await t.offer.waitFor();
  await shown(t.page.locator('.bd-package-list > details'), 1, 'the filtered packages stay');
  await t.offer.click();
  await shown(t.page.locator('.bd-package-list > details'), 3, 'the new packages start without a filter');
  assert.equal(await t.page.evaluate(() => document.activeElement.textContent), 'Available installation packages', 'the keyboard stays with the section');

  t = await open(['held'], { html: tabs.setup.page, fresh: tabs.setup.fresh, tab: 'setup' });
  await t.page.getByLabel('Bitdefender company', { exact: true }).selectOption({ label: 'Free <u>Co</u>' });
  await t.page.evaluate(() => document.activeElement.blur());
  t.release();
  await t.offer.waitFor();
  assert.equal(await t.page.getByText('Fresh Co').count(), 0, 'the chosen company stays');

  // Creation results are open from the start, so they alone do not hold anything back.
  t = await open(['saved'], { html: tabs.setup.page, fresh: tabs.setup.fresh, tab: 'setup' });
  await t.page.getByText('Fresh Co').waitFor({ state: 'attached' });
  assert.equal(t.asked[0][1].tab, 'setup');

  t = await open(['held'], { html: tabs.clients.page, fresh: tabs.clients.fresh, tab: 'setup' });
  const clients = t.page.locator('[data-bd-client-row]');
  await t.page.getByLabel('Search clients or companies').fill('mine');
  await shown(clients, 1, 'a company name finds its client');
  await t.page.getByLabel('Search clients or companies').fill('');
  await t.page.getByLabel('Show').selectOption('needs_setup');
  await shown(clients, 1, 'a connection state');
  await t.page.evaluate(() => document.activeElement.blur());
  t.release();
  await t.offer.waitFor();
  await t.offer.click();
  await shown(clients, 3, 'the new list starts without a filter');
  await t.page.getByLabel('Search clients or companies').fill('mead');
  await shown(clients, 1, 'the filter covers the new clients');

  // Earlier links to the company connection lead to its own tab, and stay there.
  t = await open(['recent'], { html: tabs.computer.page, address: 'bitdefender.php?tab=computers&client_id=21#client-connection' });
  await t.page.waitForURL(base + 'bitdefender.php?tab=setup&client_id=21');
  t = await open(['recent'], { html: tabs.clients.page, tab: 'setup', address: 'bitdefender.php?tab=setup&client_id=0#client-connections' });
  await t.settle();
  assert.equal(t.visited.length, 1);

  // One chosen computer: its live review replaces what was known, and takes the notice of the last try along.
  const review = { headers: { 'X-Milepost-Fragment': 'bitdefender-review' }, body: tabs.computer.review };
  const install = 'bitdefender.php?tab=computers&client_id=21&agent_id=4#client-installation';
  t = await open([], { html: tabs.computer.page, address: install, review: [review] });
  await t.page.getByRole('heading', { name: 'Install Bitdefender on till-4', exact: true }).waitFor();
  await t.page.getByText('Pressing the button starts the installation.').waitFor();
  assert.deepEqual([t.loaded, t.asked], [['/bitdefender_review.php?client_id=21&agent_id=4&fragment=1'], []], 'only the review is asked for');
  assert.equal(await t.page.locator('#client-installation').count(), 1);
  assert.equal(await t.page.locator('#client-installation > [data-bd-notice]:first-child').textContent(), 'Nothing was installed.');
  assert.equal(await t.page.locator('[data-bd-last-known]').count(), 0, 'the live answer replaces the last known one');
  const announced = t => t.page.locator('[data-bd-announce]').textContent();
  assert.equal(await announced(t), 'The live review of till-4 is ready.', 'a screen reader hears that it is there');

  // While it is on its way the panel already has its room, so its button does not land under someone's finger. A failed read needs no room.
  for (const [width, room] of [[1280, 380], [390, 540]]) {
    t = await open([], { html: styled(tabs.computer.page), address: install, review: [{ ...review, status: 503, held: true }, { ...review, held: true }] });
    await t.page.setViewportSize({ width, height: 900 });
    const high = async () => (await t.page.locator('#client-installation').boundingBox()).height;
    assert.ok(await high() >= room, `${await high()} at ${width}`);
    t.release();
    const again = t.page.getByRole('button', { name: 'Try again' });
    await again.waitFor();
    await t.page.waitForFunction(() => !document.querySelector('#client-installation').hasAttribute('aria-busy'));
    assert.ok(await high() < room, `${await high()} at ${width} after a failed read`);
    t.hold();
    await again.click();
    assert.ok(await high() >= room, 'and again while it is asked again');
    t.release();
    await t.page.locator('#client-installation form').first().waitFor();
  }

  // Anything else in its place changes nothing, and can be asked again.
  const confirm = t => t.page.getByRole('button', { name: 'Install on till-4', exact: true });
  for (const wrong of [{ status: 503 }, { headers: {} }, { headers: { 'X-Milepost-Fragment': 'bitdefender-panel' } }, { body: '<p>Sign in</p>' }]) {
    t = await open([], { html: tabs.computer.page, address: install, review: [{ ...review, ...wrong }, review] });
    await t.page.getByText(/^Milepost could not read this client's Bitdefender report just now \(\d\d:\d\d UTC\)\. Nothing can be installed until that works\.$/).waitFor();
    assert.equal(await t.page.locator('#client-installation > .tag').count(), 0, 'one status only: the one from the last check');
    assert.equal(await announced(t), '', 'nothing is ready');
    assert.equal(await t.page.locator('[data-bd-last-known]').count(), 1);
    assert.equal(await confirm(t).count(), 0, 'nothing can be installed without the live review');
    await t.page.getByRole('button', { name: 'Try again' }).click();
    await confirm(t).waitFor();
    assert.equal(await t.page.evaluate(() => document.activeElement.id), 'client-installation');
  }

  // From the list to a started installation: one screen, two clicks, nothing to type. The keyboard does the same.
  const click = target => target.click();
  const enter = async target => { await target.focus(); await target.press('Enter'); };
  const page4 = '/bitdefender.php?tab=computers&client_id=21&agent_id=4';
  for (const use of [click, enter]) {
    t = await open(['recent'], { html: url => url.searchParams.has('agent_id') ? tabs.computer.page : workspace(computers.installing), review: [review] });
    await t.settle();
    await use(t.page.locator('[data-bd-computer-row]').filter({ hasText: 'till-4' }).getByRole('link', { name: 'Install', exact: true }));
    await confirm(t).waitFor();
    assert.deepEqual([t.visited[1], t.loaded], [page4, ['/bitdefender_review.php?client_id=21&agent_id=4&fragment=1']], 'the review of the computer in that row');
    assert.equal(await t.page.locator('#client-installation').getByRole('heading', { level: 2 }).textContent(), 'Install Bitdefender on till-4');
    assert.equal(await t.page.locator('#client-installation').locator('input:not([type="hidden"]):not([type="radio"]), textarea, select').count(), 0, 'nothing to type');
    await use(confirm(t));
    await until(() => t.posted.length > 0);
    assert.deepEqual(t.posted, [[page4, { csrf: 'a'.repeat(64), action: 'install_computer', confirm: 'INSTALL BITDEFENDER', review_token: 'review', package_ref: 'current' }]]);
  }

  // The computer page keeps its own panel.
  const panel = '<section id="bitdefender-deploy" data-bd-panel-src="agent_bitdefender.php?id=4&fragment=1" data-bd-failure="No answer ({time})."><p aria-live="polite">Checking…</p></section><script src="/assets/js/bitdefender-panel.js"></script>';
  t = await open([], { html: panel, tab: 'panel', fresh: '<section id="bitdefender-deploy">The panel</section>' });
  await t.page.getByText('The panel').waitFor();
  t = await open([], { html: panel, tab: 'panel', fragment: { status: 503 } });
  await t.page.getByText(/^No answer \(\d\d:\d\d\)\.$/).waitFor();
  assert.equal(await t.page.locator('#bitdefender-deploy > .tag').textContent(), "Can't tell", 'there the status is still the panel\'s own');

  // The page of a threat says that it asks only while its script does.
  const threat = panel.replace('<p aria-live="polite">Checking…</p>', '<p aria-live="polite" data-bd-checking="Asking Bitdefender…"></p>');
  t = await open([], { html: threat, tab: 'panel', fragment: { status: 503, held: true } });
  await t.page.getByText('Asking Bitdefender…', { exact: true }).waitFor();
  t.release();
  await t.page.getByText(/^No answer \(\d\d:\d\d\)\.$/).waitFor();
  assert.equal(await t.page.getByText('Asking Bitdefender…').count(), 0);
  assert.deepEqual(errors, []);
  console.log('PASS the Protection page scripts in the browser');
} finally {
  await browser.close();
}
