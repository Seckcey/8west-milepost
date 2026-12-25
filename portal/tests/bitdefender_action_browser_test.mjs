/** The script of the pages that change something at Bitdefender, in a real browser on the sections PHP draws. Nothing leaves this process. */
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const { chromium } = createRequire(import.meta.url)('playwright');
const here = path.dirname(fileURLToPath(import.meta.url));
/** A name with markup in it. PHP escapes it; the script must keep it text. */
const hostile = '<img src=x onerror=window.bad=1>';
const php = `
define('MP_BOOTSTRAP_THROW_ON_MISSING_CONFIG', true);
[, $tests, $hostile] = $argv;
try { require_once "$tests/../lib/tenancy.php"; } catch (RuntimeException $e) { if ($e->getMessage() !== 'configuration unavailable') throw $e; }
require_once "$tests/../lib/bitdefender_isolation.php";
require_once "$tests/../lib/bitdefender_exclusions.php";
require_once "$tests/bitdefender_action_fixture.php";
$draw = static function (callable $render, array $model): string { ob_start(); $render($model); return trim((string)ob_get_clean()); };
$row = static fn(array $set = []): array => $set + ['kind' => 'isolate', 'state' => 'running', 'reason' => '', 'subject' => 'PC-10', 'request_json' => '{"computer_name":"PC-10"}',
    'result_json' => '{"progress":"queued"}', 'requested_name' => 'Avery Quinn', 'created_at' => '2026-12-24 10:00:00', 'settled_at' => null, 'ended_at' => null];
$failed = $row(['state' => 'failed', 'reason' => 'refused_right', 'settled_at' => '2026-12-24 10:01:00']);
$live = static fn(array $computer = [], array $can = []): array => bd_test_control([], 'ep_' . str_repeat('a', 32), $computer, $can);
$isolation = static fn(array $set = []): string => $draw('mp_bd_isolation_render', $set + ['agent' => ['id' => 7, 'hostname' => 'PC-10', 'os_name' => 'Windows 11 Pro'], 'record' => ['ref' => 'ep', 'why' => ''],
    'row' => null, 'live' => null, 'refusal' => null, 'admin' => true, 'csrf' => 'token"x', 'now' => 1798106400]);
$exclusions = static fn(array $set = []): string => $draw('mp_bd_exclusions_render', $set + ['rules' => null, 'refusal' => null, 'names' => [], 'admin' => true, 'csrf' => 'token"x', 'now' => 1798106400, 'open' => []]);
echo json_encode([
    'asking' => $isolation(),
    'why' => mp_bd_action_reason_text('refused_right'),
    'askingAgain' => $isolation(['row' => $row()]),
    'connected' => $isolation(['live' => $live()]),
    'working' => $isolation(['row' => $row(), 'live' => []]),
    'pickedUp' => $isolation(['row' => $row(['result_json' => '{"progress":"working"}']), 'live' => []]),
    'cutOff' => $isolation(['row' => $row(['state' => 'done', 'settled_at' => '2026-12-24 10:01:00']), 'live' => $live(['isolated' => true])]),
    'refused' => $isolation(['refusal' => MP_BD_ACTION_REASONS['busy']]),
    'askingUnknown' => $isolation(['row' => $row(['state' => 'unknown'])]),
    'refusedUnknown' => $isolation(['row' => $row(['state' => 'unknown']), 'refusal' => MP_BD_ACTION_REASONS['busy']]),
    'refusedOpen' => $isolation(['row' => $row(), 'refusal' => MP_BD_ACTION_REASONS['busy']]),
    'refusedOver' => $isolation(['row' => $failed, 'refusal' => MP_BD_ACTION_REASONS['busy']]),
    'failed' => $isolation(['row' => $failed, 'live' => $live()]),
    'serverUnknown' => $isolation(['row' => $row(['state' => 'unknown']), 'live' => $live(['server' => true])]),
    'rulesAsking' => $exclusions(),
    'rules' => $exclusions(['rules' => [bd_test_rule(1, 'Sample alert', [])], 'open' => [$row(['kind' => 'exclusion_add', 'state' => 'unknown', 'subject' => $hostile])]]),
], JSON_THROW_ON_ERROR);`;
const drawn = JSON.parse(execFileSync('php', ['-r', php, '--', here, hostile], { encoding: 'utf8', maxBuffer: 1 << 24 }));
const browser = await chromium.launch({ headless: true });
const context = await browser.newContext();
context.setDefaultTimeout(30000);
const errors = [];
const unread = 'Milepost could not read this from Bitdefender just now. Reload the page to try again.';
const until = async (done, what) => {
  for (let i = 0; i < 1200 && !done(); i++) await new Promise(resolve => setTimeout(resolve, 25));
  assert.ok(done(), what);
};

/** answers: what each question for the section returns, in order: its markup, or { body, status, headers, held }. The last one stays. Time stands still between ticks. */
async function open(html, answers, kind = 'isolation') {
  const page = await context.newPage();
  page.on('pageerror', error => errors.push(error.message));
  const asked = [], posted = [], visited = [];
  let release;
  const gate = new Promise(resolve => { release = resolve; });
  await page.clock.install({ time: new Date('2026-12-24T10:00:00Z') });
  await page.clock.pauseAt(new Date('2026-12-24T10:00:01Z'));
  await page.route('**/*', async route => {
    const request = route.request();
    const url = new URL(request.url());
    if (url.pathname.startsWith('/assets/js/')) return route.fulfill({ contentType: 'text/javascript', body: readFileSync(path.join(here, '../public', url.pathname), 'utf8') });
    if (url.searchParams.has('fragment')) {
      asked.push(request.method() + ' ' + url.pathname + url.search);
      const answer = answers[Math.min(asked.length, answers.length) - 1];
      const { held, ...rest } = typeof answer === 'string' ? { body: answer } : answer;
      if (held) await gate;
      // The page may be gone by now.
      return route.fulfill({ contentType: 'text/html', headers: { 'X-Milepost-Fragment': 'bitdefender-' + kind }, ...rest }).catch(() => {});
    }
    if (request.method() === 'POST') {
      posted.push(Object.fromEntries(new URLSearchParams(request.postData())));
      return route.fulfill({ status: 204 });   // the browser stays on the page, as it does while Bitdefender takes its time
    }
    if (!request.isNavigationRequest()) return route.fulfill({ status: 404 });
    visited.push(url.pathname);
    return route.fulfill({ contentType: 'text/html', body: '<!doctype html><meta charset="utf-8"><p data-bd-announce aria-live="polite"></p>' + html + '<script src="/assets/js/bitdefender-action.js" defer></script>' });
  });
  await page.goto('http://milepost.test/' + (kind === 'isolation' ? 'bitdefender_isolate.php?id=7' : 'bitdefender_exclusions.php'));
  const card = page.locator(kind === 'isolation' ? '#bd-isolation' : '#bd-exclusions');
  // An answer that changes nothing shows nothing to wait for, so give it a moment.
  const tick = async seconds => { await page.clock.runFor(seconds * 1000); await new Promise(resolve => setTimeout(resolve, 150)); };
  return { page, card, asked, posted, visited, release, tick, said: page.locator('[data-bd-announce]'), asks: count => until(() => asked.length === count, `question ${count}, not ${asked.length}`) };
}

try {
  // The page opens without an answer, and its section comes right after it. Nothing is on its way, so that is all.
  let t = await open(drawn.asking, [drawn.connected]);
  await t.card.getByText('Not cut off', { exact: true }).waitFor();
  assert.equal(await t.said.textContent(), 'Not cut off', 'a screen reader hears it');
  await t.tick(200);
  assert.deepEqual(t.asked, ['GET /bitdefender_isolate.php?id=7&fragment=1']);
  await t.page.close();

  // Anything that is not this section changes nothing, and is not taken for an answer.
  for (const [what, wrong] of [['no header', { headers: {} }], ['the header of something else', { headers: { 'X-Milepost-Fragment': 'westy-panel' } }],
    ['another section', { body: drawn.rules }], ['more than the section', { body: drawn.connected + '<p>more</p>' }], ['nothing', { body: '' }], ['an error', { status: 500 }], ['no computer', { status: 404 }]]) {
    t = await open(drawn.asking, [{ body: drawn.connected, ...wrong }]);
    await t.card.getByText(unread, { exact: true }).waitFor();
    assert.deepEqual([await t.card.locator('h2, form').count(), await t.card.locator('p').count(), await t.said.textContent()], [0, 1, unread], what);
    await t.tick(200);
    assert.equal(t.asked.length, 1, what + ': it is not asked over and over');
    await t.page.close();
  }

  // The first answer may be a refusal: that says more than we could.
  t = await open(drawn.asking, [{ body: drawn.refused, status: 503 }]);
  await t.card.getByRole('alert').waitFor();
  assert.equal(await t.card.getByRole('alert').textContent(), 'The Security Gateway is busy. Try again in a minute.');
  assert.equal(await t.said.textContent(), 'The Security Gateway is busy. Try again in a minute');
  assert.equal(await t.card.getByRole('link', { name: 'Try again' }).count(), 1);
  await t.page.close();

  // The page opens while a request is open and Bitdefender can't be reached: that the request is saved is said at once, and what comes of it later.
  // Someone who is on the link with the keyboard stays there, and goes to the answer when the link is gone.
  t = await open(drawn.askingUnknown, [{ body: drawn.refusedUnknown, status: 503 }, { body: drawn.refusedUnknown, status: 503 }, drawn.cutOff]);
  const unsure = "The last request. Cut off from the network: it is not known yet whether this was done. Milepost keeps asking, and doesn't send it again";
  const focused = () => t.page.evaluate(() => document.activeElement.id);
  await t.card.getByRole('alert').waitFor();
  assert.equal(await t.card.getByRole('status').textContent(), unsure + '.');
  assert.equal(await t.said.textContent(), 'The Security Gateway is busy. Try again in a minute. ' + unsure);
  await t.card.getByRole('link', { name: 'Try again' }).focus();
  await t.tick(16);
  await t.asks(2);
  assert.deepEqual([await t.card.getByRole('alert').count(), await focused()], [1, 'bd-try-again'], 'and stays said');
  await t.tick(16);
  await t.card.locator('h2').getByText('Cut off from the network', { exact: true }).waitFor();
  assert.equal(await focused(), 'bd-isolation');
  await t.page.close();
  t = await open(drawn.askingUnknown, [{ body: drawn.refusedUnknown, status: 503 }]);
  await t.card.getByRole('alert').waitFor();
  for (let count = 2; count <= 5; count++) {
    await t.tick(16);
    await t.asks(count);
  }
  await t.tick(300);
  assert.deepEqual([t.asked.length, await t.card.getByRole('link', { name: 'Try again' }).count()], [5, 1], 'not for ever');
  await t.page.close();

  // While Bitdefender works on it the section asks again, and stops once there is nothing to wait for.
  t = await open(drawn.askingAgain, [drawn.working, drawn.pickedUp, drawn.cutOff]);
  await t.card.getByText('It may be turned off or offline.', { exact: false }).waitFor();
  assert.equal(await t.said.textContent(), 'Being cut off. Cut off from the network: on its way. Bitdefender has not confirmed it yet. The computer has not picked it up yet. It may be turned off or offline');
  await t.tick(4);
  assert.equal(t.asked.length, 1, 'not all the time');
  await t.page.locator('#bd-do-reconnect').focus();
  await t.tick(2);
  await t.asks(2);
  await t.card.getByText('Cut off from the network: on its way. Bitdefender has not confirmed it yet.', { exact: true }).waitFor();
  assert.equal(await t.page.evaluate(() => document.activeElement.id), 'bd-do-reconnect', 'the keyboard stays where it was');
  await t.tick(6);
  await t.card.locator('h2').getByText('Cut off from the network', { exact: true }).waitFor();
  assert.equal(await t.said.textContent(), 'Cut off from the network');
  await t.tick(300);
  assert.deepEqual([t.asked.length, new Set(t.asked).size], [3, 1], 'the same question, and none after the last answer');
  await t.page.close();

  // The whole page with its answer, while the change is still open: it asks the right address too.
  t = await open(drawn.working, [drawn.cutOff]);
  await t.card.locator('h2').getByText('Cut off from the network', { exact: true }).waitFor();
  assert.deepEqual(t.asked, ['GET /bitdefender_isolate.php?id=7&fragment=1']);
  await t.page.close();

  // When it did not work, what is shown says so, whether Bitdefender still answers for the computer or not. The button is gone, so the keyboard
  // goes to the section, and nothing is asked any more.
  const over = `The last request. Cut off from the network: not done. ${drawn.why} Asked for at Dec 24, 2026 10:00 UTC`;
  for (const [answer, heard] of [[drawn.failed, 'Not cut off. ' + over],
    [{ body: drawn.refusedOver, status: 503 }, 'The Security Gateway is busy. Try again in a minute. ' + over]]) {
    t = await open(drawn.askingAgain, [drawn.working, answer]);
    await t.page.locator('#bd-do-reconnect').focus();
    await t.tick(6);
    await t.card.getByText('Cut off from the network: not done. ' + drawn.why).waitFor();
    assert.deepEqual([await t.card.locator('.tag-running').count(), await t.page.locator('#bd-do-reconnect').count()], [0, 0]);
    assert.equal(await t.said.textContent(), heard);
    assert.equal(await t.page.evaluate(() => document.activeElement.id), 'bd-isolation');
    await t.tick(300);
    assert.equal(t.asked.length, 2, 'it is over');
    await t.page.close();
  }

  // A later answer that fails takes nothing away. It is asked for again, and after the fifth failure the page says so.
  for (const failure of [{ body: drawn.refusedOpen, status: 503 }, { status: 500 }, { headers: {} }]) {
    t = await open(drawn.askingAgain, [drawn.working, failure, drawn.cutOff]);
    await t.card.locator('.tag-running').waitFor();
    await t.tick(6);
    await t.asks(2);
    await t.tick(1);
    assert.deepEqual([await t.card.locator('.tag-running').count(), await t.card.getByRole('alert').count(), await t.card.getByText(unread).count()], [1, 0, 0], 'what is shown stays');
    await t.tick(16);
    await t.card.locator('h2').getByText('Cut off from the network', { exact: true }).waitFor();
    await t.page.close();
  }
  t = await open(drawn.askingAgain, [drawn.working, { status: 500 }]);
  await t.card.locator('.tag-running').waitFor();
  await t.tick(6);
  for (let count = 2; count <= 6; count++) {
    await t.asks(count);
    await t.tick(16);
  }
  await t.card.getByText(unread, { exact: true }).waitFor();
  await t.tick(300);
  assert.deepEqual([t.asked.length, await t.card.locator('.tag-running').count(), await t.said.textContent()], [6, 1, unread], 'it stops, and what was known is still there');
  assert.equal(await t.card.getByText('has not picked it up yet', { exact: false }).count(), 0, 'but not that the computer waits: it may have picked it up by now');
  await t.page.close();

  // Someone who types the name of a server is left alone until they are done.
  t = await open(drawn.askingAgain, [drawn.serverUnknown, drawn.connected]);
  const typed = t.page.getByLabel('Type its name at Bitdefender, PC-10, to confirm');
  await typed.fill('PC-');
  await t.tick(300);
  assert.deepEqual([t.asked.length, await typed.inputValue()], [1, 'PC-'], 'nothing is asked while someone types');
  await typed.blur();
  await t.tick(60);
  assert.deepEqual([t.asked.length, await typed.inputValue()], [1, 'PC-'], 'nor on the way from the field to the button');
  await typed.fill('');
  await typed.blur();
  await t.tick(6);
  await t.asks(2);
  await typed.waitFor({ state: 'detached' });
  await t.page.close();

  // One press is one request. An answer that was on its way does not bring the button back, and no other question starts.
  t = await open(drawn.askingAgain, [drawn.working, { body: drawn.pickedUp, held: true }]);
  const button = t.page.locator('#bd-do-reconnect');
  await button.waitFor();
  await t.tick(6);
  await t.asks(2);
  const shown = await t.card.locator('form').evaluate(form => Object.fromEntries(new FormData(form)));
  assert.match(shown.form, /^[a-f0-9]{32}$/);
  assert.deepEqual([shown.action, shown.record, shown.computer_name], ['reconnect', 'ep', 'PC-10']);
  await button.click();
  await until(() => t.posted.length === 1, 'the form is sent');
  assert.deepEqual([await button.textContent(), await button.getAttribute('aria-disabled')], ['Asking Bitdefender…', 'true']);
  assert.equal(await t.said.textContent(), 'Asking Bitdefender. This can take a minute.');
  await button.dispatchEvent('click');
  await button.press('Enter');
  t.release();
  await t.tick(120);
  assert.deepEqual(t.posted, [shown], 'however often it was pressed');
  assert.deepEqual([t.asked.length, await button.textContent()], [2, 'Asking Bitdefender…']);
  await t.page.close();

  // The browser's Back button may bring the page back as it was left. It is loaded again, so its button works.
  t = await open(drawn.connected, []);
  await t.page.evaluate(() => window.dispatchEvent(new PageTransitionEvent('pageshow', { persisted: false })));
  assert.equal(t.visited.length, 1);
  // Closing a page while it is still loading can hang the browser.
  await Promise.all([t.page.waitForEvent('load'), t.page.evaluate(() => window.dispatchEvent(new PageTransitionEvent('pageshow', { persisted: true })))]);
  assert.deepEqual([t.visited.length, t.asked.length], [2, 0], 'the page is loaded again, and a section that is complete asks nothing');
  await t.page.close();

  // A name with markup in it stays text, in the section and in what a screen reader hears.
  t = await open(drawn.rulesAsking, [drawn.rules], 'exclusions');
  await t.card.getByText('Sample alert', { exact: true }).waitFor();
  assert.deepEqual(t.asked, ['GET /bitdefender_exclusions.php?fragment=1']);
  assert.ok((await t.said.textContent()).includes(hostile + ': '), await t.said.textContent());
  assert.deepEqual(await t.page.evaluate(() => [document.images.length, document.querySelector('[data-bd-announce]').children.length, window.bad]), [0, 0, undefined]);
  await t.page.close();
  assert.doesNotMatch(readFileSync(path.join(here, '../public/assets/js/bitdefender-action.js'), 'utf8'), /innerHTML|outerHTML|insertAdjacentHTML|document\.write/);

  // An answer that arrives while someone types is put off until they are done.
  t = await open(drawn.askingAgain, [drawn.serverUnknown, { body: drawn.serverUnknown, held: true }]);
  const late = t.page.getByLabel('Type its name at Bitdefender, PC-10, to confirm');
  await late.waitFor();
  await t.tick(61);
  await t.asks(2);
  await late.fill('PC-');
  t.release();
  await t.tick(1);
  await t.tick(60);
  assert.deepEqual([t.asked.length, await late.inputValue()], [2, 'PC-'], 'an answer that arrives does not take away what someone types');
  await late.fill('');
  await late.blur();
  await t.tick(6);
  await t.asks(3);
  await t.page.close();

  assert.deepEqual(errors, []);
  console.log('PASS the script of the Bitdefender change pages in the browser');
} finally {
  await browser.close();
}
