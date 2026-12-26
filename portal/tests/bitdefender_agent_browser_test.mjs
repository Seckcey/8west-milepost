/**
 * The page of Bitdefender's agent on a computer, in a real browser on the sections PHP draws. Nothing leaves this process.
 * usage: node bitdefender_agent_browser_test.mjs [folder]   with a folder, pictures of each state are put there
 */
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const { chromium } = createRequire(import.meta.url)('playwright');
const here = path.dirname(fileURLToPath(import.meta.url));
const pictures = process.argv[2];
/** A name with markup in it, and long: PHP escapes it, and a phone has to break it. */
const hostile = '<img src=x onerror=window.bad=1>-VERY-LONG-COMPUTER-NAME-0123456789';
const php = `
define('MP_BOOTSTRAP_THROW_ON_MISSING_CONFIG', true);
[, $tests, $hostile] = $argv;
try { require_once "$tests/../lib/tenancy.php"; } catch (RuntimeException $e) { if ($e->getMessage() !== 'configuration unavailable') throw $e; }
$GLOBALS['CONFIG'] = [];
require_once "$tests/../lib/bitdefender_agent_view.php";
require_once "$tests/bitdefender_action_fixture.php";
$now = 1798106400;
$ref = 'ep_' . str_repeat('a', 32);
$action = static fn(string $kind, array $set = []): array => $set + ['id' => 5, 'kind' => $kind, 'state' => 'running', 'reason' => '', 'subject' => 'PC-10', 'target_ref' => $ref, 'settled_at' => null,
    'request_json' => json_encode(['computer_name' => 'PC-10'] + ($kind === 'set_module' ? ['module' => 'firewall', 'enabled' => false] : [])), 'result_json' => '{"progress":"queued"}',
    'requested_name' => 'Avery Quinn', 'created_at' => '2026-12-24 10:00:00', 'ended_at' => null];
$over = ['state' => 'done', 'settled_at' => '2026-12-24 10:01:00'];
$work = static fn(string $kind, string $step, array $set = []): array => $set + ['id' => 9, 'kind' => $kind, 'step' => $step, 'reason' => '', 'action_id' => 5, 'transfer_id' => 3, 'file_name' => 'ST_PC-10_2026-12-24.zip',
    'file_bytes' => 48234567, 'requested_by' => 1, 'created_at' => '2026-12-24 10:00:00', 'ended_at' => null];
$live = static function (array $computer = [], array $states = [], array $can = []) use ($ref): array {
    $live = bd_test_control([], $ref, $computer, $can);
    foreach ($live['modules'] as &$module) $module['state'] = $states[$module['name']] ?? $module['state'];
    return $live;
};
$known = ['module' => null, 'earlier_module' => null, 'uninstall' => null, 'removal' => null, 'logs' => null, 'collect' => null, 'file' => null, 'earlier' => null, 'who' => 'Avery Quinn'];
$check = ['ok' => true, 'reason' => 'ok', 'place' => false, 'replacement' => null];
$draw = static function (array $set = [], array $have = []) use ($known, $ref, $check, $now): string {
    ob_start();
    mp_bd_agent_render($set + ['agent' => ['id' => 7, 'client_id' => 1, 'os_name' => 'Windows 11 Pro'], 'parts' => MP_BD_AGENT_PARTS, 'record' => ['ref' => $ref, 'why' => '', 'linked' => [$ref], 'current' => true], 'known' => $have + $known,
        'live' => null, 'refusal' => null, 'plan' => null, 'check' => $check, 'logs_refusal' => '', 'asking' => false, 'user' => 1, 'csrf' => 'token"x', 'now' => $now]);
    return trim((string)ob_get_clean());
};
$file = ['id' => 3, 'state' => 'ready', 'requester_id' => 1, 'file_name' => 'ST_PC-10_2026-12-24.zip', 'file_bytes' => 48234567, 'created_at' => gmdate('Y-m-d H:i:s', $now - 600), 'expires_at' => gmdate('Y-m-d H:i:s', $now + 80000)];
$modules = bd_test_module_states();
$removed = ['uninstall' => $action('uninstall', $over), 'removal' => $work('removal', 'removed', ['ended_at' => '2026-12-24 10:05:00'])];
echo json_encode([
    'asking' => $draw(['asking' => true]),
    'askingAgain' => $draw(['asking' => true], ['module' => $action('set_module')]),
    'ready' => $draw(['live' => $live()]),
    // As nearly every computer is: some modules are off, so none can be changed.
    'unreadable' => $draw(['live' => $live([], ['user_control' => 'disabled', 'device_control' => 'disabled', 'power_user' => 'disabled'], ['set_module' => 'modules_unreadable'])]),
    'oneOff' => $draw(['live' => $live([], ['device_control' => 'disabled'])]),
    'hostile' => $draw(['live' => $live(['name' => $hostile]), 'check' => ['place' => true, 'replacement' => ['agent_id' => 8, 'name' => $hostile, 'state' => 'proposed']] + $check]),
    'refused' => $draw(['refusal' => MP_BD_ACTION_REASONS['busy']]),
    'switching' => $draw(['live' => []], ['module' => $action('set_module')]),
    // It is not known what came of it, so the page goes on asking. Meanwhile it only explains why no module can be changed.
    'unsure' => $draw(['live' => $live()], ['module' => $action('set_module', ['state' => 'unknown'])]),
    // Someone has switched the firewall on again since.
    'switched' => $draw(['live' => $live([], ['device_control' => 'disabled'])], ['module' => $action('set_module', $over + ['result_json' => json_encode(['before' => ['isolated' => false, 'modules' => $modules],
        'after' => ['isolated' => false, 'modules' => ['firewall' => 'disabled', 'device_control' => 'disabled'] + $modules]])])]),
    'collecting' => $draw(['live' => []], ['logs' => $work('logs', 'collect'), 'collect' => $action('collect_logs', ['result_json' => '{"progress":"working"}'])]),
    'waiting' => $draw(['live' => $live()], ['logs' => $work('logs', 'collect', ['reason' => 'offline'])]),
    'logs' => $draw(['live' => $live()], ['logs' => $work('logs', 'ready', ['ended_at' => '2026-12-24 10:09:00', 'reason' => 'copy_left']), 'file' => $file]),
    'tooBig' => $draw(['live' => $live()], ['logs' => $work('logs', 'too_big', ['ended_at' => '2026-12-24 10:09:00', 'file_bytes' => 209715200])]),
    'uninstalling' => $draw(['live' => []], ['uninstall' => $action('uninstall')]),
    'unconfirmed' => $draw([], ['uninstall' => $action('uninstall', $over), 'removal' => $work('removal', 'check', ['reason' => 'offline'])]),
    'removed' => $draw([], $removed),
    'moved' => (static function (): string { ob_start(); mp_bd_agent_moved_render(7); return trim((string)ob_get_clean()); })(),
], JSON_THROW_ON_ERROR);`;
const drawn = JSON.parse(execFileSync('php', ['-r', php, '--', here, hostile], { encoding: 'utf8', maxBuffer: 1 << 24 }));
const sheets = ['app', 'experience', 'endpoint', 'bitdefender'].map(name => `<link rel="stylesheet" href="/assets/css/${name}.css">`).join('');
const browser = await chromium.launch({ headless: true });
const context = await browser.newContext();
context.setDefaultTimeout(30000);
const errors = [];
const until = async (done, what) => {
  for (let i = 0; i < 1200 && !done(); i++) await new Promise(resolve => setTimeout(resolve, 25));
  assert.ok(done(), what);
};

/** answers: what each question for the section returns, in order: its markup, or { body, status, held }. The last one stays. Time stands still between ticks. */
async function open(html, answers, { width = 1280, theme = 'light' } = {}) {
  const page = await context.newPage();
  await page.setViewportSize({ width, height: 900 });
  page.on('pageerror', error => errors.push(error.message));
  page.on('console', message => { if (message.type() === 'error') errors.push(message.text()); });
  const asked = [], posted = [];
  let release;
  const gate = new Promise(resolve => { release = resolve; });
  await page.clock.install({ time: new Date('2026-12-24T10:00:00Z') });
  await page.clock.pauseAt(new Date('2026-12-24T10:00:01Z'));
  await page.route('**/*', async route => {
    const request = route.request();
    const url = new URL(request.url());
    if (url.pathname.startsWith('/assets/')) return route.fulfill({ contentType: url.pathname.endsWith('.css') ? 'text/css' : 'text/javascript', body: readFileSync(path.join(here, '../public', url.pathname), 'utf8') });
    if (url.searchParams.has('fragment')) {
      asked.push(request.method() + ' ' + url.pathname + url.search);
      const answer = answers[Math.min(asked.length, answers.length) - 1];
      const { held, ...rest } = typeof answer === 'string' ? { body: answer } : answer;
      if (held) await gate;
      return route.fulfill({ contentType: 'text/html', headers: { 'X-Milepost-Fragment': 'bitdefender-agent' }, ...rest }).catch(() => {});
    }
    if (request.method() === 'POST') {
      posted.push(Object.fromEntries(new URLSearchParams(request.postData())));
      return route.fulfill({ status: 204 });   // the browser stays on the page, as it does while Bitdefender takes its time
    }
    if (!request.isNavigationRequest()) return route.fulfill({ contentType: 'image/svg+xml', body: '<svg xmlns="http://www.w3.org/2000/svg"/>' });
    return route.fulfill({ contentType: 'text/html', body: `<!doctype html><html lang="en" data-theme="${theme}"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>t</title>${sheets}
      <body class="experience-shell"><main class="container" id="main-content"><div class="bd-workspace"><h1>Bitdefender on PC-10</h1><p class="sr-only" aria-live="polite" data-bd-announce></p>${html}</div></main><script src="/assets/js/bitdefender-action.js" defer></script></body></html>` });
  });
  await page.goto('http://milepost.test/bitdefender_agent.php?id=7');
  // An answer that changes nothing shows nothing to wait for, so give it a moment.
  const tick = async seconds => { await page.clock.runFor(seconds * 1000); await new Promise(resolve => setTimeout(resolve, 150)); };
  return { page, card: page.locator('#bd-agent'), asked, posted, release, tick, asks: count => until(() => asked.length === count, `question ${count}, not ${asked.length}`) };
}

try {
  // The page opens without an answer, and the three parts come right after it.
  let t = await open(drawn.asking, [drawn.ready]);
  await t.card.getByRole('heading', { name: 'Modules' }).waitFor();
  assert.deepEqual(await t.card.locator('h2').allTextContents(), ['Modules', "Bitdefender's logs", 'Uninstall Bitdefender']);
  await t.tick(300);
  assert.deepEqual(t.asked, ['GET /bitdefender_agent.php?id=7&client=1&fragment=1'], 'and nothing is on its way, so that is all');
  assert.equal(await t.page.locator('#bd-switch-firewall').isVisible(), false, 'a change is behind its summary');
  await t.card.locator('summary', { hasText: /^Switch Firewall off…$/ }).waitFor();
  await t.page.locator('#bd-module-firewall summary').press('Enter');
  await t.page.locator('#bd-switch-firewall').waitFor();
  assert.match(await t.page.locator('#bd-module-firewall').textContent(), /Firewall: On → Off\. Milepost asks Bitdefender to change only this module\./);

  await t.page.close();

  // Nothing can be changed: the list says so once, and has no switch. The other parts are as ever.
  t = await open(drawn.unreadable, []);
  assert.equal(await t.card.getByText('use Reconfigure agent in GravityZone', { exact: false }).count(), 1);
  assert.deepEqual(await t.page.locator('#bd-modules th').allTextContents(), ['Module', 'State']);
  assert.equal(await t.page.locator('#bd-modules :is(details, form, button)').count(), 0);
  assert.deepEqual([await t.page.locator('#bd-collect-logs').count(), await t.page.locator('#bd-do-uninstall').count()], [1, 1]);
  await t.page.close();

  // While one is off, the note leads to its row.
  t = await open(drawn.oneOff, []);
  await t.card.getByRole('link', { name: 'Device control' }).press('Enter');
  assert.equal(await t.page.evaluate(() => document.querySelector(':target')?.id), 'bd-module-device_control');
  await t.page.keyboard.press('Tab');
  assert.equal(await t.page.evaluate(() => document.activeElement.id), 'bd-why-device_control');
  await t.page.close();

  // One press is one request, with what the person saw.
  t = await open(drawn.ready, []);
  await t.page.locator('#bd-module-firewall summary').press('Enter');
  const shown = await t.page.locator('#bd-module-firewall form').evaluate(form => Object.fromEntries(new FormData(form)));
  assert.deepEqual([shown.action, shown.module, shown.enabled, shown.computer_name, shown.seen.length], ['module_change', 'firewall', '0', 'PC-10', 64]);
  const button = t.page.locator('#bd-switch-firewall');
  await button.click();
  await until(() => t.posted.length === 1, 'the form is sent');
  await button.dispatchEvent('click');
  await button.press('Enter');
  await t.tick(60);
  assert.deepEqual(t.posted, [shown], 'however often it was pressed');
  await t.page.close();

  // The start of a collection too.
  t = await open(drawn.ready, []);
  const start = t.page.locator('#bd-collect-logs');
  await start.click();
  await until(() => t.posted.length === 1, 'the collection begins');
  await start.dispatchEvent('click');
  await t.tick(5);
  assert.deepEqual(t.posted, [{ csrf: 'token"x', action: 'logs', client: '1', record: 'ep_' + 'a'.repeat(32), last: '0' }]);
  await t.page.close();

  // The name has to be typed.
  t = await open(drawn.ready, []);
  await t.page.locator('#bd-do-uninstall').click();
  await t.tick(1);
  assert.equal(t.posted.length, 0, 'the browser asks for it');
  await t.page.getByLabel("Type the computer's name to confirm: PC-10").fill('PC-10');
  await t.page.locator('#bd-do-uninstall').click();
  await until(() => t.posted.length === 1, 'then it is sent');
  assert.equal(t.posted[0].typed_name, 'PC-10');
  await t.page.close();

  // While a change is not known, no module has anything to open.
  t = await open(drawn.unsure, [drawn.unsure]);
  assert.equal(await t.page.locator('#bd-modules details').count(), 0);
  assert.ok(await t.page.getByText('Waiting for the change above.').count() > 0);
  await t.page.close();

  // Someone reads what a change does before they confirm it: a refresh does not take it away, also when its answer was already on the way.
  const again = drawn.ready.replace('<section id="bd-agent"', '<section id="bd-agent" data-bd-action-src="bitdefender_agent.php?id=7&amp;client=1&amp;fragment=1" data-bd-again="30"');
  t = await open(drawn.askingAgain, [again, { body: drawn.switched, held: true }, drawn.switched]);
  const details = t.page.locator('#bd-module-device_control');
  await details.waitFor();
  await t.tick(31);
  await t.asks(2);
  await details.locator('summary').click();
  t.release();
  await t.tick(1);
  assert.equal(await details.evaluate(element => element.open), true, 'it stays open');
  assert.equal(await t.page.getByText('Firewall was switched off').count(), 0, 'and nothing was replaced');
  await details.locator('summary').press('Enter');
  await t.tick(31);
  await t.card.getByText('Firewall was switched off').waitFor();
  assert.match(await t.page.locator('[data-bd-announce]').textContent(), /Firewall was switched off/, 'the result is read out');
  assert.equal(await t.page.evaluate(() => document.activeElement.id), 'bd-why-device_control', 'and the keyboard is where it was');
  assert.equal(await t.page.getByText('Changed too, although nobody asked for it:').count(), 1);
  const count = t.asked.length;
  await t.tick(300);
  assert.equal(t.asked.length, count, 'once it is over nothing is asked any more');
  await t.page.close();

  // While something is under way it asks again. Work that waits for a computer is not asked about all the time.
  t = await open(drawn.askingAgain, [drawn.switching, drawn.waiting]);
  await t.card.getByText('Switch Firewall off: on its way.', { exact: false }).waitFor();
  await t.tick(6);
  await t.card.getByText('Milepost goes on by itself; you can leave this page.', { exact: false }).waitFor();
  await t.tick(300);
  assert.equal(t.asked.length, 2);
  await t.page.close();

  // Someone waits for "Removed": it comes by itself, and is read out.
  t = await open(drawn.unconfirmed, [drawn.unconfirmed, drawn.removed]);
  await t.asks(1);
  await t.tick(30);
  assert.equal(t.asked.length, 1);
  assert.equal(await t.card.getByText('Removed', { exact: true }).count(), 0, 'not yet');
  await t.tick(31);
  await t.asks(2);
  await t.card.getByText('Removed', { exact: true }).waitFor();
  assert.match(await t.page.locator('[data-bd-announce]').textContent(), /Removed/);
  await t.tick(300);
  assert.equal(t.asked.length, 2, 'then nothing is asked any more');
  await t.page.close();

  // The computer belongs to another client by now: the section goes, and nothing can be pressed.
  t = await open(drawn.askingAgain, [drawn.moved]);
  await t.card.getByRole('alert').getByText('By now this computer belongs to another client.').waitFor();
  assert.equal(await t.card.locator('form').count(), 0);
  await t.tick(300);
  assert.equal(t.asked.length, 1);
  await t.page.close();

  t = await open(drawn.asking, [{ body: drawn.refused, status: 503 }]);
  await t.card.getByRole('alert').waitFor();
  assert.equal(await t.card.locator('form').count(), 0, 'without an answer there is nothing to press');
  await t.page.close();

  // Each state on a desk and on a phone, light and dark: nothing is wider than the screen, and names are only text.
  for (const [name, html] of Object.entries(drawn)) for (const width of [1280, 360]) for (const theme of ['light', 'dark']) {
    t = await open(html, [html], { width, theme });
    await t.page.evaluate(() => document.querySelectorAll('#bd-agent details').forEach((part, n) => { part.open = n < 4; }));
    const wide = await t.page.evaluate(() => {
      const edge = document.documentElement.clientWidth;
      return document.documentElement.scrollWidth <= edge ? [] : [...document.querySelectorAll('#bd-agent *')].filter(part => part.getBoundingClientRect().right > edge + 1).map(part => part.tagName + '#' + part.id + '.' + part.className).slice(0, 8);
    });
    assert.deepEqual(wide, [], `${name} at ${width} is as wide as the screen`);
    assert.deepEqual(await t.page.evaluate(() => [document.images.length, window.bad]), [0, undefined], name);
    if (pictures) await t.page.screenshot({ path: path.join(pictures, `${name}-${width}-${theme}.png`), fullPage: true });
    await t.page.close();
  }
  // Light and dark differ, so both were looked at.
  const paint = async theme => { const t = await open(drawn.ready, [], { theme }); const color = await t.page.evaluate(() => getComputedStyle(document.body).backgroundColor); await t.page.close(); return color; };
  assert.notEqual(await paint('light'), await paint('dark'));
  // A refusal of the section is an answer the browser itself reports.
  assert.deepEqual(errors.filter(error => !/status of 503/.test(error)), []);
  console.log("PASS the page of Bitdefender's agent in the browser");
} finally {
  await browser.close();
}
