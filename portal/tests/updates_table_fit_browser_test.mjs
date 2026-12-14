/**
 * Updates in a real browser: the clients table is never wider than its card.
 *
 * Renders the REAL patches.php (behind a synthetic session, with the render and patch libraries stubbed, the
 * same way updates_page_test.php does) for an administrator and a technician, and lays the result out with the
 * REAL app.css, experience.css and updates.css inside a column as wide as the card is in the product:
 * the window less the 246px navigation rail and 64px of page padding, and never more than 1116px.
 *
 * The page chooses between a table and one card per client by the width of that column (a container
 * query), in the reader's own system font. So the rule this test holds the page to is about the layout,
 * not about one font: WHATEVER it chose, nothing may be wider than the card. It checks that at 1280 and
 * 1440, for both roles, three ways:
 *   plain          the page as it is;
 *   wider letters  every letter spaced wider, standing in for a wider font;
 *   long name      a client whose name is one 36-letter word, which cannot wrap between words.
 * At 1440 the clients must be a table, with every ordinary name on one line. At 1280 a table or cards are
 * both right; the run prints which, with the measurements, so a log shows what a machine's font did.
 *
 * What this test does not cover: a browser without container queries (before 2023). There the cards rule
 * never applies, so the clients stay a table at every width and the table scrolls sideways inside its own
 * frame. That is accepted. The page itself never scrolls sideways, and fleet_plain_words_test.php keeps
 * the frame's own scrolling in place.
 *
 * No server, no database, no network. Every name here is made up.
 *
 * Run: NODE_PATH=<dir>/node_modules node portal/tests/updates_table_fit_browser_test.mjs
 * MP_UPDATES_FIT_SPACING=.12em widens the letters further, to see how much room the layout has left.
 */
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtemp, mkdir, copyFile, writeFile, rm } from 'node:fs/promises';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { copyPageHelp } from './help_browser_fixture.mjs';

const require = createRequire(import.meta.url);
const { chromium } = require('playwright');
const portal = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const root = await mkdtemp(path.join(os.tmpdir(), 'mp-updates-fit-browser-'));
const php = process.env.MP_PHP_BINARY || 'php';
/** How much wider the "wider letters" pass makes every letter. A larger value shows how much room is left. */
const spacing = /^\.\d{1,2}em$/.test(process.env.MP_UPDATES_FIT_SPACING || '') ? process.env.MP_UPDATES_FIT_SPACING : '.06em';
const LONG_NAME = 'Northbridgewaterfrontconservancytrust';
let browser;
let checks = 0;

/** The card's width in the product for a window this wide (measured in the screens gallery). */
const cardWidth = (windowWidth) => Math.min(windowWidth - 310, 1116);

const renderStub = `<?php
const MP_ASSET_VER = 'test';
function enforce_https(): void {}
function require_login(): array { return $GLOBALS['test_user']; }
function csrf_token(): string { return 'synthetic-csrf'; }
function e(mixed $v): string { return htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8'); }
function mp_nav_icon(string $name): string { return '<svg class="nav-ico" width="16" height="16"></svg>'; }
function layout_header(...$args): void {}
function layout_footer(...$args): void {}
require_once ${JSON.stringify(path.join(portal, 'tests', 'page_head_standin.php'))}; eval(page_head_source());   // the page head and the row of tabs (lib/render.php)
`;
const patchStub = `<?php
function patch_enabled(): bool { return true; }
function patch_compliance_report_or_null(): ?array { return $GLOBALS['test_report']; }
function patch_compliance_report(): array { throw new LogicException('The page must use the read that can report a failure'); }
function patch_fleet(?int $clientId = null): array { return []; }
function db(): object { return new stdClass(); }
function patch_restart_overdue(object $pdo, int $at, int $days, ?int $client): array {
    return [['agent_id'=>101, 'name'=>'Sample computer', 'client'=>'Test group', 'since'=>'2026-01-02 00:00:00']];
}
`;
const runner = `<?php
$site = static fn (string $name, int $devices, int $reporting, int $compliant, int $pending, int $critical, int $reboots, int $critDevices = 0): array =>
    ['site' => $name, 'devices' => $devices, 'reporting' => $reporting, 'avg_compliance' => $reporting > 0 ? 90.7 : null, 'pending' => $pending,
     'critical' => $critical, 'critical_devices' => $critDevices, 'reboots' => $reboots, 'app_updates' => 6, 'compliant' => $compliant];
$client = static fn (int $id, string $name, int $devices, int $reporting, int $compliant, int $pending, int $critical, int $reboots, int $apps, array $sites, int $critDevices = 0): array =>
    ['client_id' => $id, 'name' => $name, 'devices' => $devices, 'reporting' => $reporting, 'pending' => $pending, 'critical' => $critical,
     'critical_devices' => $critDevices, 'reboots' => $reboots, 'app_updates' => $apps, 'compliant' => $compliant,
     'avg_compliance' => $reporting > 0 ? 92.7 : null, 'sites' => $sites];
$GLOBALS['test_user'] = ['id' => 1, 'username' => 'synthetic', 'role' => $argv[1], 'tenant_id' => 1];
$GLOBALS['test_report'] = [
    $client(11, 'Bayside Accounting Group', 9, 8, 5, 7, 6, 1, 6, [$site('Harbor Office', 9, 8, 5, 7, 6, 1, 4)], 4),
    $client(12, 'Pinecrest Animal Clinic', 12, 12, 6, 19, 8, 2, 16, [$site('Clinic', 9, 9, 5, 9, 8, 1, 3), $site('Boarding annex', 3, 3, 1, 10, 0, 1)], 3),
    $client(13, 'Cedar Ridge Dental', 10, 8, 4, 109, 18, 11, 28, [$site('Imaging Suite', 3, 3, 1, 40, 4, 1, 2), $site('Main Street Office', 7, 5, 3, 69, 14, 10, 5)], 7),
    $client(14, 'Larkspur Architects', 12, 8, 6, 5, 4, 1, 6, [$site('Remote staff', 3, 1, 0, 2, 2, 1, 1), $site('Studio', 9, 7, 6, 3, 2, 0, 1)], 2),
    $client(15, 'Example Law', 12, 12, 12, 0, 0, 0, 0, [$site('(no site)', 12, 12, 12, 0, 0, 0)]),
];
if (($argv[2] ?? '') === 'long') {
    $GLOBALS['test_report'][] = $client(16, '${LONG_NAME}', 14, 13, 6, 31, 9, 3, 12, [$site('${LONG_NAME}annex', 14, 13, 6, 31, 9, 3, 5)], 5);
}
$_GET = []; $_SERVER['REQUEST_METHOD'] = 'GET';
require __DIR__ . '/public/patches.php';
`;

function renderPage(role, variant) {
  const r = spawnSync(php, [path.join(root, 'run.php'), role, variant], { encoding: 'utf8' });
  assert.equal(r.status, 0, `patches.php renders for ${role}: ${r.stderr || r.stdout}`);
  assert.equal(r.stderr, '', `patches.php renders for ${role} without warnings`);
  assert.match(r.stdout, /<div class="upd-fit">\s*<div class="upd-table-wrap" id="upd-table-wrap">\s*<table class="grid upd-table"/,
    `the ${role} page has the clients table inside the box its width is measured on`);
  assert.match(r.stdout, /Waiting more than 7 days for a restart \(1\)[\s\S]*Sample computer[\s\S]*Test group[\s\S]*2026-01-02/);
  return r.stdout;
}

/** A page that is the real shell's content column and nothing else: real stylesheets, real markup. */
function documentFor(html, column, wider) {
  const base = pathToFileURL(path.join(portal, 'public') + path.sep).href;
  return `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<base href="${base}">
<link rel="stylesheet" href="assets/css/app.css">
<link rel="stylesheet" href="assets/css/experience.css">
<style>html,body{margin:0}main.container{width:auto;max-width:none;margin:0;padding:0}
.upd-fit{box-sizing:border-box;width:${column}px;max-width:none}
${wider ? '.upd-fit,.upd-fit *{letter-spacing:' + spacing + '}' : ''}</style>
</head><body class="experience-shell"><main class="container">${html}</main></body></html>`;
}

async function measure(page) {
  return page.evaluate(() => {
    const fit = document.querySelector('.upd-fit');
    const wrap = document.getElementById('upd-table-wrap');
    const table = wrap.querySelector('table.upd-table');
    const edge = Math.round(fit.getBoundingClientRect().right);
    const digit = document.createElement('span');
    digit.style.cssText = 'display:inline-block;width:1ch;letter-spacing:0';
    fit.appendChild(digit);
    const ch = digit.getBoundingClientRect().width;
    digit.remove();
    let widest = { right: 0, what: '' };
    for (const el of wrap.querySelectorAll('*')) {
      const r = el.getBoundingClientRect();
      if (r.width === 0 || r.height === 0) continue;
      if (r.right > widest.right) widest = { right: r.right, what: el.tagName.toLowerCase() + (el.className ? '.' + String(el.className).split(' ')[0] : '') + ' "' + el.textContent.trim().slice(0, 30) + '"' };
    }
    const last = Array.from(table.querySelectorAll('td.upd-act > *')).map((el) => {
      const r = el.getBoundingClientRect();
      return { text: el.textContent.trim(), right: Math.round(r.right), lines: el.getClientRects().length };
    });
    const names = Array.from(table.querySelectorAll('tbody[data-upd-client] tr:first-child th a')).map((a) => {
      const r = a.getBoundingClientRect(), cell = a.closest('th').getBoundingClientRect();
      return { text: a.textContent.trim(), lines: a.getClientRects().length, right: Math.round(r.right), cellRight: Math.round(cell.right) };
    });
    return {
      container: getComputedStyle(fit).containerType, mode: getComputedStyle(table).display === 'table' ? 'table' : 'cards',
      have: fit.clientWidth, need: Math.max(wrap.scrollWidth, table.scrollWidth), edge, ch: Math.round(ch * 100) / 100,
      widestRight: Math.round(widest.right), widest: widest.what, pageWide: document.documentElement.scrollWidth, last, names,
    };
  });
}

try {
  await mkdir(path.join(root, 'public'), { recursive: true });
  await mkdir(path.join(root, 'lib'), { recursive: true });
  await copyPageHelp(portal, root);
  await copyFile(path.join(portal, 'public', 'patches.php'), path.join(root, 'public', 'patches.php'));
  await writeFile(path.join(root, 'lib', 'render.php'), renderStub);
  await writeFile(path.join(root, 'lib', 'patch.php'), patchStub);
  // The client filter (tested in client_filter_test.php): every client, as on a first visit.
  await writeFile(path.join(root, 'lib', 'client_filter.php'), "<?php\nfunction mp_client_filter(?array $c = null): array { return ['client' => null, 'from_memory' => false, 'clients' => []]; }\nfunction mp_client_filter_chip(array $f, string $p, array $q = [], bool $k = true): string { return ''; }\n");
  await writeFile(path.join(root, 'run.php'), runner);
  const pages = {};
  for (const role of ['admin', 'tech']) for (const variant of ['plain', 'long']) pages[`${role}-${variant}`] = renderPage(role, variant);
  assert.ok(pages['admin-plain'].includes('>Update this client</button>'), 'an administrator is offered "Update this client"');
  assert.ok(!pages['tech-plain'].includes('data-upd-plan='), 'a technician is not offered "Update this client"');
  assert.ok(pages['tech-plain'].includes('<span class="tag tag-sev-warning">Needs updates</span>'), 'a technician sees the "Needs updates" chip in its place');
  assert.ok(pages['admin-long'].includes(`>${LONG_NAME}</a>`), 'the long-name page lists the one-word client');

  browser = await chromium.launch({ headless: true });
  const cases = [
    { key: 'plain', label: 'plain', variant: 'plain', wider: false },
    { key: 'wider', label: `wider letters (${spacing})`, variant: 'plain', wider: true },
    { key: 'long', label: 'one-word 36-letter name', variant: 'long', wider: false },
    { key: 'long-wider', label: `one-word 36-letter name, wider letters (${spacing})`, variant: 'long', wider: true },
  ];
  for (const role of ['admin', 'tech']) {
    for (const width of [1280, 1440]) {
      for (const c of cases) {
        const context = await browser.newContext({ viewport: { width, height: 900 }, javaScriptEnabled: false, deviceScaleFactor: 1 });
        const page = await context.newPage();
        const file = path.join(root, `${role}-${width}-${c.key}.html`);
        await writeFile(file, documentFor(pages[`${role}-${c.variant}`], cardWidth(width), c.wider));
        await page.goto(pathToFileURL(file).href, { waitUntil: 'load' });
        const m = await measure(page);
        const wait = page.locator('details.card').filter({ hasText: 'Sample computer' });
        assert.ok(await wait.evaluate(el => el.open && el.clientWidth > 0 && el.scrollWidth <= el.clientWidth + 1),
          'the long-wait list is visible and fits its card');
        const where = `${role}, ${width}px window (card ${cardWidth(width)}px), ${c.label}`;
        console.log(`  ${where}: ${m.mode}, needs ${m.need}px of ${m.have}px, widest thing ends at ${m.widestRight}px of ${m.edge}px, 1ch = ${m.ch}px`);

        assert.equal(m.container, 'inline-size', `${where}: updates.css is applied and the card measures its own width`);
        assert.equal(m.have, cardWidth(width), `${where}: the card is as wide as in the product`);
        // The rule: whatever the page chose, nothing is wider than the card and the page does not scroll sideways.
        assert.ok(m.need <= m.have + 1, `${where}: the ${m.mode} needs ${m.need}px and the card has ${m.have}px`);
        assert.ok(m.widestRight <= m.edge + 1, `${where}: ${m.widest} ends at ${m.widestRight}px, past the card's edge at ${m.edge}px`);
        assert.ok(m.pageWide <= width, `${where}: the page is ${m.pageWide}px wide in a ${width}px window`);
        assert.ok(m.last.length > 0, `${where}: the last column has something in it`);
        for (const item of m.last) {
          assert.ok(item.right <= m.edge, `${where}: "${item.text}" in the last column ends at ${item.right}px, inside the card (${m.edge}px)`);
          assert.equal(item.lines, 1, `${where}: "${item.text}" in the last column is on one line`);
        }
        for (const name of m.names) {
          assert.ok(name.right <= name.cellRight + 1, `${where}: the client name "${name.text}" ends at ${name.right}px, inside its cell (${name.cellRight}px)`);
        }
        checks += 6 + m.last.length * 2 + m.names.length;
        if (width === 1440) {
          assert.equal(m.mode, 'table', `${where}: a 1116px card has room for the table`);
          checks += 1;
          if (c.key === 'plain') {
            assert.ok(m.names.length >= 4, `${where}: the client names are links`);
            for (const name of m.names) assert.equal(name.lines, 1, `${where}: the client name "${name.text}" is on one line`);
            checks += 1 + m.names.length;
          }
        }
        if (c.variant === 'long') {
          const long = m.names.find((n) => n.text === LONG_NAME);
          assert.ok(long, `${where}: the one-word client name is shown`);
          checks += 1;
        }
        await context.close();
      }
    }
  }
  console.log(`Updates table fit: ${checks} checks passed`);
} finally {
  if (browser) await browser.close();
  await rm(root, { recursive: true, force: true });
}
