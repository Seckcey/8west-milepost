'use strict';
/**
 * Navigation map guard: every screen has a place, and search is visible.
 *
 * A screen is a file under portal/public/ that draws a page. It must be one of:
 *   - a row of the one list of screens, mp_screens() in portal/lib/screens.php (audit D, D5): a rail
 *     item, or a screen whose chain of parents ends at the rail item it lights, so the rail highlights
 *     the item the screen is reached from;
 *   - on the explicit list below of pages that deliberately draw no rail (sign-in and first run).
 * A new screen that is none of these fails here, so nobody lands on a page that lights nothing up. A
 * row whose file does not exist fails too, and so does a parent chain that never reaches the rail.
 *
 * It also pins the shell's search: a visible field in the top bar that opens the Ctrl/Cmd-K palette,
 * a palette whose page names come from the rail's own list, and results named in the product's words.
 *
 * Source-only. portal/tests/navigation_shell_test.php renders the same templates and proves the
 * behaviour (selected item per screen, groups, counts, roles); this guard proves nothing was left out.
 */
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { REPO_ROOT, screens } = require('./_helpers');

const read = (rel) => fs.readFileSync(path.join(REPO_ROOT, rel), 'utf8').replace(/\r\n/g, '\n');
const PUBLIC_DIR = path.join(REPO_ROOT, 'portal', 'public');

const RENDER = read('portal/lib/render.php');
const PALETTE = read('portal/public/palette_data.php');
const APPJS = read('portal/public/assets/js/app.js');
const SHELL_CSS = read('portal/public/assets/css/experience.css');
const APP_CSS = read('portal/public/assets/css/app.css');
const ALERTS_LIB = read('portal/lib/alerts.php');

/** Pages that draw their own document and no rail, on purpose. Keep this list short and explained. */
const STANDALONE = {
  'bitdefender_progress_view.php': 'small installation progress window opened alongside the installation form',
  'frontera-v2.php': 'attended viewer with a dedicated content security policy and Stop control',
  'login.php': 'sign-in: nobody is signed in yet',
  'password_reset.php': 'password reset: nobody is signed in yet',
  'setup.php': 'first-run admin creation: no account exists yet',
};

function phpFiles(dir, prefix = '') {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      if (prefix === '' && entry.name === 'assets') continue;   // static files, vendored packages
      out.push(...phpFiles(path.join(dir, entry.name), `${prefix}${entry.name}/`));
    } else if (entry.name.endsWith('.php')) {
      out.push(`${prefix}${entry.name}`);
    }
  }
  return out.sort();
}

const NAV = (() => {
  const start = RENDER.indexOf('<nav class="topnav"');
  return RENDER.slice(start, RENDER.indexOf('</nav>', start));
})();
// The one list of screens, as the shell reads it (the real functions run on the pure file).
const TABLE = screens();
const railLinks = TABLE.rail.map((s) => ({ href: s.file, icon: s.icon, label: s.label }));
const railHrefs = railLinks.map((l) => l.href);
// Every other screen, by the rail item it lights.
const MAP = Object.fromEntries(TABLE.screens.filter((s) => !railHrefs.includes(s.file)).map((s) => [s.file, s.lit]));

const all = phpFiles(PUBLIC_DIR);
const source = Object.fromEntries(all.map((f) => [f, read(`portal/public/${f}`)]));
// mp_nav_active() knows a screen by its file name (the basename of the script), so the guard does too.
const shellPaths = all.filter((f) => /\blayout_header\(|\bscript_run_web_head\(/.test(source[f]));
const shellScreens = shellPaths.map((f) => path.posix.basename(f));
const ownDocument = all.filter((f) => !/\blayout_header\(/.test(source[f]) && /<!doctype html/i.test(source[f]));

test('script run page heads use the shared shell and page-head component', () => {
  const web = read('portal/lib/script_run_web.php');
  assert.match(web, /layout_header\(\$title, \$user, false, true\)/);
  assert.match(web, /mp_page_head\(\$title,/);
  assert.match(web, /mp_tabs\('Scripts and fixes', mp_tab_family\('scripts', \$user\), 'script_runs.php'\)/);
});

test('the rail and the highlight map were found (coverage self-test)', () => {
  assert.ok(railLinks.length >= 20, `expected the whole rail, found ${railLinks.length} links`);
  assert.ok(Object.keys(MAP).length >= 30, `expected the whole highlight map, found ${Object.keys(MAP).length} rows`);
  assert.ok(shellScreens.length >= 55, `expected every shell screen, found ${shellScreens.length}`);
  assert.equal(new Set(railHrefs).size, railHrefs.length, 'a page appears once in the rail');
  assert.equal(new Set(TABLE.screens.map((s) => s.file)).size, TABLE.screens.length, 'mp_screens() lists each screen once');
  assert.match(RENDER, /require_once __DIR__ \. '\/screens\.php';/, 'the shell loads the one list of screens');
  assert.match(RENDER, /function mp_nav_active\(\): string\n\{\n    return mp_screen_rail_item\(basename\(\(string\)\(\$_SERVER\['SCRIPT_NAME'\] \?\? ''\)\)\);\n\}/,
    'the lit item is read from the table, not from a second, hand-kept map');
  assert.equal(new Set(shellScreens).size, shellScreens.length,
    'two screens share a file name; the highlight map could not tell them apart');
  assert.ok(shellPaths.includes('api/admin/android_enrollment.php'), 'screens in sub-folders are covered too');
});

test('every screen that draws the shell is a rail item or a known child of one', () => {
  const homeless = shellScreens.filter((f) => !railHrefs.includes(f) && !(f in MAP));
  assert.deepEqual(homeless, [],
    'these screens light nothing in the rail. Add each to mp_screens() in portal/lib/screens.php with the '
    + 'screen it is reached from as its parent (or give it a place in the rail if it is a new everyday destination)');
});

test('the highlight map points only at real rail items and real screens', () => {
  for (const [child, parent] of Object.entries(MAP)) {
    assert.ok(railHrefs.includes(parent), `${child} is mapped to ${parent}, which is not a rail item`);
    assert.ok(!railHrefs.includes(child), `${child} is a rail item and must highlight itself, not ${parent}`);
    assert.ok(shellScreens.includes(child), `${child} is in the highlight map but is not a screen that draws the shell`);
  }
  for (const href of railHrefs) {
    assert.ok(shellScreens.includes(href), `the rail links ${href}, which is not a screen that draws the shell`);
  }
  for (const s of TABLE.screens) {
    assert.ok(s.parent === '' || s.parent in TABLE.byFile, `${s.file}'s parent ${s.parent} is not a screen of mp_screens()`);
    assert.equal(s.parent === '', railHrefs.includes(s.file), `${s.file}: a rail item has no parent, and every other screen has one`);
    assert.ok(['rail', 'tools', 'admin', 'search', ''].includes(s.place) && ['all', 'staff', 'admin', 'house'].includes(s.show),
      `${s.file}: a known place and audience`);
    assert.equal(s.label === '', s.place === '', `${s.file}: a screen has a label exactly when it is linked (the rail, a group, or search)`);
  }
});

test('pages that draw their own document without the rail are a short, explicit list', () => {
  assert.deepEqual(ownDocument, Object.keys(STANDALONE).sort(),
    'a page that prints its own <!doctype html> must use layout_header() or be listed in STANDALONE with a reason');
  for (const f of Object.keys(STANDALONE)) {
    assert.ok(!(f in MAP) && !railHrefs.includes(f), `${f} is standalone and has no place in the rail`);
  }
});

test('All computers highlights itself and each group opens for the pages inside it', () => {
  assert.ok(railHrefs.includes('computers.php') && !('computers.php' in MAP) && TABLE.byFile['computers.php'].lit === 'computers.php',
    'computers.php must select its own rail item, never Clients & computers');
  assert.deepEqual(Object.entries(TABLE.groups), [['tools', 'Technician tools'], ['admin', 'MSP Admin']], 'the rail has the tools group, then the admin group');
  // The rail draws a group around one run of its items, so a group's items must sit together in the table.
  const places = TABLE.rail.map((s) => s.place);
  for (const group of Object.keys(TABLE.groups)) {
    const first = places.indexOf(group);
    const last = places.lastIndexOf(group);
    assert.ok(first >= 0 && places.slice(first, last + 1).every((p) => p === group), `the ${group} group's items are one run in mp_screens()`);
  }
  assert.ok(places.indexOf('tools') < places.indexOf('admin'), 'Technician tools comes before MSP Admin');
  assert.match(NAV, /<\?php if \(\$mpGroup !== '' && \(\$mpRail\[\$mpAt - 1\]\['place'\] \?\? ''\) !== \$mpScreen\['place'\]\): \?>/, 'a group opens at its first item');
  assert.match(NAV, /<\?php if \(\$mpGroup !== '' && \(\$mpRail\[\$mpAt \+ 1\]\['place'\] \?\? ''\) !== \$mpScreen\['place'\]\): \?>\n    <\/div>\n    <\/details>/,
    'and closes after its last');
  assert.match(NAV, /\$mpGroupPages = array_column\(array_filter\(\$mpRail, static fn\(array \$s\): bool => \$s\['place'\] === \$mpScreen\['place'\]\), 'file'\);/);
  assert.match(NAV, /<details class="nav-advanced" data-nav-group="<\?= e\(\$mpScreen\['place'\]\) \?>"<\?= in_array\(\$mpActive, \$mpGroupPages, true\) \? ' open data-nav-current' : '' \?>>/,
    'a group opens for exactly the pages it contains');
  assert.match(NAV, /<summary><span class="nav-group-label"><\?= e\(\$mpGroup\) \?><\/span><\?= mp_nav_chevron\(\) \?><\/summary>/);
  assert.doesNotMatch(NAV, /<span class="nav-sec">/, 'a group has no sub-labels');
  for (const s of TABLE.rail) {
    if (s.place === 'tools') assert.equal(s.show, 'all', `${s.file}: the tools group is drawn for everyone`);
    if (s.place === 'admin') assert.equal(s.show, 'admin', `${s.file}: the MSP Admin group is drawn for administrators only`);
  }
  assert.deepEqual(TABLE.byFile['tenants.php'].offered, ['house'], 'Platform operations stays inside the house-administrator test');
  assert.ok(TABLE.rail.findIndex((s) => s.file === 'tenants.php') > places.lastIndexOf('admin'), 'Platform operations comes after MSP Admin');
});

test('a group remembers being opened, in the browser only', () => {
  assert.match(RENDER, /localStorage\.getItem\('mp-nav-'\+g\[i\]\.getAttribute\('data-nav-group'\)\)==='open'\)g\[i\]\.open=true/,
    'the script after the nav re-opens a remembered group before paint');
  assert.match(APPJS, /t\.closest\('details\[data-nav-group\] > summary'\)/, 'only a click on the group name is remembered');
  assert.match(APPJS, /localStorage\.setItem\('mp-nav-' \+ group\.getAttribute\('data-nav-group'\), group\.open \? 'closed' : 'open'\)/);
  assert.doesNotMatch(RENDER, /data-nav-group[^\n]*\$_COOKIE|\$_COOKIE[^\n]*nav/, 'no server state is kept for the rail');
});

test('the rail scrolls under a fixed logo, and the phone header stays short', () => {
  const desktop = SHELL_CSS.slice(SHELL_CSS.indexOf('@media(min-width:781px) {'), SHELL_CSS.indexOf('@media(min-width:781px) and (max-width:1150px)'));
  assert.match(desktop, /\.experience-shell \.topbar \{[^}]*height:100dvh;[^}]*overflow:hidden\}/,
    'the rail is one screen tall and does not scroll as a whole, so the logo stays put');
  assert.match(desktop, /\.experience-shell \.topnav \{[^}]*flex:1 1 auto;min-height:0;[^}]*overflow-y:auto;/,
    'the links scroll when an open group makes them taller than the screen');
  assert.match(desktop, /\.experience-shell \.topnav>\* \{flex:none\}/, 'a link or group is never squeezed instead of scrolled');
  assert.match(APPJS, /topnav\.scrollHeight > topnav\.clientHeight/, 'the current page\'s link is brought into view on a short screen');
  const phone = SHELL_CSS.slice(SHELL_CSS.indexOf('@media(max-width:780px) {'));
  // 8 + 44 + 8 for the logo row, 7 + 44 + 7 + a hairline for the top bar: about 120px together.
  assert.match(phone, /\.experience-shell \.topbar \{padding:8px 16px;[^}]*min-height:60px\}/);
  assert.match(phone, /\.experience-shell \.workspace-bar \{padding:7px 16px;[^}]*min-height:0\}/);
  assert.match(phone, /\.experience-shell \.topnav \{[^}]*max-height:calc\(100dvh - 62px\);overflow-y:auto;/, 'the phone menu scrolls too');
});

test('the rail never shows a second number for Needs attention', () => {
  assert.match(NAV, /\$attentionAlerts = \(\$u && \$showGlobalAlertCount\) \? alerts_attention_count\(\) : 0;/,
    'one cheap read lights the dot; skipped when the page opts out or nobody is signed in');
  assert.match(NAV, /\$openAlerts = \(\$u && \$showGlobalAlertCount\) \? alerts_open_count\(\) : 0;/,
    'Alerts keeps the open-alert count it always had');
  assert.equal((RENDER.match(/alerts_attention_count\(\)/g) || []).length, 1, 'the shell reads the attention count once');
  assert.equal((RENDER.match(/alerts_open_count\(\)/g) || []).length, 1, 'the shell reads the open-alert count once');
  assert.match(NAV, /\$mpCounts = \['attention' => \[\$attentionAlerts, 'Alerts need attention', true\], 'alerts' => \[\$openAlerts, \$openAlertsLabel, false\]\];/,
    'Needs attention gets a dot: Home and the page show the full item count, and the rail must not show a different one');
  assert.match(NAV, /mp_nav_link\(\$mpScreen\['file'\], \$mpScreen\['icon'\], e\(\$mpScreen\['label'\]\), \$mpActive, \$mpScreen\['class'\], \$mpCount, \$mpCountLabel, \$mpCountDot\);/);
  assert.deepEqual(TABLE.screens.filter((s) => s.badge !== '').map((s) => [s.file, s.badge, s.class]),
    [['work_queue.php', 'attention', ''], ['alerts.php', 'alerts', 'nav-alerts']], 'only Needs attention carries the dot and only Alerts the count');
  assert.doesNotMatch(NAV, /work_queue_snapshot|patch_fleet|rt_presence|alerts_list\(/, 'the shell never builds the work snapshot');
  const linkFn = RENDER.slice(RENDER.indexOf('function mp_nav_link('), RENDER.indexOf('function mp_nav_pages('));
  assert.match(linkFn, /if \(\$badge > 0 && \$dotOnly\) \{\s*echo '<span class="nav-dot" title="' \. e\(\$badgeLabel\) \. '"><span class="mp-visually-hidden">, ' \. e\(\$badgeLabel\) \. '<\/span><\/span>';/,
    'the dot carries no digits, only its meaning in words');
  assert.match(SHELL_CSS, /\.nav-dot \{[^}]*background:var\(--rail-count\)\}/);
  assert.ok(NAV.indexOf('$attentionAlerts =') < NAV.indexOf('mp_nav_link($mpScreen'), 'the count is read before the link that shows it');
  assert.match(SHELL_CSS, /\.nav-alerts \.nav-badge \{background:var\(--rail-count-quiet\);color:var\(--rail-count-quiet-ink\)\}/,
    'the count on Alerts is the quiet pill, drawn from tokens');
  assert.match(APP_CSS, /--rail-count-quiet:rgba\(255,255,255,\.14\); --rail-count-quiet-ink:#FFFFFF;/);
});

test('the Needs attention count uses the same rule as the Needs attention list', () => {
  const fn = (name) => {
    const at = ALERTS_LIB.indexOf(`function ${name}(`);
    assert.ok(at >= 0, `lib/alerts.php must define ${name}()`);
    return ALERTS_LIB.slice(at, ALERTS_LIB.indexOf('\n}\n', at));
  };
  const squash = (s) => s.replace(/\s+/g, ' ').trim();
  const ignoreRule = (src) => {
    const m = src.match(/AND NOT EXISTS \(SELECT 1 FROM alert_ignores i WHERE[\s\S]*?OR \(i\.scope='client' AND i\.client_id=ag\.client_id\)\)\)/);
    assert.ok(m, 'the ignore rule must be present');
    return squash(m[0]);
  };
  const list = fn('alerts_list');
  const count = fn('alerts_attention_count');
  assert.equal(ignoreRule(count), ignoreRule(list), 'an ignored alert is left out of the count exactly as it is left out of the list');
  const open = fn('alerts_open_count');
  assert.equal(ignoreRule(open), ignoreRule(count), 'the Alerts badge leaves out the same ignored occurrences');
  assert.equal((open.match(/WHERE a\.status='open' AND ag\.is_archived=0/g) || []).length, 2,
    'the Alerts badge counts only open alerts on active computers, with or without the ignore table');
  assert.match(list, /\$where = "a\.status IN\('open','acked'\)";/, 'the list shows open and acknowledged alerts');
  assert.match(list, /if \(\$attentionOnly\) \$where \.= ' AND ag\.is_archived=0';/, 'the list leaves out archived computers');
  assert.equal((count.match(/WHERE a\.status IN\('open','acked'\) AND ag\.is_archived=0/g) || []).length, 2,
    'the count uses the same statuses and leaves out archived computers, with or without the ignore table');
  assert.equal((count.match(/ag\.tenant_id = \?/g) || []).length, 2, 'both forms of the count are scoped to the signed-in MSP');
  assert.match(count, /\$st->execute\(\[tenant_require\(\)\]\);/);
  assert.match(count, /catch \(TenantScopeMissing\|TenantNotScoped \$e\) \{ throw \$e; \}/, 'a tenancy refusal is never read as zero');
  assert.match(count, /catch \(Throwable \$e\) \{ return 0; \}/, 'any other failed read shows no badge');
  assert.doesNotMatch(count, /snmp_/, 'network alerts are not on the Needs attention page, so they are not in its count');
});

test('no two rail items share an icon, and every icon exists', () => {
  const icons = railLinks.map((l) => l.icon);
  assert.equal(new Set(icons).size, icons.length, `rail icons repeat: ${icons.filter((i, n) => icons.indexOf(i) !== n).join(', ')}`);
  const iconFn = RENDER.slice(RENDER.indexOf('function mp_nav_icon('), RENDER.indexOf('function mp_nav_chevron('));
  for (const icon of [...icons, 'search']) {
    assert.ok(iconFn.includes(`'${icon}'`), `mp_nav_icon() has no '${icon}' icon`);
  }
});

test('search is visible in the top bar and opens the palette', () => {
  const bar = RENDER.slice(RENDER.indexOf('<div class="workspace-bar">'), RENDER.indexOf('<main class="container"'));
  assert.match(bar, /<button type="button" class="mp-search" data-mp-palette-open aria-haspopup="dialog" aria-keyshortcuts="Control\+K Meta\+K">/);
  assert.match(bar, /<span class="mp-search-text">Find a computer, person or client<\/span><kbd data-mp-palette-key>Ctrl K<\/kbd>/);
  assert.match(bar, /if \(\$u && \(!\$sensitiveResponse \|\| \$allowSensitiveLocalPolling === true\)\): \?>\s*<button type="button" class="mp-search"/,
    'search is offered to a signed-in person, and never on a response whose policy forbids every connection');
  assert.ok(bar.indexOf('class="mp-search"') < bar.indexOf('workspace-actions'), 'search comes first in the top bar');
  assert.match(bar, /<a class="btn-ghost workspace-add" href="deploy\.php">/, 'Add computer is a secondary button in the shell');
  assert.doesNotMatch(bar, /btn-primary/, 'the shell itself never adds a second filled button to a screen');
  assert.doesNotMatch(RENDER, /workspace-name|mp_settings_workspace_label/, 'the repeated "Milepost · area" label is gone');
  assert.match(APPJS, /t\.closest\('\[data-mp-palette-open\]'\)\) palOpen\(\)/, 'the field opens the same palette as Ctrl/Cmd-K');
  assert.match(SHELL_CSS, /\.mp-search \{/);
  assert.match(SHELL_CSS, /@media\(max-width:780px\) \{[\s\S]*\.experience-shell \.mp-search \{flex:0 0 44px;width:44px;height:44px/,
    'at phone width search is one 44px button');
});

test('the palette names pages as the rail does and finds computers, people and clients', () => {
  assert.match(PALETTE, /\$pages = mp_nav_pages\(\$u\);/, 'the page list is the rail list, so a page has one name');
  assert.match(RENDER, /function mp_nav_pages\(array \$u\): array\n\{\n    return array_map\('mp_screen_search_page', mp_screens_rail\(\$u\)\);\n\}/,
    "search's rail pages are the rail's own rows, by the same names, for the same people");
  assert.match(PALETTE, /foreach \(mp_screens_search_only\(\$u\) as \$screen\) \$pages\[\] = mp_screen_search_page\(\$screen\);/,
    'and the pages reached from a button come from the same table');
  for (const stale of ['Dashboard', 'Work Queue', 'Add Computers', 'My account', "'Assistant'", "'NOC'", "'Bitdefender'", "'Automatic Fixes'", "'Users'"]) {
    assert.ok(!PALETTE.includes(stale), `the palette still uses the retired page name ${stale}`);
    assert.ok(!TABLE.screens.some((s) => s.label === stale.replace(/'/g, '')), `mp_screens() still uses the retired page name ${stale}`);
  }
  assert.deepEqual([TABLE.byFile['deploy.php'].label, TABLE.byFile['deploy.php'].place], ['Add computer', 'search']);
  assert.match(PALETTE, /FROM clients c WHERE c\.tenant_id = \? ORDER BY c\.name LIMIT 500/, 'clients are results, read for this MSP only');
  assert.match(PALETTE, /a\.hostname, a\.display_name, a\.last_user, a\.last_seen_at, a\.heartbeat_secs/,
    'host name, signed-in person and check-in time come from the row the palette already reads');
  assert.match(PALETTE, /\$presence = rt_enabled\(\) \? rt_presence\(array_column\(\$rows, 'id'\), tenant_effective\(\)\) : \[\];/,
    'one batched presence read, as the computer lists do, never one per computer');
  assert.match(PALETTE, /'online' => agent_is_online_with_presence\(\$r, \$presence\)/, 'online is the same test the lists use');
  assert.match(PALETTE, /'devices_capped' => count\(\$devices\) >= 500/, 'the palette says when the computer list was cut');
  assert.match(PALETTE, /'clients_capped' => count\(\$clients\) >= 500/, 'and when the client list was cut');
  assert.equal((PALETTE.match(/tenant_query\(db\(\),/g) || []).length, 2, 'two reads, both through the tenant seam');
  assert.doesNotMatch(PALETTE, /public_ip|local_ip|serial|mac_address/, 'names and status only: no addresses or hardware identifiers');

  const section = APPJS.slice(APPJS.indexOf('Phase 5.4: global command palette'), APPJS.indexOf('Local-time display'));
  assert.match(section, /var PAL_TITLE = 'Find a computer, person or client';/, 'the palette field repeats the top bar wording');
  assert.match(section, /r\.main = \(r\.label \+ ' ' \+ \(r\.host \|\| ''\)\)\.toLowerCase\(\);/, 'a computer is matched on its display name and its host name');
  assert.match(section, /r\.extra = \(\(r\.user \|\| ''\) \+ ' ' \+ \(r\.client \|\| ''\)\)\.toLowerCase\(\);/, 'and on who is signed in and its client');
  assert.match(section, /href: 'client\.php\?id=' \+ palId\(c\.id\)/, 'a client result opens the client');
  assert.match(section, /groups\.push\(\['Computers',[\s\S]*groups\.push\(\['Clients',[\s\S]*groups\.push\(\['Go to',/, 'results are grouped: computers, clients, pages');
  assert.doesNotMatch(section, /'Device'|Jump to a page/, 'a result is a computer, never a "Device"');
  assert.doesNotMatch(section, /method:\s*'POST'|XMLHttpRequest|\.submit\(/, 'the palette only navigates');
  assert.match(section, /Nothing matches “' \+ raw \+ '”\./, 'an empty result says so and says what to try');
  assert.match(section, /palData\.clients_capped\) note = 'Searching the first 500 clients\.'/, 'a cut client list is announced like a cut computer list');
});
