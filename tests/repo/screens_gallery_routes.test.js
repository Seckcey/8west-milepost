'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const { REPO_ROOT } = require('./_helpers');
const contracts = import(pathToFileURL(path.join(REPO_ROOT, 'portal/tests/screens_gallery_route_contracts.mjs')));

function response(status, body, headers = {}) {
  return { status: () => status, headers: () => headers, text: async () => body,
    json: async () => typeof body === 'string' ? JSON.parse(body) : body };
}
async function check(screen, result, options = {}, page = {}) {
  return (await contracts).galleryRouteContracts(page, {screen, state:'default', role:'admin', response:result, ...options});
}
const jsonHeaders = {'content-type':'application/json; charset=utf-8', 'cache-control':'no-store'};

test('gallery builds all three update controls columns from the migrations', t => {
  const { spawnSync } = require('node:child_process');
  const options = process.platform === 'win32' ? ['-n'] : [];
  const result = spawnSync('php', [...options, '-r', `
    require 'portal/tests/screens_gallery_db.php';
    $schema = new MpgSchema();
    foreach (['2026-08-10_phase7_t6_tenant_settings.sql','2026-12-14_tenant_update_stop.sql'] as $file) {
        foreach (mpg_ddl_statements('portal/db/migrations/'.$file) as $stmt) $schema->apply($stmt);
    }
    echo json_encode(array_keys($schema->tables['tenant_settings']['cols']), JSON_THROW_ON_ERROR);
  `], { cwd: REPO_ROOT, encoding: 'utf8' });
  if (result.error?.code === 'ENOENT' && !process.env.GITHUB_ACTIONS) return t.skip('PHP CLI unavailable');
  assert.equal(result.status, 0, result.stderr || result.stdout);
  const columns = JSON.parse(result.stdout);
  for (const name of ['updates_stopped_at', 'updates_stopped_by', 'patch_blocked_kbs']) assert.ok(columns.includes(name), name);
});

test('Updates gallery keeps stop, block and open form pictures in separate contexts', () => {
  const source = fs.readFileSync(path.join(REPO_ROOT, 'portal/tests/screens_gallery.mjs'), 'utf8');
  const definitions = source.slice(source.indexOf('const blockSummary ='), source.indexOf('/** Extra datasets:'));
  const updates = require('node:vm').runInNewContext(definitions + "\nSCREEN_STATES['patches.php']");
  for (const name of ['updates-stopped', 'kb-blocked', 'block-form-open']) {
    const row = updates.find(s => s.state === name);
    assert.ok(row?.own, name);
    assert.deepEqual(Array.from(row.roles || ['admin', 'tech']), name === 'block-form-open' ? ['admin'] : ['admin','tech']);
    assert.deepEqual(Array.from(row.views || ['desktop-light','desktop-dark','mobile-light']), ['desktop-light','desktop-dark','mobile-light']);
  }
});

test('the workflow renders every view of the gallery, each in its own job', () => {
  const source = fs.readFileSync(path.join(REPO_ROOT, 'portal/tests/screens_gallery.mjs'), 'utf8');
  const workflow = fs.readFileSync(path.join(REPO_ROOT, '.github/workflows/browser.yml'), 'utf8').replace(/\r\n/g, '\n');
  const job = workflow.slice(workflow.indexOf('\n  screens-gallery:\n'));
  const views = [...source.matchAll(/\{ key: '([a-z-]+)', width: \d+/g)].map((m) => m[1]);
  assert.equal(views.length, 3);
  assert.deepEqual((job.match(/\n        view: \[([^\]]+)\]\n/)?.[1] || '').split(', '), views, 'one job for each view');
  assert.match(job, /\n      fail-fast: false\n/, 'a failed view does not stop the others');
  assert.match(job, /\n          GALLERY_VIEW: \$\{\{ matrix\.view \}\}\n/, 'a job gets its own view');
  assert.match(job, /screens_gallery\.mjs --views "\$GALLERY_VIEW" --out /, 'and renders only that one');
  assert.match(job, /\n          name: screens-gallery-\$\{\{ matrix\.view \}\}\n/, 'and keeps its pictures under its own name');
});

test('gallery opens both map pages for the same clinic in every view and checks both roles', async () => {
  const source = fs.readFileSync(path.join(REPO_ROOT, 'portal/tests/screens_gallery.mjs'), 'utf8');
  const definitions = source.slice(source.indexOf('const blockSummary ='), source.indexOf('/** Extra datasets:'));
  const screens = require('node:vm').runInNewContext(definitions + '\nSCREEN_STATES');
  const { ONE_LINE_BUTTON_SCREENS } = await import(pathToFileURL(path.join(REPO_ROOT, 'portal/tests/screens_gallery_button_check.mjs')));
  for (const screen of ['network_map_designer.php', 'network_map_view.php']) {
    assert.ok(!ONE_LINE_BUTTON_SCREENS.includes(screen), screen + ' allows labels to wrap');
    const row = screens[screen]?.find(s => s.state === 'default');
    assert.equal(row?.query, 'id=40', screen);
    assert.equal(row.dataset || (row.connected ? 'connected' : 'full'), 'full');
    assert.deepEqual(Array.from(row.roles || ['admin', 'tech']), ['admin', 'tech']);
    assert.deepEqual(Array.from(row.views || ['desktop-light', 'desktop-dark', 'mobile-light']),
      ['desktop-light', 'desktop-dark', 'mobile-light']);
  }
});

test('gallery map pages require a populated drawing and the exact technician refusal', async () => {
  const drawing = missing => ({ locator: selector => ({
    count: async () => selector.includes(missing) ? 0 : 1,
  }) });
  for (const screen of ['network_map_designer.php', 'network_map_view.php']) {
    assert.equal(await check(screen, response(200, ''), {}, drawing('nothing-missing')), null);
    for (const missing of ['nm-type-computer', 'nm-type-switch', 'nm-link-manual', 'nm-media-copper', 'nm-medium-copper']) {
      await assert.rejects(check(screen, response(200, ''), {}, drawing(missing)));
    }
    await assert.rejects(check(screen, response(404, 'Not found.'), {}, drawing('nothing-missing')));
    const tech = {role: 'tech'};
    assert.equal((await check(screen, response(403, 'This page is for administrators only.'), tech)).status, 403);
    await assert.rejects(check(screen, response(403, 'Unexpected error'), tech));
    await assert.rejects(check(screen, response(200, ''), tech, drawing('nothing-missing')));
  }
});

test('gallery skips the progress JSON and captures both installation states for both roles in every view', () => {
  const source = fs.readFileSync(path.join(REPO_ROOT, 'portal/tests/screens_gallery.mjs'), 'utf8');
  const skipped = source.slice(source.indexOf('const SKIP ='), source.indexOf('const NEEDS ='));
  assert.match(skipped, /'bitdefender_progress\.php':\s*'JSON [^']+progress window[^']*'/);
  assert.ok(!skipped.includes('bitdefender_progress_view.php'));
  const definitions = source.slice(source.indexOf('const blockSummary ='), source.indexOf('/** Extra datasets:'));
  const states = require('node:vm').runInNewContext(definitions + "\nSCREEN_STATES['bitdefender_progress_view.php']");
  for (const [state, agent] of [['installing', 'bd_sophos'], ['failed', 'bd_consumer']]) {
    const row = states.find(s => s.state === state);
    assert.equal(row?.query, 'id={agent.' + agent + '}');
    assert.equal(row.dataset, 'progress');
    assert.deepEqual(Array.from(row.roles || ['admin', 'tech']), ['admin', 'tech']);
    const views = ['desktop-light', 'desktop-dark', 'mobile-light'];
    assert.deepEqual(Array.from(row.views || views), views);
  }
});

test('progress captures require the selected computer and its rendered installation result', async () => {
  const screen = 'bitdefender_progress_view.php';
  const page = (id, status, details) => ({ locator: selector => ({
    getAttribute: async name => name === 'data-progress-url' ? 'bitdefender_progress.php?id=' + id : null,
    innerText: async () => ({ '#bd-status': status, '#bd-detail': details })[selector],
  }) });
  for (const [state, id, name, status, sentence] of [
    ['installing', 1002, 'Front desk 2', 'Installing', 'Installing can take up to 30 minutes.'],
    ['failed', 1004, 'X-ray imaging', 'Installation failed', 'The computer could not download the installer.'],
  ]) {
    const details = 'Package: Protection for ' + name + '\n' + sentence;
    const valid = page(id, status, details);
    for (const role of ['admin', 'tech']) {
      const visit = (code, window) => check(screen, response(code, ''), { state, role }, window);
      assert.equal(await visit(200, valid), null);
      for (const code of [400, 404]) await assert.rejects(visit(code, valid));
      await assert.rejects(visit(200, page(id, '', '')));
      await assert.rejects(visit(200, page(999, status, details)));
      await assert.rejects(visit(200, page(id, status, sentence)));
      await assert.rejects(visit(200, page(id, status, 'Package: Protection for ' + name)));
      await assert.rejects(visit(200, page(id, 'Checking installation progress…', details)));
    }
  }
});

test('gallery accepts only the exact map-action method refusal', async () => {
  for (const role of ['admin', 'tech']) {
    assert.equal((await check('network_map_edit.php', response(405, 'POST required.', {allow:'POST'}), {role})).status, 405);
  }
  for (const result of [response(500, 'POST required.', {allow:'POST'}), response(405, 'PHP error', {allow:'POST'}), response(405, 'POST required.', {allow:'GET'})]) {
    await assert.rejects(check('network_map_edit.php', result));
  }
});

test('gallery topology needs the requested client and a real model, or the exact technician refusal', async () => {
  const valid = {ok:true, client:{id:30}, topology:{state:'ready'}, map:{state:'ready'}};
  assert.equal(await check('network_topology.php', response(200, valid, jsonHeaders)), null);
  assert.equal((await check('network_topology.php', response(403, {ok:false,error:'Forbidden'}, jsonHeaders), {role:'tech'})).status, 403);
  for (const result of [response(404, {ok:false,error:'Not found'}, jsonHeaders), response(200, {...valid,client:{id:10}}, jsonHeaders), response(200, {...valid,topology:null}, jsonHeaders)]) {
    await assert.rejects(check('network_topology.php', result));
  }
});

test('gallery setup-status refusals cannot hide a server error or a leaked link', async () => {
  for (const role of ['admin','tech']) {
    assert.equal((await check('setup_status.php', response(404, {ok:false,error:'Not found'}, jsonHeaders), {role})).status, 404);
  }
  for (const result of [response(500, {ok:false,error:'Not found'}, jsonHeaders), response(404, {ok:false,error:'Not found',client:'private'}, jsonHeaders), response(200, {checked_in:false}, jsonHeaders)]) {
    await assert.rejects(check('setup_status.php', result));
  }
});

test('gallery requires both real setup-status answers with no extra information', async () => {
  for (const [state, checked_in] of [['waiting',false],['first-computer',true]]) {
    assert.equal(await check('setup_status.php', response(200, {checked_in}, jsonHeaders), {state}), null);
    await assert.rejects(check('setup_status.php', response(401, {checked_in}, jsonHeaders), {state}));
    await assert.rejects(check('setup_status.php', response(200, {checked_in:!checked_in}, jsonHeaders), {state}));
    await assert.rejects(check('setup_status.php', response(200, {checked_in,token:'private'}, jsonHeaders), {state}));
  }
});

test('gallery finished setup must show the disabled setup page with no creation form', async () => {
  const page = formCount => ({locator: selector => ({
    textContent: async () => selector === 'h1' ? 'Setup is finished.' : 'Go to sign in.',
    count: async () => formCount,
  })});
  const opts = {state:'already-finished',role:null};
  assert.equal((await check('setup.php', response(403, ''), opts, page(0))).status, 403);
  await assert.rejects(check('setup.php', response(200, ''), opts, page(0)));
  await assert.rejects(check('setup.php', response(403, ''), opts, page(1)));
  assert.equal(await check('unrelated.php', response(403, 'Forbidden')), null, 'no blanket acceptance of other refusals');
});

test('gallery keeps affected screenshots and fails unexpected renders after writing evidence', () => {
  const source = fs.readFileSync(path.join(REPO_ROOT, 'portal/tests/screens_gallery.mjs'), 'utf8');
  const skipped = source.slice(source.indexOf('const SKIP ='), source.indexOf('const NEEDS ='));
  for (const route of ['network_map_edit.php','network_map_designer.php','network_map_view.php','network_topology.php','setup.php','setup_status.php','install_report.php']) assert.ok(!skipped.includes(route), route);
  assert.ok(/'installer_stage\.php':\s*'[^']+'/.test(skipped), 'the POST-only installer stage endpoint needs a gallery skip reason');
  assert.match(skipped, /'patch_stop_action\.php':\s*'POST-only/);
  assert.match(source, /state: 'add-client-more-options', query: 'add=1&onboarding=1', sso: 'house-admin'/);
  assert.match(source, /'network_topology\.php': \[\{ state: 'default', query: 'id=30' \}\]/);
  assert.match(source, /entry\.expected_refusal = await galleryRouteContracts/);
  assert.match(source, /s\.script_run_contract_error \|\| s\.route_contract_error \|\| \(!s\.ok && !s\.limitation\)/);
  assert.ok(source.indexOf("await writeFile(path.join(OUT, 'manifest.json')") < source.indexOf('if (failures.length) throw'));
});
