/** Real gallery pages, scripted session API. Pass a directory for the 36 review screenshots. */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdir, mkdtemp, readFile, rm } from 'node:fs/promises';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const { chromium } = createRequire(import.meta.url)('playwright');
const here = path.dirname(fileURLToPath(import.meta.url));
const out = path.resolve(process.argv[2] || path.join(os.tmpdir(), 'file-transfer-screens'));
await mkdir(out, { recursive: true });
assert.doesNotMatch(await readFile(path.join(here, '../public/assets/js/file_transfer.js'), 'utf8'), /innerHTML/);
const temp = await mkdtemp(path.join(os.tmpdir(), 'mp-files-'));
const gallery = spawn(process.execPath, [path.join(here, 'screens_gallery.mjs'), '--serve', '--file-transfer', '--out', temp],
  { stdio: ['ignore', 'pipe', 'pipe'] });
let browser, log = '';
gallery.stdout.on('data', data => { log += data; });
gallery.stderr.on('data', data => { log += data; });
const errors = [];
const mb = 1048576;
const limits = { max_bytes: 100 * mb, chunk_bytes: mb, send_dir: 'C:\\ProgramData\\Milepost\\Transfers' };
const file = Buffer.alloc(3 * mb, 'synthetic data');
const hash = data => createHash('sha256').update(data).digest('hex');
const unavailable = "File transfer isn't available on this server right now.";
const empty = 'No files sent or fetched in the last 2 days.';
const badName = "That file name can't be used on Windows. Rename the file and try again.";
const signedOut = "You've been signed out. Sign in again to continue.";
const refused = "Milepost couldn't download this file.";
const paused = () => {
  let release;
  const wait = new Promise(resolve => { release = resolve; });
  return { wait, release };
};

try {
  for (let i = 0; i < 600 && !log.includes('sign in:') && gallery.exitCode === null; i++) {
    await new Promise(resolve => setTimeout(resolve, 200));
  }
  assert.match(log, /sign in:/, log.slice(-800));
  const base = /sign in: (http:\/\/[^/]+)/.exec(log)[1];
  const [, windowsId, offlineId, linuxId] = /transfer computers: (\d+) (\d+) (\d+)/.exec(log);
  browser = await chromium.launch();
  const filesUrl = id => base + '/file_transfer.php?id=' + id;
  const link = 'a[href^="file_transfer.php?"]';
  const signIn = async (context, uid) => {
    const response = await context.request.get(base + '/__gallery_signin.php?uid=' + uid);
    assert.equal(response.status(), 200);
  };
  for (const [uid, id] of [[2, windowsId], [1, linuxId]]) {
    const context = await browser.newContext();
    await signIn(context, uid);
    const computer = await context.request.get(base + '/agent.php?id=' + id);
    assert.equal(computer.status(), 200);
    assert.doesNotMatch(await computer.text(), /href="file_transfer\.php/);
    const response = await context.request.get(filesUrl(id));
    assert.equal(response.status(), 404);
    assert.equal(await response.text(), '');
    await context.close();
  }

  const admin = await browser.newContext();
  await signIn(admin, 1);
  const offlineComputer = await admin.request.get(base + '/agent.php?id=' + offlineId);
  assert.equal(offlineComputer.status(), 200);
  assert.ok((await offlineComputer.text()).includes('href="file_transfer.php?id=' + offlineId + '"'));
  assert.equal((await admin.request.get(filesUrl(offlineId))).status(), 200);
  await admin.close();

  for (const [view, width, theme] of [['desktop-light', 1440, 'light'], ['desktop-dark', 1440, 'dark'], ['phone', 375, 'light']]) {
    const context = await browser.newContext({ viewport: { width, height: 900 }, locale: 'en-US', timezoneId: 'UTC',
      colorScheme: theme, reducedMotion: 'reduce' });
    await context.route('**/*', route => new URL(route.request().url()).origin === base ? route.continue() : route.abort());
    await context.addInitScript(value => localStorage.setItem('mp-theme', value), theme);
    await signIn(context, 1);
    const page = await context.newPage();
    page.setDefaultTimeout(15000);
    await page.goto(base + '/agent.php?id=' + windowsId);
    assert.equal(await page.locator(link).getAttribute('href'), 'file_transfer.php?id=' + windowsId);
    const name = (await page.locator('.cp-head-name h1').innerText()).trim();
    const computer = { name, online: true, agent_version: '1.32.0', ready: true, state: 'ready' };
    const created = new Date();
    const row = { id: 15, name: 'sample.bin', direction: 'push', bytes: file.length, stored_bytes: 0, mine: true,
      requester_name: 'Alex', created_at: created.toISOString(), expires_at: new Date(created.getTime() + 86400000).toISOString() };
    let state, mode, hold, held, expectedError, refuseDownload, gets = 0;
    const ready = { ...row, id: 14, direction: 'pull', state: 'ready', bytes: 1 };
    const posts = [];
    const offsets = [];
    page.on('pageerror', error => errors.push(error.message));
    page.on('console', message => {
      if (message.type() !== 'error') return;
      if (/^Failed to load resource:/.test(message.text()) && message.location().url.includes('file_transfer_api.php')
          && /(?:400|401|404|409|429|503)\b/.test(message.text())) return;
      errors.push(message.text());
    });
    await page.route('**/file_transfer_api.php*', async route => {
      const req = route.request();
      const reply = (json, status = 200) => route.fulfill({ status, json: { ok: status === 200, ...json } });
      if (req.method() === 'GET') {
        assert.equal(new URL(req.url()).searchParams.get('agent'), windowsId);
        gets++;
        return reply(state, state.status || 200);
      }
      const body = await new Response(req.postDataBuffer(), { headers: { 'Content-Type': req.headers()['content-type'] } }).formData();
      const action = body.get('action');
      assert.ok(body.get('csrf'));
      posts.push(action);
      if (action === 'send_begin' || action === 'get_request') {
        assert.equal(body.get('agent'), windowsId);
        if (expectedError) return reply({ problem: expectedError.problem }, expectedError.status);
        assert.equal(body.get('confirm'), name);
        if (action === 'get_request') {
          assert.equal(body.get('path'), 'C:\\Logs\\app.log');
          state.transfers = [{ ...row, direction: 'pull', state: 'queued' }];
        } else {
          assert.equal(body.get('name'), row.name);
          assert.equal(Number(body.get('bytes')), mode === 'empty' ? 0 : file.length);
          state.transfers.unshift({ ...row, state: 'uploading' });
        }
        return reply({ transfer: row.id });
      }
      assert.equal(body.get('transfer'), String(action === 'download' ? state.transfers.find(r => r.state === 'ready').id : row.id));
      if (action === 'cancel') {
        state.transfers = [];
        return reply({});
      }
      if (action === 'download') {
        assert.equal(req.isNavigationRequest(), true);
        assert.equal(req.frame().name(), 'ft-download');
        assert.equal(body.get('frame'), '1');
        if (mode === 'expire') state.transfers[0].state = 'expired';
        if (refuseDownload) return route.fulfill({ status: refuseDownload, body: String(refuseDownload), contentType: 'text/plain',
          headers: { 'X-Frame-Options': 'SAMEORIGIN', 'Content-Security-Policy': "default-src 'none'; frame-ancestors 'self'" } });
        return route.fulfill({ body: 'test', contentType: 'application/octet-stream',
          headers: { 'Content-Disposition': 'attachment; filename="sample.bin"', 'Content-Security-Policy': "sandbox; default-src 'none'" } });
      }
      if (action === 'send_chunk') {
        const offset = Number(body.get('offset'));
        offsets.push(offset);
        const chunk = Buffer.from(await body.get('chunk').arrayBuffer());
        assert.deepEqual(chunk, file.subarray(offset, offset + mb));
        if (mode === 'hold' && offset === mb) {
          held.release();
          await hold.wait;
          if (!state.transfers.length) return route.abort();
        }
        if (mode === 'interrupt' && offset === mb) return reply({}, 503);
        if (mode === 'resync' && offsets.length === 1) return reply({ bytes: mb }, 409);
        if (mode === 'resync' && offsets.length === 2) return reply({ bytes: 0 }, 409);
        state.transfers[0].stored_bytes = offset + chunk.length;
        return reply({ bytes: offset + chunk.length });
      }
      assert.equal(action, 'send_finish');
      assert.equal(body.get('sha256'), hash(mode === 'empty' ? '' : file));
      if (mode === 'lost') {
        state.transfers = [{ ...row, state: 'delivering' }];
        mode = 'picked';
        return reply({}, 503);
      }
      if (mode === 'picked') return reply({}, 409);
      state.transfers = [{ ...row, state: 'queued' }];
      return reply({});
    });
    const visible = text => page.getByText(text, { exact: true }).first().waitFor();
    const click = label => page.getByRole('button', { name: label, exact: true }).click();
    const refresh = async () => {
      const read = page.waitForResponse(r => r.request().method() === 'GET' && r.url().includes('file_transfer_api.php'));
      await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')));
      await (await read).finished();
      await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(() => resolve()))));
    };
    const focused = async () => assert.equal(await page.evaluate(() => document.activeElement.id), 'ft-title');
    const show = async (transfer, facts = {}) => {
      state = { computer: { ...computer, ...facts }, limits, transfers: transfer ? [{ ...row, ...transfer }] : [] };
      const response = await page.goto(filesUrl(windowsId));
      const headers = response.headers();
      assert.equal(headers['x-frame-options'], 'DENY');
      assert.match(headers['content-security-policy'], /frame-ancestors 'none'/);
      assert.match(headers['content-security-policy'], /form-action 'self'/);
      await page.locator('#ft-history[data-loaded]').waitFor();
    };
    const shot = async key => {
      assert.equal(await page.locator('html').getAttribute('data-theme'), theme);
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), key + ' fits');
      if (width === 375) {
        assert.ok(await page.locator('#ft-files button:visible').evaluateAll(buttons => buttons.every(b => b.offsetHeight >= 44)));
        if (key === 'failed' || key === 'busy-by-other') {
          assert.equal(await page.locator('#ft-history td:last-child').evaluate(td => td.getClientRects().length), 0);
        }
        if (key !== 'agent-too-old') {
          assert.equal(await page.locator('#ft-send').evaluate(el => el.getBoundingClientRect().left),
            await page.locator('#ft-get').evaluate(el => el.getBoundingClientRect().left));
        }
      } else if (key !== 'agent-too-old') {
        assert.equal(await page.locator('#ft-file').evaluate(el => el.getBoundingClientRect().top),
          await page.locator('#ft-path').evaluate(el => el.getBoundingClientRect().top), key + ' fields line up');
      }
      await page.screenshot({ path: path.join(out, view + '-' + key + '.png'), fullPage: true, animations: 'disabled' });
    };
    const checkStart = async () => {
      const transfer = page.locator('#ft-history tr[data-transfer="' + row.id + '"]');
      assert.ok(await transfer.evaluate(tr => {
        const rect = tr.getBoundingClientRect();
        return rect.top >= -1 && rect.bottom <= innerHeight + 1 && !tr.closest('section').contains(document.activeElement);
      }), 'the new phone row is in view without moving focus to the list');
    };
    const upload = async buffer => {
      offsets.length = 0;
      await page.locator('#ft-file').setInputFiles({ name: row.name, mimeType: 'application/octet-stream', buffer });
      await page.locator('#ft-send-confirm').fill(name);
      await click('Send');
    };
    const holdUpload = async () => {
      mode = 'hold';
      hold = paused();
      held = paused();
      await upload(file);
      let timeout;
      try {
        await Promise.race([held.wait, new Promise((_, reject) => {
          timeout = setTimeout(() => reject(new Error('chunk never started')), 15000);
        })]);
      } finally { clearTimeout(timeout); }
    };
    await show();
    await visible(empty);
    await page.getByRole('heading', { name: 'Files', exact: true }).waitFor();
    await visible('Last 2 days');
    assert.equal(await page.locator('.mp-crumbs a').last().innerText(), name);
    assert.equal(await page.getByLabel("Type this computer's name to confirm:", { exact: true }).count(), 2);
    assert.equal(await page.evaluate(() => {
      const hash = new Sha256Stream();
      hash.update(new Uint8Array(1000000).fill(97));
      return hash.hex();
    }), hash(Buffer.alloc(1000000, 97)));
    await visible('Send one file (up to 100 MB) to this computer. It lands in ' + limits.send_dir
      + ', a folder only administrators can open. Milepost never opens or runs it. A file with the same name there is replaced.');
    await visible('Fetch one file (up to 100 MB) from this computer. Type its full path, like C:\\Logs\\app.log. Folders, shortcuts and password or key stores are never fetched. The copy is kept here for 24 hours, then deleted.');
    assert.equal(await page.locator('#ft-path').getAttribute('autocapitalize'), 'off');
    assert.equal(await page.locator('#ft-path').getAttribute('spellcheck'), 'false');
    await shot('idle');
    await holdUpload();
    await visible('Uploading to Milepost… 1 of 3 MB');
    if (width === 375) await checkStart();
    await shot('uploading');
    hold.release();
    await visible('Waiting for the computer to pick it up (usually under a minute).');
    assert.deepEqual(offsets, [0, mb, 2 * mb]);
    assert.deepEqual(posts, ['send_begin', 'send_chunk', 'send_chunk', 'send_chunk', 'send_finish']);
    await shot('queued');
    await click('Cancel');
    await visible(empty);
    await focused();
    assert.equal(posts.at(-1), 'cancel');
    if (width === 375) {
      await show();
      await page.locator('#ft-path').fill('C:\\Logs\\app.log');
      await page.locator('#ft-get-confirm').fill(name);
      await click('Get');
      await visible('Waiting for the computer to pick it up (usually under a minute).');
      await checkStart();
    }
    await show({ direction: 'pull', state: 'receiving', bytes: null, stored_bytes: 12 * mb });
    await visible('Receiving from the computer… 12 MB so far');
    await shot('receiving');
    await show({ direction: 'pull', state: 'ready', bytes: 12 * mb });
    await page.getByText(/^Ready: sample\.bin \(12 MB\)\. Kept until .+ tomorrow\.$/).waitFor();
    await shot('ready');
    const downloaded = page.waitForEvent('download');
    await click('Download');
    assert.equal((await downloaded).suggestedFilename(), row.name);
    await show({ direction: 'pull', state: 'failed', reason: 'not_found' });
    await visible("Didn't work: no file at that path.");
    await shot('failed');
    await show(null, { online: false, agent_version: '1.32.0' });
    await visible('This computer is offline. Try again when it is online.');
    assert.doesNotMatch(await page.locator('#ft-status').innerText(), /1\.32\.0/);
    assert.equal(await page.locator('.ft-cards form:visible').count(), 2);
    assert.equal(await page.locator('#ft-files button:disabled').count(), 2);
    await shot('offline');
    await show(null, { online: false, ready: false, state: 'too_old', agent_version: '1.31.0' });
    await visible('This computer needs Milepost agent 1.32.0 or newer. It has 1.31.0.');
    assert.ok(await page.locator('#ft-send').isHidden());
    assert.ok(await page.locator('#ft-get').isHidden());
    await visible(empty);
    await shot('agent-too-old');
    state.computer.agent_version = '';
    await refresh();
    await visible('This computer needs Milepost agent 1.32.0 or newer. It has no version reported.');
    state.computer = { ...computer };
    await refresh();
    assert.equal(await page.locator('.ft-cards form:visible').count(), 2);
    assert.ok(await page.locator('#ft-get button').isEnabled());
    assert.equal(await page.locator('#ft-status').textContent(), '');
    state.computer = { ...computer, ready: false, state: 'too_old', agent_version: '1.31.0' };
    await refresh();
    assert.equal(await page.locator('.ft-cards form:visible').count(), 0);
    await show({ state: 'delivering', mine: false });
    await visible('Alex is transferring a file with this computer. One at a time.');
    assert.equal(await page.getByRole('button', { name: 'Cancel' }).count(), 0);
    await shot('busy-by-other');
    await show();
    const beforeName = posts.length;
    for (const name of ['a'.repeat(121), 'é'.repeat(61), 'bad?.txt', 'COM¹.log', 'CON']) {
      await page.locator('#ft-file').setInputFiles({ name, mimeType: 'text/plain', buffer: Buffer.from('a') });
      await visible(badName);
      assert.ok(await page.locator('#ft-send button').isDisabled());
    }
    assert.equal(posts.length, beforeName);
    await shot('bad-name');
    await show();
    state.status = 401;
    await refresh();
    await visible(signedOut);
    assert.equal(await page.locator('#ft-status a').getAttribute('href'), 'login.php');
    await shot('signed-out');
    await show(ready);
    await visible('Get · 1 byte');
    const table = page.getByRole('table', { name: 'Last 2 days' });
    assert.equal(await table.getByRole('columnheader').count(), 4);
    assert.equal(await table.getByRole('cell').count(), 4);
    await holdUpload();
    await visible('Uploading to Milepost… 1 of 3 MB');
    const dialogs = [];
    page.on('dialog', async dialog => { dialogs.push(dialog.type()); await dialog.dismiss(); });
    assert.equal(await page.evaluate(() => window.dispatchEvent(new Event('beforeunload', { cancelable: true }))), false);
    refuseDownload = 404;
    await click('Download');
    await visible(refused);
    assert.equal(page.url(), filesUrl(windowsId));
    await shot('refused-download');
    refuseDownload = false;
    const concurrent = page.waitForEvent('download');
    await click('Download');
    assert.equal((await concurrent).suggestedFilename(), row.name);
    assert.deepEqual(dialogs, []);
    assert.equal(await page.locator('#ft-action-error').textContent(), '');
    hold.release();
    await visible('Waiting for the computer to pick it up (usually under a minute).');
    assert.deepEqual(offsets, [0, mb, 2 * mb]);
    assert.equal(await page.evaluate(() => window.dispatchEvent(new Event('beforeunload', { cancelable: true }))), true);
    if (view !== 'desktop-light') { await context.close(); continue; }

    await page.goto(base + '/agent.php?id=' + windowsId);
    await show(ready);
    const beforeRefusal = gets;
    refuseDownload = 404;
    const reread = page.waitForResponse(r => r.request().method() === 'GET' && r.url().includes('file_transfer_api.php'));
    await click('Download');
    await visible(refused);
    await (await reread).finished();
    assert.equal(gets, beforeRefusal + 1);
    mode = 'expire';
    await click('Download');
    await visible(refused);
    await visible('Deleted after 24 hours.');
    assert.equal(gets, beforeRefusal + 2);
    assert.equal(await page.getByRole('button', { name: 'Download' }).count(), 0);
    const beforeBack = posts.length;
    await page.goBack();
    assert.equal(page.url(), base + '/agent.php?id=' + windowsId);
    mode = '';
    state.transfers = [{ ...ready }];
    await page.goForward();
    await page.locator('#ft-history[data-loaded]').waitFor();
    assert.equal(posts.length, beforeBack, 'Forward never resubmits a download');
    assert.equal(await page.locator('#ft-action-error').textContent(), '');
    refuseDownload = 401;
    await click('Download');
    await visible(signedOut);
    assert.equal(await page.locator('#ft-status a').getAttribute('href'), 'login.php');
    assert.equal(await page.locator('#ft-action-error').textContent(), '');
    refuseDownload = false;

    await show({ state: 'uploading' });
    await visible('An earlier upload did not finish');
    await click('Clear it');
    await visible(empty);
    await focused();
    await show({ state: 'delivering' });
    await visible('Sending to the computer…');
    await show({ state: 'done' });
    await visible('Delivered. Saved as ' + limits.send_dir + '\\sample.bin (3 MB).');
    await show({ direction: 'pull', state: 'downloaded' });
    await page.getByRole('button', { name: 'Download' }).waitFor();
    await show({ ...ready, expires_at: new Date(Date.now() - 86400000).toISOString() });
    assert.doesNotMatch(await page.locator('#ft-history tbody').innerText(), /tomorrow/);
    await show({ direction: 'pull', state: 'ready', mine: false });
    assert.equal(await page.getByRole('button', { name: 'Download' }).count(), 0);
    await show({ direction: 'pull', state: 'expired', created_at: new Date(Date.now() - 25 * 3600000).toISOString() });
    await visible('Deleted after 24 hours.');
    for (const [reason, text] of Object.entries({
      cancelled: 'Cancelled.',
      cancelled_after_pickup: 'Cancelled. Check the folder on the computer; a copy may have arrived.',
      too_large: 'the file is larger than 100 MB.',
      not_a_file: 'that path is a folder, a device or an online-only file.',
      is_a_link: "that path is a shortcut, link or alternate name. Type the file's real full path.",
      protected_path: 'that file is a password or key store. Milepost never fetches those.',
      access_denied: "Windows wouldn't let Milepost read it (no permission, encrypted, or locked by a program).",
      no_space: "the computer doesn't have enough free disk space.",
      write_failed: "the computer couldn't save the file in the Transfers folder.",
      hash_mismatch: 'the file changed or was damaged on the way, so it was thrown away.',
      download_failed: 'the connection between the computer and Milepost dropped.',
      upload_failed: 'the connection between the computer and Milepost dropped.',
      timed_out: 'it stopped making progress for too long.',
      stalled: 'it stopped making progress for too long.',
      disabled: 'file transfer was turned off or unavailable.',
      storage_unavailable: 'file transfer was turned off or unavailable.',
      requester_inactive: 'your administrator access changed.',
      unsupported_agent: "the computer's agent is too old.",
      unexpected: 'something went wrong. Try again.',
    })) {
      await show({ state: 'failed', reason, name: '<b>sample</b>' });
      await visible(reason.startsWith('cancelled') ? text : "Didn't work: " + text);
      assert.equal(await page.locator('#ft-history b').count(), 0);
    }
    await show();
    await page.locator('#ft-path').fill('C:\\Logs\\app.log');
    await page.locator('#ft-get-confirm').fill('different');
    for (const [status, problem, text] of [
      [400, 'confirm', "That isn't this computer's name."],
      [400, 'format', 'Use a full path to one file, like C:\\Folder\\file.txt.'],
      [400, 'protected', "Didn't work: that file is a password or key store. Milepost never fetches those."],
      [429, '', 'Too many transfers are waiting for your company. Finish or cancel one first.'],
      [503, '', unavailable],
    ]) {
      expectedError = { status, problem };
      await click('Get');
      await visible(text);
      await page.locator('#ft-get-confirm').fill(name);
    }
    expectedError = null;
    await click('Get');
    await visible('Waiting for the computer to pick it up (usually under a minute).');
    await click('Cancel');
    await visible(empty);

    await show({ state: 'receiving', direction: 'pull' }, { online: false });
    await page.evaluate(() => {
      window.changes = [];
      for (const id of ['ft-status', 'ft-outcome']) {
        const node = document.getElementById(id);
        new MutationObserver(() => changes.push(node.textContent)).observe(node, { childList: true, subtree: true, characterData: true });
      }
      getSelection().selectAllChildren(document.querySelector('#ft-history strong'));
    });
    state.transfers[0].stored_bytes = mb;
    await refresh();
    await visible('Receiving from the computer… 1 MB so far');
    assert.equal(await page.evaluate(() => getSelection().toString()), row.name);
    assert.deepEqual(await page.evaluate(() => changes), []);
    state.transfers[0].state = 'ready';
    await refresh();
    state.transfers[0].state = 'downloaded';
    await refresh();
    await refresh();
    const announcements = await page.evaluate(() => changes);
    assert.equal(announcements.length, 1);
    assert.match(announcements[0], /Ready: sample\.bin/);
    state.status = 503;
    await refresh();
    await visible(unavailable);
    await show(null, { ready: false, state: 'not_reported' });
    await visible("This computer's agent hasn't said it can transfer files yet. Try again in a few minutes.");
    assert.equal(await page.locator('.ft-cards form:visible').count(), 2);
    assert.equal(await page.locator('.ft-cards button:disabled').count(), 2);
    await show();
    await page.evaluate(() => {
      const read = Blob.prototype.arrayBuffer;
      Blob.prototype.arrayBuffer = async () => {
        Blob.prototype.arrayBuffer = read;
        throw new DOMException('Unreadable', 'NotReadableError');
      };
    });
    await page.locator('#ft-file').setInputFiles({ name: row.name, mimeType: 'text/plain', buffer: file });
    await visible("Your browser couldn't read that file. Choose it again, or pick another.");
    assert.ok(await page.locator('#ft-file').isEnabled());
    expectedError = { status: 400 };
    await upload(file);
    await visible(badName);
    expectedError = null;
    await show();
    await holdUpload();
    await page.locator('#ft-path').focus();
    await page.evaluate(() => {
      Blob.prototype.arrayBuffer = async () => { throw new DOMException('Unreadable', 'NotReadableError'); };
    });
    hold.release();
    await visible("Your browser couldn't read that file. Choose it again, or pick another.");
    await page.locator('#ft-file:enabled').waitFor();
    assert.equal(posts.at(-1), 'cancel');
    assert.equal(await page.evaluate(() => document.activeElement.id), 'ft-path');
    await show();
    mode = 'lost';
    await upload(file);
    await visible('Sending to the computer…');
    assert.deepEqual(posts.slice(-2), ['send_finish', 'send_finish']);
    assert.equal(await page.locator('#ft-send-error').textContent(), '');
    await show();
    mode = 'resync';
    await upload(file);
    await visible('Waiting for the computer to pick it up (usually under a minute).');
    assert.deepEqual(offsets, [0, mb, 0, mb, 2 * mb]);
    await click('Cancel');
    await visible(empty);
    mode = 'empty';
    await upload(Buffer.alloc(0));
    await visible('Waiting for the computer to pick it up (usually under a minute).');
    assert.deepEqual(offsets, []);
    await click('Cancel');
    await visible(empty);

    await page.clock.install();
    await show();
    mode = 'slow';
    await page.evaluate(() => {
      const send = XMLHttpRequest.prototype.send;
      XMLHttpRequest.prototype.send = function (data) {
        XMLHttpRequest.prototype.send = send;
        window.moveBytes = () => this.upload.dispatchEvent(new ProgressEvent('progress', { loaded: 1024 }));
        window.finishChunk = () => send.call(this, data);
      };
    });
    await upload(file);
    await page.waitForFunction(() => !!window.moveBytes);
    await page.clock.fastForward(180000);
    await page.evaluate(() => window.moveBytes());
    await page.clock.fastForward(180000);
    await page.evaluate(() => window.finishChunk());
    await visible('Waiting for the computer to pick it up (usually under a minute).');
    assert.deepEqual(offsets, [0, mb, 2 * mb], 'a moving chunk can take over five minutes');
    await show();
    await holdUpload();
    await page.clock.fastForward(45000);
    await visible('Uploading to Milepost… 1 of 3 MB');
    await click('Cancel');
    await visible(empty);
    await focused();
    const cancelled = posts.length;
    hold.release();
    await page.clock.fastForward(301000);
    assert.equal(posts.length, cancelled);
    assert.equal(posts.at(-1), 'cancel');
    assert.deepEqual(offsets, [0, mb]);
    await show();
    mode = 'interrupt';
    const failed = page.waitForResponse(r => r.status() === 503 && r.url().includes('file_transfer_api.php'));
    await upload(file);
    await (await failed).finished();
    await page.clock.fastForward(301000);
    await visible('Upload interrupted');
    mode = 'retry';
    await page.getByRole('button', { name: 'Try again' }).dblclick();
    await focused();
    await visible('Waiting for the computer to pick it up (usually under a minute).');
    assert.deepEqual(offsets, [0, mb, mb, 2 * mb], 'resume at the committed offset without another begin');
    const poll = () => page.waitForResponse(r => r.request().method() === 'GET' && r.url().includes('file_transfer_api.php'));
    const fast = poll();
    await page.clock.fastForward(2100);
    await fast;
    await click('Cancel');
    await visible(empty);
    const count = gets;
    await page.clock.fastForward(14000);
    assert.equal(gets, count, 'idle polling waits 15 seconds');
    const slow = poll();
    await page.clock.fastForward(1100);
    await slow;
    await page.evaluate(() => {
      Object.defineProperty(document, 'hidden', { configurable: true, value: true });
      document.dispatchEvent(new Event('visibilitychange'));
    });
    await page.clock.fastForward(31000);
    assert.equal(gets, count + 1, 'no hidden polls');
    const returned = poll();
    await page.evaluate(() => {
      delete document.hidden;
      document.dispatchEvent(new Event('visibilitychange'));
    });
    await returned;
    assert.equal(gets, count + 2, 'one refresh on return');

    await show();
    mode = 'interrupt';
    const secondFailure = page.waitForResponse(r => r.status() === 503 && r.url().includes('file_transfer_api.php'));
    await upload(file);
    await (await secondFailure).finished();
    await page.clock.fastForward(301000);
    await visible('Upload interrupted');
    mode = 'retry';
    await page.getByRole('button', { name: 'Try again' }).focus();
    await page.keyboard.press('Enter');
    await page.keyboard.press('Enter');
    await focused();
    await visible('Waiting for the computer to pick it up (usually under a minute).');
    assert.deepEqual(offsets, [0, mb, mb, 2 * mb]);
    await show();
    await page.locator('#ft-file').setInputFiles({ name: row.name, mimeType: 'application/octet-stream', buffer: file });
    await page.locator('#ft-send button:enabled').waitFor();
    await page.evaluate(() => { Sha256Stream.prototype.update = function () { throw new Error('unexpected'); }; });
    await page.locator('#ft-send-confirm').fill(name);
    await click('Send');
    await visible('Upload interrupted');
    state.transfers[0] = { ...row, state: 'failed', reason: 'stalled' };
    await refresh();
    await visible("Didn't work: it stopped making progress for too long.");
    assert.equal(await page.getByRole('button', { name: 'Try again' }).count(), 0);
    assert.equal(await page.getByRole('button', { name: 'Cancel' }).count(), 0);
    const afterFailure = posts.length;
    await page.addInitScript(() => {
      if (sessionStorage.getItem('missing-controller')) window.AbortController = undefined;
    });
    await page.evaluate(() => sessionStorage.setItem('missing-controller', '1'));
    await show();
    await visible("This browser couldn't check the file. Try another browser.");
    assert.ok(await page.locator('#ft-send button').isDisabled());
    assert.equal(posts.length, afterFailure);
    await page.evaluate(() => sessionStorage.removeItem('missing-controller'));
    await show();
    const previous = posts.length;
    await page.locator('#ft-file').evaluate(input => {
      const files = new DataTransfer();
      files.items.add(new File(['a'], 'large.bin'));
      input.files = files.files;
      Object.defineProperty(input.files[0], 'size', { value: 104857601 });
      input.dispatchEvent(new Event('change'));
    });
    await visible("Didn't work: the file is larger than 100 MB.");
    assert.equal(posts.length, previous);
    await context.addInitScript(() => { SubtleCrypto.prototype.digest = async () => new ArrayBuffer(32); });
    await show();
    await page.locator('#ft-file').setInputFiles({ name: row.name, mimeType: 'application/octet-stream', buffer: file });
    await visible("This browser couldn't check the file. Try another browser.");
    assert.equal(await page.locator('#ft-send button').isDisabled(), true);
    assert.equal(posts.length, previous);
    await context.close();
  }
  assert.deepEqual(errors, []);
  console.log('File transfer browser tests passed. Screenshots in ' + out);
} finally {
  await browser?.close();
  if (gallery.exitCode === null) {
    const stopped = new Promise(resolve => gallery.once('exit', resolve));
    gallery.kill('SIGINT');
    await stopped;
  }
  await rm(temp, { recursive: true, force: true });
}
