/** Real-route checks for gallery fixtures whose role, query or refusal is part of the screen. */
import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';

export async function galleryRouteContracts(page, { screen, state, role, response }) {
  const status = response?.status();
  if (screen === 'bitdefender_progress_view.php') {
    assert.equal(status, 200);
    assert.ok(['installing', 'failed', 'needs-check'].includes(state), 'known installation fixture');
    const failed = state === 'failed';
    const pending = state === 'needs-check';
    const url = await page.locator('main[data-progress-url]').getAttribute('data-progress-url');
    assert.equal(url, 'bitdefender_progress.php?id=' + (failed ? 1004 : pending ? 1005 : 1002));
    assert.equal(await page.locator('#bd-status').innerText(), failed ? 'Installation failed' : pending ? 'Milepost needs to check this computer' : 'Installing');
    const detail = (await page.locator('#bd-detail').innerText()).split('\n');
    if (!pending) assert.equal(detail[0], failed ? 'Package: Protection for X-ray imaging' : 'Package: Protection for Front desk 2');
    if (!pending) assert.ok(detail.includes(failed ? 'The computer could not download the installer.' : 'Installing can take up to 30 minutes.'),
      'the progress window explains this step or the failure');
  }
  if (screen === 'agent.php' && state.startsWith('bitdefender-')) {
    const panel = page.locator('#bitdefender-deploy');
    assert.equal(status, 200);
    if (state === 'bitdefender-load-failed') {
      assert.equal(await panel.locator('.tag').textContent(), 'Cannot tell');
      assert.equal(await panel.locator('button.btn-ghost.cp-gap-8').textContent(), 'Try again');
      const retry = await panel.locator('button.btn-ghost').boundingBox();
      const facts = await panel.locator('button.btn-ghost + div').boundingBox();
      assert.ok(facts.y >= retry.y + retry.height + 8, 'leave space between retry and local facts');
      assert.match(await panel.textContent(), /Last seen by Milepost/);
    } else if (state === 'bitdefender-failed') {
      assert.equal(await panel.locator('[data-bd-protection] .tag').textContent(), 'Cannot tell');
      assert.match(await panel.locator('[data-bd-why]').textContent(), /just now \(\d\d:\d\d UTC\)\. Reload the page to try again\.$/);
      assert.doesNotMatch(await panel.textContent(), /could not reach Bitdefender|Try again shortly/);
      assert.equal(await panel.locator('a:has-text("Open Protection")').count(), 1);
      assert.equal(await panel.locator('button:has-text("Try again")').count(), 0);
    } else if (state === 'bitdefender-empty-list') {
      assert.match(await panel.textContent(), /not known/);
      assert.equal(await panel.locator('strong.tag-st-open').count(), 0);
    } else if (state === 'bitdefender-offline') {
      assert.match(await panel.textContent(), /offline since/);
      assert.doesNotMatch(await panel.textContent(), /working product/);
    }
  }
  if (screen === 'bitdefender.php') {
    assert.equal(status, 200);
    const rows = page.locator('[data-bd-computer-row]');
    if (state === 'connected-mid-load') {
      assert.ok(await rows.locator('[data-bd-verdict] .tag-st-resolved').count());
      assert.ok(await page.locator('[data-bd-state="pending"]').count());
      assert.equal(await page.locator('[data-bd-progress]').textContent(), 'Read 1 of 4 clients.');
    } else if (state === 'connected-all-computers') {
      assert.equal(await page.locator('[data-bd-state="pending"], [data-bd-retries] button').count(), 0);
      const warnings = await rows.locator('[data-bd-verdict] strong.tag-st-open').count();
      assert.ok(warnings > 0);
      assert.equal(await page.locator('[data-bd-no-av]').textContent(), warnings + ' with no antivirus seen');
      assert.equal(await rows.first().locator('strong').textContent(), 'No antivirus seen');
      assert.equal(await page.locator('[data-bd-agent="1005"] strong.tag-st-open').count(), 1, 'Huntress alone is not antivirus');
      assert.match(await page.locator('[data-bd-agent="1003"]').textContent(), /CrowdStrike Falcon Sensor/);
      for (const id of [1007, 1008]) {
        const row = page.locator('[data-bd-agent="' + id + '"]');
        assert.equal(await row.getAttribute('data-bd-av'), 'unknown');
        assert.match(await row.textContent(), /not known/);
      }
      assert.equal(await rows.filter({ hasText: /macOS|Linux|Ubuntu/i }).locator('strong.tag-st-open').count(), 0);
      const get = id => page.request.get(new URL('bitdefender_status.php?client_id=' + id, page.url()).href, { maxRedirects: 0 });
      const owned = await get(10);
      assert.equal(owned.status(), 200);
      assert.match(owned.headers()['cache-control'], /no-store/);
      const data = await owned.json();
      assert.equal(data.client_id, 10);
      assert.equal(data.report.state, 'ok');
      assert.equal(data.report.retry, false);
      assert.equal(data.computers.length, await page.locator('[data-bd-client="10"]').count());
      assert.doesNotMatch(JSON.stringify(data), /endpoint_ref|company_ref|customer_id|mapping_revision|provider/);
      for (const item of data.computers) {
        const row = page.locator('[data-bd-client="10"][data-bd-agent="' + item.agent_id + '"]');
        assert.equal(await row.getAttribute('data-bd-state'), item.key);
        assert.equal(await row.getAttribute('data-bd-av'), item.av_status || '');
      }
      for (const [id, expected] of [[40, 'not_connected'], [0, 'no_client']]) {
        const result = await (await get(id)).json();
        assert.equal(result.client_id, id);
        assert.equal(result.report.state, expected);
        assert.equal(result.report.retry, false);
      }
      for (const id of [50, 99999]) assert.equal((await get(id)).status(), 404, 'foreign and absent clients are indistinguishable');
    } else if (state === 'connected-one-interrupted') {
      const url = new URL('bitdefender_status.php?client_id=20', page.url()).href;
      assert.equal(await page.evaluate(href => performance.getEntriesByName(href, 'resource').length, url), 2,
        'the list retries an interrupted client exactly once');
      const data = await (await page.request.get(url, { maxRedirects: 0 })).json();
      assert.equal(data.client_id, 20);
      assert.equal(data.report.state, 'unavailable');
      assert.equal(data.report.retry, true);
      const interrupted = page.locator('[data-bd-client="20"]');
      assert.ok(await interrupted.count());
      assert.equal(await interrupted.count(), await page.locator('[data-bd-client="20"][data-bd-state="unknown"]').count());
      for (const text of await interrupted.allTextContents()) {
        assert.match(text, /could not read/);
        assert.doesNotMatch(text, /not connected to Bitdefender/);
      }
      assert.equal(await interrupted.locator('a:has-text("Install protection")').count(), 0);
      assert.equal(await page.locator('[data-bd-retries] button:has-text("Try again")').count(), 1);
      assert.equal(await page.locator('[data-bd-progress]').textContent(), 'Read 3 of 4 clients. 1 could not be read.');
    } else if (state === 'connected-one-failed') {
      assert.equal(await page.locator('[data-bd-progress]').textContent(), 'Read 3 of 4 clients. 1 could not be read.');
      const unread = await page.locator('[data-bd-client="20"]').count();
      assert.ok(unread > 0);
      assert.equal(await page.locator('[data-bd-state-tile="unknown"] .bd-tile-note').textContent(), unread + ' not read');
      const checked = await page.locator('[data-bd-computer-row]:not([data-bd-client="20"])').count();
      assert.equal((await page.locator('.mp-stat-val small').textContent()).trim(), 'of ' + checked + ' checked');
      const counts = await page.locator('[data-bd-state-tile] .mp-stat-val').allTextContents();
      assert.equal(counts.reduce((sum, value) => sum + parseInt(value, 10), 0), checked);
      assert.equal(await page.locator('[data-bd-retries] button').count(), 1);
      assert.equal(await page.locator('[data-bd-client="20"]:not([data-bd-state="unknown"])').count(), 0);
      assert.ok(await page.locator('[data-bd-client="10"][data-bd-state="protected"]').count());
    } else if (state === 'connected-no-js') {
      assert.ok(await rows.count());
      assert.deepEqual(await page.locator('[data-bd-state-tile] .mp-stat-val').allTextContents(), Array(4).fill('—'));
      assert.equal(await page.locator('[data-bd-no-av]').textContent(), '');
      assert.deepEqual(await rows.locator('noscript').allTextContents(), Array(await rows.count()).fill('Not checked yet'));
      assert.equal(await rows.locator('[data-bd-next] a:has-text("Open client report")').count(), await rows.count());
    } else if (state === 'companies-off' || state === 'unconnected-one-client') {
      assert.equal(await page.locator('[data-bd-retries] button').count(), 0);
      assert.doesNotMatch(await page.locator('.bd-workspace').textContent(), /refresh this page before judging protection|just now/);
      assert.ok(await rows.filter({ hasText: 'not connected to Bitdefender' }).count());
    }
    if (state === 'connected-all-computers' || state === 'connected-one-client') {
      const links = rows.locator('[data-bd-next] a');
      assert.equal(await links.count(), await rows.count());
      assert.deepEqual(await rows.locator('[data-bd-next] a.btn-ghost').allTextContents(),
        await links.filter({ hasText: 'Install protection' }).allTextContents());
    }
  }
  if (screen === 'clients.php' && role === 'admin') {
    if (state === 'add-client-more-options') {
      assert.equal(status, 200);
      assert.equal(await page.locator('#customer-more-options').evaluate(el => el.open), true, 'house owner options opened');
      assert.equal(await page.locator('#customer-owner-email').isVisible(), true, 'separate first-owner address is visible');
    } else if (state === 'add-client-empty') {
      assert.equal(status, 200);
      assert.equal(await page.locator('#customer-more-options').count(), 0, 'MSP owner choice stays in the main form');
      assert.equal(await page.locator('#customer-invite-owner').isVisible(), true, 'MSP owner choice is visible without a disclosure');
    }
  }
  if (screen === 'network_map_designer.php' || screen === 'network_map_view.php') {
    if (role === 'tech') {
      assert.equal(status, 403);
      assert.equal(await response.text(), 'This page is for administrators only.');
      return { status, reason: 'The network map pages are administrator-only.' };
    }
    assert.equal(status, 200, 'the clinic map must open for an administrator');
    const designer = screen === 'network_map_designer.php';
    const root = designer ? '#nm-designer-canvas[data-client-id="40"]' : '.nm-view';
    const svg = root + ' svg.nm-svg:visible';
    const device = svg + ' a.nm-type-switch[aria-label^="Clinic switch,"]' + (designer ? '[data-nm-manual="1"]' : '');
    const icon = existsSync(new URL('../public/assets/img/network-devices/switch.webp', import.meta.url))
      ? 'image[href^="assets/img/network-devices/switch.webp?v="]' : 'use[href="#nm-icon-switch"]';
    assert.equal(await page.locator(svg + ' a.nm-type-computer[aria-label^="Front desk kiosk,"]').count(), 1, 'discovered kiosk');
    assert.equal(await page.locator(device + ' ' + icon).count(), 1, 'manual switch with its installed picture or fallback glyph');
    assert.equal(await page.locator(svg + ' path.nm-link-manual.nm-media-copper[data-link="m0000000000000041"]').count(), 1,
      'manual link with the saved connection type');
    assert.equal(await page.locator(svg + ' use.nm-medium[href="#nm-medium-copper"]').count(), 1, 'copper marker on the drawing');
  }
  if (screen === 'network_map_edit.php') {
    // This is a POST action, not a GET form. Keep its existing screenshots and prove the refusal.
    assert.equal(status, 405, 'a plain visit cannot edit a map');
    assert.equal(response.headers().allow, 'POST');
    assert.equal(await response.text(), 'POST required.');
    return { status: 405, reason: 'Map edits require POST.' };
  }
  if (screen === 'network_topology.php') {
    assert.match(response.headers()['content-type'], /^application\/json\b/);
    const data = await response.json();
    if (role === 'tech') {
      assert.equal(status, 403);
      assert.deepEqual(data, { ok: false, error: 'Forbidden' });
      return { status: 403, reason: 'Network map data is administrator-only.' };
    }
    assert.equal(status, 200, 'the topology fixture names an existing client');
    assert.equal(data.ok, true);
    assert.equal(data.client.id, 30);
    assert.ok(data.topology && typeof data.topology === 'object');
    assert.ok(data.map && typeof data.map === 'object');
  }
  if (screen === 'setup_status.php') {
    assert.match(response.headers()['content-type'], /^application\/json\b/);
    const data = await response.json();
    if (state === 'default') {
      assert.equal(status, 404, 'a missing setup link reveals nothing, for either role');
      assert.deepEqual(data, { ok: false, error: 'Not found' });
      return { status: 404, reason: 'No setup link was supplied.' };
    }
    assert.ok(['waiting', 'first-computer'].includes(state), 'known setup-status fixture');
    assert.equal(role, 'admin');
    assert.equal(status, 200, 'the setup link belongs to the signed-in MSP');
    assert.deepEqual(data, { checked_in: state === 'first-computer' });
    assert.match(response.headers()['cache-control'], /no-store/);
  }
  if (screen === 'setup.php' && state === 'already-finished') {
    assert.equal(status, 403, 'initial administrator setup stays disabled after installation');
    assert.equal((await page.locator('h1').textContent()).trim(), 'Setup is finished.');
    assert.equal(await page.locator('a[href="login.php"]').textContent(), 'Go to sign in.');
    assert.equal(await page.locator('form').count(), 0, 'no second initial administrator form');
    return { status: 403, reason: 'Initial setup is already finished.' };
  }
  return null;
}
