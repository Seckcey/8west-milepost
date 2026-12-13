/** Real-route checks for gallery fixtures whose role, query or refusal is part of the screen. */
import assert from 'node:assert/strict';

export async function galleryRouteContracts(page, { screen, state, role, response }) {
  const status = response?.status();
  if (screen === 'bitdefender.php') {
    assert.equal(status, 200);
    const rows = page.locator('[data-bd-computer-row]');
    if (state === 'connected-mid-load') {
      assert.ok(await rows.locator('[data-bd-verdict] .tag-st-resolved').count());
      assert.ok(await page.locator('[data-bd-state="pending"]').count());
      assert.equal(await page.locator('[data-bd-progress]').textContent(), 'Checked 1 of 4 clients');
    } else if (state === 'connected-all-computers') {
      assert.equal(await page.locator('[data-bd-state="pending"], [data-bd-retries] button').count(), 0);
      const warnings = await rows.locator('[data-bd-verdict] strong.tag-st-open').count();
      assert.ok(warnings > 0);
      assert.equal(await page.locator('[data-bd-no-av]').textContent(), warnings + ' with no antivirus seen');
      assert.equal(await rows.first().locator('strong').textContent(), 'No antivirus seen');
      const get = id => page.request.get(new URL('bitdefender_status.php?client_id=' + id, page.url()).href, { maxRedirects: 0 });
      const owned = await get(10);
      assert.equal(owned.status(), 200);
      assert.match(owned.headers()['cache-control'], /no-store/);
      const data = await owned.json();
      assert.equal(data.client_id, 10);
      assert.equal(data.report.state, 'ok');
      assert.equal(data.computers.length, await page.locator('[data-bd-client="10"]').count());
      assert.doesNotMatch(JSON.stringify(data), /endpoint_ref|company_ref|customer_id|mapping_revision|provider/);
      for (const item of data.computers) {
        const row = page.locator('[data-bd-client="10"][data-bd-agent="' + item.agent_id + '"]');
        assert.equal(await row.getAttribute('data-bd-state'), item.key);
        assert.equal(await row.getAttribute('data-bd-av'), item.av_status || '');
      }
      for (const id of [50, 99999]) assert.equal((await get(id)).status(), 404, 'foreign and absent clients are indistinguishable');
    } else if (state === 'connected-one-failed') {
      assert.equal(await page.locator('[data-bd-retries] button').count(), 1);
      assert.equal(await page.locator('[data-bd-client="20"]:not([data-bd-state="unknown"])').count(), 0);
      assert.ok(await page.locator('[data-bd-client="10"][data-bd-state="protected"]').count());
    } else if (state === 'connected-no-js') {
      assert.ok(await rows.count());
      assert.deepEqual(await rows.locator('noscript').allTextContents(), Array(await rows.count()).fill('Not checked yet'));
      assert.equal(await rows.locator('[data-bd-next] a:has-text("Open client report")').count(), await rows.count());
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
