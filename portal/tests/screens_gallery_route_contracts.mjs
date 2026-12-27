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
      assert.equal(await panel.locator('.tag').textContent(), "Can't tell");
      assert.equal(await panel.locator('button.btn-ghost.cp-gap-8').textContent(), 'Try again');
      const retry = await panel.locator('button.btn-ghost').boundingBox();
      const facts = await panel.locator('button.btn-ghost + div').boundingBox();
      assert.ok(facts.y >= retry.y + retry.height + 8, 'leave space between retry and local facts');
      assert.match(await panel.textContent(), /Last seen by Milepost/);
    } else if (state === 'bitdefender-failed') {
      assert.equal(await panel.locator('[data-bd-protection] .tag').textContent(), "Can't tell");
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
    const words = await page.locator('.bd-workspace').textContent();
    const row = id => page.locator('[data-bd-computer-row]').filter({ has: page.locator('a.bd-device-name[href^="agent.php?id=' + id + '"]') });
    if (await page.locator('.bd-tiles').count()) {
      const counts = (await page.locator('.bd-tiles .mp-stat-val a').allTextContents()).map(Number);
      const all = Number(await page.locator('.bd-computer-tools .seg-btn small').first().textContent());
      assert.ok(all > 0 && counts.length === 5 && counts.reduce((sum, count) => sum + count, 0) === all, 'every computer is counted once');
    }
    for (const circle of await page.locator('.bd-workspace input[type=radio]:visible').all()) {
      const box = await circle.boundingBox();
      assert.ok(Math.abs(box.width - box.height) < 1, 'a choice has a round circle');
    }
    if (state === 'default') {
      assert.match(words, /There is no current check to show\./);
      assert.equal(await page.locator('[data-bd-state="protected"], [data-bd-state="unprotected"]').count(), 0, 'nothing is claimed before a check');
    } else if (state === 'connected' || state === 'connected-no-js') {
      assert.match(words, /Oldest check|Checked/);
      assert.equal(await row(1005).locator('strong.tag-st-open').textContent(), 'No antivirus seen', 'Huntress alone is not antivirus');
      assert.match(await row(1003).textContent(), /CrowdStrike Falcon Sensor/);
      assert.ok(await page.locator('[data-bd-state="protected"]').count());
    } else if (state === 'several-chosen') {
      assert.equal(await page.locator('[data-bd-picked]').textContent(), '2 computers chosen');
      assert.equal(await row(1002).getByRole('link', { name: 'Install', exact: true }).count(), 1);
      assert.match(await row(1002).textContent(), /Other antivirus: Sophos Endpoint Agent/);
      assert.doesNotMatch(words, /Other antivirus:[^<]*Microsoft Defender/, 'Windows turns that one off by itself');
      assert.match(await page.getByRole('button', { name: 'Review installation' }).getAttribute('class'), /btn-primary/);
    } else if (state === 'installing') {
      assert.equal(await row(1002).getAttribute('data-bd-state'), 'installing');
      assert.match(await row(1002).textContent(), /Installing\. This can take up to 30 minutes\.[\s\S]*Watch progress/);
      assert.match(await row(1005).textContent(), /Milepost can't confirm how the last installation ended\./, 'nobody knows how that one ended');
      assert.equal(await row(1005).getByRole('link', { name: 'Install', exact: true }).count(), 0);
    } else if (state === 'one-failed') {
      assert.match(await page.locator('[data-bd-failed]').textContent(), /^The last try failed for 1 client: .+Earlier answers are shown where there are any\. Milepost keeps trying\.$/);
    } else if (state === 'one-client-failed') {
      assert.match(await page.locator('[data-bd-failed]').textContent(), /^The last try, .+ failed: .+The earlier answer is shown\. Milepost keeps trying\.$/);
      assert.ok(await page.locator('[data-bd-computer-row]:not([data-bd-state="unknown"])').count(), 'the earlier answer still counts');
    } else if (state === 'unconnected-one-client') {
      assert.match(await page.locator('[data-bd-saved-results] > :first-child').textContent(), /This client is not connected to a Bitdefender company yet\./);
      assert.equal(await page.locator('[data-bd-failed]').count(), 0, 'not connected is an answer, not a failure');
      assert.equal(await page.getByRole('link', { name: 'Set up client' }).count(), 0, 'the notice above has that link');
    } else if (state === 'setup-plan-failed') {
      assert.equal(await page.locator('[data-bd-failed]').count(), 0, 'the rest was read');
      assert.match(words, /Plan: not known yet\. You can save the EDR choice without it\./);
      assert.match(await page.locator('[data-bd-plan-failed]').textContent(), /^The last try, .+ failed: .+ Milepost keeps trying\.$/);
    } else if (state === 'install-no-answer') {
      assert.match(await page.locator('#client-installation').textContent(), /Nothing can be installed until that works\./);
      assert.equal(await page.locator('#client-installation > .tag').count(), 0, 'one status only: the one from the last check');
      assert.equal(await page.locator('#client-installation [data-bd-last-known]').count(), 1);
      assert.equal(await page.locator('#client-installation form').count(), 0, 'no installation without the live review');
    }
  }
  if (screen === 'bitdefender_group.php') {
    assert.equal(status, 200);
    const words = await page.locator('#group-installation').innerText();
    assert.equal(await page.locator('#group-installation input[type="checkbox"]').count(), 3, words);
    assert.equal(await page.locator('#group-installation input[type="checkbox"]:checked').count(), 0, 'a computer with another antivirus is for the person to tick');
    assert.match(await page.locator('#group-installation h3 + ul').textContent(), /The Milepost agent on this computer is too old to install Bitdefender\. It needs 1\.25\.2 or newer\. Update it first\.[\s\S]*Practice server/, 'the others are named with their reasons');
    assert.equal(await page.getByRole('button', { name: 'Install on the ticked computers', exact: true }).count(), 1);
  }
  if (screen === 'bitdefender_threat.php' && state === 'set-off-by-our-agent') {
    assert.equal(status, 200);
    assert.equal(await page.locator('#bitdefender-network a[href^="bitdefender_isolate.php?id="]').count(), 1, 'its computer can be cut off');
    assert.equal(await page.locator('#bd-threat a[href^="bitdefender_exclude.php?client_id=10&incident="]').count(), 1, 'and its alert excluded');
  }
  if (screen === 'bitdefender_threat.php' && state === 'antivirus-on-our-agent') {
    assert.equal(status, 200);
    assert.equal(await page.locator('#bd-threat a[href^="bitdefender_exclude.php"]').count(), 0, 'nothing that would not work is offered');
    assert.match(await page.locator('#bd-threat').innerText(), /Bitdefender's antivirus raised this alarm[\s\S]*set the threat to False positive in GravityZone/);
  }
  if (screen === 'agent.php' && state === 'bitdefender-network') {
    const way = page.locator('#bitdefender-network a[href^="bitdefender_isolate.php?id="]');
    assert.deepEqual(await way.allInnerTexts(), [role === 'admin' ? 'Cut off from the network…' : 'Check whether it is cut off']);
  }
  if (screen === 'bitdefender_isolate.php') {
    assert.equal(status, 200);
    const card = page.locator('#bd-isolation');
    const words = await card.innerText();
    const buttons = await card.locator('button').allInnerTexts();
    if (state === 'no-js') {
      assert.equal(await card.getByRole('link', { name: 'Show its state', exact: true }).count(), 1, 'without the script a person asks for it');
    } else if (state === 'not-cut-off' || state === 'server' || state === 'no-js-state') {
      assert.match(words, /Not cut off/);
      assert.deepEqual(buttons, ['Cut off from the network']);
      assert.equal(await card.locator('#bd-typed-name[required]').count(), state === 'server' ? 1 : 0, 'only a server asks for its name');
    } else if (state === 'cut-off') {
      assert.match(words, /Cut off from the network since .+, by Avery Quinn\./);
      assert.deepEqual(buttons, role === 'admin' ? ['Reconnect'] : []);
      if (role === 'tech') assert.match(words, /Only an administrator can cut a computer off or reconnect it\./);
    } else if (state === 'on-its-way') {
      assert.match(words, /Being cut off[\s\S]*on its way\. Bitdefender has not confirmed it yet\. The computer has not picked it up yet\. It may be turned off or offline\./);
      assert.deepEqual(buttons, ['Reconnect']);
      assert.equal(await card.getAttribute('data-bd-again'), '5');
    } else {
      assert.equal(state, 'not-linked');
      assert.match(words, /Milepost does not know which record at Bitdefender is this computer\./);
      assert.deepEqual(buttons, []);
    }
  }
  if (screen === 'bitdefender_agent.php') {
    assert.equal(status, 200);
    const card = page.locator('#bd-agent');
    const switches = await card.locator('button[id^="bd-switch-"]').count();
    if (state === 'not-linked') assert.match(await card.innerText(), /Milepost does not know which record at Bitdefender is this computer\./);
    assert.equal(switches > 0, state === 'ready', 'modules are changed on a computer that is no server');
    assert.equal(await card.locator('#bd-do-uninstall').count(), state === 'ready' ? 1 : 0, 'and so is Bitdefender uninstalled');
  }
  if (['bitdefender_isolate.php', 'bitdefender_exclude.php', 'bitdefender_exclusions.php'].includes(screen)) {
    const forms = await page.locator('main form[method="post"]').evaluateAll(all => all.map(form => form.querySelector('input[name="form"]')?.value ?? ''));
    assert.ok(forms.every(form => /^[a-f0-9]{32}$/.test(form)) && new Set(forms).size === forms.length, 'every form has its own mark, so that it asks once');
  }
  if (screen === 'bitdefender_exclude.php') {
    assert.equal(status, 200);
    const boxes = await page.locator('input[name="clients[]"]').evaluateAll(all => all.map(box => [box.value, box.checked]));
    assert.ok(boxes.length > 1, 'several clients to choose from');
    assert.deepEqual(boxes.filter(([, ticked]) => ticked).map(([client]) => client), ['10'], 'the other clients are for the person to tick');
    assert.equal(await page.locator('input[type="hidden"][name="alert"]').count(), 1, 'one alert needs no choice');
  }
  if (screen === 'bitdefender_exclusions.php') {
    assert.equal(status, 200);
    const words = await page.locator('#bd-exclusions').innerText();
    const counts = [await page.locator('#bd-exclusions article').count(), await page.locator('#bd-exclusions form').count()];
    if (state === 'none') assert.match(words, /Alerts from Milepost's own Agent \(0\)[\s\S]*Other exclusions in GravityZone \(0\)/);
    else if (state === 'no-answer') assert.match(words, /This does not mean that there are none\./);
    else if (state === 'no-js') assert.equal(await page.getByRole('link', { name: 'Show the exclusions', exact: true }).count(), 1, 'without the script a person asks for them');
    else {
      assert.match(words, /<b>text from a person stays text<\/b>/);
      assert.equal(await page.locator('#bd-exclusions article', { hasText: 'Has no effect' }).locator('h3').textContent(), 'Illusion.Sample.01@0A0A0A0A.16.1 Has no effect', 'only the one for an alert of the antivirus');
    }
    if (state === 'before-removing') assert.match(await page.locator('#bd-exclusions details').first().textContent(), /It stays, so the alert stays excluded for \S/);
    assert.deepEqual(counts, ['none', 'no-answer', 'no-js'].includes(state) ? [0, 0] : [7, role === 'admin' ? 4 : 0], 'one of ours is also for a client that Milepost does not know');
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
