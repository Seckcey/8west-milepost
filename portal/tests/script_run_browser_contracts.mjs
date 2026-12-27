/** Executed against the real pages in the gallery's isolated, synthetic copy. */
import assert from 'node:assert/strict';

async function cancelRunControl(page, action, question) {
  const form = page.locator(`[data-sr-control="${action}"]`);
  const button = form.locator('button');
  const url = page.url();
  const apiUrl = new URL('api/script_runs.php', url).href;
  const posts = [];
  // Intercept any accidental submission so a broken dialog cannot change the gallery's data.
  const holdPost = route => {
    if (route.request().method() !== 'POST') return route.continue();
    posts.push(route.request().postData());
    return route.fulfill({status:200, contentType:'text/html', body:'<!doctype html><title>Unexpected submission</title>'});
  };
  await page.route(apiUrl, holdPost);
  const acknowledge = form.locator('input[name="acknowledge"]');
  const wasAcknowledged = await acknowledge.count() ? await acknowledge.isChecked() : false;
  try {
    if (await acknowledge.count()) await acknowledge.check();
    const fields = await form.evaluate(el => Object.fromEntries(new FormData(el)));
    assert.equal(await form.getAttribute('data-confirm'), question, `${action} asks with the number of computers still waiting`);
    assert.equal(await form.getAttribute('data-confirm-ok'), await button.textContent(), `${action} names the confirmed action`);
    await button.click();
    const dialog = page.locator('#mp-confirm[open]');
    await dialog.waitFor({state:'visible'});
    assert.equal(await dialog.locator('#mp-confirm-title').textContent(), question, `${action} opens the shared dialog`);
    assert.deepEqual(posts, [], `${action} sends nothing before an answer`);
    await dialog.getByRole('button', {name:'Cancel', exact:true}).click();
    await dialog.waitFor({state:'hidden'});
    // Let the dialog's promise and any submission microtasks finish before checking the request log.
    await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    assert.deepEqual(posts, [], `cancelling ${action} sends no POST`);
    assert.equal(page.url(), url, `cancelling ${action} stays on the results`);
    assert.equal(await button.evaluate(el => el === document.activeElement), true, `${action} returns focus to its button`);
    assert.deepEqual(await form.evaluate(el => Object.fromEntries(new FormData(el))), fields, `cancelling ${action} leaves the instruction unchanged`);
  } finally {
    await page.unroute(apiUrl, holdPost);
    if (!wasAcknowledged && await acknowledge.count()) await acknowledge.uncheck();
  }
}

export async function scriptRunBrowserContracts(page, { screen, state, role, status, response }) {
  if (['automation.php','computers.php','client.php'].includes(screen)) {
    if (role === 'tech') assert.equal(await page.locator('a[href^="script_run_new.php"], [data-sr-computers], [data-sr-computers-choice]').count(),0,'technician has no execution entry point');
    if (role === 'admin' && screen === 'computers.php' && state === 'default') assert.equal(await page.locator('[data-sr-computers]').count(),1,'computer-selection entry point');
    return;
  }
  if (!['script_run_new.php','script_run.php','script_runs.php','script_run_output.php'].includes(screen)) return;
  if (role === 'tech') { assert.equal(status,403,'technician direct route refused'); return; }
  assert.equal(status,200,`${screen}/${state} renders`);
  const policy = response.headers()['content-security-policy'] || '';
  const apiUrl = new URL('api/script_runs.php', page.url()).href;
  const usesApi = ['script_run_new.php', 'script_run.php'].includes(screen);
  assert.equal(policy.match(/(?:^|;)\s*connect-src\s+([^;]+)/)?.[1], usesApi ? apiUrl : "'none'",
    usesApi ? 'creation and results can call their run API' : 'history and output use the plain sensitive shell');
  assert.equal(policy.match(/(?:^|;)\s*script-src\s+([^;]+)/)?.[1], "'self' 'unsafe-inline'", 'script bodies keep the local-only shell');
  assert.match(response.headers()['cache-control'], /no-store/);
  assert.equal(await page.locator('h1').count(),1,'one shared page heading');
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth + 1),false,'no page-wide overflow');
  if (screen === 'script_run_new.php' && state === 'choose-computers') {
    const choices = page.locator('[data-sr-choice] input[name="computers[]"]');
    assert.ok(await choices.count() > 2,'choice list is populated');
    await choices.first().focus(); await page.keyboard.press('Space');
    assert.equal(await choices.first().isChecked(),true,'keyboard selection');
    assert.equal(await page.locator('[data-sr-select-all]').evaluate(el=>el.indeterminate),true,'indeterminate matching selection');
    await page.locator('[data-sr-search]').fill('no-matching-computer');
    assert.equal(await choices.first().isChecked(),true,'hidden selection retained');
    assert.match(await page.locator('[data-sr-count]').textContent(),/1 selected/);
    await page.locator('[data-sr-search]').fill('');
    await page.locator('[data-sr-clear]').click();
    assert.equal(await choices.first().isChecked(),false,'clear selection');
    const refused = await page.request.post(new URL('script_run_new.php',page.url()).href,{form:{csrf:'wrong',action:'review',script:'3',client:'10','computers[]':'1'}});
    assert.equal(refused.status(),403,'preparation enforces CSRF');
  }
  if (screen === 'script_run_new.php' && state === 'review') {
    assert.equal(await page.locator('[data-sr-create]').count(),1,'review has final instruction');
    assert.match(await page.locator('.sr-page').textContent(),/Runs with administrator rights/);
    const form = await page.locator('[data-sr-create]').evaluate(el=>Object.fromEntries(new FormData(el)));
    assert.equal('script_body' in form,false,'body is never client authority');
    // Browser fetch obeys the page's CSP; context.request would miss a blocked create request.
    const submit = () => page.evaluate(async ({url, form}) => {
      const r = await fetch(url, {method:'POST', body:new URLSearchParams(form), credentials:'same-origin', headers:{Accept:'application/json'}});
      return {status:r.status, data:await r.json()};
    }, {url:apiUrl, form});
    const first=await submit(); const repeat=await submit();
    assert.equal(first.status,200);assert.equal(repeat.status,200);
    assert.equal(first.data.ok,true,'browser create succeeds under the real page policy');
    assert.deepEqual(first.data,repeat.data,'double submit opens the same run');
  }
  if (screen === 'script_run_new.php' && state === 'started') {
    const opened = new URL(page.url());
    assert.match(opened.pathname + opened.search, /^\/script_run\.php\?id=\d+$/, 'the run button starts the run and opens it');
    assert.equal(await page.locator('[data-sr-result]').count(),1,'the new run holds the chosen computer');
  }
  if (screen === 'script_run.php' && state === 'latest-review') {
    assert.equal(await page.locator('.sr-compare .sr-details').count(),2,'latest review shows both frozen versions');
    assert.equal(await page.locator('[data-sr-create]').count(),1,'latest review requires an explicit new instruction');
    assert.match(await page.locator('.sr-page').textContent(),/Already-sent work keeps its original version/);
  }
  if (screen === 'script_run.php' && state !== 'latest-review') {
    const control = state === 'paused' ? 'resume' : (state === 'pilot-review' ? 'release' : null);
    const question = control === 'resume' ? 'Resume sending to 1 computer?' : 'Run on the remaining 2 computers?';
    if (control) await cancelRunControl(page, control, question);
    const rows=page.locator('[data-sr-result]');const before=await rows.count();
    assert.equal(before,4,'every selected computer remains visible');
    await page.locator('[data-sr-result-filter]').selectOption('failed');
    assert.equal(await rows.filter({has:page.locator('.sr-succeeded')}).evaluateAll(els=>els.every(el=>el.hidden)),true,'failed filter excludes successes');
    assert.match(await page.locator('[data-sr-export]').textContent(),/matching/);
    await page.locator('[data-sr-result-filter]').selectOption('all');
    // Prove a real refresh reaches the API before injecting a malformed response. A CSP refusal
    // must not masquerade as the intentional outage or consume another thirty-second wait.
    const [fresh] = await Promise.all([
      page.waitForResponse(r => r.url().startsWith(apiUrl + '?id='), {timeout:10000}),
      page.locator('[data-sr-refresh]').click(),
    ]);
    assert.equal(fresh.status(),200,'results API responds');
    const snapshot = await fresh.json();
    assert.equal(snapshot.rows.length,before,'results API accounts for every selected computer');
    assert.equal(Number.isInteger(snapshot.revision),true,'numeric revision reaches the browser');
    await page.waitForFunction(()=>document.querySelector('[data-sr-refresh-status]').textContent.includes('Results updated'));
    if (control) {
      assert.equal(snapshot.confirmations[control], question, 'the real API supplies the same current sending count');
      assert.equal(await page.locator(`[data-sr-control="${control}"]`).getAttribute('data-confirm'), question, 'refresh preserves the shared confirmation');
    }
    // An invalid response exercises the same failure path without polluting the gallery's
    // genuine HTTP-error inventory with an intentional synthetic 503.
    await page.route('**/api/script_runs.php?id=*',route=>route.fulfill({status:200,contentType:'application/json',body:'{"synthetic_refresh_outage":true}'}));
    await page.locator('[data-sr-refresh]').click();
    await page.waitForFunction(()=>document.querySelector('[data-sr-refresh-status]').textContent.includes('Could not refresh'));
    assert.equal(await rows.count(),before,'network error preserves last results');
    await page.unroute('**/api/script_runs.php?id=*');
    const output=page.locator('[data-sr-results] a').first();
    if(await output.count())await output.focus();
    await page.evaluate(()=>document.querySelector('[data-sr-refresh]').click());
    await page.waitForFunction(()=>document.querySelector('[data-sr-refresh-status]').textContent.includes('Results updated'));
    assert.equal(await rows.count(),before,'refresh does not duplicate rows');
    if(await output.count())assert.equal(await output.evaluate(el=>el===document.activeElement),true,'output link focus survives refresh');
    if(state==='paused')assert.equal(await page.locator('[data-sr-control="resume"]').isVisible(),true);
    if(state==='changed-version')assert.equal(await page.locator('[data-sr-latest]').isVisible(),true);
    if(state==='pilot-review')assert.equal(await page.locator('[data-sr-control="release"]').isVisible(),true);
    if (state === 'pilot-review') {
      // Model a pending computer becoming unavailable between refreshes. The real server helper's
      // singular/count rules are covered by the PHP UI suite; here the browser must use the new question.
      const changed = structuredClone(snapshot);
      const pending = changed.rows.find(row => row.category === 'waiting' && row.sent_at === null);
      assert.ok(pending, 'release fixture has never-sent work');
      Object.assign(pending, {category:'not_started', label:'Not started', reason:'Computer re-registered. Select it again in a new run.'});
      changed.totals.pending--;
      changed.totals.not_started++;
      changed.revision++;
      changed.confirmations = {resume:'Resume sending to 1 computer?', release:'Run on the remaining 1 computer?'};
      const changedQuestion = route => route.fulfill({status:200, contentType:'application/json', body:JSON.stringify(changed)});
      await page.route('**/api/script_runs.php?id=*', changedQuestion);
      try {
        await page.locator('[data-sr-refresh]').click();
        await page.waitForFunction(() => document.querySelector('[data-sr-control="release"]').getAttribute('data-confirm') === 'Run on the remaining 1 computer?');
        await cancelRunControl(page, 'release', changed.confirmations.release);
      } finally {
        await page.unroute('**/api/script_runs.php?id=*', changedQuestion);
      }
      await page.locator('[data-sr-refresh]').click();
      await page.waitForFunction(() => document.querySelector('[data-sr-control="release"]').getAttribute('data-confirm') === 'Run on the remaining 2 computers?');
    }
  }
  if(screen==='script_run_output.php') {
    assert.equal(await page.evaluate(()=>window.scriptRunUnsafe),undefined,'output is plain escaped text');
    assert.match(await page.locator('[data-sr-output-text]').textContent(),/<script>/,'malicious-looking text is preserved');
  }
}
