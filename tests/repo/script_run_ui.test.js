'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { REPO_ROOT } = require('./_helpers');
const read = file => fs.readFileSync(path.join(REPO_ROOT,file),'utf8');
test('creation uses a bounded server review and never mints a child', () => {
  const code=read('portal/lib/script_run_create.php');
  assert.match(code,/script_run_retry_transaction/);
  assert.ok(code.indexOf('script_run_find_request($pdo, $key)') < code.indexOf("if (!$review"));
  assert.match(code,/script_run_review_identity\(\$current\['targets'\]\)/);
  assert.match(code,/script_run_request_sha256/);
  assert.doesNotMatch(code,/INSERT INTO jobs|mp_job_insert\(/);
  assert.match(code,/count\(\$reviews\) >= 4/);
  assert.match(code,/script_run_close_target\([^;]+'superseded'/s);
});
test('every run route uses the shared current admin gate and mutations verify CSRF', () => {
  for(const file of ['script_run_new.php','script_run.php','script_runs.php','script_run_output.php','script_run_export.php','api/script_runs.php'])
    assert.match(read(`portal/public/${file}`),/script_run_web_user\(\)/,file);
  assert.match(read('portal/lib/script_run_web.php'),/script_run_can_execute\(\$user, tenant_require\(\)\)/);
  const api=read('portal/public/api/script_runs.php');
  assert.ok(api.indexOf('csrf_check()')<api.indexOf('script_run_create($pdo'));
  assert.match(api,/array_diff\(array_keys\(\$_POST\),\$allowed\)/);
});
test('refresh preserves prior rows on failure and all untrusted display text is text', () => {
  const js=read('portal/public/assets/script-runs.js');
  assert.doesNotMatch(js,/innerHTML|insertAdjacentHTML|eval\(/);
  assert.match(js,/last successful results are still shown/);
  assert.match(js,/document.hidden/);
  assert.match(js,/active \? 5000 : 60000/);
  assert.match(js,/indeterminate/);
  assert.match(read('portal/lib/script_run_web.php'),/e\(\$s\['script_body'\]\)/);
});

// A form field named "action" hides form.action, so a script gets the field instead of the address and
// posts to "[object HTMLInputElement]". Almost every form here has such a field.
test('a page script reads the address of a form with getAttribute', () => {
  const files=(dir)=>fs.readdirSync(path.join(REPO_ROOT,dir),{withFileTypes:true}).flatMap(entry=>{
    const file=`${dir}/${entry.name}`;
    if (entry.isDirectory()) return entry.name==='vendor' ? [] : files(file);
    return /\.(?:js|mjs|php)$/.test(entry.name) ? [file] : [];
  });
  const sources=['portal/public','portal/lib','portal/resources'].flatMap(files);
  assert.ok(sources.includes('portal/public/assets/script-runs.js'));
  assert.deepEqual(sources.filter(file=>/\bfetch\(\s*[\w$.]+\.action\b/.test(read(file))),[]);
});

test('script-run pages allow their API through the sensitive shell and browser checks obey that policy', () => {
  const web=read('portal/lib/script_run_web.php');
  assert.match(web,/layout_header\(\$title, \$user, false, true, '', 'api\/script_runs\.php'\);/);
  const render=read('portal/lib/render.php');
  assert.ok(render.includes("const MP_SENSITIVE_POLL_ENDPOINTS = ['setup_status.php', 'api/script_runs.php', 'bitdefender_review.php', 'bitdefender_threat.php'];"));
  const browser=read('portal/tests/script_run_browser_contracts.mjs');
  assert.match(browser,/content-security-policy/);
  assert.match(browser,/page\.evaluate\(async \(\{url, form\}\)/);
  assert.match(browser,/page\.waitForResponse/);
  assert.match(browser,/Could not refresh/);
  assert.match(browser,/Results updated/);
  assert.doesNotMatch(browser,/page\.request\.post\(url/);
});
test('every script-run HTML page uses the shared head and only creation and results request the API', () => {
  const web=read('portal/lib/script_run_web.php');
  assert.match(web,/bool \$allowApiRequests = false/);
  assert.match(web,/if \(\$allowApiRequests\) \{\s*layout_header\(\$title, \$user, false, true, '', 'api\/script_runs\.php'\);\s*\} else \{\s*layout_header\(\$title, \$user, false, true\);\s*\}/);
  assert.match(web,/mp_page_head\(\$title, \['summary'=>\$description, 'actions'=>\$actions\]\)/);
  for (const file of ['script_run_new.php','script_run.php','script_runs.php','script_run_output.php']) {
    const page=read(`portal/public/${file}`);
    assert.match(page,/require_once __DIR__ \. '\/\.\.\/lib\/script_run_web\.php';/,file);
    assert.match(page,/script_run_web_head\(/,file);
    assert.doesNotMatch(page,/\blayout_header\(|\bmp_page_head\(|<!doctype html/i,file);
    if (['script_run_new.php','script_run.php'].includes(file))
      assert.match(page,/script_run_web_head\([^;\n]+allowApiRequests: true\);/,file);
    else assert.doesNotMatch(page,/allowApiRequests: true/,file);
  }
  const browser=read('portal/tests/script_run_browser_contracts.mjs');
  assert.match(browser,/usesApi \? apiUrl : "'none'"/);
});
test('export has scoped output joins, private responses and audited filters', () => {
  const readCode=read('portal/lib/script_run_view.php');
  assert.match(readCode,/j\.id=st\.job_id AND j\.agent_id=st\.agent_id AND j\.script_run_id=st\.run_id/);
  assert.match(read('portal/lib/script_run_web.php'),/Cache-Control: private, no-store/);
  const csv=read('portal/public/script_run_export.php');
  assert.match(csv,/script_run_retry_transaction/);
  assert.match(csv,/'exported'.*'scope'=>\$filter/);
  assert.match(csv,/script_run_csv_text\(\$row\['name'\]\)/);
});
