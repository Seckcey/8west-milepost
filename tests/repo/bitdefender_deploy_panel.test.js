'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { REPO_ROOT } = require('./_helpers');

const read = (file) => fs.readFileSync(path.join(REPO_ROOT, file), 'utf8').replace(/\r\n/g, '\n');

test('the computer page renders the local gate and leaves the provider read to the fragment', () => {
  const page = read('portal/public/agent.php');
  assert.ok(!/\bbd_deploy_page_context\s*\(/.test(page), 'the initial page must not wait on Bitdefender');
  assert.match(page, /bd_deploy_panel_gate_open\(db\(\)\)/);
  assert.match(page, /mp_bd_protection_local\(db\(\), \(int\)\$agent\['client_id'\], \(int\)\$agent\['id'\], receiptOnly: true\)/);
  assert.match(page, /bd_deploy_render_panel_placeholder\(\$agent, \$localFacts, \$user\)/);
  assert.match(page, /bd_deploy_render_panel\(null,\s*\$csrf,\s*\$agent, null, \$user\)/);
  assert.match(page, /assets\/js\/bitdefender-panel\.js\?v=[^\n]*MP_ASSET_VER/);
});

test('the fragment looks up the same active Windows computer in the signed-in tenant', () => {
  const endpoint = read('portal/public/agent_bitdefender.php');
  const page = read('portal/public/agent.php');
  const lookup = /SELECT a\.\*, c\.name AS client_name FROM agents a\s+LEFT JOIN clients c ON c\.id = a\.client_id AND c\.tenant_id = \?\s+WHERE a\.id = \? AND a\.is_archived = 0 AND a\.tenant_id = \?/;
  const sql = page.match(lookup);
  assert.ok(sql && endpoint.includes(sql[0]), 'the fragment must use the same archived and tenant predicates as the page');
  const https = endpoint.indexOf('enforce_https();');
  const login = endpoint.indexOf('require_login()');
  assert.ok(https >= 0 && https < login && login < endpoint.indexOf('tenant_prepare('));
  assert.match(endpoint, /REQUEST_METHOD[^\n]*!== 'GET'/);
  assert.match(endpoint, /http_response_code\(405\)/);
  assert.match(endpoint, /mp_agent_platform\(\$agent\) !== 'windows'/);
  assert.match(endpoint, /http_response_code\(404\)/);
  assert.match(endpoint, /Content-Type: text\/plain/);
});

test('the marked, non-cacheable fragment releases the session before any slow Bitdefender read', () => {
  const endpoint = read('portal/public/agent_bitdefender.php');
  const csrf = endpoint.indexOf('csrf_token()');
  const close = endpoint.indexOf('session_write_close()');
  const context = endpoint.indexOf('bd_deploy_page_context(');
  assert.ok(csrf >= 0 && csrf < close && close < context, 'save the CSRF token, unlock, then read the provider');
  assert.match(endpoint.slice(close, context), /tenant_scope\(/, 'tenant_require inside the context must not restart the session');
  assert.match(endpoint, /Cache-Control: no-store/);
  assert.match(endpoint, /X-Milepost-Fragment: bitdefender-panel/);
  assert.match(endpoint, /Content-Type: text\/html; charset=utf-8/);
  assert.match(endpoint, /catch\s*\(Throwable[^)]*\)\s*\{\s*http_response_code\(503\);\s*echo bd_deploy_render_panel_error\(\$user\)/);
});

test('the loader checks status and the exact marker before reading and replacing the panel', () => {
  const js = read('portal/public/assets/js/bitdefender-panel.js');
  const marker = js.indexOf("response.headers.get('X-Milepost-Fragment')");
  const body = js.indexOf('response.text()');
  const inject = js.indexOf('replaceWith(');
  assert.ok(marker >= 0 && marker < body && body < inject, 'only read and insert a verified panel');
  assert.match(js.slice(0, body), /response\.status !== 200 && response\.status !== 503/);
  assert.match(js.slice(marker, body), /!== kind\)\s*\{\s*throw\b/);
  assert.match(js, /const kind = card\.dataset\.bdPanel \|\| 'bitdefender-panel';/, 'the computer page names no other panel');
  assert.match(js.slice(body, inject), /panel\.id !== card\.id \|\| panel\.nextElementSibling\) \{\s*throw\b/);
  assert.match(js, /redirect: 'error'/);
  assert.match(js, /credentials: 'same-origin'/);
  assert.match(js, /cache: 'no-store'/);
  assert.match(js, /Accept: 'text\/html'/);
  assert.match(js, /abort\(\), 60_?000\)/);
  assert.match(js, /response\.status === 503[\s\S]*?throw[\s\S]*?replaceWith\(/);
  assert.match(js, /Cannot tell/);
  assert.match(js, /className = 'tag'/);
  assert.match(js, /retry\.className = 'btn-ghost btn-sm cp-gap-8'/);
  assert.doesNotMatch(js, /data-bd-unavailable/);
  assert.match(js, /status\.textContent = .*bdFailure/);
  assert.doesNotMatch(js, /innerHTML|outerHTML|insertAdjacentHTML/);
  assert.match(js, /Try again/);
  assert.match(js, /location\.hash === '#' \+ card\.id\)[\s\S]*?scrollIntoView\(/);
});

test('newly inserted workspace forms keep the Run tab on submit and use the delegated confirmation', () => {
  const js = read('portal/public/assets/js/bitdefender-panel.js');
  assert.match(js, /\[data-ws-panel="actions"\]/);
  assert.match(js, /name = 'tab'/);
  assert.match(js, /value = 'actions'/);
  const confirm = read('portal/public/assets/js/computer_confirm.js');
  assert.match(confirm, /document\.addEventListener\('submit'[\s\S]*?form\.hasAttribute\('data-cp-confirm'\)/);
});

test('only the deployment context retains page-view recovery and reconciliation', () => {
  const store = read('portal/lib/bitdefender_deploy_store.php');
  const context = store.match(/^function bd_deploy_page_context\b[\s\S]*?^\}/m)?.[0] || '';
  assert.match(context, /bd_deploy_state_in_flight\([\s\S]*bd_deploy_recover_from_job\([\s\S]*bd_deploy_reconcile_states\([\s\S]*bd_deploy_reconcile\([\s\S]*bd_deploy_history\(/);
  assert.match(context, /\$choices = \$reconciled\['choices'\]/);
  assert.match(context, /bd_customer_current_endpoint\(/);
  assert.match(context, /mp_bd_protection_client\(/);
  assert.match(context, /mp_bd_protection_from_read\(\$owner, \$inventory/);
  assert.doesNotMatch(store, /bd_deploy_refresh_for_request/);
  assert.doesNotMatch(context, /bd_deploy_(?:record_match|transition|create)\s*\(|\baudit\(/);
});
