'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { REPO_ROOT } = require('./_helpers');
const read = file => fs.readFileSync(path.join(REPO_ROOT, 'portal', file), 'utf8').replace(/\r\n/g, '\n');

test('protection evidence and the status route only read, with no reconciliation or scheduling', () => {
  for (const file of ['lib/bitdefender_protection_status.php', 'lib/bitdefender_protection_store.php', 'public/bitdefender_status.php']) {
    const source = read(file);
    assert.doesNotMatch(source, /\b(?:INSERT|UPDATE|DELETE|REPLACE|ALTER|DROP|TRUNCATE)\b/, file);
    assert.doesNotMatch(source, /\b(?:(?:insert|replace)\s+into|delete\s+from|update\s+\w+\s+set|(?:alter|drop|truncate)\s+table)\b/i, file);
    assert.doesNotMatch(source, /\b(?:bd_deploy_(?:create|reconcile|record_match|recover_from_job)|mp_bd_customer_connect|audit|mp_audit_write|mp_job_\w+)\s*\(|\bjobs\b|->(?:exec|query)\s*\(/i, file);
  }
  assert.doesNotMatch(read('cron/bitdefender_reconcile.php'), /bitdefender_protection_|mp_bd_protection_/);
  const store = read('lib/bitdefender_protection_store.php');
  assert.match(store, /bd_customer_read\(\$slug, \$client\['suite_customer_id'\], 'endpoints'/);
  assert.match(store, /\$tenant = tenant_require\(\)/);
  assert.match(store, /a\.tenant_id = :tenant AND a\.is_archived = 0/);
  assert.match(store, /a\.client_id IS NULL[\s\S]*a\.client_id = :client/);
  assert.match(store, /a\.tenant_id = :agent_tenant[\s\S]*d\.tenant_id = :tenant/);
  assert.match(store, /'tenant' => \$tenant, 'agent_tenant' => \$tenant/);
  // An unfinished installation comes before a newer one that is over.
  assert.match(store, /d\.tenant_id = :tenant AND d\.agent_id = :selected\s+ORDER BY d\.state IN \([^)]*\), d\.id DESC LIMIT 1/);
  assert.doesNotMatch(store, /&\$report\b/);
  assert.match(store, /\$report\['state'\] === 'not_connected' && mp_bd_workspace_report_fresh\(\$summary\)\s*\? \(mp_security_gateway_read_endpoints\(/);
  for (const path of ['public/bitdefender.php', 'public/bitdefender_status.php', 'lib/bitdefender_deploy_store.php']) {
    assert.match(read(path), /mp_bd_protection_sources\(/, path);
  }
  assert.doesNotMatch(read('public/bitdefender.php'), /mp_security_gateway_read_endpoints\(/);
  assert.match(read('public/bitdefender.php'), /bd_deploy_page_context\([^;]*clientBound: \$clientBound/);
});

test('status requires a signed-in operator, canonical GET and owned client before unlocking the session', () => {
  const source = read('public/bitdefender_status.php');
  assert.match(source, /require_once .*\/auth\.php'/);
  assert.match(source, /enforce_https\(\);[\s\S]*current_user\(\)[\s\S]*401/);
  assert.match(source, /in_array\(\$user\['role'\] \?\? '', \['admin', 'tech'\], true\)[^\n]*403/);
  assert.match(source, /REQUEST_METHOD[^\n]*!== 'GET'[\s\S]*Allow: GET[\s\S]*405/);
  assert.match(source, /array_keys\(\$_GET\) !== \['client_id'\]/);
  assert.match(source, /Cache-Control: no-store/);
  assert.match(source, /tenant_require\(\)[\s\S]*FROM clients WHERE tenant_id = :tenant AND id = :client[\s\S]*'tenant' => \$tenantId[\s\S]*404/);
  const unlock = source.indexOf('session_write_close()');
  assert.ok(unlock > source.indexOf('404') && unlock < source.indexOf('mp_bd_protection_report('));
  assert.match(source, /mp_bd_protection_client\(/);
  assert.ok(source.includes("'av_status' => $status['av_status']"));
  assert.ok(source.includes("'retry' => $report['state'] === 'unavailable' && ($report['retry'] ?? false) === true"));
  assert.doesNotMatch(source.slice(source.indexOf('$computers =')), /endpoint_ref|suite_customer_id|company_ref|binding|provider|client_name/);
});

test('the browser only fills text and same-origin links from server verdicts, one client at a time', () => {
  const script = read('public/assets/js/bitdefender.js');
  assert.doesNotMatch(script, /innerHTML|outerHTML|insertAdjacentHTML|protection_state|signatures_outdated|agent_current/);
  assert.match(script, /bitdefender_status\.php\?client_id=/);
  assert.match(script, /active < 1/);
  assert.match(script, /report\.retry === true/);
  assert.match(script, /controller\.abort\(\), 30_?000/);
  assert.match(script, /credentials: 'same-origin'/);
  assert.match(script, /Try again/);
  assert.match(script, /document\.createElement\(/);
  assert.match(script, /textContent/);
  assert.match(script, /item\.av_status/);
  assert.match(script, /data-bd-no-av/);
  assert.doesNotMatch(script, /item\.other_av\??\.length|software_at|av_rtp_enabled/);
});
