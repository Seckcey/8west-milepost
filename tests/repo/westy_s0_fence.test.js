'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const root = path.resolve(__dirname, '../..');
const read = p => fs.readFileSync(path.join(root, p), 'utf8');

test('S0 all staff execution checkpoints use the same decision', () => {
  const decision = read('portal/lib/westy_autonomy.php');
  assert.match(decision, /function westy_autonomy_decision\(/);
  assert.match(read('portal/lib/westy_diag_driver.php'), /\$gate=westy_autonomy_gate\(/);
  const alert = read('portal/lib/endpoint_terminal_alert.php');
  assert.match(alert, /return westy_autonomy_gate\([\s\S]*?==='run'/);
  const reserve = alert.slice(alert.indexOf('function endpoint_terminal_alert_reserve('));
  const automaticCheck = reserve.indexOf('!endpoint_terminal_alert_automatic(');
  const legacyReturn = reserve.indexOf("if(($probe['terminal_review_json']??null)===null)return false");
  assert.ok(automaticCheck >= 0, 'reservation automatic-execution check exists');
  assert.ok(legacyReturn >= 0, 'reservation legacy-return check exists');
  assert.ok(automaticCheck < legacyReturn);
  for (const p of ['endpoint_terminal.php', 'repair_execution.php', 'westy_queue_policy.php'])
    assert.match(read('portal/lib/' + p), /endpoint_terminal_alert_automatic\(/, p);
  assert.doesNotMatch(read('portal/lib/repair_execution.php'), /elseif[^\n]*westy_workflow_probe_gate/);
  assert.match(alert, /catch\(Throwable\)\{return false;\}/);
});

test('S0 reviewer cannot independently grant staff automation; other products stay scoped', () => {
  const ordinaryVerdict = /\['decision'\](?:\s*\?\?\s*null\))?\s*[!=]==\s*'ordinary'/;
  assert.match(read('portal/lib/westy_autonomy.php'), ordinaryVerdict, 'guard matches the real central comparison');
  for (const name of fs.readdirSync(path.join(root, 'portal/lib')).filter(n => n.endsWith('.php'))) {
    let source = read('portal/lib/' + name);
    // Explicit S0 exclusion: desktop control retains its own policy. The customer/Companion
    // terminal is no longer exempt: S0b put it behind endpoint_terminal_fence.php.
    if (name === 'desktop_control_v2.php' || name === 'westy_autonomy.php') continue;
    assert.doesNotMatch(source, ordinaryVerdict, name);
  }
});

test('S0 actor passes one JSON data envelope and preserves exact scripts', () => {
  const source = read('portal/lib/westy_diag_driver.php');
  assert.doesNotMatch(source, /\$turn\s*\.=|westy_diag_user_turn\(/);
  assert.match(source, /westy_autonomy_actor_turn\(/);
  // The driver gates, stores and dispatches the one normalized string; nothing re-trims it later.
  assert.equal((source.match(/\(string\)\$t\['probe_script'\]/g) || []).length >= 4, true);
  assert.doesNotMatch(source, /trim\(\(string\)\$t\['probe_script'\]\)/);
  assert.match(read('portal/lib/westy_untrusted.php'), /WESTY_UNTRUSTED_TOTAL_BYTES=24000/);
});

test('S0 the heuristic classifier never grants automatic execution', () => {
  const decision = read('portal/lib/westy_autonomy.php');
  const body = decision.slice(decision.indexOf('function westy_autonomy_decision('), decision.indexOf('function westy_autonomy_gate('));
  // The only assignment of run requires the effective level: auto_notify needs an identity;
  // auto admits C4 only with an available ordinary/approval under the automatic rules.
  assert.equal((body.match(/\$base='run'/g) || []).length, 1);
  assert.match(body, /\$allowed=\$level==='auto_notify'&&\$identity!==null;/);
  assert.match(body, /if\(\$level==='auto'\)\{\s*\$autoRules=\(\$review\['rules'\]\?\?null\)==='auto';\s*\$available=\$review\['review_available'\]\?\?null;\s*if\(\$identity===null\)\{\s*\$allowed=\$autoRules&&\$available===true&&in_array\(\$verdict,\['ordinary','approval'\],true\);\s*\}else/);
  assert.match(body, /if\(\$allowed&&\$automaticDiagnostics[\s\S]*?\)\$base='run';/);
  assert.match(body, /if\(\$verdict==='refuse'\|\|\$level==='off'\)return 'refuse';[\s\S]*?\$base='run'/);
  // westy_probe_classify may appear only on the line that refuses more.
  for (const line of body.split('\n').filter(l => l.includes('westy_probe_classify(') && !l.trim().startsWith('*')))
    assert.match(line, /!=='read_only'\)\$base='prompt'/, line);
  assert.doesNotMatch(body, /\$unattended|legacyReadOnly/);
});

test('S0 no AI isolation invocation and no missing CI test registration', () => {
  // Spelled in two parts so this guard does not itself trip the phase 6.1c namespace pin.
  const isolation = new RegExp('\\bhost_' + 'isolate\\b|\\btool_invoke\\s*\\(', 'i');
  for (const name of fs.readdirSync(path.join(root, 'portal/lib')).filter(n => /^(westy_|ai(?:_|\.)|endpoint_terminal_alert)/.test(n)))
    assert.doesNotMatch(read('portal/lib/' + name), isolation, name);
  const ci = read('.github/workflows/ci.yml');
  for (const name of ['westy_autonomy_test', 'westy_autonomy_policy_test', 'westy_autonomy_mysql_test']) assert.ok(ci.includes(name), name);
});
