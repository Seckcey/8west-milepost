const test = require('node:test');
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');

const source = name => readFileSync(join(__dirname, '../../portal/lib', name + '.php'), 'utf8');

test('only refusal can return before the final free-form power check', () => {
  const php = source('westy_autonomy');
  const decision = php.slice(php.indexOf('function westy_autonomy_decision('), php.indexOf('function westy_autonomy_gate('));
  assert.deepEqual([...decision.matchAll(/\breturn\s+([^;]+);/g)].map(m => m[1]), ["'refuse'", "'prompt'", "'prompt'", '$base']);
  // The first of them is for scripts that a person must approve every time. No level and no review is asked before it.
  assert.match(decision, /return 'refuse';(?:\s*\/\/[^\n]*)*\s*if\(\(\$identity\['class'\]\?\?null\)==='person_only'\|\|\(\$identity===null&&westy_memory_by_hand\(\$script\)\)\)return 'prompt';\s*\$base='prompt';/);
  assert.match(decision, /westy_autonomy_review_gate\(\$base,\$review\);\s*if\(\$base==='run'&&\$identity===null&&\(!westy_autonomy_power_clear\(\$review,\$script\)\|\|westy_probe_power_backstop\(\$script\)!==\[\]\)\)return 'prompt';\s*return \$base;\s*}/);
});

test('automatic review requests a description and power answer before the verdict', () => {
  const policy = source('endpoint_terminal_policy');
  const review = policy.slice(policy.indexOf('function endpoint_terminal_review('));
  assert.doesNotMatch(review, /'(?:minLength|maxLength)'/);
  assert.match(review, /'what_it_does'[\s\S]*?'can_restart_or_sign_out'[\s\S]*?'power_reason'/);
  assert.match(review, /'script_sha256'=>hash\('sha256',\$proposal\['command'\]\)/);
  assert.match(review, /'earlier_commands_omitted'=>/);
  assert.match(review, /'earlier_commands_cut_short'=>/);
  assert.doesNotMatch(source('westy_probe_policy'), /westy_probe_power_risk/);
});

test('only automatic reviews add their power answer to the reviewer audit', () => {
  assert.match(source('westy_diag_driver'), /isset\(\$terminalReview\['review'\]\['power'\]\).*' power='\.\$terminalReview\['review'\]\['power'\]\['answer'\]/);
});
