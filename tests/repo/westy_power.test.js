const test = require('node:test');
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');

const source = name => readFileSync(join(__dirname, '../../portal/lib', name + '.php'), 'utf8');

test('only refusal can return before the final free-form power check', () => {
  const php = source('westy_autonomy');
  const decision = php.slice(php.indexOf('function westy_autonomy_decision('), php.indexOf('function westy_autonomy_gate('));
  assert.deepEqual([...decision.matchAll(/\breturn\s+([^;]+);/g)].map(m => m[1]), ["'refuse'", "'prompt'", '$base']);
  assert.match(decision, /westy_autonomy_review_gate\(\$base,\$review\);\s*if\(\$base==='run'&&\$identity===null&&westy_probe_power_risk\(\$script\)!==\[\]\)return 'prompt';\s*return \$base;\s*}/);
});

test('no configuration can re-enable overdue restart', () => {
  assert.match(source('repair_recipes'), /function westy_repair_recipe_config_allows\([^{]+\{\s*if\s*\(\$recipe\['catalog_key'\]\s*===\s*'fix_restart_overdue'\)\s*return false;/);
});
