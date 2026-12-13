'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

test('run_script flashes execution refusals and rethrows unrelated errors', () => {
    const source = fs.readFileSync(path.join(__dirname, '../../portal/public/agent.php'), 'utf8');
    const branch = source.split("$action === 'run_script'")[1].split("$action === 'update_agent'")[0];
    assert.match(branch, /try\s*\{[^{}]*script_run_on_agent\([^{}]*\}\s*catch\s*\(Throwable \$e\)/);
    assert.match(branch, /\$text = repair_execution_refusal_text\(\$e, 'this script'\);\s*if \(\$text === null\) throw \$e;\s*\$_SESSION\['mp_flash'\] = \['err', \$text\]/);
});
