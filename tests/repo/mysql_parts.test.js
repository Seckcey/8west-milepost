'use strict';
// The database suites run in parts, one runner each. Every suite is in exactly one part, and the
// check GitHub requires ("MySQL tests") is green only when every part is.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const CI = fs.readFileSync(path.join(__dirname, '..', '..', '.github/workflows/ci.yml'), 'utf8').replace(/\r\n/g, '\n');
const jobs = Object.fromEntries(CI.split('\njobs:\n')[1].split(/^(?=  [\w-]+:[ \t]*$)/m)
  .filter(text => /^  [\w-]+:/.test(text)).map(text => [text.match(/^  ([\w-]+):/)[1], text]));
const steps = jobs.mysql.split(/^      - /m).slice(1);

/** Every PHP call of a step with its arguments, one entry for each round of a `for` loop. */
function calls(step) {
  const found = [];
  let loop = null;
  for (const line of step.replace(/\\\n\s*/g, ' ').split('\n')) {
    if (/^\s*#/.test(line)) continue;
    const start = line.match(/^\s*for (\w+) in (.+); do$/);
    if (start) { loop = { name: start[1], values: start[2].split(' ') }; continue; }
    if (/^\s*done$/.test(line)) { loop = null; continue; }
    const call = line.match(/\bphp ("?(?:portal|tools)\/.+)$/);
    if (!call) continue;
    for (const value of loop ? loop.values : ['']) {
      const command = loop ? line.replaceAll('${' + loop.name + '}', value).replaceAll('$' + loop.name, value) : line;
      found.push(command.trim().replace(/^run: /, '').replaceAll('"', ''));
    }
  }
  return found;
}

const parts = jobs.mysql.match(/\n        part: \[([\d, ]+)\]\n/)[1].split(', ').map(Number);
const partOf = step => Number(step.match(/\n        if: (?:matrix\.part == (\d+)|\$\{\{ !cancelled\(\) && matrix\.part == (\d+) \}\})\n/)?.slice(1).find(Boolean));
const suites = steps.flatMap(step => calls(step).map(command => ({ command, part: partOf(step) })));

test('every database suite is in exactly one part, and every part has suites', () => {
  const unread = jobs.mysql.split('\n').filter(line => /\.php\b/.test(line) && !/^\s*#|git archive|\bphp "?(?:portal|tools)\//.test(line));
  assert.deepEqual(unread, [], 'the guard reads every PHP call of the job');
  for (const { command, part } of suites) assert.ok(parts.includes(part), command + ' belongs to a part that runs');
  const commands = suites.map(suite => suite.command);
  assert.deepEqual(commands.filter((command, i) => commands.indexOf(command) !== i), [], 'no suite runs twice');
  assert.deepEqual([...new Set(suites.map(suite => suite.part))].sort(), parts, 'no part is empty');
});

test('the Linux inventory suite follows the tenancy suite whose database it uses', () => {
  const at = name => suites.findIndex(suite => suite.command === 'php portal/tests/' + name);
  const tenancy = at('tenancy_db_test.php'), linux = at('linux_inventory_db_test.php');
  assert.ok(tenancy >= 0 && linux > tenancy);
  assert.equal(suites[linux].part, suites[tenancy].part);
});

test('the required check needs every part and is never skipped', () => {
  assert.match(jobs.mysql, /\n    name: MySQL tests, part \$\{\{ matrix\.part \}\}\n/);
  assert.match(jobs.mysql, /\n      fail-fast: false\n/, 'a failed part does not stop the others');
  assert.doesNotMatch(jobs.mysql, /continue-on-error|\n    if:|\n        (?:include|exclude):/, 'no part is excused or left out');
  assert.deepEqual(Object.keys(jobs).filter(job => /\n    name: MySQL tests\n/.test(jobs[job])), ['mysql-result']);
  const result = jobs['mysql-result'];
  assert.match(result, /\n    needs: mysql\n    if: always\(\)\n/);
  assert.match(result, /\n          PARTS_RESULT: \$\{\{ needs\.mysql\.result \}\}\n/);
  assert.match(result, /\n          test "\$PARTS_RESULT" = success\n/);
  assert.doesNotMatch(result, /continue-on-error/);
});
