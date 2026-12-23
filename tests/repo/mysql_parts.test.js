'use strict';
// The database suites run in parts, one runner each. Every suite is in exactly one part, and the
// check GitHub requires ("MySQL tests") is green only when every part is.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const REPO_ROOT = path.join(__dirname, '..', '..');
const CI = fs.readFileSync(path.join(REPO_ROOT, '.github/workflows/ci.yml'), 'utf8').replace(/\r\n/g, '\n');
const jobs = Object.fromEntries(CI.split('\njobs:\n')[1].split(/^(?=  [\w-]+:[ \t]*$)/m)
  .filter(text => /^  [\w-]+:/.test(text)).map(text => [text.match(/^  ([\w-]+):/)[1], text]));
const steps = jobs.mysql.split(/^      - /m).slice(1);

/** Every PHP call of a step with its arguments, one entry for each round of a `for` loop. */
function calls(step) {
  const found = [];
  let loop = null;
  for (const text of step.replace(/\\\n\s*/g, ' ').split('\n')) {
    const line = text.replace(/(^|\s)#.*$/, '');
    const start = line.match(/^\s*for (\w+) in (.+); do$/);
    if (start) { loop = { name: start[1], values: start[2].split(' ') }; continue; }
    if (/^\s*done$/.test(line)) { loop = null; continue; }
    const call = line.match(/\bphp ("?(?:portal|tools)\/.+)$/);
    if (!call) continue;
    for (const value of loop ? loop.values : ['']) {
      const command = loop ? line.replaceAll('${' + loop.name + '}', value).replaceAll('$' + loop.name, value) : line;
      found.push(command.trim().replace(/^run: /, '').replace(/"([^"\s]*)"/g, '$1').replace(/\s+/g, ' '));
    }
  }
  return found;
}

const parts = jobs.mysql.match(/\n        part: \[([\d, ]+)\]\n/)[1].split(', ').map(Number);
const partOf = step => Number(step.match(/\n        if: (?:matrix\.part == (\d+)|\$\{\{ !cancelled\(\) && matrix\.part == (\d+) \}\})\n/)?.slice(1).find(Boolean));
const suites = steps.flatMap(step => calls(step).map(command => ({ command, part: partOf(step) })));

// Every *_mysql_test.php and *_db_test.php file is called once and plainly, except for these.
// In no job today:
const NOT_IN_CI = ['desktop_sessions_mysql_test', 'enroll_refusals_mysql_test', 'key_change_job_hold_mysql_test', 'westy_fresh_msp_mysql_test'];
// What the file names cannot tell: the suites with other names, and every call of a suite that is
// called more than once or with arguments, settings or another account.
const LEGACY = 'MILEPOST_TEST_LEGACY_PORTAL=$legacy_root/portal ';
const SNMP = 'sudo --preserve-env=' + ['HOST', 'PORT', 'USER', 'PASS', 'NAME', 'ALLOW_DROP'].map(name => 'MILEPOST_TEST_DB_' + name).join() + ' ';
const each = (file, args) => args.map(arg => ('php portal/tests/' + file + '.php ' + arg).trim());
const PINNED = [
  'sudo --preserve-env=CUSTOMER_SIGNUP_TEST_DSN,CUSTOMER_SIGNUP_TEST_PASS php portal/tests/customer_signup_db_test.php',
  'timeout --kill-after=10s 120s php portal/tests/frontera_tunnel_heartbeat_mysql_test.php',
  'MP_EIA_MYSQL=YES php portal/tests/employee_invitation_authority_test.php',
  'MP_HARDWARE_MYSQL=YES php portal/tests/westy_hardware_test.php',
  ...['customer_mobile_test', 'install_cleanup_report_test', 'endpoint_shell_policy_test', 'endpoint_terminal_policy_test',
    'endpoint_terminal_material_test', 'westy_adaptive_test', 'execution_review_page_test'].flatMap(file => each(file, [''])),
  ...['customer_device_operations_mysql_test', 'customer_access_mysql_test', 'customer_access_migration_mysql_test',
    'customer_workspace_mysql_test', 'customer_workspace_restore_test'].flatMap(file => each(file, [''])).map(call => LEGACY + call),
  ...['utf8mb4_unicode_ci', 'utf8mb4_0900_ai_ci'].map(collation =>
    LEGACY + 'MILEPOST_TEST_ACCESS_DB_COLLATION=' + collation + ' php portal/tests/customer_access_collation_mysql_test.php'),
  ...['snmp_collector_move_db_test', 'snmp_ongoing_extras_db_test'].flatMap(file => each(file, [''])).map(call => SNMP + call),
  ...each('repair_execution_mysql_test', ['', '--standing-empty', '--standing-off']),
  ...each('repair_print_queue_mysql_test', ['', '--auto', '--card-verify']),
  ...each('repair_rollback_mysql_test', ['', '--standing-empty', '--standing-off', '--standing', '--policy-queue', '--policy-queue --card-approved']),
  ...each('westy_case_setup_mysql_test', ['chain', 'adaptive', 'stops', 'rollback', 'race'].map(mode => mode + ' --standing')),
  ...each('westy_admin_enable_mysql_test', ['--standing', '--standing --claim-first']),
  ...each('automation_standing_dispatch_mysql_test', ['reject-dispatch', 'dispatch-reject', 'lower-dispatch', 'dispatch-lower'].map(order => '--standing ' + order)),
  ...each('automation_standing_claim_mysql_test', ['', '--standing-empty', '--standing-off', '--standing', '--standing --withdraw', '--standing --rejected-version', '--standing --schedule']),
];

test('every database suite in the repository is called, with its arguments', () => {
  const files = ['portal/tests', 'tools/deploy/tests'].flatMap(dir => fs.readdirSync(path.join(REPO_ROOT, dir))
    .filter(file => /_(?:mysql|db)_test\.php$/.test(file)).map(file => dir + '/' + file));
  const left = NOT_IN_CI.map(name => 'portal/tests/' + name + '.php');
  assert.deepEqual(left.filter(file => !files.includes(file)), [], 'an exception that no longer exists');
  const pinned = new Set(PINNED.map(call => call.match(/\bphp (\S+)/)[1]));
  const expected = new Set([...PINNED, ...files.filter(file => !left.includes(file) && !pinned.has(file)).map(file => 'php ' + file)]);
  const called = new Set(suites.map(suite => suite.command));
  assert.deepEqual([...expected].filter(call => !called.has(call)), [], 'missing from the mysql job');
  assert.deepEqual([...called].filter(call => !expected.has(call)), [], 'neither a plain call of a database suite nor pinned here');
});

test('the settings and conditions that a suite depends on are still there', () => {
  const jobEnv = jobs.mysql.split('\n    steps:\n')[0];
  for (const step of steps) {   // without its setting, a suite can skip itself and be green
    for (const name of (step.match(/--preserve-env=(\S+)/)?.[1] ?? '').split(',').filter(Boolean)) {
      assert.match(step + jobEnv, new RegExp('\n {6,}' + name + ': \\S'), name + ' is set');
    }
  }
  const hardware = steps.find(step => step.includes('MP_HARDWARE_MYSQL=YES'));
  assert.match(hardware, /\n        if: \$\{\{ !cancelled\(\) && /, 'the hardware evidence runs after a failure too');
});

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
  assert.doesNotMatch(result, /continue-on-error|\n {6,}(?:- )?if:/, 'the verdict has no condition of its own');
  assert.equal(result.match(/^      - /gm).length, 1);
});
