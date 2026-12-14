'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '../..');
const read = rel => fs.readFileSync(path.join(root, rel), 'utf8').replace(/\r\n/g, '\n');
const setupFile = 'portal/lib/westy_case_setup.php';
const repairFile = 'portal/lib/westy_repair.php';
const driverFile = 'portal/lib/westy_diag_driver.php';
const adminFile = 'portal/lib/westy_admin_actions.php';
const setup = read(setupFile);
const repair = read(repairFile);
const admin = read(adminFile);

function productionPhp(dir) {
  const files = [];
  for (const entry of fs.readdirSync(path.join(root, dir), {withFileTypes: true})) {
    if (/^(?:config\.php$|network_snmp|snmp_)/i.test(entry.name)) continue;
    const rel = dir + '/' + entry.name;
    if (entry.isDirectory()) files.push(...productionPhp(rel));
    else if (entry.isFile() && entry.name.endsWith('.php')) files.push(rel);
  }
  return files;
}

function phpFunction(source, name) {
  const match = source.match(new RegExp('^( *)(?:(?:private|public|static) +)*function ' + name +
    '\\([^\\n]*\\n\\1\\{[\\s\\S]*?\\n\\1\\}', 'm'));
  assert.ok(match, 'expected the body of ' + name);
  return match[0].replace(/\/\*[\s\S]*?\*\/|\/\/[^\n]*/g, '');
}

test('only empty repair choices and a committed verification call case setup; both writers have fixed callers', () => {
  const calls = [];
  for (const file of ['portal/lib','portal/public','portal/cron','portal/resources','tools','ops'].flatMap(productionPhp)) {
    const src = read(file).replace(/\/\*[\s\S]*?\*\/|\/\/[^\n]*/g, '');
    for (const m of src.matchAll(/\b(westy_case_setup_(?:before|after)_repair|WestyCaseSetup::(?:run|plan)|westy_admin_save_setting)\b/g)) {
      if (!/\bfunction\s+$/.test(src.slice(0, m.index))) calls.push([file, m[1]]);
    }
  }
  assert.deepEqual(calls.sort(), [
    [driverFile,'westy_case_setup_before_repair'],
    [repairFile,'westy_case_setup_before_repair'], [repairFile,'westy_case_setup_after_repair'],
    [setupFile,'WestyCaseSetup::run'], [setupFile,'WestyCaseSetup::run'],
    [adminFile,'westy_admin_save_setting'], [setupFile,'westy_admin_save_setting'],
  ].sort());
  assert.match(repair, /\$choices=westy_repair_choices\(\$pdo,\$w\);\s*if \(!\$choices\) \{\s*require_once __DIR__\.'\/westy_case_setup.php';\s*return westy_case_setup_before_repair\(\$pdo, \$session, \$w\);\s*\}/);
  const poll = phpFunction(read(driverFile),'diag_poll_step_scoped');
  assert.match(poll, /if \(\$adaptiveOwns && \$workflow && \$queueItem[\s\S]*?\$choices=westy_repair_choices\(\$pdo, \$workflow, recordRefusals: false\);\s*if \(!\$exec && !\$choices\) \{\s*require_once [^;]+;\s*if \(westy_case_setup_before_repair\(\$pdo, \$session, \$workflow\)\) return null;/);
  assert.match(setup, /function westy_case_setup_before_repair\(PDO \$pdo, array \$session, array \$workflow\)/);
  assert.match(phpFunction(setup,'westy_case_setup_before_repair'), /WestyCaseSetup::run\(\$pdo, \$session, \$workflow\)/);
  assert.match(phpFunction(setup,'westy_case_setup_after_repair'), /function westy_case_setup_after_repair\(PDO \$pdo, array \$workflow\)[\s\S]+WestyCaseSetup::run\(\$pdo, null, \$workflow\)/);
  assert.match(phpFunction(repair,'westy_repair_reconcile'), /if \(!\$callerTransaction && !\$pdo->inTransaction\(\) && \$previousState !== 'verified' && \(\$result\['state'\] \?\? null\) === 'verified'\)[\s\S]+westy_case_setup_after_repair\(\$pdo, \$w\)/);
  assert.match(phpFunction(admin,'westy_admin_action_run'), /\bwesty_admin_save_setting\(/);
  assert.match(phpFunction(setup.slice(setup.indexOf('final class WestyCaseSetup')),'run'), /\bwesty_admin_save_setting\(/);
});

test('registered service verdicts take precedence over setup, recipe-first and provider retries', () => {
  const driver = read(driverFile);
  const poll = phpFunction(driver, 'diag_poll_step_scoped');
  const serviceRoute = poll.match(/if \(westy_case_check_rule\(\$pdo,\$linked\)!==null\) \{[^}]*return diag_advance_scoped\([^;]+;/);
  assert.ok(serviceRoute, 'the service route owns the poll');
  for (const call of ['westy_repair_step(', 'westy_case_setup_before_repair(', 'westy_repair_first(']) {
    assert.ok(poll.indexOf(call) > serviceRoute.index, 'service route returns before ' + call);
  }
  const advance = phpFunction(driver, 'diag_advance_scoped');
  const rule = advance.indexOf('westy_case_check_rule(');
  assert.ok(rule >= 0 && rule < advance.indexOf('westy_diag_infra_retry_at('), 'resolve the case rule before applying provider backoff');
  const disposition = advance.indexOf('westy_case_escalate_check(');
  assert.ok(advance.indexOf('westy_case_close_no_action(') >= 0 && advance.indexOf('westy_case_close_no_action(') < disposition);
  assert.ok(disposition >= 0 && disposition < advance.indexOf('westy_adaptive_plan(') && disposition < advance.indexOf("ai_staff_complete($pdo,'planner'"));
  const step = phpFunction(repair, 'westy_repair_step');
  const proof = step.indexOf('westy_repair_update_target(');
  for (const call of ['automation_dispatch_candidate(', 'westy_case_setup_before_repair(', 'westy_queue_recipe_proposal(']) {
    assert.ok(proof >= 0 && proof < step.indexOf(call), 'even a preselected repair requires service evidence before ' + call);
  }
});

test('case setup depends on the page helpers retaining their ambiguous database failure messages', () => {
  for (const [file, fn, message] of [
    ['automation.php','automation_v2_save_input','Pick a script.'],
    ['scripts.php','mp_set_row_enabled','Update failed.'],
    ['scripts.php','mp_classify_toggle','Update failed.'],
  ]) {
    assert.ok(phpFunction(read('portal/lib/' + file),fn).includes("'error' => '" + message + "'"),
      'WestyCaseSetup needs ' + fn + ' to return "' + message + '" to roll back without a marker');
    assert.ok(setup.includes("$e->getMessage() === '" + message + "'"));
  }
});

test('the normal queue and workflow drivers enforce their time limits before another setup tick', () => {
  assert.match(read('portal/lib/westy_queue_policy.php'), /const WESTY_QUEUE_ITEM_SECONDS = 7200;/);
  const queue = phpFunction(read('portal/lib/westy_alert_queue.php'),'westy_queue_tick_scoped');
  assert.match(queue, /strtotime\(\$item\['started_at'\][^\n]+>WESTY_QUEUE_ITEM_SECONDS\)\s*\{[^}]+status='draining',reason='time_limit'[^}]+return;\s*\}[\s\S]+diag_poll_step\(/);
  const cron = read('portal/cron/westy_workflow.php');
  assert.match(cron, /strtotime\(\$session\['created_at'\][^\n]+> 7200[^\n]+\['active','awaiting_approval'\][^\n]+\{\s*westy_diag_session_close\([^;]+;\s*\$session = westy_diag_session_get\([^;]+;\s*\}\s*diag_poll_step\(/);
});

test('CI runs the five case setup MySQL modes directly on the checkout', () => {
  const workflow = read('.github/workflows/ci.yml');
  const block = workflow.slice(workflow.indexOf('          php portal/tests/westy_admin_actions_mysql_test.php\n'),
    workflow.indexOf('          php portal/tests/westy_admin_enable_mysql_test.php --standing\n'));
  assert.deepEqual(block.trimEnd().split('\n'), ['          php portal/tests/westy_admin_actions_mysql_test.php',
    ...['chain','adaptive','stops','rollback','race'].map(mode => '          php portal/tests/westy_case_setup_mysql_test.php ' + mode + ' --standing')]);
});

test('the closed step map uses the settings catalog and its existing writer only', () => {
  const actions = [...setup.matchAll(/self::(\w+)\s*=>\s*'(\w+)'/g)].map(m => m.slice(1,3));
  assert.deepEqual(actions, [['Import','catalog_import'],['Create','automation_create'],['Enable','automation_enable'],['Monitor','policy_monitor_add']]);
  const executors = ['westy_admin_import','westy_admin_save_rule','westy_admin_enable','westy_admin_monitor'];
  for (const [i,[,key]] of actions.entries()) {
    assert.match(admin, new RegExp("'" + key + "'=>\\[[^\\n]*'" + executors[i] + "'"));
  }
  assert.match(setup, /\$action = westy_admin_actions\(\)\[\$step->action\(\)\]/);
  assert.match(setup, /\$args = \$action\['validator'\]\(\$next\['args'\], true\)[\s\S]*?westy_admin_context\(\$pdo, \$action\['key'\], \$args, \$discovered\)[\s\S]*?westy_admin_save_setting\(/);
  assert.match(phpFunction(setup,'run'), /\$ctx = westy_admin_context\([^;]+;\s*if \(\$monitor\)\s*\{\s*self::checkMonitorTarget\(\$current, \$next\['args'\], \$ctx\);[\s\S]+westy_admin_save_setting\(/);
  assert.doesNotMatch(setup, /automation_approval_(?:record|guarded)\w*|automation_approval_decisions|automation_standing_set\w*|policy_admin_(?:assign|create)\w*|\b(?:DELETE|INSERT\s+INTO|UPDATE\s+\w+\s+SET|REPLACE\s+INTO)\b/i);
  assert.doesNotMatch(setup, /\b(?:westy_admin_(?:chat|import|save_rule|enable|monitor|disable|recipe)|automation_(?:save|set_enabled|enable_locked)|schedule_\w+|script_import\w*|policy_admin_\w+|call_user_func\w*|eval)\s*\(|\['executor'\]\s*\(/);
  const includes = [...setup.matchAll(/require_once\s+__DIR__\.'\/([^']+)'/g)].map(m => m[1]);
  assert.deepEqual(includes, ['westy_admin_actions.php','ai_staff.php','policy_admin.php','westy_case_log.php','westy_routes.php']);
});

test('setup enforces the C1 capabilities and repair authority refuses overdue restarts outright', () => {
  const authority = phpFunction(repair, 'westy_repair_authority');
  const a = authority.replace(/\s+/g,'').replaceAll("$recipe['catalog_key']", '$key');
  const s = phpFunction(setup, 'authority').replace(/\s+/g,'');
  const keys = src => [...src.matchAll(/westy_policy_allows\(\$pdo,'([^']+)'\)/g)].map(m => m[1]);
  const shared = ['temporary_cleanup', 'print_repair', 'low_risk_actions'];
  assert.deepEqual(keys(s), ['temporary_cleanup', ...shared]);
  assert.deepEqual(keys(a), ['component_cleanup', 'temporary_cleanup', ...shared]);
  assert.match(s, /mp_catalog_data_drive_letter\(\$key\)!==null&&!westy_policy_allows\(\$pdo,'temporary_cleanup'\)/);
  assert.match(a, /\$drive=mp_catalog_data_drive_letter\(\$key\);if\(\$drive!==null\)\{[^{}]*\|\|!westy_policy_allows\(\$pdo,'temporary_cleanup'\)\)returnfalse;/);
  assert.match(a, /if\(\$key==='fix_restart_overdue'\)returnfalse;/);
  assert.match(a, /if\(\$key==='fix_component_cleanup_low_disk'\)\{[^{}]*\|\|!westy_policy_allows\(\$pdo,'component_cleanup'\)\)returnfalse;/);
  assert.match(phpFunction(setup, 'recipe'), /return \(\$recipe\['action_class'\] \?\? null\) === 'C1' && !westy_route_diagnose_only\(\$rule\) \? \$recipe : null;/);
  assert.match(s, /\|\|!\$recipe\|\|\$recipe\['action_class'\]!=='C1'\|\|!westy_repair_recipe_enabled\([^;{}]*\)\)\{thrownewWestySettingsRefused\('recipe_unavailable',/);
  assert.match(a, /\$service=mp_catalog_restart_service_name\(\$key\)/);
  assert.ok(a.includes("$deviceWide=isset(MP_DEVICE_WIDE_HELPERS[$al['rule_key']]);"));
  const repairPredicates = a.replaceAll('$service!==null', 'mp_catalog_restart_service_name($key)!==null')
    .replace('||$deviceWide)', '||in_array($key,MP_DEVICE_WIDE_HELPERS,true))');
  for (const src of [repairPredicates,s]) {
    assert.match(src, /\$key==='maint_clear_temp'&&\(?\!westy_policy_allows\(\$pdo,'temporary_cleanup'\)/);
    assert.match(src, /in_array\(\$key,\['fix_restart_spooler','maint_clear_print_queue'\],true\)&&!westy_policy_allows\(\$pdo,'print_repair'\)/);
    assert.match(src, /\(mp_catalog_restart_service_name\(\$key\)!==null\|\|\$key==='sec_defender_update_sigs'\|\|in_array\(\$key,MP_DEVICE_WIDE_HELPERS,true\)\)&&!westy_policy_allows\(\$pdo,'low_risk_actions'\)/);
  }
});
