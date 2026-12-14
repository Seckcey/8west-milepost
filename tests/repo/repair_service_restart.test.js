const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const {createHash} = require('node:crypto');
const {execFileSync} = require('node:child_process');
const services = require('./repair_service_catalog')();
const read = path => fs.readFileSync(path, 'utf8');

test('the two service identities and rendered Git bytes are closed', () => {
  assert.deepEqual(services.map(({body, ...identity}) => identity), [
    {name:'Audiosrv', key:'fix_restart_audiosrv', label:'Windows Audio', symptom:'sound'},
    {name:'WSearch', key:'fix_restart_wsearch', label:'Windows Search', symptom:'search'},
  ]);
  const pins = {
    Audiosrv:'e8f1aa4f78767e4052cc952f32a166769f5d7621cb58c5b629870a93d9f5437c',
    WSearch:'365170abc239fdafa17e28ed665abf1d2217351d54f141f8dfd11bf20b10435f',
  };
  const renderer = read('portal/lib/script_catalog.php').split('function mp_catalog_service_restart_body(')[1].split('$template =')[0];
  for (const [field, pattern] of [['name','[A-Za-z]{1,32}'],['label','[A-Za-z ]{1,40}']]) {
    assert.ok(renderer.includes("!preg_match('/\\A" + pattern + "\\z/', $" + field + ")"));
  }
  for (const {name,body} of services) {
    assert.doesNotMatch(body, /__\w+__|\{\{|\$args\b|param/i);
    assert.equal(createHash('sha256').update(body).digest('hex'), pins[name]);
  }
});

test('only the three service restarts and exact update-service, overdue, whole-computer helper and data-drive repairs may observe a resolved alert after delivery', () => {
  const registry = read('portal/lib/repair_recipes.php').split('function westy_repair_recipe(')[0];
  const literals = [...registry.matchAll(/'([^']+)'\s*=>\s*\[([^[\]]*)\]/g)]
    .filter(([, , fields]) => /'value_kind'\s*=>\s*'service'/.test(fields)).map(m => m[1]);
  assert.match(registry, /foreach \(MP_RESTART_SERVICES as \$name=>\$entry\) \{\s*\$recipes\['svc_running:'\.\$name\]=\[[\s\S]*?'value_kind'=>'service'\];\s*\}/);
  assert.equal([...registry.matchAll(/'value_kind'\s*=>\s*'service'/g)].length, 2);
  assert.deepEqual([...literals, ...services.map(s => 'svc_running:' + s.name)].sort(),
    ['svc_running:Audiosrv','svc_running:Spooler','svc_running:WSearch']);
  const receipt = read('portal/lib/repair_execution.php');
  assert.match(receipt, /return repair_execution_check_authority\(\$pdo,\$r,\$job,\$agent,\$reservationRun,\$printDeliveryAt,null,\$standingUse\);/);
  const repair = read('portal/lib/westy_repair.php');
  assert.ok(repair.replace(/\s+/g, ' ').includes(
    "if ($e['lineage_valid'] && $e['alert_status']==='resolved' && $e['job_status']==='done' "
    + "&& ((westy_repair_recipe($e['rule_key'])['value_kind']??null)==='service' "
    + "|| ($job && (mp_catalog_window_restart($e['rule_key'], $job['payload']) "
    + "|| mp_catalog_update_service($e['rule_key'], $job['payload']) "
    + "|| mp_catalog_device_wide_helper($e['rule_key'], $job['payload']) "
    + "|| mp_catalog_data_drive_cleanup($e['rule_key'], $job['payload'])))) "
    + "&& westy_queue_item_for_session($pdo,(int)$w['session_id'])!==null)"));
  const queue = read('portal/lib/westy_alert_queue.php');
  assert.ok(queue.includes("$deviceWide = mp_catalog_device_wide_helper($item['rule_key'], $job['payload']);"));
  assert.ok(queue.includes("BINARY a.metric_key=? AND LENGTH(COALESCE(a.instance,''))=0 AND LENGTH(o.trigger_instance)=0"));
  assert.ok(queue.includes("mp_catalog_device_wide_metric($item['rule_key'])"));
  assert.ok(queue.includes("BINARY a.rule_key=? AND a.status='resolved'") && queue.includes("$job['id'],$item['rule_key']"));
  assert.ok(queue.replace(/\s+/g, ' ').includes(
    "if (($recipe['value_kind'] ?? null) !== 'service' && !mp_catalog_window_restart($item['rule_key'], $job['payload']) "
    + "&& !mp_catalog_update_service($item['rule_key'], $job['payload']) && !$deviceWide && !mp_catalog_data_drive_cleanup($item['rule_key'], $job['payload'])) return false;"));
  const catalog = read('portal/lib/script_catalog.php');
  const windowRule = catalog.split('function mp_catalog_window_restart(')[1].split('\n}')[0];
  assert.ok(windowRule.includes("if ($rule !== 'custom_restart_overdue_days:Windows') return false;"));
  assert.ok(windowRule.includes("['fix_restart_overdue']") && windowRule.includes('return hash_equals($reviewed, $body);'));
  const helperRule = catalog.split('function mp_catalog_device_wide_helper(')[1].split('\n}')[0];
  const helpers = catalog.match(/const MP_DEVICE_WIDE_HELPERS = \[([\s\S]*?)\];/)[1];
  assert.deepEqual([...helpers.matchAll(/'([^']+)'\s*=>\s*'([^']+)'/g)].map(pair => pair.slice(1)),
    [['mem','maint_memory_helper_restart'],['cpu','maint_cpu_helper_restart'],
     ['baseline:mem','maint_memory_helper_baseline'],['baseline:cpu','maint_cpu_helper_baseline']]);
  assert.ok(helperRule.includes('if (!isset(MP_DEVICE_WIDE_HELPERS[$rule])) return false;')
    && helperRule.includes("$reviewed[$rule] ??= array_column(mp_builtin_script_catalog(), 'body', 'key')[MP_DEVICE_WIDE_HELPERS[$rule]];")
    && helperRule.includes('return hash_equals($reviewed[$rule], $body);'));
  const disabledRestart = "if ($recipe['catalog_key'] === 'fix_restart_overdue') return false;";
  assert.ok(read('portal/lib/repair_recipes.php').includes(disabledRestart));
  assert.ok(repair.includes(disabledRestart));
  assert.ok(read('portal/lib/automation_dispatch.php').includes("if ($restart) return ['ok'=>false,'reason'=>'safety_blocked'];"));
  // Removing either independent capability check has to fail even though the other still refuses.
  assert.match(read('portal/lib/repair_recipes.php').split('function westy_repair_recipe_enabled(')[1],
    /if\(mp_catalog_restart_service_name\(\$recipe\['catalog_key'\]\)!==null\)return westy_policy_allows\(\$pdo,'low_risk_actions'\)/);
  assert.match(repair, /\$service=mp_catalog_restart_service_name\(\$recipe\['catalog_key'\]\);/);
  assert.ok(repair.includes("$deviceWide = isset(MP_DEVICE_WIDE_HELPERS[$al['rule_key']]);"));
  assert.match(repair, /if\(\(\$service!==null \|\| \$recipe\['catalog_key'\]==='sec_defender_update_sigs' \|\| \$deviceWide\)&&!westy_policy_allows\(\$pdo,'low_risk_actions'\)\)return false/);
  const dispatch = read('portal/lib/automation_dispatch.php');
  assert.match(dispatch, /mp_catalog_restart_service_name\(\$key\)!==null \|\| mp_catalog_data_drive_letter\(\$key\)!==null/);
  assert.match(dispatch, /in_array\(\$key,MP_DEVICE_WIDE_HELPERS,true\)/);
  assert.match(dispatch, /\$sessionId===null && \$caseRequired && !automation_westy_session_only\(\$ctx\['script'\],\$al,\$isV2\)\) return \['ok'=>false,'reason'=>'safety_blocked'\]/);
  const refusal = dispatch.indexOf("return ['ok'=>false,'reason'=>'westy_only']", dispatch.indexOf('if ($sessionId===null && $caseRequired) {'));
  assert.ok(refusal > dispatch.indexOf('repair_execution_assert_idle($pdo,') && refusal < dispatch.indexOf('if ($preview) return'), 'matching case-only scripts still refuse before preview and reservation');
});

test('whole Windows service bodies accept only exact commands and literal targets', () => {
  const cases = [];
  for (const {name,body} of services) {
    const start = 'Start-Service -Name ' + name + ' -ErrorAction Stop -WarningAction SilentlyContinue';
    const restart = start.replace('Start-Service', 'Restart-Service');
    cases.push({name,body,label:name,expected:true});
    const reject = (label,candidate) => cases.push({name,body:candidate,label:name + ' ' + label,expected:false});
    for (const plant of ['Stop-Service -Name ' + name, 'Set-Service -Name ' + name + ' -StartupType Manual',
      'sc.exe config x','net stop x','& $x','iex x','param([string]$x)','$args[0]',
      'Get-Service -Name ' + name + ' > x',start,'Get-Date','Get-Service -Name ' + name + ' -OutVariable x',
      'Get-Service -Name ' + name + ' | Stop-Service', '$service.Stop()', "[Diagnostics.Process]::Start('x')",
      '{ Stop-Service x }.Invoke()']) {
      reject(plant, plant + '\n' + body);
    }
    for (const target of ['BITS','wuauserv','$service','$prestate.name']) {
      reject(target,body.replace(start,start.replace('-Name ' + name,'-Name ' + target)));
    }
    reject('Force',body.replace(restart,restart + ' -Force'));
    reject('explicit Force true',body.replace(restart,restart + ' -Force:$true'));
    reject('second target in name list',body.replace(start,start.replace(name,name + ',BITS')));
    reject('positional and named targets',body.replace(start,start.replace('-Name ' + name,name + ' -Name BITS')));
    reject('mutating pipeline',body.replace(restart,'Get-Service -Name ' + name + ' -ErrorAction Stop | ' + restart));
    reject('DisplayName',body.replace(start,start.replace('-Name','-DisplayName')));
    reject('InputObject',body.replace(start,'Start-Service -InputObject $service'));
    reject('missing start',body.replace(start,''));
    reject('duplicate restart',body + '\n' + restart);
  }
  const windows = process.platform === 'win32';
  const result = execFileSync(windows ? 'powershell.exe' : 'pwsh',
    ['-NoProfile','-NonInteractive',...(windows ? ['-ExecutionPolicy','RemoteSigned'] : []),'-File','tests/repo/repair_service_restart_guard.ps1'],
    {input:JSON.stringify(cases),encoding:'utf8'});
  assert.equal(result.trim(),'All service controls passed');
});
