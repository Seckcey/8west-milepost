/** Actual pages, policy writers and setup receipts; synthetic auth/SQLite, no provider or endpoint. */
import './customer_onboarding_browser_test.mjs';
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {mkdtemp,mkdir,copyFile,cp,readFile,writeFile,rm,realpath} from 'node:fs/promises';
import {createRequire} from 'node:module';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
const require=createRequire(import.meta.url);
const {chromium}=require('playwright');
const portal=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
const parent=await realpath(os.tmpdir());
const root=await mkdtemp(path.join(parent,'mp-customer-browser-'));
const shots=process.env.MP_CUSTOMER_SCREENSHOTS||path.join(parent,'mp-customer-shots');
let server,browser; const errors=[];
const fixture=`<?php
session_start(); define('MP_ASSET_VER','fixture'); define('MP_SINGLE_TENANT_ID',1);
function e($v):string{return htmlspecialchars((string)$v,ENT_QUOTES,'UTF-8');}
require_once ${JSON.stringify(path.join(portal,'tests','page_head_standin.php'))};eval(page_head_source());   // the real page head (lib/render.php)
function enforce_https():void{}
function time_ago(?string $stamp):string{return $stamp ? '1h ago' : 'never';}
function require_login():array{return ['id'=>1,'role'=>$_SERVER['HTTP_X_FIXTURE_ROLE']??'admin'];}
function current_user():?array{return require_login();}
function json_out($data,int $code=200):void{http_response_code($code);header('Content-Type: application/json; charset=utf-8');echo json_encode($data,JSON_UNESCAPED_SLASHES);exit;}
function json_err(string $msg,int $code=400):void{json_out(['ok'=>false,'error'=>$msg],$code);}
function require_admin():array{if(($_GET['role']??'')==='tech'){http_response_code(403);exit('Admins only');}return require_login();}
function tenant_require():int{return 1;}
function cfg($key,$default=null){return ['base_url'=>'https://example.test','app_secret'=>str_repeat('x',64),'installer_delivery'=>['mode'=>'immutable']][$key]??$default;}
function mp_house_reclaim_client_row_reserved(array $r):bool{return false;}
function mp_onboarding_tutorial_default_state():array{return [];}
function csrf_token():string{return $_SESSION['csrf']='fixture-token';}
function csrf_check():void{if(($_POST['csrf']??'')!==($_SESSION['csrf']??'')){http_response_code(403);exit('CSRF');}}
function diag_lock(PDO $p,string $scope):?string{return 'fixture';}
function diag_unlock(PDO $p,?string $name):void{}
function westy_queue_active(PDO $p):?array{return null;}
function db():PDO{static $p;if($p)return $p;
$p=new PDO('sqlite:'.__DIR__.'/fixture.sqlite',null,null,[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION,PDO::ATTR_DEFAULT_FETCH_MODE=>PDO::FETCH_ASSOC]);
$p->sqliteCreateFunction('UTC_TIMESTAMP',fn()=>gmdate('Y-m-d H:i:s'));
$p->exec("CREATE TABLE IF NOT EXISTS tenants (id INTEGER PRIMARY KEY,status TEXT);
CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY,tenant_id INTEGER,role TEXT,is_active INTEGER);
CREATE TABLE IF NOT EXISTS westy_tenant_policies (tenant_id INTEGER PRIMARY KEY,revision INTEGER,capabilities_json TEXT,updated_by INTEGER,updated_at TEXT);
CREATE TABLE IF NOT EXISTS westy_automatic_intake (tenant_id INTEGER PRIMARY KEY,revision INTEGER,after_alert_id INTEGER,stopped INTEGER,changed_by INTEGER,updated_at TEXT);
CREATE TABLE IF NOT EXISTS westy_automatic_queue_origins (tenant_id INTEGER,queue_id TEXT,policy_revision INTEGER);
CREATE TABLE IF NOT EXISTS clients (id INTEGER PRIMARY KEY,tenant_id INTEGER,name TEXT,notes TEXT);
CREATE TABLE IF NOT EXISTS agents (id INTEGER PRIMARY KEY,tenant_id INTEGER,client_id INTEGER,site_id INTEGER,group_id INTEGER,hostname TEXT,display_name TEXT,os_name TEXT,agent_version TEXT,site TEXT,last_seen_at TEXT,heartbeat_secs INTEGER,is_archived INTEGER,policy_etag TEXT);
CREATE TABLE IF NOT EXISTS inventory (agent_id INTEGER PRIMARY KEY,updated_at TEXT);
CREATE TABLE IF NOT EXISTS alert_state (agent_id INTEGER,rule_key TEXT,last_eval_at TEXT);
CREATE TABLE IF NOT EXISTS policies (id INTEGER PRIMARY KEY AUTOINCREMENT,tenant_id INTEGER,name TEXT,description TEXT,doc_json TEXT,created_by INTEGER);
CREATE TABLE IF NOT EXISTS policy_assignments (id INTEGER PRIMARY KEY AUTOINCREMENT,tenant_id INTEGER,policy_id INTEGER,scope_type TEXT,scope_id INTEGER,priority INTEGER,is_enabled INTEGER);
CREATE TABLE IF NOT EXISTS audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT,tenant_id INTEGER,agent_id INTEGER,action TEXT,detail TEXT,created_at TEXT);
CREATE TABLE IF NOT EXISTS enrollment_keys (id INTEGER PRIMARY KEY,client_id INTEGER,site TEXT,name_prefix TEXT,bundle_rustdesk INTEGER,created_at TEXT,use_count INTEGER,expires_at TEXT,is_active INTEGER);
INSERT OR IGNORE INTO tenants VALUES (1,'active'); INSERT OR IGNORE INTO users VALUES (1,1,'admin',1);
INSERT OR IGNORE INTO westy_automatic_intake VALUES (1,1,100,1,1,UTC_TIMESTAMP());
INSERT OR IGNORE INTO clients VALUES (10,1,'Example Dental',''),(20,2,'Other MSP customer','');
INSERT OR IGNORE INTO agents VALUES (1,1,10,NULL,NULL,'FRONT-DESK','Front desk','Windows 11','1.24.0','Office',UTC_TIMESTAMP(),60,0,NULL);
INSERT OR IGNORE INTO inventory VALUES (1,datetime(UTC_TIMESTAMP(),'-5 hours'));
INSERT OR IGNORE INTO enrollment_keys VALUES (101,10,'Office','',0,'2026-09-01 12:00:00',1,NULL,1);
INSERT OR IGNORE INTO enrollment_keys VALUES (102,10,'Annex','',0,'2026-09-01 12:00:00',0,NULL,1);
INSERT OR IGNORE INTO audit_log VALUES (1,1,1,'enrollment_receipt','v1 key=101 client=10','2026-09-01 12:00:00');");
foreach ([[100,'global',null,['thresholds'=>['cpu'=>['warning'=>80,'critical'=>94], 'disk_free_gb'=>['enabled'=>false]]]],
          [101,'client',10,['thresholds'=>['cpu'=>['warning'=>75,'critical'=>91]]]]] as [$id,$scope,$scopeId,$doc]) {
 $p->prepare('INSERT OR IGNORE INTO policies VALUES (?,1,?,?,?,1)')->execute([$id,'Example policy '.$id,'',json_encode($doc)]);
 $p->prepare('INSERT OR IGNORE INTO policy_assignments VALUES (?,1,?,?,?,?,1)')->execute([$id,$id,$scope,$scopeId,100]);
}
return $p;}
function tenant_prepare(PDO $p,string $sql,?int $tid=null):PDOStatement{return $p->prepare(str_replace(' FOR UPDATE','',$sql));}
function tenant_query(PDO $p,string $sql,array $args=[]):PDOStatement{$q=tenant_prepare($p,$sql);$q->execute($args);return $q;}
function mp_active_tenant_write(PDO $p,int $tid,callable $f){$own=!$p->inTransaction();if($own)$p->beginTransaction();try{$result=$f($p);if($own)$p->commit();return $result;}catch(Throwable $e){if($own)$p->rollBack();throw $e;}}
function mp_audit_write(PDO $p,?int $tid,?int $uid,?int $aid,string $action,string $detail='',?string $ip=null,bool $required=false):void{$p->prepare('INSERT INTO audit_log (tenant_id,agent_id,action,detail,created_at) VALUES (?,?,?,?,UTC_TIMESTAMP())')->execute([$tid,$aid,$action,$detail]);}
function layout_header($title,$user=null,...$rest):void{
  // A secret-bearing page (the second of these) gets the policy the real shell sends, so the browser
  // enforces what the page may connect to. The one address step 3 names comes from the real function
  // (lib/poll_source.php is cut from the real lib/render.php below); this fixture is served from 127.0.0.1:18984.
  if(($rest[1]??false)===true){require_once __DIR__.'/poll_source.php';
    $own=is_string($rest[3]??false)?mp_sensitive_poll_source($rest[3],'http://127.0.0.1:18984',(string)($_SERVER['HTTP_HOST']??''),false):'';
    header("Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src ".($own!==''?$own:((($rest[3]??false)===true)?"'self'":"'none'"))."; frame-ancestors 'none'; base-uri 'self'; form-action 'self'");}
  echo '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>'.e($title).'</title><link rel="stylesheet" href="assets/w365/w365.css"><link rel="stylesheet" href="assets/css/app.css"><link rel="stylesheet" href="assets/css/experience.css"></head><body style="display:block"><main class="container" style="width:100%;max-width:1200px;margin:auto;padding:24px">';}
function layout_footer():void{echo '</main></body></html>';}
function ai_assistant_approval_state():array{return ['state'=>'stale','source'=>'approval_history'];}
`;
try {
  await mkdir(path.join(root,'lib')); await mkdir(path.join(root,'public')); await mkdir(shots,{recursive:true});
  await cp(path.join(portal,'lib'),path.join(root,'lib'),{recursive:true});
  await cp(path.join(portal,'resources','help'),path.join(root,'resources','help'),{recursive:true});
  await writeFile(path.join(root,'lib','fixture.php'),fixture);
  for(const name of ['render','bootstrap','tenancy','managed_customer','onboarding','westy_diag_driver']) await writeFile(path.join(root,'lib',name+'.php'),"<?php require_once __DIR__.'/fixture.php';");
  for(const name of ['customer_monitoring','deploy','setup_status','westy_settings']) await copyFile(path.join(portal,'public',name+'.php'),path.join(root,'public',name+'.php'));
  await cp(path.join(portal,'public','assets'),path.join(root,'public','assets'),{recursive:true});
  // Step 3 of Add a computer draws its "It didn't show up?" help from this view.
  await mkdir(path.join(root,'resources','views'),{recursive:true});
  await copyFile(path.join(portal,'resources','views','setup_not_showing.php'),path.join(root,'resources','views','setup_not_showing.php'));
  // The real rule for the one address a secret-bearing page may ask, cut out of the real shell.
  const realShell=(await readFile(path.join(portal,'lib','render.php'),'utf8')).replace(/\r\n/g,'\n');
  const pollRule=realShell.slice(realShell.indexOf('/** The read-only status addresses'),realShell.indexOf('function layout_header('));
  assert.ok(pollRule.includes('const MP_SENSITIVE_POLL_ENDPOINTS') && pollRule.includes('function mp_sensitive_poll_source('),'the rule was found in the real shell');
  await writeFile(path.join(root,'lib','poll_source.php'),'<?php\n'+pollRule);
  // Test-only: a computer arrives through setup link 102 (to=1), has enrolled but not checked in (to=2),
  // or has not arrived yet (to=0). Made-up names.
  await writeFile(path.join(root,'public','__arrive.php'),`<?php require __DIR__.'/../lib/fixture.php'; require __DIR__.'/../lib/enrollment_evidence.php';
db()->exec("DELETE FROM audit_log WHERE agent_id=2"); db()->exec("DELETE FROM agents WHERE id=2");
if(in_array($_GET['to']??'',['1','2'],true)){db()->exec("INSERT INTO agents VALUES (2,1,10,NULL,NULL,'ANNEX-PC','Annex PC','Windows 11','1.24.0','Annex',".($_GET['to']==='1'?'UTC_TIMESTAMP()':'NULL').",60,0,NULL)");
db()->prepare("INSERT INTO audit_log (tenant_id,agent_id,action,detail,created_at) VALUES (1,2,'enrollment_receipt',?,datetime(UTC_TIMESTAMP(),'-5 minutes'))")->execute([mp_enrollment_receipt_detail(102,10)]);}
echo 'ok';`);
  server=spawn(process.env.MP_PHP_BINARY||'php',['-S','127.0.0.1:18984','-t',path.join(root,'public')],{stdio:['ignore','ignore','pipe']});
  let stderr=''; server.stderr.on('data',v=>stderr+=v);
  const base='http://127.0.0.1:18984';
  for(let i=0;i<50;i++){try{if((await fetch(base+'/customer_monitoring.php?id=10')).ok)break;}catch{}await new Promise(r=>setTimeout(r,100));if(i===49)throw Error(stderr);}
  browser=await chromium.launch({headless:true});
  for(const width of [1440,390]) {
    const context=await browser.newContext({viewport:{width,height:1000}}); const page=await context.newPage();
    page.on('pageerror',e=>errors.push(e.message));
    await page.goto(base+'/westy_settings.php');
    if(width===1440){
      const groups=[
        ['Look',['diagnostics','automatic_diagnostics','alert_automation','network_topology']],
        ['Updates',['automatic_updates']],
        ['Fix',['low_risk_actions','temporary_cleanup','component_cleanup','print_repair','shell_commands','file_access','system_tools']],
        ['Use the screen',['screen_read','computer_use']],
      ];
      assert.deepEqual(await page.locator('.westy-capability-group').evaluateAll(items=>items.map(item=>[
        item.querySelector('legend').textContent.trim(),Array.from(item.querySelectorAll('input[name="capabilities[]"]'),input=>input.value),
      ])),groups,'each capability appears once in its intended group');
      const keys=groups.flatMap(([,values])=>values);
      const renderedKeys=await page.locator('input[name="capabilities[]"]').evaluateAll(items=>items.map(item=>item.value));
      assert.equal(renderedKeys.length,14,'all fourteen settings are shown');
      assert.equal(new Set(renderedKeys).size,14,'each rendered capability occurs exactly once');
      assert.deepEqual(await page.locator('input[name="capabilities[]"]:checked').evaluateAll(items=>items.map(item=>item.value)),
        keys.filter(key=>!['network_topology','automatic_updates','component_cleanup'].includes(key)),'Network map, automatic updates and component cleanup start off');
      assert.equal(await page.locator('input[name="capabilities[]"][value="network_topology"]').isChecked(),false,'Network map is off by default');
      assert.equal(await page.locator('input[name="capabilities[]"][value="automatic_updates"]').isChecked(),false,'Automatic Windows and driver updates are off by default');
      const saveForm=page.locator('form').filter({has:page.getByRole('button',{name:'Save Westy settings',exact:true})});
      assert.equal(await saveForm.getAttribute('method'),'post');
      assert.equal(await saveForm.getAttribute('action'),null,'save posts to the same page');
      assert.deepEqual(await saveForm.locator('[name]').evaluateAll(items=>items.map(item=>item.name)),
        ['csrf','revision',...keys.map(()=>'capabilities[]')],'posted field names are unchanged');
      const resumeForm=page.locator('form').filter({has:page.getByRole('button',{name:'Resume alert investigation',exact:true})});
      assert.deepEqual(await resumeForm.locator('[name]').evaluateAll(items=>items.map(item=>[item.name,item.type])),
        [['csrf','hidden'],['action','hidden'],['revision','hidden']],'resume fields stay unchanged');
      assert.equal(await resumeForm.locator('[name="action"]').inputValue(),'resume');
      assert.ok(await page.getByRole('heading',{name:'Alert investigation is stopped'}).isVisible());
    }
    for(const box of await page.locator('input[name="capabilities[]"]').all())await box.check();
    await page.getByLabel('Print-service repair',{exact:true}).uncheck();
    await page.getByRole('button',{name:'Save Westy settings',exact:true}).click();
    await page.getByRole('status').filter({hasText:'Westy settings saved'}).waitFor();
    assert.equal(await page.getByLabel('Print-service repair',{exact:true}).isChecked(),false,'restriction persists');
    assert.match(await page.locator('body').innerText(),/Westy always asks before deleting, restarting or doing anything it can't prove is safe/);
    assert.equal(await page.getByRole('link',{name:'Open AI settings'}).getAttribute('href'),'https://id.8westit.com/ai-settings.php');
    assert.equal(await page.getByRole('link',{name:'Review current assistant configuration'}).getAttribute('href'),'automation_approvals.php?focus=assistant#assistant','stale explicit review has an actionable current configuration path');
    if(width===1440){
      assert.ok(await page.getByRole('heading',{name:'Alert investigation is stopped'}).isVisible(),'unrelated save preserves Stop');
      await page.getByRole('button',{name:'Resume alert investigation',exact:true}).click();
      await page.getByRole('status').filter({hasText:'Automatic alert investigation resumed'}).waitFor();
      assert.equal(await page.getByRole('button',{name:'Resume alert investigation',exact:true}).count(),0);
    }
    assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),'Westy settings fit viewport');
    assert.ok(await page.locator('main').evaluate(el=>el.getBoundingClientRect().width)>width*.65,'settings use the available content width');
    await page.screenshot({path:path.join(shots,'westy-settings-'+width+'.png'),fullPage:true});
    // S3: a technician opens this page to reach the AI staff Stop button, and still cannot change a setting.
    const outsider=await context.request.get(base+'/westy_settings.php',{headers:{'X-Fixture-Role':'client'}});
    assert.equal(outsider.status(),403,'settings refuse anyone who is not MSP staff');
    assert.equal(await outsider.text(),'MSP staff access is required.');
    assert.equal((await context.request.get(base+'/westy_settings.php',{headers:{'X-Fixture-Role':'tech'}})).status(),200,'a technician can open the page');
    assert.equal((await context.request.post(base+'/westy_settings.php',{headers:{'X-Fixture-Role':'tech'},form:{csrf:'wrong',revision:'1'}})).status(),403,'settings refuse a technician POST without the token');
    const refusedPost=await context.request.post(base+'/westy_settings.php',{headers:{'X-Fixture-Role':'tech'},form:{csrf:'fixture-token',revision:'1','capabilities[]':'print_spooler_repair'}});
    const refusedBody=await refusedPost.text();
    assert.match(refusedBody,/An MSP administrator manages these settings\./,'a technician POST with a good token is still refused by role');
    assert.doesNotMatch(refusedBody,/Westy settings saved/,'a refused technician POST saves nothing');
    await page.reload();
    assert.equal(await page.getByLabel('Print-service repair',{exact:true}).isChecked(),false,'the refused technician POST changed no setting');
    assert.equal((await context.request.post(base+'/westy_settings.php',{form:{csrf:'wrong',revision:'1'}})).status(),403,'settings refuse invalid CSRF');
    await page.goto(base+'/customer_monitoring.php?id=10');
    assert.equal(await page.title(),'Monitoring settings');
    assert.ok(await page.getByRole('heading',{name:'Monitoring settings',exact:true}).isVisible(),'named as its tab in the client row is');
    assert.ok(await page.getByRole('link',{name:'Example Dental',exact:true}).first().isVisible(),'the client leads the page in the crumb');
    assert.equal(await page.getByLabel('CPU usage (%) warning').getAttribute('placeholder'),'75, inherited','page shows the other client policy, not only the global value');
    assert.equal(await page.getByLabel('Free disk space (GB) warning').getAttribute('placeholder'),'Off, inherited','page names a globally disabled rule');
    assert.match(await page.getByRole('row').filter({hasText:'Front desk'}).getByRole('cell').nth(2).innerText(),/Recent/,'routine Windows inventory must not be labeled stale');
    await page.getByLabel('Service list',{exact:true}).selectOption('replace');
    await page.getByLabel('Service names, one per line').fill('Spooler\nExampleService');
    await page.getByLabel('CPU usage (%) warning').fill('85'); await page.getByLabel('CPU usage (%) critical').fill('95');
    await page.getByLabel('Free disk space (GB) warning').fill('20'); await page.getByLabel('Free disk space (GB) critical').fill('5');
    await page.getByRole('button',{name:'Save monitoring'}).click();
    // Same-URL navigation can commit before its response body has rendered.
    await page.getByRole('status').filter({hasText:'Monitoring settings saved'}).waitFor({state:'visible',timeout:5000});
    assert.ok(await page.getByRole('status').filter({hasText:'Monitoring settings saved'}).isVisible());
    assert.match(await page.getByRole('status').innerText(),/Threshold rules with values are now on for this client/);
    assert.equal(await page.getByLabel('Free disk space (GB) warning').inputValue(),'20');
    assert.equal(await page.getByLabel('Free disk space (GB) warning').getAttribute('placeholder'),'Off, inherited','the inherited rule remains Off while the client has saved values');
    assert.equal(await page.getByLabel('CPU usage (%) warning').inputValue(),'85');
    assert.equal(await page.getByLabel('CPU usage (%) warning').getAttribute('placeholder'),'75, inherited','saved monitoring override is excluded from its own placeholder');
    assert.match(await page.locator('body').innerText(),/Spooler, ExampleService/);
    await page.screenshot({path:path.join(shots,'monitoring-'+width+'.png'),fullPage:true});
    assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),'monitoring page overflow');
    await page.getByLabel('Service names, one per line').fill('Spooler; restart');
    await page.getByRole('button',{name:'Save monitoring'}).click();
    await page.getByRole('alert').filter({hasText:'Use service names'}).waitFor({state:'visible',timeout:5000});
    assert.ok(await page.getByRole('alert').filter({hasText:'Use service names'}).isVisible());
    assert.equal(await page.getByLabel('Service names, one per line').inputValue(),'Spooler; restart');
    await page.locator('input[name="revision"]').evaluate(input=>input.name='revision[]');
    await page.getByRole('button',{name:'Save monitoring'}).click();
    await page.getByRole('alert').filter({hasText:'Monitoring form unavailable'}).waitFor({state:'visible',timeout:5000});
    assert.ok(await page.getByRole('alert').filter({hasText:'Monitoring form unavailable'}).isVisible());
    await page.goto(base+'/customer_monitoring.php?id=10');
    for(const name of ['CPU usage (%) warning','CPU usage (%) critical','Free disk space (GB) warning','Free disk space (GB) critical']) await page.getByLabel(name).fill('');
    await page.getByRole('button',{name:'Save monitoring'}).click();
    await page.getByRole('status').filter({hasText:'Monitoring settings saved'}).waitFor({state:'visible',timeout:5000});
    assert.doesNotMatch(await page.getByRole('status').innerText(),/now on for this client/,'inherit-only save does not claim rules were enabled');
    assert.equal(await page.getByLabel('Free disk space (GB) warning').inputValue(),'');
    assert.equal(await page.getByLabel('Free disk space (GB) warning').getAttribute('placeholder'),'Off, inherited');
    await page.goto(base+'/deploy.php?resume=101');
    assert.equal(await page.title(),'Add a computer');
    assert.ok(await page.getByText('Connected and reporting',{exact:false}).isVisible());
    await page.getByRole('link',{name:'Refresh status',exact:true}).click();
    await page.getByRole('link',{name:'Front desk',exact:true}).waitFor({state:'visible',timeout:5000});
    assert.ok(await page.getByRole('link',{name:'Front desk',exact:true}).isVisible());
    await page.screenshot({path:path.join(shots,'enrollment-'+width+'.png'),fullPage:true});
    assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),'enrollment page overflow');

    // P7. The count above the list, and the Many computers tab. The tab shares the link the step already
    // shows: the one code moves into it, nothing writes the link a second time, and Download is for
    // "This computer" only.
    assert.equal((await page.locator('.setup-count').innerText()).replace(/\s+/g,' ').trim(),'1 computer so far');
    const linkShown=()=>page.evaluate(()=>{const on=name=>!document.querySelector('[data-setup-panel="'+name+'"]').hidden;
      return {codes:document.querySelectorAll('[data-qr-text]').length,
        codeIn:(document.querySelector('[data-qr-text]').closest('[data-setup-panel]')||document.body).getAttribute('data-setup-panel'),
        open:['this','another','many'].filter(on).join(','),download:!document.querySelector('[data-setup-download]').hidden,
        pressed:Array.from(document.querySelectorAll('[data-setup-target][aria-pressed="true"]')).map(b=>b.textContent).join(',')};});
    assert.deepEqual(await linkShown(),{codes:1,codeIn:'another',open:'this',download:true,pressed:'This computer'});
    await page.getByRole('button',{name:'Many computers',exact:true}).click();
    assert.deepEqual(await linkShown(),{codes:1,codeIn:'many',open:'many',download:false,pressed:'Many computers'},'the one code moves to the panel that shares the link');
    assert.ok(await page.getByText('Copy the setup link and send it to everyone who needs Milepost',{exact:true}).isVisible());
    assert.ok(await page.getByText('The link keeps working until an administrator turns it off.',{exact:false}).isVisible());
    assert.ok(await page.getByRole('button',{name:'Copy setup link',exact:true}).isVisible(),'the Copy button the step already had');
    assert.ok(await page.locator('[data-setup-panel="many"] [data-qr-text]').isVisible(),'the code is shown in the panel');
    assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),'the Many computers panel fits the width');
    await page.screenshot({path:path.join(shots,'enrollment-many-'+width+'.png'),fullPage:true});
    await page.getByRole('button',{name:'Another computer',exact:true}).click();
    assert.deepEqual(await linkShown(),{codes:1,codeIn:'another',open:'another',download:false,pressed:'Another computer'});
    await page.getByRole('button',{name:'This computer',exact:true}).click();
    assert.deepEqual(await linkShown(),{codes:1,codeIn:'another',open:'this',download:true,pressed:'This computer'});
    // Setup links: each row has one Manage menu, shut until asked for, that opens in place with the switch in it.
    const links=page.locator('details.setup-existing');
    assert.equal(await links.count(),1);
    await links.locator('> summary').click();
    assert.match(await links.locator('> summary').innerText(),/^Setup links\s+\d+$/);
    const manage=links.locator('details.setup-link-manage').first();
    assert.equal(await manage.locator('button').isVisible(),false,'the switch is behind Manage');
    await manage.locator('> summary').click();
    assert.match(await manage.locator('button').innerText(),/^Turn (off|on)$/);
    assert.match(await manage.locator('> summary').getAttribute('aria-label'),/^Manage the setup link for \S/);
    assert.equal(await manage.evaluate(el=>getComputedStyle(el.querySelector('form')).position),'static','the menu opens in place');
    assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),'the open Manage menu fits the width');
    await page.screenshot({path:path.join(shots,'setup-links-'+width+'.png'),fullPage:true});
    assert.equal(await page.locator('[data-setup-check-toggle]').count(),0,'a link whose computer has checked in offers no checking');

    // Step 3 keeps checking without reloading the page. Link 102 has no computer yet. The person opens
    // both disclosures and the "Another computer" tab, then asks Milepost to keep checking: nothing they
    // opened closes, the tab stays, focus stays on the button, and the page is the same page throughout.
    assert.equal(await (await page.request.get(base+'/__arrive.php?to=0')).text(),'ok');
    const asked=[]; const onRequest=r=>{if(r.url().includes('setup_status.php'))asked.push(r.url());}; page.on('request',onRequest);
    const waitingPage=await page.goto(base+'/deploy.php?resume=102');
    await page.evaluate(()=>{window.__samePage=true;});
    const toggle=page.locator('[data-setup-check-toggle]'), line=page.locator('[data-setup-check-line]');
    // While it waits, step 3 may connect to its one status file and to nothing else, not even on this
    // same address. The browser is what enforces that, so the browser is asked.
    const policy=waitingPage.headers()['content-security-policy']||'';
    assert.match(policy,/; connect-src http:\/\/127\.0\.0\.1:18984\/setup_status\.php; /,'the policy names the one file');
    assert.doesNotMatch(policy,/connect-src[^;]*('self'|\*|'none')/);
    const reach=u=>page.evaluate(u=>fetch(u,{cache:'no-store'}).then(r=>'answered '+r.status,()=>'blocked'),u);
    assert.equal(await reach('setup_status.php?link=102'),'answered 200','the status file answers');
    for(const elsewhere of ['deploy.php','__arrive.php?to=0','customer_monitoring.php?id=10','setup_status.php/x','setup_status.phpx','assets/js/setup.js','https://example.invalid/setup_status.php'])
      assert.equal(await reach(elsewhere),'blocked',elsewhere+' is not the status file');
    asked.length=0;
    const undisturbed=()=>page.evaluate(()=>({same:window.__samePage===true,
      help:document.querySelector('details.setup-not-showing').open,
      technical:document.querySelector('details.setup-details:not(.setup-not-showing)').open,
      tab:document.querySelector('[data-setup-target="another"]').getAttribute('aria-pressed'),
      panel:document.querySelector('[data-setup-panel="another"]').hidden,
      focus:document.activeElement&&document.activeElement.hasAttribute('data-setup-check-toggle')}));
    const asItWas={same:true,help:true,technical:true,tab:'true',panel:false,focus:true};
    assert.ok(await page.getByText('Waiting for the first computer.',{exact:true}).isVisible());
    assert.equal(await line.textContent(),'Checked when this page opened.');
    assert.equal(await line.getAttribute('aria-live'),'polite');
    assert.equal(await toggle.isVisible(),true,'the script shows the button it drives');
    await page.waitForTimeout(400);
    assert.deepEqual(asked,[],'nothing is asked until the person asks');
    await page.locator('details.setup-not-showing > summary').click();
    await page.locator('details.setup-details:not(.setup-not-showing) > summary').click();
    await page.locator('[data-setup-target="another"]').click();
    let answered=page.waitForResponse(r=>r.url().includes('setup_status.php'));
    await toggle.click();
    let answer=await answered;
    assert.equal(answer.status(),200); assert.equal(await answer.text(),'{"checked_in":false}','the answer is one yes-or-no and nothing else');
    assert.deepEqual(asked,[base+'/setup_status.php?link=102'],'the address carries the link\'s row number only');
    assert.equal(await toggle.textContent(),'Stop checking');
    assert.equal(await line.textContent(),'Checking every 10 seconds, for up to 5 minutes.');
    assert.deepEqual(await undisturbed(),asItWas,'a look that finds nothing changes nothing on the page');
    assert.ok(await page.getByText('Waiting for the first computer.',{exact:true}).isVisible());
    await toggle.click();
    assert.equal(await line.textContent(),'Stopped checking.'); assert.equal(await toggle.textContent(),'Keep checking for me');
    const afterStop=asked.length; await page.waitForTimeout(600);
    assert.equal(asked.length,afterStop,'stopped means stopped');
    // The computer arrives. The next look shows it, on the same page.
    assert.equal(await (await page.request.get(base+'/__arrive.php?to=1')).text(),'ok');
    answered=page.waitForResponse(r=>r.url().includes('setup_status.php'));
    await toggle.click();
    answer=await answered;
    assert.equal(await answer.text(),'{"checked_in":true}');
    await page.locator('[data-setup-arrived]').waitFor({state:'visible',timeout:5000});
    assert.equal(await line.textContent(),'A computer has checked in. Milepost has stopped checking.');
    assert.ok(await page.getByText('The first computer has checked in.',{exact:true}).isVisible());
    assert.equal(await toggle.textContent(),'Show the computer');
    assert.equal(await page.getByText('Waiting for the first computer.',{exact:true}).isVisible(),false,'the waiting block gives way to the arrival');
    assert.deepEqual(await undisturbed(),asItWas,'the arrival is shown without a reload: nothing closed, the tab stayed, focus stayed');
    const afterArrival=asked.length; await page.waitForTimeout(600);
    assert.equal(asked.length,afterArrival,'checking ends when the computer has arrived');
    await page.screenshot({path:path.join(shots,'step-3-arrived-'+width+'.png'),fullPage:true});
    assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),'arrival overflow');
    // The one reload on this screen is the person asking to see the computer.
    await Promise.all([page.waitForNavigation({waitUntil:'load',timeout:10000}),toggle.click()]);
    assert.equal(await page.evaluate(()=>window.__samePage===true),false,'Show the computer loads the list');
    await page.getByRole('link',{name:'Annex PC',exact:true}).waitFor({state:'visible',timeout:5000});
    assert.equal(await page.locator('[data-setup-check-toggle]').count(),0);
    // Once a computer has checked in there is nothing to wait for, and the page may connect nowhere.
    const arrivedPage=await page.goto(base+'/deploy.php?resume=102');
    assert.match(arrivedPage.headers()['content-security-policy']||'',/; connect-src 'none'; /);
    assert.equal(await page.evaluate(()=>fetch('setup_status.php?link=102').then(()=>'answered',()=>'blocked')),'blocked');

    // A computer that has enrolled through the link but not checked in is listed while the page waits.
    // The person's focus is on its name when it checks in. The list gives way to the news, and focus
    // goes to the one button instead of being dropped to the top of the page.
    assert.equal(await (await page.request.get(base+'/__arrive.php?to=2')).text(),'ok');
    await page.goto(base+'/deploy.php?resume=102');
    await page.evaluate(()=>{window.__samePage=true;});
    const listed=page.locator('ul.setup-computers[data-setup-before-arrival] a.setup-computer-name');
    assert.equal(await listed.count(),1,'enrolled but not checked in: listed while the page waits');
    await page.locator('[data-setup-check-toggle]').click();
    assert.equal(await page.locator('[data-setup-check-line]').textContent(),'Checking every 10 seconds, for up to 5 minutes.');
    await listed.focus();
    assert.equal(await page.evaluate(()=>document.activeElement.className),'setup-computer-name');
    assert.equal(await (await page.request.get(base+'/__arrive.php?to=1')).text(),'ok');
    await page.locator('[data-setup-arrived]').waitFor({state:'visible',timeout:20000});   // the next look, ten seconds on
    assert.equal(await page.locator('ul.setup-computers').isVisible(),false,'the list of waiting computers gives way');
    assert.deepEqual(await page.evaluate(()=>({same:window.__samePage===true,onButton:document.activeElement.hasAttribute('data-setup-check-toggle'),words:document.activeElement.textContent})),
      {same:true,onButton:true,words:'Show the computer'},'focus that was inside what went away is on the button, and the page did not reload');
    page.off('request',onRequest);
    assert.equal(await (await page.request.get(base+'/__arrive.php?to=0')).text(),'ok');
    assert.equal((await page.goto(base+'/customer_monitoring.php?id=20')).status(),404);
    assert.equal((await page.goto(base+'/customer_monitoring.php?id=10&role=tech')).status(),403);
    await context.close();
  }
  assert.deepEqual(errors,[]); assert.doesNotMatch(stderr,/PHP (?:Warning|Fatal error)/);
  console.log('PASS customer operations browser: actual save, validation, receipts, scope and role refusal at 1440px and 390px; screenshots '+shots);
} finally {
  if(browser)await browser.close(); if(server){server.kill();await new Promise(resolve=>server.once('exit',resolve));}
  const actual=await realpath(root); assert.ok(actual.startsWith(parent+path.sep)); await rm(actual,{recursive:true,force:true});
}
