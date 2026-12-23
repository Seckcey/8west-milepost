/** Real attention page, action handler and provisioning forms. Synthetic auth/SQLite; no external calls. */
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {mkdtemp,mkdir,copyFile,cp,writeFile,readFile,rm} from 'node:fs/promises';
import {createRequire} from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { copyWorkQueuePage } from './work_queue_browser_fixture.mjs';
import {fileURLToPath} from 'node:url';
const require=createRequire(import.meta.url);
const {chromium}=require('playwright');
const portal=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
const root=await mkdtemp(path.join(os.tmpdir(),'mp-attention-browser-'));
const shots=process.env.MP_ATTENTION_SCREENSHOTS||path.join(os.tmpdir(),'mp-attention-shots');
let server,browser;const errors=[];
const port=Number(process.env.MP_ATTENTION_PORT||18974);assert.ok(Number.isInteger(port)&&port>=1024&&port<=65535);
const shell=`<?php
session_start();define('MP_ASSET_VER','test');
function db():PDO {static $db;if(!$db){$db=new PDO('sqlite:'.__DIR__.'/fixture.sqlite',null,null,[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION,PDO::ATTR_DEFAULT_FETCH_MODE=>PDO::FETCH_ASSOC]);
$db->exec("CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,tenant_id INTEGER,role TEXT,is_active INTEGER);CREATE TABLE IF NOT EXISTS clients(id INTEGER PRIMARY KEY,tenant_id INTEGER,name TEXT);CREATE TABLE IF NOT EXISTS agents(id INTEGER PRIMARY KEY,tenant_id INTEGER,client_id INTEGER,hostname TEXT,display_name TEXT,is_archived INTEGER);CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY,agent_id INTEGER,rule_key TEXT,status TEXT,severity TEXT,message TEXT,opened_at TEXT,metric_key TEXT DEFAULT 'disk_pct',last_val REAL,resolved_at TEXT);CREATE TABLE IF NOT EXISTS alert_ignores(id INTEGER PRIMARY KEY AUTOINCREMENT,tenant_id INTEGER,scope TEXT,agent_id INTEGER,client_id INTEGER,alert_id INTEGER,rule_key TEXT,created_by INTEGER,created_at TEXT DEFAULT CURRENT_TIMESTAMP,restored_by INTEGER,restored_at TEXT);INSERT OR IGNORE INTO users VALUES(1,1,'admin',1);INSERT OR IGNORE INTO clients VALUES(1,1,'Example Dental');INSERT OR IGNORE INTO agents VALUES(10,1,1,'FRONT-DESK','Front desk',0),(11,1,1,'BACK-OFFICE','Back office',0);INSERT OR IGNORE INTO alerts(id,agent_id,rule_key,status,severity,message,opened_at) VALUES(100,10,'disk_pct:C:','open','warning','Storage almost full','2026-09-22 12:00:00'),(101,11,'disk_pct:C:','open','warning','Storage almost full','2026-09-22 12:00:00')");}return $db;}
require_once ${JSON.stringify(path.join(portal,'tests','fixtures','alert_functions.php'))};eval(alert_test_functions(['alert_human_resolve_only','alert_resolve']));
function e($v):string{return htmlspecialchars((string)$v,ENT_QUOTES,'UTF-8');}
function enforce_https():void{}
function require_login():array{return ['id'=>1,'role'=>$_SESSION['fixture_role']??'admin'];}
function tenant_require():int{return 1;}
function tenant_effective():int{return 1;}
function tenant_bind(int $tenant):void{if($tenant!==1)throw new RuntimeException('foreign fixture tenant');}
function session_start_secure():void{if(session_status()!==PHP_SESSION_ACTIVE)session_start();}
function bd_session_reopen(PDO $db,array $user,array $roles=['admin','tech']):void{session_start_secure();if(!in_array($_SESSION['fixture_role']??'admin',$roles,true)){http_response_code(403);exit('Unavailable');}}
function cfg(...$args):array{if(($args[0]??null)==='ai')return ['enabled'=>false];return ['enabled'=>true,'base_url'=>'https://gateway.example.test','key_id'=>'reader','hmac_secret'=>str_repeat('r',32),'tenant_slugs'=>['tenant-a'],'customer_companies_enabled'=>true,'customer_tenant_slugs'=>['tenant-a'],'customer_provisioning_enabled'=>true,'customer_provisioning_key_id'=>'creator','customer_provisioning_hmac_secret'=>str_repeat('p',32)];}
function tenant_prepare(PDO $db,string $sql,?int $t=null):PDOStatement{return $db->prepare($sql);}
function tenant_query(PDO $db,string $sql,array $p):PDOStatement{$s=$db->prepare($sql);$s->execute($p);return $s;}
function mp_active_tenant_write(PDO $db,int $t,callable $fn):mixed{$db->beginTransaction();try{$r=$fn($db);$db->commit();return $r;}catch(Throwable $e){$db->rollBack();throw $e;}}
function csrf_token():string{return $_SESSION['csrf']??=str_repeat('e',64);}
function csrf_check():void{if(($_POST['csrf']??'')!==csrf_token()){http_response_code(403);exit('CSRF required');}}
function audit(...$args):void{}
function rt_enabled():bool{return false;}
function agent_is_online_with_presence(array $a,array $live):bool{return true;}
function patch_enabled():bool{return false;}
function westy_queue_enabled():bool{return false;}
function westy_queue_installed(PDO $pdo):bool{return false;}
// This attention/provisioning fixture has no installed Westy policy or queue schema.
function westy_policy_read(PDO $pdo):?array{return null;}
function westy_intake_block(PDO $pdo,?int $now=null):?array{return null;}
function alerts_list(...$args):array{return alert_ignore_attach(db(),1,db()->query('SELECT a.*,g.tenant_id,g.client_id FROM alerts a JOIN agents g ON g.id=a.agent_id')->fetchAll());}
function layout_header(string $title,array $user):void{echo '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>'.e($title).'</title><link rel="stylesheet" href="assets/css/app.css"><link rel="stylesheet" href="assets/css/experience.css"></head><body class="experience-shell"><main class="container">';}
function layout_footer():void{echo '</main></body></html>';}
require_once ${JSON.stringify(path.join(portal,'tests','page_head_standin.php'))};eval(page_head_source());   // the real page head (lib/render.php), as the review page prints it
`;
try {
 await mkdir(path.join(root,'lib'));await mkdir(path.join(root,'public'));await mkdir(shots,{recursive:true});
 await writeFile(path.join(root,'lib','fixture.php'),shell);
 for(const name of ['bootstrap','render','auth','tenancy','realtime','patch','westy_workflow','westy_alert_queue']) await writeFile(path.join(root,'lib',name+'.php'),"<?php require_once __DIR__.'/fixture.php';");
 await copyWorkQueuePage(portal, root);
 for(const name of ['bitdefender_provisioning','bitdefender_customers','bitdefender_customer_deployment','ai','ai_assistant_routing','westy_credentials','automation_approval']) await copyFile(path.join(portal,'lib',name+'.php'),path.join(root,'lib',name+'.php'));
 // Keep the page's real AI dependency chain; only bootstrap/auth/config remain synthetic.
 await cp(path.join(portal,'lib','tenant_ai'),path.join(root,'lib','tenant_ai'),{recursive:true});
 // The real route/response validators run; only the network boundary is replaced.
 const gateway=(await readFile(path.join(portal,'lib','security_gateway.php'),'utf8')).replace('function mp_security_gateway_transport(','function unused_fixture_network_transport(');
 await writeFile(path.join(root,'lib','security_gateway.php'),gateway+`\nrequire_once __DIR__.'/fixture_gateway.php';\n`);
 await writeFile(path.join(root,'lib','fixture_gateway.php'),`<?php
function mp_bd_workspace_clients(PDO $db):array{return [['id'=>1,'tenant_id'=>1,'name'=>'Example Dental','suite_customer_id'=>'01234567-89ab-4def-8123-456789abcdef']];}
function bd_deploy_tenant_slug(PDO $db,int $tenant):?string{return $tenant===1?'tenant-a':null;}
function mp_bd_workspace_url(string $tab,int $client):string{return 'bitdefender.php?client_id='.$client.'&tab='.$tab;}
function mp_security_gateway_transport($url,$headers,$timeout,$max,$method,$body):array{
 $base='https://gateway.example.test/v1/tenants/tenant-a/customers/01234567-89ab-4def-8123-456789abcdef/provisions/op_'.str_repeat('a',32);
 if($method!=='POST'||!in_array($url,[$base.'/review',$base.'/adopt'],true))throw new RuntimeException('foreign fixture request');
 if(session_status()===PHP_SESSION_ACTIVE)throw new RuntimeException('the session is held while Bitdefender answers');
 $payload=json_decode($body,true,32,JSON_THROW_ON_ERROR);
 $reply=static fn(int $status,array $data):array=>['status'=>$status,'error'=>'','body'=>json_encode($data,JSON_THROW_ON_ERROR)];
 if($url===$base.'/review'){
  $modules=array_fill_keys(array_keys(MP_BD_PROVISION_MODULES),false);$modules['antimalware']=true;$modules['edrSensor']=null;
  $review=['operation_ref'=>'op_'.str_repeat('a',32),'binding'=>['tenant'=>'tenant-a','customer_id'=>'01234567-89ab-4def-8123-456789abcdef','company_ref'=>'cmp_'.str_repeat('b',32),'mapping_revision'=>1],'package_ref'=>'pkg_'.str_repeat('c',32),'evidence'=>['name'=>'Example Dental - Windows','description'=>'','product_type'=>0,'modules'=>$modules,'remove_competitors'=>true,'scan_before_install'=>false],'unknown_modules'=>['edrSensor'],'facts_hash'=>str_repeat('d',64),'reviewed_at'=>gmdate('Y-m-d\\TH:i:s\\Z'),'expires_at'=>gmdate('Y-m-d\\TH:i:s\\Z',time()+300)];
  if(($_GET['fixture']??'')==='refused')return $reply(409,['error'=>['message'=>'PRIVATE-PROVIDER-TEXT','reason'=>'package_name_ambiguous']]);
  if(($_GET['fixture']??'')==='object')$review['unknown_settings']=(object)['description'];
  if(($_GET['fixture']??'')==='settings'){
   $review['evidence']['modules']['edrSensor']=false;$review['unknown_modules']=[];
   $review['unknown_settings']=['description','scan_before_install'];
  }
  return $reply(200,['review'=>$review]);
 }
 if($url===$base.'/adopt'){
  $settings=array_key_exists('unknown_settings',$payload);
  if(($payload['unknown_modules']??null)!==($settings?[]:['edrSensor'])||($payload['actor']['role']??'')!=='admin'
   ||($settings && $payload['unknown_settings']!==['description','scan_before_install']))throw new RuntimeException('unsafe fixture adoption');
  if(($_GET['fixture']??'')==='refused')return $reply(409,['error'=>['message'=>'PRIVATE-PROVIDER-TEXT','reason'=>'account_changed']]);
  session_start();$_SESSION['fixture_adoptions']=($_SESSION['fixture_adoptions']??0)+1;session_write_close();
  return $reply(200,['operation'=>['operation_ref'=>'op_'.str_repeat('a',32),'customer_id'=>'01234567-89ab-4def-8123-456789abcdef','kind'=>'package','name'=>'Example Dental - Windows','state'=>'created','error_code'=>'package_verification_pending','object_ref'=>'pkg_'.str_repeat('c',32),'created_at'=>gmdate('Y-m-d\\TH:i:s\\Z'),'updated_at'=>gmdate('Y-m-d\\TH:i:s\\Z')]]);
 }
 throw new RuntimeException('Unexpected provider/network/mutation route in fixture');
}
`);
 await writeFile(path.join(root,'lib','bitdefender_workspace_store.php'),"<?php require_once __DIR__.'/fixture.php';require_once __DIR__.'/bitdefender_customers.php';");
 await writeFile(path.join(root,'lib','bitdefender_saved_status.php'),'<?php function mp_bd_saved_forget(PDO $db,int $client):void{} function mp_bd_saved_ask_again(PDO $db,int $client,array $kinds):void{}');
 await copyFile(path.join(portal,'public','bitdefender_provision_review.php'),path.join(root,'public','bitdefender_provision_review.php'));
 await copyFile(path.join(portal,'public','bitdefender_provision.php'),path.join(root,'public','bitdefender_provision.php'));
 await writeFile(path.join(root,'public','fixture_control.php'),`<?php require_once __DIR__.'/../lib/fixture.php';$action=$_GET['action']??'';if($action==='expire')$_SESSION['bd_provision_review']['expires']=time()-1;if($action==='tech')$_SESSION['fixture_role']='tech';if($action==='admin')$_SESSION['fixture_role']='admin';if($action==='layout')db()->exec("INSERT OR IGNORE INTO alerts(id,agent_id,rule_key,status,severity,message,opened_at) VALUES(102,10,'mem_pct','open','info','Memory use needs a check',''),(103,11,'cpu_pct','open','critical','Processor is very busy','2026-09-22 12:00:00')");if($action==='layout_done')db()->exec('DELETE FROM alerts WHERE id IN (102,103)');if($action==='next_sample')db()->exec("INSERT INTO alerts(agent_id,rule_key,status,severity,message,opened_at) SELECT agent_id,rule_key,'open',severity,message,CURRENT_TIMESTAMP FROM alerts WHERE id IN (100,101)");header('Content-Type: application/json');echo json_encode(['adoptions'=>$_SESSION['fixture_adoptions']??0]);`);
 await writeFile(path.join(root,'public','bitdefender.php'),`<?php require_once __DIR__.'/../lib/fixture.php';layout_header('Products',require_login());echo '<p>'.e($_SESSION['bd_provision_notice']['message']??'').'</p>';layout_footer();`);
 await copyFile(path.join(portal,'public','attention_action.php'),path.join(root,'public','attention_action.php'));
 await writeFile(path.join(root,'public','readiness_fixture.php'),`<?php ob_start();require __DIR__.'/work_queue.php';ob_end_clean();header('Content-Type: application/json');echo json_encode(ai_tenant_readiness(tenant_require()));`);
 await cp(path.join(portal,'public','assets','css'),path.join(root,'public','assets','css'),{recursive:true});
 await mkdir(path.join(root,'public','assets','js'));
 await copyFile(path.join(portal,'public','assets','js','westy_queue_selection.js'),path.join(root,'public','assets','js','westy_queue_selection.js'));
 await writeFile(path.join(root,'public','provision_fixture.php'),`<?php require_once __DIR__.'/../lib/fixture.php';require_once __DIR__.'/../lib/bitdefender_provisioning.php';layout_header('Bitdefender creation',['role'=>'admin']);echo '<link rel="stylesheet" href="assets/css/bitdefender.css"><div class="bd-workspace">';ob_start();mp_bd_provision_render(['canProvision'=>true,'client'=>['id'=>1,'name'=>'Example Dental']],($_GET['kind']??'company'));echo str_replace('action="bitdefender_provision.php"','action="creation_payload_fixture.php"',ob_get_clean());echo '</div>';layout_footer();`);
 // Keep the payload-only creation seam on a distinct URL. Replacing a served
 // PHP file can leave the old script cached and bypass the real recovery handler.
 await writeFile(path.join(root,'public','creation_payload_fixture.php'),`<?php require_once __DIR__.'/../lib/fixture.php';require_once __DIR__.'/../lib/bitdefender_provisioning.php';csrf_check();$p=mp_bd_provision_payload($_POST,require_login());if(!$p){http_response_code(400);exit('Invalid form');}header('Content-Type: application/json');echo json_encode($p);`);
 server=spawn(process.env.MP_PHP_BINARY||'php',['-S','127.0.0.1:'+port,'-t',path.join(root,'public')],{stdio:['ignore','ignore','pipe']});
 let stderr='';server.stderr.on('data',v=>stderr+=v);
 const base='http://127.0.0.1:'+port;
 for(let i=0;i<50;i++){try{if((await fetch(base+'/work_queue.php')).ok)break;}catch{}await new Promise(r=>setTimeout(r,100));if(i===49)throw Error(stderr);}
 const readiness=await fetch(base+'/readiness_fixture.php');assert.equal(readiness.status,200,'cold real page loads its AI readiness dependency: '+stderr);
 assert.deepEqual(await readiness.json(),{status:'disabled',ready:false},'real readiness preserves the fixture disabled-AI state without provider calls');
 browser=await chromium.launch({headless:true});
 // Layout of the list at 1440, 1280 and a phone, and at 1180 (the narrowest the table gets beside the
 // navigation rail, whose space the shell keeps) and 1052 (cards on a desktop screen).
 // Seeded for it: the longest priority label ("For information") and an alert with no time.
 assert.equal((await fetch(base+'/fixture_control.php?action=layout')).status,200);
 for(const width of [1440,1280,1180,1052,390]){
  const page=await browser.newPage({viewport:{width,height:1000}});page.on('pageerror',e=>errors.push(e.message));
  await page.goto(base+'/work_queue.php');
  assert.equal(await page.locator('tr[data-kind="alert"]').count(),4);
  assert.equal(await page.locator('.attention-c-priority .tag',{hasText:'For information'}).count(),1,'the longest priority label is on the page');
  assert.equal(await page.locator('.attention-age time',{hasText:'Time unavailable'}).count(),1,'so is a When with no time');
  assert.equal(await page.locator('#wq-table').evaluate(el=>getComputedStyle(el).display),width>=1180?'table':'block','a table from 1180 up, cards below: '+width);
  const problems=await page.evaluate(()=>{
   const out=[],box=el=>el.getBoundingClientRect();
   // how many lines the element's own text takes (text for screen readers only is in a child and not counted)
   const lines=el=>{const tops=new Set();for(const node of el.childNodes){if(node.nodeType!==3||!node.textContent.trim())continue;const r=document.createRange();r.selectNodeContents(node);for(const b of r.getClientRects())if(b.width>0&&b.height>0)tops.add(Math.round(b.top));}return tops.size;};
   const apart=(a,b)=>a.right<=b.left+.5||b.right<=a.left+.5||a.bottom<=b.top+.5||b.bottom<=a.top+.5;
   const card=box(document.querySelector('.attention-list'));
   document.querySelectorAll('#wq-table tbody tr[data-kind]').forEach((tr,i)=>{
    const tag=tr.querySelector('.attention-c-priority .tag'),cell=tr.querySelector('.attention-c-priority'),copy=tr.querySelector('.attention-item-copy'),age=tr.querySelector('.attention-age');
    const name='row '+(i+1)+' ('+tag.textContent.trim()+')';
    if(lines(tag)!==1)out.push(name+': the priority label wraps');
    if(box(tag).right>box(cell).right+.5||box(tag).left<box(cell).left-.5)out.push(name+': the priority label leaves its cell');
    if(tag.scrollWidth>tag.clientWidth)out.push(name+': the priority label is clipped');
    if(!apart(box(tag),box(copy)))out.push(name+': the priority label touches the issue text');
    if(!apart(box(cell),box(copy)))out.push(name+': the priority cell overlaps the issue cell');
    if(!apart(box(tag),box(age)))out.push(name+': the priority label touches the When');
    for(const el of age.children)if(lines(el)!==1)out.push(name+': "'+el.textContent+'" in When wraps');
    tr.querySelectorAll('.attention-action a.btn-sm').forEach(btn=>{
     const label=btn.childNodes[0].textContent.trim();
     if(lines(btn)!==1)out.push(name+': the "'+label+'" button text wraps');
     if(btn.scrollWidth>btn.clientWidth+1)out.push(name+': the "'+label+'" button text is clipped');
     if(box(btn).right>card.right+.5)out.push(name+': the "'+label+'" button leaves the list');
    });
   });
   if(document.documentElement.scrollWidth>innerWidth+1)out.push('the page scrolls sideways');
   return out;
  });
  await page.screenshot({path:path.join(shots,'attention-layout-'+width+'.png'),fullPage:true});
  assert.deepEqual(problems,[],'list layout at '+width);
  await page.close();
 }
 assert.equal((await fetch(base+'/fixture_control.php?action=layout_done')).status,200);
 for(const width of [1440,390]){
  const page=await browser.newPage({viewport:{width,height:1000}});page.on('pageerror',e=>errors.push(e.message));
  page.on('console',message=>{if(message.type()==='error')errors.push(message.text());});
  await page.goto(base+'/work_queue.php');
  assert.equal(await page.locator('#westy-selection').count(),0,'unavailable policy does not expose queue controls');
  assert.equal(await page.getByText(/^Automatic alert investigation is/).count(),0,'unavailable policy does not claim automatic investigation');
  assert.equal(await page.locator('tr[data-kind="alert"]').count(),2);
  // Asking Westy is a visible button on each alert row, one click, without opening anything.
  assert.equal(await page.getByRole('link',{name:/^Troubleshoot with Westy/}).count(),2,'Westy button on each alert row');
  assert.ok(await page.getByRole('link',{name:/^Troubleshoot with Westy/}).first().isVisible(),'Westy button is visible without opening the menu');
  // The row menu from the keyboard: open, move through the choices, Escape, and focus leaving.
  {
   const menu=page.locator('.attention-menu').first(),opener=menu.locator('summary');
   const isOpen=()=>menu.evaluate(el=>el.open),focusText=()=>page.evaluate(()=>(document.activeElement.textContent||'').trim());
   assert.match(await opener.getAttribute('aria-label'),/^More actions for \S/,'the menu button names its computer');
   await opener.focus();await page.keyboard.press('Enter');
   assert.equal(await isOpen(),true,'Enter opens the menu');
   await page.keyboard.press('Tab');assert.equal(await focusText(),'Ignore once','Tab moves to the first choice');
   await page.keyboard.press('Tab');assert.equal(await focusText(),'Ignore for this computer','and on to the next');
   await page.keyboard.press('Escape');
   assert.equal(await isOpen(),false,'Escape closes the menu');
   assert.ok(await opener.evaluate(el=>el===document.activeElement),'Escape returns focus to the menu button when focus was inside');
   await page.keyboard.press('Enter');assert.equal(await isOpen(),true);
   await page.keyboard.press('Shift+Tab');
   assert.equal(await isOpen(),false,'moving focus back out of the menu closes it');
   await opener.focus();await page.keyboard.press('Enter');
   for(let i=0;i<4;i++) await page.keyboard.press('Tab');
   assert.equal(await isOpen(),false,'tabbing past the last choice closes it');
   assert.equal(await menu.evaluate(el=>el.contains(document.activeElement)),false,'focus has moved on');
   const resting=await page.evaluate(()=>{const el=document.activeElement;el.setAttribute('data-test-resting','1');return el.tagName;});
   await page.keyboard.press('Escape');
   assert.ok(await page.evaluate(()=>document.activeElement.hasAttribute('data-test-resting')),'Escape does not pull focus back after it has left ('+resting+')');
   await opener.click();assert.equal(await isOpen(),true);
   // The open menu hangs from its own button: 6px under it (or 6px above it where it opens upward), right
   // edges level. It sits above the row's other button, which is not drawn while the menu covers it.
   const place=await menu.evaluate(el=>{const panel=el.querySelector('.attention-menu-panel').getBoundingClientRect(),button=el.querySelector('summary').getBoundingClientRect(),
    westy=el.closest('td').querySelector('.attention-westy-link'),up=el.classList.contains('opens-up');
    return {gap:Math.round(up?button.top-panel.bottom:panel.top-button.bottom),right:Math.round(panel.right-button.right),up,
     westyShown:getComputedStyle(westy).opacity,westyPress:getComputedStyle(westy).pointerEvents,review:getComputedStyle(el.closest('td').querySelector('.attention-action-main a')).opacity,
     surface:getComputedStyle(el.querySelector('.attention-menu-panel')).backgroundColor,shadow:getComputedStyle(el.querySelector('.attention-menu-panel')).boxShadow};});
   assert.equal(place.gap,6,'the menu opens 6px from its own button at '+width);
   assert.equal(place.right,0,'its right edge is level with the button at '+width);
   assert.equal(place.westyShown,place.up?'1':'0','the button under the open menu is not drawn, so none of it shows around the menu');
   assert.equal(place.westyPress,place.up?'auto':'none','and it cannot be pressed while the menu is open: a tap beside the menu only closes it, at '+width);
   assert.equal(place.review,'1','Review beside the button stays');
   assert.ok(!/rgba\([^)]*,\s*0\)|transparent/.test(place.surface)&&place.shadow!=='none','an opaque surface with a shadow: '+place.surface);
   assert.ok(await menu.evaluate(el=>{const p=el.querySelector('.attention-menu-panel').getBoundingClientRect();return p.left>=0&&p.right<=innerWidth;}),'the open menu is inside the window at '+width);
   await page.locator('h2').first().click();
   assert.equal(await isOpen(),false,'a click elsewhere closes the menu');
   assert.equal(await menu.evaluate(el=>getComputedStyle(el.closest('td').querySelector('.attention-westy-link')).opacity),'1','and the button it covered is back');
   assert.equal(await menu.evaluate(el=>getComputedStyle(el.closest('td').querySelector('.attention-westy-link')).pointerEvents),'auto','and can be pressed again at '+width);
   // Escape while the menu is open closes it and puts focus back on its button
   await opener.click();await page.keyboard.press('Escape');
   assert.equal(await isOpen(),false);assert.ok(await opener.evaluate(el=>el===document.activeElement),'Escape returns focus to the "…" button');
  }
  await page.locator('.attention-ignore summary').first().click();
  for(const name of ['Ignore once','Ignore for this computer','Ignore for this client']) assert.ok(await page.getByRole('button',{name,exact:true}).first().isVisible());
  assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),'attention horizontal overflow');
  await page.screenshot({path:path.join(shots,'attention-'+width+'.png'),fullPage:true});
  await page.getByRole('button',{name:'Ignore for this client',exact:true}).first().click();
  assert.equal(await page.locator('tr[data-kind="alert"]').count(),0);
  await page.reload();assert.equal(await page.locator('tr[data-kind="alert"]').count(),0);
  await page.getByRole('link',{name:/Manage ignored alerts/}).click();
  assert.equal(await page.locator('[aria-current="page"]').count(),1);
  await page.getByRole('button',{name:'Restore',exact:true}).click();
  await page.getByRole('link',{name:/Current work/}).click();
  assert.equal(await page.locator('tr[data-kind="alert"]').count(),0,'Restore leaves closed occurrences in history');
  assert.equal((await fetch(base+'/fixture_control.php?action=next_sample')).status,200);
  await page.reload();
  assert.equal(await page.locator('tr[data-kind="alert"]').count(),2,'fresh occurrences are visible after Restore');
  for(const kind of ['company','package']){
   await page.goto(base+'/provision_fixture.php?kind='+kind);await page.locator('summary').click();
   assert.equal(await page.locator('form').getAttribute('action'),'creation_payload_fixture.php');
   assert.equal(await page.locator('[name="client_id"]').inputValue(),'1');
   const phrase=kind==='company'?'CREATE BITDEFENDER CLIENT':'CREATE BITDEFENDER PACKAGE';
   await page.locator('[name="confirmation"]').fill(phrase);
   assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),'provisioning horizontal overflow');
   await page.screenshot({path:path.join(shots,kind+'-'+width+'.png'),fullPage:true});
   await page.locator('button[type="submit"]').click();
   const payload=JSON.parse(await page.locator('body').innerText());assert.equal(payload.confirmation,phrase);assert.equal(payload.actor.role,'admin');
   if(kind==='package'){assert.equal(payload.modules.antimalware,true);assert.equal(payload.modules.edrSensor,true);assert.equal(payload.remove_competitors,false);}
  }
  await page.close();
 }
 // Now exercise the actual review page and actual POST handler, with only auth,
 // owned-client lookup and Gateway transport supplied by synthetic seams.
 for(const width of [1440,390]){
  const page=await browser.newPage({viewport:{width,height:1000}});page.on('pageerror',e=>errors.push(e.message));
  const reviewUrl=base+'/bitdefender_provision_review.php?client_id=1&operation_ref=op_'+'a'.repeat(32);
  await page.goto(reviewUrl);
  assert.equal(await page.getByRole('row',{name:'EDR Sensor Unknown',exact:true}).count(),1);
  assert.ok(await page.getByText(/original creation outcome is unknown/).isVisible());
  assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),'recovery horizontal overflow');
  await page.screenshot({path:path.join(shots,'recovery-'+width+'.png'),fullPage:true});
  const form=await page.locator('form').evaluate(el=>Object.fromEntries(new FormData(el)));
  const target=base+'/bitdefender_provision.php';
  const withoutAck={...form,confirmation:'LINK EXISTING BITDEFENDER PACKAGE'};
  assert.equal((await page.request.post(target,{form:withoutAck})).status(),409,'unknown acknowledgement required');
  assert.equal((await page.request.post(target,{form:{...withoutAck,csrf:'wrong',acknowledge_unknown:'1'}})).status(),403,'CSRF refused');
  await page.locator('[name="acknowledge_unknown"]').check();
  await page.locator('[name="confirmation"]').fill('LINK EXISTING BITDEFENDER PACKAGE');
  await page.getByRole('button',{name:'Link this existing package'}).click();
  assert.ok(await page.getByText(/full settings verification is still pending/).isVisible());
  assert.equal((await page.request.get(base+'/fixture_control.php')).status(),200);
  assert.equal((await (await page.request.get(base+'/fixture_control.php')).json()).adoptions,1);
  assert.equal((await page.request.post(target,{form:{...withoutAck,acknowledge_unknown:'1'}})).status(),409,'token replay refused');
  await page.goto(reviewUrl);const expiring=await page.locator('form').evaluate(el=>Object.fromEntries(new FormData(el)));
  await page.request.get(base+'/fixture_control.php?action=expire');
  assert.equal((await page.request.post(target,{form:{...expiring,confirmation:'LINK EXISTING BITDEFENDER PACKAGE',acknowledge_unknown:'1'}})).status(),409,'expired review refused');
  assert.equal((await page.request.get(reviewUrl.replace('client_id=1','client_id=2'))).status(),404,'foreign client refused');
  await page.request.get(base+'/fixture_control.php?action=tech');assert.equal((await page.request.get(reviewUrl)).status(),403,'technician review refused');
  assert.equal((await (await page.request.get(base+'/fixture_control.php')).json()).adoptions,1,'denials did not reach adoption transport');
  await page.request.get(base+'/fixture_control.php?action=admin');
  await page.goto(reviewUrl+'&fixture=refused');
  assert.equal(await page.getByRole('status').innerText(),'More than one package has the requested name.');
  assert.equal(await page.locator('form').count(),0);
  await page.goto(reviewUrl+'&fixture=object');
  assert.match(await page.getByRole('status').innerText(),/A single matching package could not be verified/);
  assert.equal(await page.locator('form').count(),0,'a numeric-keyed settings object cannot be adopted');
  await page.goto(reviewUrl);
  const refusedForm=await page.locator('form').evaluate(el=>Object.fromEntries(new FormData(el)));
  const refused=await page.request.post(target+'?fixture=refused',{form:{...refusedForm,confirmation:'LINK EXISTING BITDEFENDER PACKAGE',acknowledge_unknown:'1'}});
  const refusedHtml=await refused.text();
  assert.match(refusedHtml,/The GravityZone account or company connection has changed\./);
  assert.doesNotMatch(refusedHtml,/PRIVATE-PROVIDER-TEXT/);
  assert.equal((await (await page.request.get(base+'/fixture_control.php')).json()).adoptions,1);
  await page.goto(reviewUrl+'&fixture=settings');
  for(const setting of ['Description','Scan before installation']){
   assert.ok(await page.getByText(setting+': Not reported by Bitdefender',{exact:true}).isVisible());
  }
  const ack=page.getByRole('checkbox');
  assert.ok(await ack.isVisible());assert.equal(await ack.getAttribute('required'),'');
  const settingsForm=await page.locator('form').evaluate(el=>Object.fromEntries(new FormData(el)));
  assert.equal((await page.request.post(target,{form:{...settingsForm,confirmation:'LINK EXISTING BITDEFENDER PACKAGE'}})).status(),409);
  await ack.check();await page.locator('[name="confirmation"]').fill('LINK EXISTING BITDEFENDER PACKAGE');
  await page.getByRole('button',{name:'Link this existing package'}).click();
  assert.ok(await page.getByText(/full settings verification is still pending/).isVisible());
  assert.equal((await (await page.request.get(base+'/fixture_control.php')).json()).adoptions,2);
  await page.close();
 }
 assert.deepEqual(errors,[]);assert.ok(!/PHP (Warning|Fatal|Parse)/.test(stderr),stderr);
 console.log('PASS: cold real AI readiness; list layout at 1440, 1280, 1180, 1052 and 390 (no label, time or button text wraps, clips or overlaps); desktop/mobile attention, creation and actual recovery page/handler; unknown EDR, acknowledgement, CSRF, one-use/session/expiry/tenant/role fences; no provider calls or PHP/browser errors.');
} finally {await browser?.close();server?.kill();await rm(root,{recursive:true,force:true});}
