/** Actual PHP pages, JavaScript and queue API boundary; synthetic auth/SQLite/UI mutations.
 * No external provider, endpoint, or production data. Run --serve for a private synthetic preview.
 * MySQL queue tests separately exercise real worker/dispatch/approval transactions.
 */
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {mkdtemp,mkdir,copyFile,cp,writeFile,readFile,rm} from 'node:fs/promises';
import {createRequire} from 'node:module';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import { copyPageHelp } from './help_browser_fixture.mjs';
import { copyWorkQueuePage } from './work_queue_browser_fixture.mjs';
const require=createRequire(import.meta.url);
const portal=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
const root=await mkdtemp(path.join(os.tmpdir(),'mp-westy-queue-browser-'));
const shots=process.env.MP_WESTY_QUEUE_SCREENSHOTS||path.join(os.tmpdir(),'mp-westy-queue-shots');
const port=Number(process.env.MP_WESTY_QUEUE_PREVIEW_PORT||(process.argv.includes('--serve')?18975:18976));
const base='http://127.0.0.1:'+port;
const serve=process.argv.includes('--serve');
let server,browser,stderr=''; const errors=[]; let checks=0;
function check(v,label){assert.ok(v,label);checks++;console.log('PASS '+label);}
function sourceFunction(source,name){const start=source.indexOf('function '+name+'(');assert.ok(start>=0,name);const end=source.indexOf('\nfunction ',start+1);return source.slice(start,end<0?source.length:end).split('\n/**')[0];}
async function preemptSnapshot(page, action, label, expected, width) {
 let release, seen;const held=new Promise(resolve=>{release=resolve;});const arrived=new Promise(resolve=>{seen=resolve;});let intercepted=false, sent=false;
 const handler=async route=>{
  const a=new URLSearchParams(route.request().postData()||'').get('action');
  if(a===action) sent=true;
  if(a==='snapshot'&&!intercepted){intercepted=true;seen();await held;await route.fulfill({contentType:'application/json',body:JSON.stringify({ok:true,queue:{status:'running',message:'STALE RESPONSE'},items:[],approval:null})}).catch(()=>{});return;}
  await route.continue();
 };
 await page.route('**/api/assistant_queue.php',handler);
 await page.clock.runFor(5100);await arrived;
 await page.getByRole('button',{name:label,exact:true}).click();
 await page.getByRole('heading',{name:'Queue '+expected,exact:true}).waitFor();
 check(sent,'delayed status read cannot drop '+action+' '+width);
 release();await page.clock.runFor(100);
 check(await page.locator('#westy-queue-state').textContent()==='Queue '+expected,'stale read cannot overwrite '+action+' '+width);
 await page.unroute('**/api/assistant_queue.php',handler);
}
const shell=`<?php
session_start();define('MP_ASSET_VER','test');
function db():PDO {static $db;if(!$db){$db=new PDO('sqlite:'.__DIR__.'/fixture-'.session_id().'.sqlite',null,null,[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION,PDO::ATTR_DEFAULT_FETCH_MODE=>PDO::FETCH_ASSOC]);
$db->exec("CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,tenant_id INTEGER,role TEXT,is_active INTEGER);CREATE TABLE IF NOT EXISTS clients(id INTEGER PRIMARY KEY,tenant_id INTEGER,name TEXT);CREATE TABLE IF NOT EXISTS agents(id INTEGER PRIMARY KEY,tenant_id INTEGER,client_id INTEGER,hostname TEXT,display_name TEXT,is_archived INTEGER,os_name TEXT DEFAULT 'Windows 11',capabilities_json TEXT DEFAULT '{}',last_seen_at TEXT,heartbeat_secs INTEGER DEFAULT 60);CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY,agent_id INTEGER,rule_key TEXT,status TEXT,severity TEXT,message TEXT,opened_at TEXT);CREATE TABLE IF NOT EXISTS alert_ignores(id INTEGER PRIMARY KEY AUTOINCREMENT,tenant_id INTEGER,scope TEXT,agent_id INTEGER,client_id INTEGER,alert_id INTEGER,rule_key TEXT,created_by INTEGER,created_at TEXT DEFAULT CURRENT_TIMESTAMP,restored_by INTEGER,restored_at TEXT);INSERT OR IGNORE INTO users VALUES(1,1,'admin',1);INSERT OR IGNORE INTO clients VALUES(1,1,'Example Dental');INSERT OR IGNORE INTO agents(id,tenant_id,client_id,hostname,display_name,is_archived) VALUES(10,1,1,'FRONT-DESK','Front desk',0),(11,1,2,'FRONT-DESK','Front desk',0);INSERT OR IGNORE INTO alerts VALUES(100,10,'disk_pct:C:','open','warning','Storage almost full','2026-09-22 12:00:00'),(101,11,'disk_pct:C:','open','warning','Storage almost full','2026-09-22 12:00:00')");}return $db;}
function e($v):string{return htmlspecialchars((string)$v,ENT_QUOTES,'UTF-8');}
require_once ${JSON.stringify(path.join(portal,'tests','page_head_standin.php'))};eval(page_head_source());   // the real page head (lib/render.php)
function enforce_https():void{}
function current_user():?array {return isset($_SERVER['HTTP_X_FIXTURE_ANON'])?null:['id'=>(int)($_SERVER['HTTP_X_FIXTURE_USER']??1),'role'=>($_SERVER['HTTP_X_FIXTURE_ROLE']??'admin')];}
function require_login():array{return current_user()??[];}
function tenant_require():int{return (int)($_SERVER['HTTP_X_FIXTURE_TENANT']??1);}
function tenant_effective():int{return 1;}
function tenant_bind(int $t):void{}
function westy_policy_read(PDO $p,bool $lock=false):?array{return null;}
function westy_workflow_current_readiness(PDO $p,array $a):array{return westy_workflow_readiness($a,westy_workflow_config(),true,false);}
function tenant_prepare(PDO $db,string $sql,?int $t=null):PDOStatement{return $db->prepare($sql);}
function tenant_query(PDO $db,string $sql,array $p):PDOStatement{$s=$db->prepare($sql);$s->execute($p);return $s;}
function mp_active_tenant_write(PDO $db,int $t,callable $fn):mixed{$db->beginTransaction();try{$r=$fn($db);$db->commit();return $r;}catch(Throwable $e){$db->rollBack();throw $e;}}
function session_start_secure():void{}
// CSRF functions are copied unchanged from the production auth source at fixture setup.
require_once __DIR__.'/csrf.php';
function audit(...$args):void{}
function rt_enabled():bool{return false;}
function agent_is_online_with_presence(array $a,array $live):bool{return true;}
function patch_enabled():bool{return false;}
function alerts_list(...$args):array{return alert_ignore_attach(db(),1,db()->query('SELECT a.*,g.tenant_id,g.client_id FROM alerts a JOIN agents g ON g.id=a.agent_id')->fetchAll());}
function layout_header(string $title,array $user):void{echo '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>'.e($title).'</title><link rel="stylesheet" href="assets/css/app.css"><link rel="stylesheet" href="assets/css/experience.css"></head><body><main class="container"><p class="alert">Synthetic test preview · No endpoint commands or customer data</p>';}
function layout_footer():void{echo '</main></body></html>';}

final class WestyQueueRefused extends RuntimeException { public function __construct(public readonly string $reason) { parent::__construct(westy_queue_reason($reason)); } }
function cfg(string $key,$default=null){return $key==='westy_queue'?['enabled'=>true]:$default;}
function westy_queue_enabled():bool{return true;}
function westy_queue_installed(PDO $pdo):bool{return true;}
function westy_queue_active(PDO $pdo):?array{return null;}
function westy_queue_lock_suffix(PDO $pdo):string{return '';}
function westy_workflow_available(PDO $pdo):bool{return true;}
function westy_workflow_managed_admitted(PDO $pdo,array $alert):bool{return false;}
function westy_workflow_config():array{return ['enabled'=>true,'tenant_slugs'=>['fixture'],'customer_ids'=>['22222222-2222-4222-8222-222222222222'],'agent_ids'=>[10,11]];}
function westy_workflow_alert(PDO $pdo,int $id):?array{return ['agent_id'=>$id===100?10:11,'tenant_slug'=>'fixture','suite_customer_id'=>'22222222-2222-4222-8222-222222222222'];}
require_once __DIR__.'/westy_workflow_policy.php';
function diag_lock(PDO $pdo,string $scope):?string{return isset($_SERVER['HTTP_X_FIXTURE_BUSY'])?null:$scope;}
function diag_unlock(PDO $pdo,?string $scope):void{}
function json_out(array $data,int $status=200):never{http_response_code($status);header('Content-Type: application/json');echo json_encode($data);exit;}
function json_err(string $error,int $status=400):never{json_out(['ok'=>false,'error'=>$error],$status);}
// Start/controls/approval are a deterministic UI model. Real execution is tested in MySQL.
function westy_queue_start(PDO $pdo,int $uid,array $ids,string $request):array {
    $ids=westy_queue_selection($ids);
    if (!westy_workflow_uuid_valid($request)) throw new InvalidArgumentException();
    foreach($ids as $pos=>$id) $pdo->prepare('UPDATE westy_alert_queue_items SET position=? WHERE alert_id=?')->execute([$pos+1,$id]);
    return westy_queue_get($pdo,'11111111-1111-4111-8111-111111111111');
}
function westy_queue_control(PDO $pdo,string $id,int $uid,string $role,string $action,?int $item=null):void {
    if(in_array($action,['pause','resume','stop'])) $pdo->prepare('UPDATE westy_alert_queues SET status=?,message=? WHERE id=?')->execute([['pause'=>'paused','resume'=>'running','stop'=>'stopped'][$action],$action,$id]);
    else $pdo->prepare('UPDATE westy_alert_queue_items SET status=? WHERE id=?')->execute([$action==='skip'?'skipped':'pending',$item]);
}
function westy_queue_decide(PDO $pdo,string $id,int $uid,string $role,int $approval,string $hash,bool $approve):void {
    $s=$pdo->prepare('SELECT * FROM westy_queue_approvals WHERE id=?');$s->execute([$approval]);$a=$s->fetch();
    if ($a['status']!=='pending'||!hash_equals($a['script_sha256'],$hash)) throw new InvalidArgumentException();
    $pdo->prepare('UPDATE westy_queue_approvals SET status=? WHERE id=?')->execute([$approve?'approved':'denied',$approval]);
}
const WESTY_DIAG_MAX_FOLLOWUPS=3;
function westy_queue_item_for_session(PDO $pdo,int $sid):?array{return $sid===101?['queue_id'=>'11111111-1111-4111-8111-111111111111']:null;}
function mp_agent_supports_capability(array $a,string $c):bool{return true;}
function agent_is_online(array $a):bool{return true;}
function westy_workflow_for_session(PDO $pdo,int $sid):?array{return ['id'=>'synthetic-workflow','state'=>'working','handoff_pending'=>false,'needs_operator'=>false,'ticket_url'=>null,'approval_policy'=>'Reviewed checks only.'];}
function westy_workflow_public(?array $w):?array{return $w;}
function westy_workflow_snapshot(PDO $pdo,int $sid):?array{return westy_workflow_public(westy_workflow_for_session($pdo,$sid));}
function westy_workflow_enabled():bool{return true;}
function westy_workflow_allowed(array $a,?PDO $pdo=null):bool{return true;}
function westy_diag_dependencies_ready():bool{return true;}
function westy_diag_session_get(PDO $pdo,int $tid,int $sid):?array{return $tid===1&&$sid===101?['id'=>101,'tenant_id'=>1,'user_id'=>1,'agent_id'=>10,'status'=>'done','report'=>'Saved synthetic queue evidence. A report alone does not verify recovery.']:null;}
function diag_load_agent(PDO $pdo,int $tid,int $aid):?array{return $tid===1?['id'=>10,'display_name'=>'Front desk','hostname'=>'FRONT-DESK']:null;}
function westy_diag_probes_for(PDO $pdo,int $sid):array{return [];}
function westy_diag_public_probes(PDO $pdo,int $tid,int $sid,int $aid):array{return [];}
function westy_diag_public_outcome(string $status,array $probes):?string{return $status==='done'?'inconclusive':null;}
function westy_diag_probe_pending(PDO $pdo,int $sid):?array{return null;}
function westy_memory_public(PDO $pdo,int $sid):?array{return null;}
function westy_diag_followups_available(PDO $pdo):bool{return false;}
function westy_diag_fresh_level(PDO $pdo,int $uid):string{return 'auto';}
function westy_autonomy_level(PDO $pdo,array $session,?array $queue=null):string{return 'auto';}
require_once __DIR__.'/queue-readers.php';
require_once __DIR__.'/westy_queue_policy.php';
$p=db();
$p->exec("INSERT OR IGNORE INTO users VALUES(2,1,'tech',1),(3,2,'admin',1);INSERT OR IGNORE INTO clients VALUES(2,1,'Example Accounting');
CREATE TABLE IF NOT EXISTS westy_diag_sessions(id INTEGER PRIMARY KEY,tenant_id INTEGER);
INSERT OR IGNORE INTO westy_diag_sessions VALUES(101,1);
CREATE TABLE IF NOT EXISTS westy_alert_queues(id TEXT PRIMARY KEY,tenant_id INTEGER,user_id INTEGER,status TEXT,reason TEXT,message TEXT,active_item_id INTEGER,created_at TEXT,updated_at TEXT);
CREATE TABLE IF NOT EXISTS westy_alert_queue_items(id INTEGER PRIMARY KEY,tenant_id INTEGER,queue_id TEXT,position INTEGER,alert_id INTEGER,agent_id INTEGER,client_id INTEGER,device_name TEXT,alert_message TEXT,status TEXT,reason TEXT,session_id INTEGER,started_at TEXT,finished_at TEXT);
CREATE TABLE IF NOT EXISTS westy_queue_approvals(id INTEGER PRIMARY KEY,tenant_id INTEGER,item_id INTEGER,kind TEXT,script TEXT,script_sha256 TEXT,reason TEXT,impact TEXT,status TEXT,expires_at TEXT);
INSERT OR IGNORE INTO westy_alert_queues VALUES('11111111-1111-4111-8111-111111111111',1,1,'running','awaiting_approval','',1,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP);
INSERT OR IGNORE INTO westy_alert_queue_items VALUES(1,1,'11111111-1111-4111-8111-111111111111',1,100,10,1,'Front desk','Storage almost full','active','awaiting_approval',101,CURRENT_TIMESTAMP,NULL),(2,1,'11111111-1111-4111-8111-111111111111',2,101,11,2,'Front desk','Storage almost full','deferred','device_offline',NULL,NULL,NULL);");
$script='Write-Output "Synthetic review <img src=x onerror=alert(1)>"'."\n".str_repeat('# Exact operation; review all bytes. ',25);
$p->prepare('INSERT OR IGNORE INTO westy_queue_approvals VALUES(1,1,1,?,?,?,?,?,?,?)')->execute(['probe',$script,hash('sha256',$script),'Gather additional evidence',westy_queue_impact('probe','disk_pct:C:'),'pending',gmdate('Y-m-d H:i:s',time()+900)]);
if(isset($_SERVER['HTTP_X_FIXTURE_EXPIRED']))$p->prepare('UPDATE westy_queue_approvals SET expires_at=? WHERE id=1')->execute([gmdate('Y-m-d H:i:s',time()-300)]);
if(isset($_SERVER['HTTP_X_FIXTURE_MULTIPLE'])){
 $p->exec("UPDATE westy_alert_queue_items SET status='active',reason='awaiting_approval',session_id=102 WHERE id=2;UPDATE westy_alert_queues SET active_item_id=NULL");
 $script2='Restart-Service -Name SyntheticExample';
 $p->prepare('INSERT OR IGNORE INTO westy_queue_approvals VALUES(2,1,2,?,?,?,?,?,?,?)')->execute(['probe',$script2,hash('sha256',$script2),'This exact action interrupts the named service.',westy_queue_impact('probe','svc_running:SyntheticExample'),'pending',gmdate('Y-m-d H:i:s',time()+900)]);
}
`;
try {
 await mkdir(path.join(root,'lib'));await mkdir(path.join(root,'sessions'));await mkdir(path.join(root,'public','api'),{recursive:true});await mkdir(shots,{recursive:true});
 await writeFile(path.join(root,'lib','fixture.php'),shell);
 await copyPageHelp(portal, root);
 const auth=await readFile(path.join(portal,'lib','auth.php'),'utf8');
 await writeFile(path.join(root,'lib','csrf.php'),'<?php\n'+['csrf_token','csrf_check'].map(n=>sourceFunction(auth,n)).join('\n'));
 const queue=await readFile(path.join(portal,'lib','westy_alert_queue.php'),'utf8');
 await writeFile(path.join(root,'lib','queue-readers.php'),'<?php\n'+['westy_queue_get','westy_queue_assert_owner','westy_queue_snapshot','westy_queue_open_for','westy_queue_session_blocker','westy_intake_block'].map(n=>sourceFunction(queue,n)).join('\n'));
 for(const name of ['render','auth','ai','tenancy','realtime','patch','job_dispatch','westy_failure','westy_diag','westy_workflow','westy_alert_queue','westy_diag_driver']) await writeFile(path.join(root,'lib',name+'.php'),"<?php require_once __DIR__.'/fixture.php';");
 await copyWorkQueuePage(portal, root);
 for(const name of ['westy_queue_policy','script_runs','repair_execution','repair_settlement',
   'westy_case_log','westy_workflow_learning','westy_workflow_policy','endpoint_shell_policy',
   'westy_lesson_sources','westy_routes','script_catalog','repair_recipes','westy_case_check_parser']) await copyFile(path.join(portal,'lib',name+'.php'),path.join(root,'lib',name+'.php'));
 for(const name of ['westy_queue','westy_diag']) await copyFile(path.join(portal,'public',name+'.php'),path.join(root,'public',name+'.php'));
 await copyFile(path.join(portal,'public','api','assistant_queue.php'),path.join(root,'public','api','assistant_queue.php'));
 await copyFile(path.join(portal,'public','api','assistant_diag.php'),path.join(root,'public','api','assistant_diag.php'));
 await cp(path.join(portal,'public','assets'),path.join(root,'public','assets'),{recursive:true});
 server=spawn(process.env.MP_PHP_BINARY||'php',['-d','session.save_path="'+path.join(root,'sessions').replaceAll('\\','/')+'"','-S',(serve?'0.0.0.0:':'127.0.0.1:')+port,'-t',path.join(root,'public')],{stdio:['ignore','ignore','pipe']});
 server.stderr.on('data',v=>stderr+=v);
 let ready=false;
 for(let i=0;i<50;i++){try{const r=await fetch(base+'/work_queue.php');if(r.ok){ready=true;break;}else stderr+=await r.text();}catch{}await new Promise(r=>setTimeout(r,100));}
 assert.ok(ready,stderr);
 if(serve){console.log('Synthetic preview '+base+'/work_queue.php and /westy_queue.php?id=11111111-1111-4111-8111-111111111111');await new Promise(resolve=>{process.once('SIGTERM',resolve);process.once('SIGINT',resolve);});}
 else {
  const {chromium}=require('playwright');browser=await chromium.launch({headless:true});
  for(const width of [1440,390]){
   const context=await browser.newContext({viewport:{width,height:1000}});const page=await context.newPage();
   page.on('pageerror',e=>errors.push(e.message));page.on('console',m=>{if(m.type()==='error')errors.push(m.text());});
   await page.goto(base+'/work_queue.php');
   check(await page.title()==='Needs attention','correct rendered attention route '+width);
   await page.getByLabel('Select alert 101',{exact:true}).check();await page.getByLabel('Select alert 100',{exact:true}).check();
   check((await page.locator('#westy-selection-list li').allTextContents()).join('|').includes('Example Accounting · Front desk (computer #11)'), 'selection identifies duplicate computer names by client and device '+width);
   check((await page.locator('#westy-selection-list li').first().textContent()).includes('Example Accounting'),'selection follows click order '+width);
   await page.reload();check(await page.getByLabel('Select alert 101',{exact:true}).isChecked(),'selection survives reload '+width);
   await page.locator('#wq-search').fill('Dental');await page.getByRole('button',{name:'Clear selection',exact:true}).click();await page.getByRole('button',{name:'Select visible alerts',exact:true}).click();
   check(await page.locator('#westy-selected-count').textContent()==='1 selected','select visible respects filters '+width);
   check(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),'attention fits viewport '+width);
   await page.screenshot({path:path.join(shots,'selection-'+width+'.png'),fullPage:true});
   const starts=[];page.on('request',r=>{if(r.url().endsWith('assistant_queue.php')&&r.postData()?.includes('action=start'))starts.push(new URLSearchParams(r.postData()));});
   await page.getByRole('button',{name:'Start Westy',exact:true}).click();await page.waitForURL('**/westy_queue.php?id=*');
   await page.locator('#westy-approval-script').waitFor();
   const westyRow=page.locator('nav.mp-tabs[aria-label="Westy"] a');
   check(await westyRow.count()===3&&(await westyRow.allTextContents()).join('|')==='Overview|Troubleshooting|Alert queue'
     &&await page.locator('nav.mp-tabs[aria-label="Westy"] a[aria-current="page"]').getAttribute('href')===new URL(page.url()).pathname.slice(1)+new URL(page.url()).search,
     'the queue is the Alert queue tab of Westy\'s row, marked as this queue '+width);
   check(starts.length===1&&starts[0].get('alert_ids')==='[100]'&&!!starts[0].get('request_key'),'one Start carries exact selection and retry key '+width);
   check((await page.locator('#westy-approval-target').textContent()).includes('Example Dental · Front desk (computer #10)'),'approval binds client and stable device '+width);
   check(await page.locator('#westy-approval-script img').count()===0&&(await page.locator('#westy-approval-script').textContent()).includes('<img'),'script renders only as text '+width);
   check((await page.locator('#westy-approval-impact').textContent()).includes('needs human approval'),'approval reason and unresolved impact are honest '+width);
   check(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),'approval fits viewport '+width);
   // The one approval card: who and where, the alert on its own line, the script in full, and how long is left.
   const card=page.locator('#westy-queue-approval');
   check((await card.getAttribute('class')).split(' ').includes('mp-approval'),'the queue uses the shared approval card '+width);
   check((await page.locator('#westy-approval-target').textContent())==='Example Dental · Front desk (computer #10)','the target line is the client, the computer and its number, and nothing else '+width);
   check((await page.locator('#westy-approval-alert').textContent())==='Storage almost full','the alert has its own line, without a record number '+width);
   check(!(await card.innerText()).includes('Alert 100'),'no alert record number on the card '+width);
   check((await page.locator('#westy-approval-state').textContent())==='Needs your approval','the card says it needs approval '+width);
   const left=page.locator('#westy-approval-expiry');
   check(/^Expires in (less than a minute|\d+ minutes?|\d+ hours?)$/.test(await left.textContent()),'time left is a duration: '+await left.textContent()+' '+width);
   check(/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} UTC$/.test(await left.getAttribute('title')),'the exact expiry time is on it '+width);
   check(!(await card.innerText()).includes(' UTC'),'no raw timestamp in the card text '+width);
   check(await page.locator('#westy-approval-script').evaluate(e=>e.scrollWidth<=e.clientWidth+1&&getComputedStyle(e).whiteSpace==='pre-wrap'),'the script reads in full without sideways scrolling '+width);
   check(await page.locator('#westy-approval-script').evaluate(e=>parseFloat(getComputedStyle(e).maxHeight)<=16*parseFloat(getComputedStyle(document.documentElement).fontSize)+1),'a long script scrolls inside its box, not the page '+width);
   const approveBox=await card.getByRole('button',{name:'Approve and run'}).boundingBox(),declineBox=await card.getByRole('button',{name:'Decline'}).boundingBox();
   check(approveBox.height>=(width<=600?44:36)-0.5&&declineBox.height>=(width<=600?44:36)-0.5,'approve and decline are full-height buttons '+width);
   check(approveBox.x<=declineBox.x&&approveBox.y<=declineBox.y,'the filled button comes first '+width);
   check(await card.locator('button.btn-primary').count()===1,'one filled button on the card '+width);
   check((await card.innerText()).includes('Approving runs exactly this script, once, on this computer.'),'the card says what approving does '+width);
   // Each queue item says its state as a tag in plain words, then what Westy says about it.
   const states=await page.locator('#westy-queue-items .mp-item-state > span:first-child').allTextContents();
   check(states.join('|')==='Waiting for you|Put aside','item states in plain words: '+states.join('|')+' '+width);
   check(!(await page.locator('#westy-queue-items').innerText()).includes(' — '),'no "state — message" line '+width);
   await page.screenshot({path:path.join(shots,'approval-'+width+'.png'),fullPage:true});
   const token=await page.locator('#westy-queue').getAttribute('data-csrf');
   const data={action:'snapshot',queue_id:'11111111-1111-4111-8111-111111111111',csrf:token};
   const api=base+'/api/assistant_queue.php';
   check((await context.request.get(api)).status()===405,'actual API rejects GET '+width);
   check((await context.request.post(api,{form:{...data,csrf:'wrong'}})).status()===403,'production CSRF check rejects bad token '+width);
   check((await context.request.post(api,{form:data,headers:{'X-Fixture-Anon':'1'}})).status()===401,'actual API rejects anonymous '+width);
   check((await context.request.post(api,{form:data,headers:{'X-Fixture-Role':'viewer'}})).status()===403,'actual API rejects customer role '+width);
   check((await context.request.post(api,{form:data,headers:{'X-Fixture-User':'2','X-Fixture-Role':'tech'}})).status()===409,'actual owner check rejects another technician '+width);
   check((await context.request.post(api,{form:data,headers:{'X-Fixture-Tenant':'2'}})).status()===404,'actual snapshot reader hides other tenant '+width);
   const before=await (await context.request.post(api,{form:data})).json();
   const after=await (await context.request.post(api,{form:data})).json();
   check(JSON.stringify(before)===JSON.stringify(after),'snapshot polling does not advance queue '+width);
   await page.clock.install();
   await preemptSnapshot(page,'pause','Pause','paused',width);
   check(await page.getByRole('button',{name:'Approve and run'}).isDisabled(),'paused queue cannot approve '+width);
   // The card says why: a paused queue is not "needs your approval" beside a button that cannot be pressed.
   check((await page.locator('#westy-approval-state').textContent())==='Queue paused','a paused queue says so on the card '+width);
   check((await page.locator('#westy-approval-expiry').textContent()).endsWith(' · Resume the queue to approve.'),'and says what to do about it '+width);
   check(!(await page.locator('#westy-approval-state').getAttribute('class')).includes('tag-queued'),'the paused tag is not the caution "waiting for you" tag '+width);
   await page.getByRole('button',{name:'Resume',exact:true}).click();await page.getByRole('heading',{name:'Queue running'}).waitFor();
   check((await page.locator('#westy-approval-state').textContent())==='Needs your approval'&&!(await page.locator('#westy-approval-expiry').textContent()).includes('Resume'),'resumed, it needs approval again '+width);
   await page.getByRole('button',{name:'Approve and run'}).click();await page.getByRole('heading',{name:'Approved — waiting for revalidation'}).waitFor();
   check(await page.getByRole('button',{name:'Approve and run'}).isDisabled(),'accepted proposal cannot be clicked again '+width);
   await page.reload();await page.getByRole('heading',{name:'Approved — waiting for revalidation'}).waitFor();
   check(true,'saved queue resumes same approval after reload '+width);
   await preemptSnapshot(page,'stop','Stop','stopped',width);
   await context.setExtraHTTPHeaders({'X-Fixture-Busy':'1'});
   await page.getByRole('link',{name:'View saved session'}).click();
   await page.getByText('Saved synthetic queue evidence. A report alone does not verify recovery.',{exact:true}).waitFor();
   check(await page.title()==='Westy Troubleshooting','linked actual saved session renders during held provider locks '+width);
   check(!(await page.locator('#wd-abort').isVisible())&&await page.locator('#wd-approval button').count()===0,'linked evidence remains read only '+width);
   await context.close();
  }
  for(const width of [1440,390]){
   const context=await browser.newContext({viewport:{width,height:1000},extraHTTPHeaders:{'X-Fixture-Multiple':'1'}});const page=await context.newPage();
   page.on('pageerror',e=>errors.push(e.message));page.on('console',m=>{if(m.type()==='error')errors.push(m.text());});
   await page.goto(base+'/westy_queue.php?id=11111111-1111-4111-8111-111111111111');
   await page.locator('#westy-queue-approval-2').waitFor();
   check(await page.locator('.westy-queue-approval').count()===2,'all parked approval cards rendered '+width);
   check((await page.locator('#westy-approval-target-2').textContent()).includes('Example Accounting'),'second approval identifies its own customer/device '+width);
   check(await page.evaluate(()=>new Set([...document.querySelectorAll('[id]')].map(e=>e.id)).size===document.querySelectorAll('[id]').length),'multiple cards have unique accessible IDs '+width);
   const sent=[];page.on('request',r=>{if(r.url().endsWith('assistant_queue.php'))sent.push(new URLSearchParams(r.postData()||''));});
   // A click that finds Westy busy says it is waiting and leaves the other buttons usable. Its answer stays in view through the status reads.
   let answer;const busyText='Westy is busy right now. Nothing was changed. Try again in a moment.';
   const busyRoute=async route=>{
    if(new URLSearchParams(route.request().postData()||'').get('action')!=='approve')return route.continue();
    await new Promise(resolve=>{answer=resolve;});await route.fulfill({status:409,contentType:'application/json',body:JSON.stringify({ok:false,error:busyText})});
   };
   await page.route('**/api/assistant_queue.php',busyRoute);
   const waitingCard=page.locator('#westy-queue-approval-2');
   await waitingCard.getByRole('button',{name:'Approve and run'}).click();
   await waitingCard.getByRole('button',{name:'Working…',exact:true}).waitFor();
   check(await waitingCard.getByRole('button',{name:'Decline',exact:true}).isEnabled()&&await page.getByRole('button',{name:'Stop',exact:true}).isEnabled(),'Stop and Decline stay usable while Approve waits '+width);
   while(!answer)await page.waitForTimeout(20);answer();
   await page.getByText(busyText,{exact:true}).waitFor();
   check(await waitingCard.getByRole('button',{name:'Approve and run'}).isEnabled(),'after a busy answer Approve can be tried again '+width);
   const read=page.waitForResponse(r=>r.url().endsWith('assistant_queue.php')&&r.ok(),{timeout:15000});await read;await page.waitForTimeout(100);
   check(await page.locator('#westy-queue-error').evaluate((e,text)=>{const r=e.getBoundingClientRect();return !e.hidden&&e.textContent===text&&r.top>=0&&r.bottom<=innerHeight;},busyText),'the busy answer stays in view through a status read '+width);
   await page.unroute('**/api/assistant_queue.php',busyRoute);
   for(let i=errors.length-1;i>=0;i--)if(errors[i].includes('409 (Conflict)'))errors.splice(i,1);
   const second=page.locator('#westy-queue-approval-2');await second.getByRole('button',{name:'Approve and run'}).focus();
   await page.clock.install();await page.clock.runFor(5100);
   check(await second.getByRole('button',{name:'Approve and run'}).evaluate(e=>e===document.activeElement),'refresh preserves focus on the exact approval '+width);
   await second.getByRole('button',{name:'Approve and run'}).click();await second.getByRole('heading',{name:'Approved — waiting for revalidation'}).waitFor();
   check(sent.some(p=>p.get('action')==='approve'&&p.get('approval_id')==='2'&&p.get('item_id')==='2'&&p.get('script_sha256')?.length===64),'second button submits its own immutable identity '+width);
   check(await page.locator('#westy-queue-approval').getByRole('button',{name:'Approve and run'}).isEnabled(),'approval of second device leaves first pending '+width);
   await page.screenshot({path:path.join(shots,'parked-'+width+'.png'),fullPage:true});
   check(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),'multiple approvals fit viewport '+width);
   await page.locator('#westy-queue-approval').getByRole('button',{name:'Decline',exact:true}).click();
   await page.locator('#westy-approval-target').filter({hasText:'Example Accounting'}).waitFor();
   check(sent.some(p=>p.get('action')==='deny'&&p.get('approval_id')==='1'&&p.get('item_id')==='1'),'decline retains first device binding '+width);
   check(await page.locator('.westy-queue-approval').count()===1,'decline removes only the matching approval '+width);
   await preemptSnapshot(page,'stop','Stop','stopped',width);
   check(await page.getByRole('button',{name:'Approve and run'}).isDisabled(),'Stop prevents remaining parked approval '+width);
   await context.close();
  }
  // An approval that has expired, as the server says: the card says so, and Approve cannot be pressed.
  for(const width of [1440,390]){
   const context=await browser.newContext({viewport:{width,height:1000},extraHTTPHeaders:{'X-Fixture-Expired':'1'}});const page=await context.newPage();
   page.on('pageerror',e=>errors.push(e.message));page.on('console',m=>{if(m.type()==='error')errors.push(m.text());});
   await page.goto(base+'/westy_queue.php?id=11111111-1111-4111-8111-111111111111');
   await page.locator('#westy-approval-script').waitFor();
   const snapshot=await (await context.request.post(base+'/api/assistant_queue.php',{form:{action:'snapshot',queue_id:'11111111-1111-4111-8111-111111111111',csrf:await page.locator('#westy-queue').getAttribute('data-csrf')}})).json();
   check(snapshot.approvals.length===1&&snapshot.approvals[0].expired===true&&snapshot.approvals[0].status==='pending','the server says this approval has expired '+width);
   check((await page.locator('#westy-approval-state').textContent())==='Expired','an expired approval is tagged Expired '+width);
   check((await page.locator('#westy-approval-expiry').textContent())==='Expired. Westy will ask again.','and says Westy will ask again '+width);
   check((await page.locator('#westy-approval-expiry').getAttribute('class')).split(' ').includes('is-expired')&&/ UTC$/.test(await page.locator('#westy-approval-expiry').getAttribute('title')),'with the exact time still on it '+width);
   check(await page.getByRole('button',{name:'Approve and run'}).isDisabled(),'an expired approval cannot be approved '+width);
   check(await page.getByRole('button',{name:'Decline',exact:true}).isEnabled()&&await page.getByRole('button',{name:'Skip this alert'}).isEnabled(),'it can still be declined or skipped '+width);
   check((await page.locator('#westy-queue-items .mp-item-state > span:first-child').first().textContent())==='Working','its item is no longer "Waiting for you" '+width);
   check(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),'expired approval fits viewport '+width);
   await page.screenshot({path:path.join(shots,'expired-'+width+'.png'),fullPage:true});
   await context.close();
  }
  // A browser whose own clock is wrong. Whether an approval has expired is the server's word, so a clock
  // that runs an hour fast must not say "Expired" beside a working Approve button, and the time left is
  // worked out on the server's clock either way.
  for(const [name,offset] of [['an hour fast',3600000],['an hour slow',-3600000],['a day fast',86400000]]){
   const context=await browser.newContext({viewport:{width:1440,height:1000}});const page=await context.newPage();
   page.on('pageerror',e=>errors.push(e.message));page.on('console',m=>{if(m.type()==='error')errors.push(m.text());});
   await page.addInitScript(ms=>{const real=Date.now.bind(Date);Date.now=()=>real()+ms;},offset);
   await page.goto(base+'/westy_queue.php?id=11111111-1111-4111-8111-111111111111');
   await page.locator('#westy-approval-script').waitFor();
   const said=await page.locator('#westy-approval-expiry').textContent();
   check(/^Expires in 1[45] minutes$/.test(said),'a browser clock '+name+' still reads the real time left: '+said);
   check((await page.locator('#westy-approval-state').textContent())==='Needs your approval'&&!(await page.locator('#westy-approval-expiry').getAttribute('class')).includes('is-expired'),'a browser clock '+name+' does not call a live approval expired');
   check(await page.getByRole('button',{name:'Approve and run'}).isEnabled(),'and Approve is available, as the card says, with a clock '+name);
   await context.close();
  }
  // The Windows memory test in a session: the card a person approves, the wait with its Cancel button, and the result. The server's
  // answers are made up here; the real ones are tested in MySQL.
  const cardText=[...(await readFile(path.join(portal,'lib','westy_memory_test.php'),'utf8')).match(/const WESTY_MEMORY_CARD = ([\s\S]*?);\r?\n/)[1].matchAll(/'([^']*)'|"([^"]*)"/g)].map(m=>m[1]??m[2]).join('');
  check(cardText.startsWith('Schedule the Windows memory test')&&cardText.endsWith('before that restart.'),'the card has the words of the server');
  for(const width of [1440,390]) for(const colorScheme of ['light','dark']){
   const context=await browser.newContext({viewport:{width,height:1000},colorScheme});const page=await context.newPage();const name=width+'-'+colorScheme;
   page.on('pageerror',e=>errors.push(e.message));page.on('console',m=>{if(m.type()==='error')errors.push(m.text());});
   await page.addInitScript(()=>addEventListener('DOMContentLoaded',()=>{document.documentElement.dataset.theme='system';}));
   const script="$r=[ordered]@{check='memory_test_schedule'}\n<img src=x onerror=alert(1)>";
   const card={id:7,step:'waiting',outcome:'',title:'Memory test scheduled',text:"It runs the next time someone restarts this computer. Milepost won't restart it. <b>x</b>",can_cancel:true,scheduled_at:'2026-12-29T01:00:00Z',cancels_at:'2027-01-05T01:00:00Z',ended_at:null};
   const probe={id:5,seq:3,hypothesis:'Four different stop codes in ten days point to the memory.',explanation:cardText,script,script_sha256:'a'.repeat(64),class:'mutating',decision:'pending',job_id:null,result_excerpt:null,execution:null};
   const base0={ok:true,session_id:101,permission:'auto',agent:{id:10,name:'FRONT-DESK'},probes:[probe],pending:null,memory_test:null,report:null,followups:[],followups_left:3,error:null};
   let state={...base0,status:'awaiting_approval',pending:{probe_id:5,...probe,memory_test:true}};const sent=[];
   await page.route('**/api/assistant_diag.php',async route=>{
    const post=new URLSearchParams(route.request().postData()||''),action=post.get('action');
    if(action!=='snapshot'&&action!=='poll')sent.push(post);
    if(action==='approve')state={...base0,status:'done',report:'Synthetic report.',memory_test:card};
    if(action==='memory_test_cancel')state={...state,memory_test:{...card,step:'canceling',title:'Canceling the memory test',text:'If the computer restarts first, the test still runs.',can_cancel:false,cancels_at:null}};
    await route.fulfill({contentType:'application/json',body:JSON.stringify(state)});
   });
   await page.goto(base+'/westy_diag.php?session=101');
   await page.getByRole('heading',{name:'Westy wants to schedule a memory test',exact:true}).waitFor();
   check((await page.locator('#wd-approval pre').textContent())===script&&await page.locator('#wd-approval img').count()===0,'the exact script is shown as text '+name);
   // Each card arrives with a short animation and is then complete. Nothing in it may stay half drawn.
   // A check-in may redraw a card while it arrives, so wait until nothing is moving instead of for one animation to finish.
   const settled=()=>page.waitForFunction(()=>document.getAnimations().every(a=>a.effect.getComputedTiming().iterations===Infinity));
   const track=()=>page.locator('.wd-memory-track li').evaluateAll(all=>all.map(li=>li.className+':'+li.textContent).join('|'));
   await settled();
   check(await page.locator('.mp-approval-ico svg[aria-hidden="true"] path').count()===3,'the approval has its picture '+name);
   check(await page.locator('#wd-approval pre').getAttribute('tabindex')==='0','the keyboard reaches the script '+name);
   await page.screenshot({path:path.join(shots,'memory-approval-'+name+'.png'),fullPage:true});
   await page.getByRole('button',{name:'Approve and schedule',exact:true}).click();
   await page.getByRole('heading',{name:'Memory test scheduled',exact:true}).waitFor();
   check(sent[0].get('action')==='approve'&&sent[0].get('script_sha256')==='a'.repeat(64)&&sent[0].get('probe_id')==='5','the approval names the script that was shown '+name);
   check(await page.locator('#wd-memory b').count()===0&&(await page.locator('#wd-memory').textContent()).includes('<b>x</b>'),'the words of the server are text '+name);
   check(await page.evaluate(()=>document.documentElement.scrollWidth<=document.documentElement.clientWidth),'the memory test card fits '+name);
   await settled();
   check(await page.locator('.wd-memory-card').getAttribute('data-look')==='wait'&&await track()==='is-done:Schedule, done|is-now:Restart, in progress|is-off:Result, not reached','it waits for the restart '+name);
   await page.screenshot({path:path.join(shots,'memory-waiting-'+name+'.png'),fullPage:true});
   await page.getByRole('button',{name:'Cancel the memory test',exact:true}).click();
   await page.getByRole('heading',{name:'Canceling the memory test',exact:true}).waitFor();
   check(sent.length===2&&sent[1].get('action')==='memory_test_cancel'&&sent[1].get('memory_test_id')==='7'&&sent[1].get('session_id')==='101','one click cancels this test '+name);
   check(await page.getByRole('button',{name:'Cancel the memory test',exact:true}).count()===0,'it can not be canceled twice '+name);
   check(await track()==='','no step is claimed while it is canceled '+name);
   for(const [outcome,title,text] of [['errors','Memory errors found','The Windows memory test found errors. The memory, its slot or its settings are likely faulty. Back up this computer soon, then test or replace the memory modules one at a time.'],['passed','No memory errors found','This Windows memory test found none. One test does not prove that the memory is good: a fault that comes and goes can be missed.']]){
    state={...state,memory_test:{...card,step:'ended',outcome,title,text,can_cancel:false,cancels_at:null,ended_at:'2026-12-30T09:12:00Z'}};
    await page.reload();await page.getByRole('heading',{name:title,exact:true}).waitFor();
    await settled();
    check(await page.locator('.wd-memory-card').getAttribute('data-look')===(outcome==='errors'?'errors':'clear')&&(await track()).endsWith(outcome==='errors'?'is-done is-bad:Result, done':'is-done:Result, done'),'the picture and the steps follow the result '+outcome+' '+name);
    await page.screenshot({path:path.join(shots,'memory-'+outcome+'-'+name+'.png'),fullPage:true});
   }
   check(await page.locator('.wd-memory-card').getAttribute('data-outcome')==='passed','the card carries its outcome '+name);
   await context.close();
  }
  check(errors.length===0,'no unexpected browser errors: '+JSON.stringify(errors));check(!/PHP (Warning|Fatal|Parse)/.test(stderr),'no PHP errors: '+stderr.slice(-400));
  console.log('Westy queue browser: '+checks+' passed. Screenshots '+shots);
 }
} catch(error) { console.error(stderr.slice(-5000)); console.error(errors); const page=browser?.contexts()[0]?.pages()[0]; if(page){console.error(await page.locator('body').innerText());await page.screenshot({path:path.join(shots,'failure.png'),fullPage:true});} throw error; } finally {await browser?.close();server?.kill();await rm(root,{recursive:true,force:true});}
