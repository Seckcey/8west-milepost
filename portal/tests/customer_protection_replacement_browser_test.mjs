/** The actual replacement section and its real form validator; synthetic session and state, no Gateway, provider or endpoint. */
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {mkdtemp,mkdir,cp,writeFile,rm,realpath} from 'node:fs/promises';
import {createRequire} from 'node:module';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
const require=createRequire(import.meta.url);
const {chromium}=require('playwright');
const portal=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
const parent=await realpath(os.tmpdir());
const root=await mkdtemp(path.join(parent,'mp-replacement-browser-'));
const shots=process.env.MP_REPLACEMENT_SCREENSHOTS||path.join(parent,'mp-replacement-shots');
let server,browser; const errors=[];
// Session, role and CSRF stubs only. The page loads the REAL replacement library (form validator, refusal
// texts) and the REAL view; the fixture stands in for the Gateway by recording each accepted action.
const fixture=`<?php
session_start();
function e($v):string{return htmlspecialchars((string)$v,ENT_QUOTES,'UTF-8');}
function csrf_token():string{return $_SESSION['csrf']??=bin2hex(random_bytes(32));}
function tenant_require():int{return 1;}
function cfg($key,$default=null){return $default;}
`;
const page=`<?php
declare(strict_types=1);
require_once __DIR__.'/../lib/fixture.php';
require_once __DIR__.'/../lib/customer_benefit_protection.php';
require_once __DIR__.'/../lib/bitdefender_customer_install_view.php';
require_once __DIR__.'/../lib/bitdefender_progress.php';
$file=__DIR__.'/../state.json';
$state=is_file($file)?json_decode((string)file_get_contents($file),true):['enabled'=>true,'step'=>null,'posts'=>[]];
$role=$_SERVER['HTTP_X_FIXTURE_ROLE']??'tech';
if(($_SERVER['REQUEST_METHOD']??'GET')==='POST'){
    // The controller's order: role and the exact named form with its CSRF token before anything else.
    if(!in_array($role,['admin','tech'],true)||!mp_cprp_form_valid($_POST,$_SESSION)){http_response_code(403);exit('Unavailable');}
    $state['posts'][]=$_POST['action'];
    try{
        if(in_array($_POST['action'],['replacement_propose','replacement_install'],true)&&!hash_equals(bd_deploy_confirmation(),$_POST['confirm'])){
            $flash=bd_deploy_known_text('confirmation_mismatch');
        }elseif($_POST['action']==='replacement_propose'){
            mp_cpr_replaces_agent_id($_POST['replaces_agent_id'],12);
            $state['step']=['step_ref'=>str_repeat('6',32),'state'=>'proposed','from_agent_id'=>(int)$_POST['replaces_agent_id'],
                'from_name'=>[11=>'Front desk (old)',13=>'Reception <laptop>'][(int)$_POST['replaces_agent_id']]];
            $flash='Recorded. Nothing was installed.';
        }elseif($_POST['action']==='replacement_install'){
            if(($state['step']['step_ref']??null)!==$_POST['step_ref'])throw new MpCbpRefused('replacement_not_pending');
            $state['step']['state']='job_created';$flash='The installation on this computer was started.';
        }else{
            if(($state['step']['state']??null)!=='job_created')throw new MpCbpRefused('replacement_not_started');
            $state['step']['state']='completed';$flash='The customer\\'s included protection now belongs to this computer.';
        }
    }catch(MpCbpRefused $e){$flash=mp_cprp_reason_text($e->reason);}
    file_put_contents($file,json_encode($state));
    $_SESSION['flash']=$flash;header('Location: bitdefender.php',true,303);exit;
}
header('Cache-Control: no-store, private');
$flash=$_SESSION['flash']??null;unset($_SESSION['flash']);
$model=['clientId'=>1,'installationAgent'=>['id'=>12,'display_name'=>'FRONT-DESK-2','hostname'=>'FRONT-DESK-2'],'installationReview'=>str_repeat('b',48),'installationReplacement'=>['enabled'=>$state['enabled'],'step'=>$state['step'],
    'candidates'=>[['agent_id'=>11,'name'=>'Front desk (old)'],['agent_id'=>13,'name'=>'Reception <laptop>']]]];
$facts=['modules'=>array_fill_keys(array_keys(mp_bd_workspace_module_labels()),'enabled'),'removes_competitors'=>'yes','warnings'=>[]];
$context=['may_request'=>true,'deployment'=>($state['step']['state']??null)==='job_created'?['state'=>'installing']:null,
    'packages'=>[['package_ref'=>'pkg_'.str_repeat('c',32),'name'=>'8 West protection']+$facts,['package_ref'=>'pkg_'.str_repeat('d',32),'name'=>'Without firewall']+$facts]];
?><!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Replacement computer</title>
<link rel="stylesheet" href="assets/w365/w365.css"><link rel="stylesheet" href="assets/css/app.css"></head><body><main class="container" style="max-width:1200px;margin:auto;padding:24px">
<?php if($flash!==null):?><p role="alert" class="bd-notice"><?=e($flash)?></p><?php endif;?>
<?php bd_customer_replacement_render($model,$context);?>
<p id="posts" style="overflow-wrap:anywhere"><?=e(implode(',',$state['posts']))?></p></main></body></html>`;
try {
  await mkdir(path.join(root,'lib')); await mkdir(path.join(root,'public')); await mkdir(shots,{recursive:true});
  await cp(path.join(portal,'lib'),path.join(root,'lib'),{recursive:true});
  await writeFile(path.join(root,'lib','fixture.php'),fixture);
  for(const name of ['tenancy','bootstrap']) await writeFile(path.join(root,'lib',name+'.php'),"<?php require_once __DIR__.'/fixture.php';");
  await writeFile(path.join(root,'public','bitdefender.php'),page);
  await cp(path.join(portal,'public','assets'),path.join(root,'public','assets'),{recursive:true});
  server=spawn(process.env.MP_PHP_BINARY||'php',['-S','127.0.0.1:18985','-t',path.join(root,'public')],{stdio:['ignore','ignore','pipe']});
  let stderr=''; server.stderr.on('data',v=>stderr+=v);
  const base='http://127.0.0.1:18985';
  for(let i=0;i<50;i++){try{if((await fetch(base+'/bitdefender.php')).ok)break;}catch{}await new Promise(r=>setTimeout(r,100));if(i===49)throw Error(stderr);}
  browser=await chromium.launch({headless:true});
  for(const width of [1440,390]) {
    await rm(path.join(root,'state.json'),{force:true});
    const context=await browser.newContext({viewport:{width,height:1000}}); const tab=await context.newPage();
    tab.on('pageerror',e=>errors.push(e.message));
    await tab.goto(base+'/bitdefender.php');
    assert.ok(await tab.getByRole('heading',{name:'Replacement computer'}).isVisible());
    const old=tab.getByLabel('Old computer');
    assert.equal(await old.inputValue(),'','the OLD computer choice starts blank');
    assert.deepEqual(await old.locator('option').allInnerTexts(),['Choose the old computer','Front desk (old)','Reception <laptop>'],
      'every candidate is listed by its escaped name');
    // The button is the confirmation: there is nothing to type and no phrase to read.
    const nothingToType=async()=>{
      assert.equal(await tab.getByRole('textbox').count(),0,'the form has no field to type in');
      assert.doesNotMatch(await tab.locator('body').innerText(),/INSTALL BITDEFENDER/i,'the page shows no phrase');
    };
    await nothingToType();
    // A blank choice cannot be submitted, and a page load or reload performs no action.
    await tab.getByLabel('8 West protection').check();
    await tab.getByRole('button',{name:'Record replacement'}).click();
    assert.equal(await tab.locator('#posts').innerText(),'','the required blank choice blocks the submission in the browser');
    await tab.reload();
    assert.equal(await tab.locator('#posts').innerText(),'','loading the page performs nothing');
    // Record, then reload: one named POST, redirected (303), never resubmitted.
    await tab.getByLabel('Old computer').selectOption('13');
    await tab.getByLabel('8 West protection').check();
    await tab.getByRole('button',{name:'Record replacement'}).click();
    await tab.getByRole('alert').filter({hasText:'Recorded. Nothing was installed.'}).waitFor({state:'visible',timeout:5000});
    assert.ok(await tab.getByRole('status').filter({hasText:'Recorded: FRONT-DESK-2 replaces Reception <laptop>. Nothing is installed yet. Next is step 3.'}).isVisible(),'the page names the old computer');
    await tab.reload();
    assert.equal(await tab.locator('#posts').innerText(),'replacement_propose','a reload after the redirect does not resubmit');
    assert.equal(await tab.getByRole('button',{name:'Record replacement'}).count(),0,'a recorded step shows no second proposal');
    // The wrong old computer: the page names it, and the same person records another one there.
    await tab.getByText('Choose another old computer or package').click();
    assert.equal(await tab.getByLabel('Old computer').inputValue(),'','the choice starts blank again');
    await tab.getByLabel('Old computer').selectOption('11');
    await tab.getByLabel('8 West protection').check();
    await tab.getByRole('button',{name:'Record replacement'}).click();
    await tab.getByText('Recorded: FRONT-DESK-2 replaces Front desk (old).').waitFor({state:'visible',timeout:5000});
    assert.equal(await tab.locator('#posts').innerText(),'replacement_propose,replacement_propose','corrected with one more named POST');
    await tab.screenshot({path:path.join(shots,'replacement-recorded-'+width+'.png'),fullPage:true});
    // INSTALL needs its own confirmation; a request with another value is refused with a plain explanation.
    await nothingToType();
    await tab.locator('form',{has:tab.getByRole('button',{name:'Install replacement on FRONT-DESK-2',exact:true})}).locator('input[name="confirm"]').evaluate(field=>{field.value='install';});
    await tab.getByRole('button',{name:'Install replacement on FRONT-DESK-2',exact:true}).click();
    await tab.getByRole('alert').filter({hasText:'The installation was not confirmed. Open the page again and press the confirm button.'}).waitFor({state:'visible',timeout:5000});
    assert.ok(await tab.getByRole('status').filter({hasText:'Nothing is installed yet. Next is step 3.'}).isVisible(),'a refused INSTALL changes nothing');
    // A script may submit the form without its button. The confirmation is in the form itself.
    await tab.locator('form',{has:tab.getByRole('button',{name:'Install replacement on FRONT-DESK-2',exact:true})}).evaluate(form=>form.requestSubmit());
    await tab.getByRole('alert').filter({hasText:'installation on this computer was started'}).waitFor({state:'visible',timeout:5000});
    assert.ok(await tab.getByRole('status').filter({hasText:'Bitdefender is being installed on FRONT-DESK-2. Next is step 4.'}).isVisible());
    assert.equal(await tab.getByRole('button',{name:'Install replacement on FRONT-DESK-2',exact:true}).count(),0,'a step with its job offers no second INSTALL');
    // This session's real CSRF token, as the page rendered it: the role and action refusals below must not rest on CSRF.
    const csrf=await tab.locator('input[name="csrf"]').first().inputValue();
    assert.match(csrf,/^[a-f0-9]{64}$/,'the page carries the session CSRF token');
    await tab.getByRole('button',{name:'Finish replacement'}).click();
    await tab.getByRole('alert').filter({hasText:'now belongs to this computer'}).waitFor({state:'visible',timeout:5000});
    assert.ok(await tab.getByRole('status').filter({hasText:'Replacement finished.'}).isVisible());
    assert.equal(await tab.locator('form').count(),0,'a finished step offers no action');
    // Diagnostic only: the same predicate, and on failure the measured widths and the first 10 offending elements
    // (identifiers, bounds and text LENGTH, never text), each placed as #posts, inside #client-replacement or elsewhere.
    const fit=await tab.evaluate(()=>{
      const offenders=[...document.querySelectorAll('*')].filter(el=>el.getBoundingClientRect().right>innerWidth+1||el.scrollWidth>el.clientWidth+1);
      return {fits:document.documentElement.scrollWidth<=innerWidth+1,innerWidth,clientWidth:document.documentElement.clientWidth,
        scrollWidth:document.documentElement.scrollWidth,offenderCount:offenders.length,offenders:offenders.slice(0,10).map(el=>{const r=el.getBoundingClientRect();
          return {tag:el.tagName.toLowerCase(),id:el.id.slice(0,40),className:(el.getAttribute('class')||'').slice(0,80),left:Math.round(r.left),right:Math.round(r.right),
            width:Math.round(r.width),scrollWidth:el.scrollWidth,clientWidth:el.clientWidth,textLength:(el.textContent||'').length,
            where:el.id==='posts'?'#posts':el.closest('#client-replacement')?'inside #client-replacement':'elsewhere'};})};
    });
    assert.ok(fit.fits,'the replacement section fits the viewport; measured '+JSON.stringify({width,...fit}));
    await tab.screenshot({path:path.join(shots,'replacement-finished-'+width+'.png'),fullPage:true});
    // The server refuses a wrong CSRF token, another role and an action of another form. The role and action cases
    // carry this session's VALID token, so each is refused by its own check; the accepted control is the same request.
    const accepted='replacement_propose,replacement_propose,replacement_install,replacement_install,replacement_finalize';
    const finish={csrf,action:'replacement_finalize',step_ref:'6'.repeat(32)};
    for(const [form,headers,label] of [
      [{...finish,csrf:'0'.repeat(64)},{},'a wrong CSRF token'],
      [finish,{'X-Fixture-Role':'viewer'},'a viewer with a valid CSRF token'],
      [{...finish,action:'install_computer'},{},'another action with a valid CSRF token'],
    ]) {
      assert.equal((await context.request.post(base+'/bitdefender.php',{form,headers,maxRedirects:0})).status(),403,'refused: '+label);
    }
    assert.equal(await tab.reload().then(()=>tab.locator('#posts').innerText()),accepted,'the refusals recorded nothing');
    assert.equal((await context.request.post(base+'/bitdefender.php',{form:finish,headers:{'X-Fixture-Role':'tech'},maxRedirects:0})).status(),303,
      'accepted control: the same valid-CSRF request from a technician passes the form check');
    assert.equal(await tab.reload().then(()=>tab.locator('#posts').innerText()),accepted+',replacement_finalize',
      'only the accepted named actions were recorded, the control exactly once');
    await context.close();
  }
  assert.deepEqual(errors,[]); assert.doesNotMatch(stderr,/PHP (?:Warning|Fatal error|Deprecated)/);
  console.log('PASS customer protection replacement browser: blank OLD choice, three named actions, PRG, confirmation by the button alone, CSRF refusal, role and action refusal under a valid session CSRF token, accepted control at 1440px and 390px (synthetic page, not public/bitdefender.php); screenshots '+shots);
} finally {
  if(browser)await browser.close(); if(server){server.kill();await new Promise(resolve=>server.once('exit',resolve));}
  const actual=await realpath(root); assert.ok(actual.startsWith(parent+path.sep)); await rm(actual,{recursive:true,force:true});
}
