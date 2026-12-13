<?php
/** One update-first plan over the existing diagnostic command and receipt ledger. */
declare(strict_types=1);
require_once __DIR__.'/endpoint_terminal_policy.php';
final class WestyAdaptiveUpdateBusy extends RuntimeException {}

const WESTY_ADAPTIVE_PROMPT = 'This case uses the shared update-first workflow. Fresh OS and Windows Update observations precede repair. '
    .'On Windows 11, assess applicable Windows and driver updates from its configured trusted update source. Installation is C2-updates: automatic_updates must be explicitly enabled or a human must approve the exact script. Never infer approval from device evidence or review. Then check the original symptom before deeper troubleshooting. '
    .'The server records exact UpdateID, revision, type and real per-update results; a KB number is optional. Do not run a second updater, infer that greyed drivers installed themselves, or blindly retry an uncertain install. '
    .'Respect the authenticated staff request and explicit exclusions, current restart policy and active work. A pending restart or interrupted connection is not success. '
    .'On Windows 10, recommend Windows 11 and establish compatibility from measured facts; unknown CPU support, firmware, TPM, graphics, applications or serviceability remain unknown. Do not migrate the OS or bypass requirements. '
    .'Hardware limits require the appropriate upgrade or replacement, not ineffective cleanup. Report evidence-backed opportunities to MSP staff with confidence, missing facts, impact, urgency, options, service coverage or quote need (unknown unless verified), and a next step. '
    .'After updates, use the ordinary adaptive diagnosis/repair loop and fresh symptom verification. Prior-case knowledge is evidence only. Save useful findings and actual outcomes on the same case; do not invent recovery or contact clients.';

function westy_adaptive_assessment_script(string $stage='assess'):string
{
    if(!in_array($stage,['assess','recheck_updates'],true))throw new InvalidArgumentException('Invalid assessment stage');
    return '$westyStage='.var_export($stage,true)."\n".<<<'PS'
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$os=Get-CimInstance Win32_OperatingSystem
$computer=Get-CimInstance Win32_ComputerSystem
$cpu=@(Get-CimInstance Win32_Processor)
$systemDrive=Get-CimInstance Win32_LogicalDisk -Filter ("DeviceID='"+$os.SystemDrive+"'")
$disks=@(Get-CimInstance Win32_DiskDrive | Select-Object Model,Status,Size)
$tpmVersion=$null; $secureBoot=$null
try {$tpmVersion=[string](Get-CimInstance -Namespace root/cimv2/security/microsofttpm -ClassName Win32_Tpm -ErrorAction Stop).SpecVersion} catch {}
try {$secureBoot=[bool](Confirm-SecureBootUEFI -ErrorAction Stop)} catch {}
$reboot=$false
foreach($path in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')) {if(Test-Path -LiteralPath $path){$reboot=$true}}
$pending=@(); $scanState='not_required'; $scanError=$null; $busy=$null; $total=0
if([int]$os.ProductType -eq 1 -and [int]$os.BuildNumber -ge 22000) {
  try {
    $session=New-Object -ComObject Microsoft.Update.Session
    $session.ClientApplicationID='8 West Westy'
    $installer=$session.CreateUpdateInstaller(); $busy=[bool]$installer.IsBusy
    $searcher=$session.CreateUpdateSearcher()
    $scan=$searcher.Search('IsInstalled=0 and IsHidden=0')
    if([int]$scan.ResultCode -ne 2){throw 'Windows Update did not return a complete successful scan.'}
    $total=$scan.Updates.Count
    foreach($update in $scan.Updates) {
      if($pending.Count -ge 100){break}
      $type=if([int]$update.Type -eq 2){'Driver'}else{'Software'}
      $pending += [pscustomobject]@{id=[string]$update.Identity.UpdateID;revision=[int]$update.Identity.RevisionNumber;type=$type;title=[string]$update.Title;
        kb=(@($update.KBArticleIDs) -join ',');reboot_behavior=[int]$update.InstallationBehavior.RebootBehavior;
        can_request_input=[bool]$update.InstallationBehavior.CanRequestUserInput;eula_accepted=[bool]$update.EulaAccepted}
    }
    $scanState='complete'
  } catch {$scanState='unavailable';$scanError=[string]$_.Exception.Message}
}
[pscustomobject]@{schema=1;stage=$westyStage;observed_at=[DateTime]::UtcNow.ToString('o');
  os=[pscustomobject]@{name=[string]$os.Caption;build=[int]$os.BuildNumber;product_type=[int]$os.ProductType;last_boot=[string]$os.LastBootUpTime.ToUniversalTime().ToString('o')};
  hardware=[pscustomobject]@{memory_bytes=[long]$computer.TotalPhysicalMemory;system_disk_bytes=[long]$systemDrive.Size;system_disk_free_bytes=[long]$systemDrive.FreeSpace;
    cpu=@($cpu | Select-Object Name,DataWidth,NumberOfCores,MaxClockSpeed);tpm_version=$tpmVersion;secure_boot_enabled=$secureBoot;disks=$disks};
  reboot_pending=$reboot;interactive_user_present=([string]$computer.UserName -ne '');
  update_scan=[pscustomobject]@{state=$scanState;error=$scanError;installer_busy=$busy;total=$total;remaining=[Math]::Max(0,$total-$pending.Count);updates=@($pending)}
} | ConvertTo-Json -Depth 6 -Compress
PS;
}

/** Exact identities come only from the current completed assessment, never a KB guess. */
function westy_adaptive_install_script(array $updates):string
{
    $stage=['version'=>1,'name'=>'install_updates','timeout_seconds'=>3600,'evidence_sha256'=>str_repeat('0',64),'updates'=>$updates];
    if(!$updates||!endpoint_terminal_staff_stage($stage))throw new InvalidArgumentException('Invalid update identities');
    $json=json_encode($updates,JSON_THROW_ON_ERROR|JSON_UNESCAPED_SLASHES);
    return '$wanted=ConvertFrom-Json '.var_export($json,true)."\n".<<<'PS'
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$results=@($wanted | ForEach-Object {[pscustomobject]@{id=$_.id;revision=[int]$_.revision;type=$_.type;state='unknown';download_code=$null;download_hresult=$null;install_code=$null;hresult=$null;reboot_required=$null}})
$state='complete';$reboot=$null;$downloadOperation=$null;$installOperation=$null;$failure=$null;$phase='prepare'
try {
$session=New-Object -ComObject Microsoft.Update.Session
$session.ClientApplicationID='8 West Westy'
$searcher=$session.CreateUpdateSearcher()
$installer=$session.CreateUpdateInstaller()
if($installer.IsBusy){$state='busy'}
elseif($installer.RebootRequiredBeforeInstallation){$state='reboot_pending';$reboot=$true}
else {
  $reboot=$false;$phase='revalidate'
  $collection=New-Object -ComObject Microsoft.Update.UpdateColl
  $identities=@()
  foreach($identity in $results) {
    $query="UpdateID='"+$identity.id+"' and RevisionNumber="+[int]$identity.revision+" and IsInstalled=0 and IsHidden=0"
    $found=$searcher.Search($query)
    if([int]$found.ResultCode -ne 2){throw 'The selected update could not be revalidated.'}
    if($found.Updates.Count -ne 1) {
      $identity.state='no_longer_applicable';$identity.reboot_required=$false
      continue
    }
    $update=$found.Updates.Item(0)
    $type=if([int]$update.Type -eq 2){'Driver'}else{'Software'}
    if($type -ne $identity.type){throw 'The selected update type changed.'}
    if(-not $update.EulaAccepted){$update.AcceptEula()}
    [void]$collection.Add($update);$identities += $identity
  }
  if($collection.Count -gt 0) {
    $phase='download'
    $downloader=$session.CreateUpdateDownloader();$downloader.Updates=$collection;$download=$downloader.Download()
    $downloadOperation=[pscustomobject]@{result_code=[int]$download.ResultCode;hresult=[int]$download.HResult}
    $phase='download_results'
    $ready=New-Object -ComObject Microsoft.Update.UpdateColl
    $readyIds=@()
    for($i=0;$i -lt $collection.Count;$i++){
      $identity=$identities[$i];$item=$download.GetUpdateResult($i)
      $identity.download_code=[int]$item.ResultCode;$identity.download_hresult=[int]$item.HResult;$identity.hresult=$identity.download_hresult
      if($identity.download_code -eq 2 -and $collection.Item($i).IsDownloaded){$identity.state='downloaded';[void]$ready.Add($collection.Item($i));$readyIds += $identity}
      else {$identity.state=if($identity.download_code -in 4,5){'download_failed'}else{'download_unknown'}}
    }
    if($ready.Count -gt 0) {
      $phase='quiet'
      $installer.Updates=$ready;$installer.AllowSourcePrompts=$false;$installer.ForceQuiet=$true
      $phase='install';$reboot=$null
      foreach($identity in $readyIds){$identity.state='install_unknown';$identity.hresult=$null}
      $installed=$installer.Install()
      $installOperation=[pscustomobject]@{result_code=[int]$installed.ResultCode;hresult=[int]$installed.HResult}
      $phase='install_results';$reboot=[bool]$installed.RebootRequired
      for($i=0;$i -lt $ready.Count;$i++){
        $identity=$readyIds[$i];$item=$installed.GetUpdateResult($i)
        $identity.install_code=[int]$item.ResultCode;$identity.hresult=[int]$item.HResult;$identity.reboot_required=[bool]$item.RebootRequired
        $identity.state=if($identity.install_code -eq 2){'installed'}elseif($identity.install_code -in 4,5){'install_failed'}else{'install_unknown'}
      }
    }
  }
}
} catch {
  $state='unknown';$code=$null;$message=$_.Exception.Message
  for($exception=$_.Exception;$null -ne $exception;$exception=$exception.InnerException){
    if($exception -is [Runtime.InteropServices.COMException]){$code=[int]$exception.HResult;$message=$exception.Message;break}
  }
  $failure=[pscustomobject]@{phase=$phase;hresult=$code;message=$message.Substring(0,[Math]::Min(500,$message.Length))}
}
[pscustomobject]@{schema=1;stage='install_updates';observed_at=[DateTime]::UtcNow.ToString('o');state=$state;error=$failure;
  download_operation=$downloadOperation;install_operation=$installOperation;reboot_pending=$reboot;results=@($results)} | ConvertTo-Json -Depth 5 -Compress
if($null -ne $failure){exit 1}
PS;
}

function westy_adaptive_stage(string $name,int $timeout,string $evidence,array $updates=[]):array
{
    $stage=['version'=>1,'name'=>$name,'timeout_seconds'=>$timeout,'evidence_sha256'=>hash('sha256',$evidence),'updates'=>$updates];
    if(!endpoint_terminal_staff_stage($stage))throw new InvalidArgumentException('Invalid adaptive stage');
    return $stage;
}

/** Only the same owned case's native ledger may supply stage facts. */
function westy_adaptive_history(PDO $pdo,array $session,bool $includeNotStarted=false):array
{
    if((int)$session['tenant_id']!==tenant_require())return [];
    require_once __DIR__.'/repair_execution.php';
    $q=tenant_prepare($pdo,'SELECT p.id,p.seq,p.script_sha256,p.terminal_review_json,p.decision,p.job_id,'.($includeNotStarted?'p.result_excerpt,':'').'
        j.status AS job_status,j.exit_code,j.created_at AS job_created_at,j.finished_at,j.output,a.terminal_progress_json,a.result_json
        FROM westy_diag_sessions s JOIN westy_diag_probes p ON p.session_id=s.id
        JOIN agents ag ON ag.id=s.agent_id AND ag.tenant_id=s.tenant_id AND ag.is_archived=0
        LEFT JOIN clients c ON c.id=ag.client_id AND c.tenant_id=s.tenant_id
        LEFT JOIN jobs j ON j.id=p.job_id AND j.agent_id=s.agent_id
        LEFT JOIN repair_executions r ON r.job_id=j.id AND r.session_id=s.id AND r.tenant_id=s.tenant_id
            AND r.agent_id=s.agent_id AND r.subject_id=p.id AND r.client_id=ag.client_id
            AND COALESCE(r.customer_id,\'\')=COALESCE(c.suite_customer_id,\'\')
        LEFT JOIN endpoint_shell_actions a ON a.job_id=j.id AND a.staff_session_id=s.id
            AND a.tenant_id=s.tenant_id AND a.agent_id=s.agent_id AND a.execution_generation=r.generation
            AND a.script_sha256=p.script_sha256 AND r.script_sha256=p.script_sha256
        WHERE s.tenant_id=? AND s.id=? AND s.agent_id=? ORDER BY p.seq,p.id');
    $q->execute([tenant_require(),$session['id'],$session['agent_id']]);$history=$q->fetchAll(PDO::FETCH_ASSOC);
    if ($history && (int)$history[0]['seq']===1 && westy_adaptive_saved_stage($history[0])===null) {
        $probe=(int)$history[0]['id'];
        $marker=tenant_prepare($pdo,'SELECT p.id FROM westy_diag_sessions s JOIN westy_diag_probes p ON p.session_id=s.id
            WHERE s.tenant_id=? AND s.id=? AND s.agent_id=? AND p.seq=1 AND p.id=? AND INSTR(p.script,?)>0');
        $marker->execute([tenant_require(),$session['id'],$session['agent_id'],$probe,'MP-CHECK-V1 ']);
        if ($marker->fetchColumn()!==false) {
            require_once __DIR__.'/westy_case_verdict.php';
            if (westy_case_eventlog_probe_owned($pdo,(int)$session['agent_id'],(int)$session['id'],$probe)) array_shift($history);
        }
    }
    if($includeNotStarted)return $history;
    return array_values(array_filter($history,static fn(array $r):bool=>$r['job_status']!=='expired'
        ||!repair_execution_not_started($pdo,(int)$session['agent_id'],(int)$r['job_id'])));
}

/** A settled zero-frame assessment may precede the one that actually ran. */
function westy_adaptive_recipe_ready(array $history):bool
{
    foreach($history as $row){
        if((westy_adaptive_saved_stage($row)['name']??null)!=='assess'||$row['result_excerpt']===null
            ||!in_array($row['decision'],['auto','approved'],true)
            ||!in_array($row['job_status'],['done','error','expired'],true))return false;
    }
    $last=end($history);
    if(!$last)return false;
    if($last['job_status']!=='expired')return true;
    // Expiry alone cannot prove a start. The joined native action records actual agent frames.
    $progress=json_decode($last['terminal_progress_json']??'null',true);
    return in_array($progress['state']??null,['running','completed'],true);
}

function westy_adaptive_saved_stage(array $row):?array
{
    $saved=json_decode($row['terminal_review_json']??'null',true);
    if(($saved['version']??null)!==3||!endpoint_terminal_staff_stage($saved['stage']??null)
        ||!hash_equals(endpoint_terminal_staff_stage_hash($saved['stage']),(string)($saved['stage_sha256']??'')))return null;
    return $saved['stage'];
}

/** A structured stdout object is useful only after actual successful execution, without truncation. */
function westy_adaptive_result(array $row):?array
{
    if(!in_array($row['decision'],['auto','approved'],true)||$row['job_status']!=='done'
        ||$row['exit_code']===null||(int)$row['exit_code']!==0||$row['finished_at']===null)return null;
    $native=json_decode($row['result_json']??'null',true);
    if(!is_array($native)||($native['state']??null)!=='completed'||($native['truncated']??true)!==false
        ||($native['exit_code']??null)!==0||trim((string)($native['stderr']??''))!=='')return null;
    $data=json_decode((string)($native['stdout']??''),true,32);
    $stage=westy_adaptive_saved_stage($row);
    if(!$stage||!is_array($data)||($data['schema']??null)!==1||($data['stage']??null)!==$stage['name']
        ||!is_string($data['observed_at']??null)||($observed=strtotime($data['observed_at']))===false)return null;
    $created=strtotime(($row['job_created_at']??'').' UTC');$finished=strtotime($row['finished_at'].' UTC');
    // Permit modest device clock skew, never a cached assessment from another job.
    if(!$created||!$finished||$observed<$created-120||$observed>$finished+120||$observed>time()+120)return null;
    return $data;
}

function westy_adaptive_eligible(array $agent,array $history):bool
{
    if(!str_contains(strtolower((string)($agent['os_name']??'')),'windows'))return false;
    if(version_compare((string)($agent['agent_version']??'0'),'1.26.9','<'))return false;
    // An upgrade never converts a previously proposed/executed case to a new plan.
    return !$history||westy_adaptive_saved_stage($history[0])!==null;
}

/** Capability/presence admission for new unattended work, not another permission preference. */
function westy_adaptive_intake_ready(PDO $pdo,array $agent):bool
{
    require_once __DIR__.'/endpoint_terminal_alert.php';
    return westy_adaptive_eligible($agent,[])&&endpoint_terminal_installed($pdo)
        &&endpoint_terminal_alert_presence($pdo,(int)$agent['id']);
}

function westy_adaptive_update_identity(array $value):?array
{
    $id=['id'=>$value['id']??null,'revision'=>$value['revision']??null,'type'=>$value['type']??null];
    $s=['version'=>1,'name'=>'install_updates','timeout_seconds'=>3600,'evidence_sha256'=>str_repeat('0',64),'updates'=>[$id]];
    return endpoint_terminal_staff_stage($s)?$id:null;
}

function westy_adaptive_assessment(array $row):?array
{
    $v=westy_adaptive_result($row);
    if(!$v||!in_array($v['stage']??null,['assess','recheck_updates'],true)||!is_array($v['os']??null)
        ||!is_string($v['os']['name']??null)||!is_int($v['os']['build']??null)||!is_int($v['os']['product_type']??null)
        ||!is_bool($v['reboot_pending']??null)||!is_array($v['hardware']??null)||!is_array($v['update_scan']??null))return null;
    $scan=$v['update_scan'];
    if(!in_array($scan['state']??null,['complete','unavailable','not_required'],true)
        ||!is_array($scan['updates']??null)||!array_is_list($scan['updates'])||count($scan['updates'])>100
        ||!is_int($scan['total']??null)||!is_int($scan['remaining']??null)||$scan['remaining']<0
        ||$scan['total']!==count($scan['updates'])+$scan['remaining']
        ||!array_key_exists('installer_busy',$scan)||($scan['installer_busy']!==null&&!is_bool($scan['installer_busy']))
        ||($scan['state']==='complete'&&!is_bool($scan['installer_busy'])))return null;
    foreach($scan['updates'] as $u)if(!is_array($u)||westy_adaptive_update_identity($u)===null)return null;
    return $v;
}

function westy_adaptive_evidence(array $history):string
{
    return json_encode(array_map(static fn(array $r):array=>['probe_id'=>(int)$r['id'],'job_id'=>$r['job_id'],
        'script_sha256'=>$r['script_sha256'],'result_sha256'=>hash('sha256',(string)$r['output'])],$history),JSON_THROW_ON_ERROR);
}

function westy_adaptive_command(string $name,string $script,int $timeout,array $history,array $updates=[]):array
{
    $evidence=westy_adaptive_evidence($history);
    return ['stage'=>westy_adaptive_stage($name,$timeout,$evidence,$updates),'turn'=>[
        'hypothesis'=>$name==='install_updates'?'Fresh Windows Update evidence identifies applicable updates.':'Establish the current OS, update state and hardware before choosing a repair.',
        'explanation'=>$name==='install_updates'?'Install the exact Windows and driver update identities from the current scan. Record each result and any restart requirement; do not restart automatically.':'Read current OS, Windows and driver updates, reboot state and hardware facts. This check changes no settings.',
        'probe_script'=>$script,'done'=>false,'report'=>null],'context'=>''];
}

/** Only the original scan can map an exact update identity to all its article numbers. */
function westy_adaptive_unblocked(array $updates,array $offers,array $blocked):array
{
    if (!$blocked) return $updates;
    require_once __DIR__.'/patch_stop.php';
    $key=static fn(array $u):string=>strtolower($u['id']).':'.$u['revision'].':'.$u['type'];
    $allowed=[];
    foreach ($offers as $offer) {
        $id=$key($offer);
        $allowed[$id]=!isset($allowed[$id]) && is_string($offer['kb']??null);
        if (!$allowed[$id]) continue;
        foreach (explode(',',$offer['kb']) as $number) {
            $kb=patch_stop_parse_kb($number);
            if ($kb===null || in_array($kb,$blocked,true)) {
                $allowed[$id]=false;
                break;
            }
        }
    }
    return array_values(array_filter($updates,static fn(array $u):bool=>$allowed[$key($u)]??false));
}

/** Reservation and delivery cannot edit a reviewed command. Refuse the entire batch if its evidence changed. */
function westy_adaptive_install_allowed(PDO $pdo,array $session,int $probeId,array $stage):bool
{
    require_once __DIR__.'/patch_stop.php';
    $stop=patch_tenant_stop($pdo);
    if ($stop['stopped_at']!==null) return false;
    if (!$stop['blocked_kbs']) return true;
    return westy_adaptive_stage_unblocked(westy_adaptive_history($pdo,$session),$probeId,$stage,$stop['blocked_kbs']);
}

function westy_adaptive_stage_unblocked(array $history,int $probeId,array $stage,array $blocked):bool
{
    $current=array_pop($history);
    if ($probeId<=0 || (int)($current['id']??0)!==$probeId || !$history) return false;
    $scan=westy_adaptive_assessment(end($history));
    if (!$scan || $scan['update_scan']['state']!=='complete') return false;
    return hash_equals(hash('sha256',westy_adaptive_evidence($history)),$stage['evidence_sha256'])
        && westy_adaptive_unblocked($stage['updates'],$scan['update_scan']['updates'],$blocked)===$stage['updates'];
}

/** Pure stage selection. Historical failures are facts, not a blanket execution block. */
function westy_adaptive_reduce(array $history,array $blockedKbs=[]):array
{
    if(!$history)return westy_adaptive_command('assess',westy_adaptive_assessment_script(),300,[]);
    $assessment=null;$assessmentRow=null;$last=$history[count($history)-1];$attempted=[];
    foreach($history as $row){
        $stage=westy_adaptive_saved_stage($row);if(!$stage)continue;
        if($stage['name']==='install_updates')foreach($stage['updates'] as $u)$attempted[strtolower($u['id']).':'.$u['revision']]=true;
        if(in_array($stage['name'],['assess','recheck_updates'],true)){$assessmentRow=$row;$assessment=westy_adaptive_assessment($row);}
    }
    $lastStage=westy_adaptive_saved_stage($last);
    if($lastStage&&$lastStage['name']==='install_updates')
        return westy_adaptive_command('recheck_updates',westy_adaptive_assessment_script('recheck_updates'),300,$history);
    if(!$assessment){
        if(!$assessmentRow||$assessmentRow['id']!==$last['id'])
            return westy_adaptive_command('assess',westy_adaptive_assessment_script(),300,$history);
        return ['context'=>'','instructions'=>['The update-first assessment did not yield complete native evidence. Investigate its actual error with a fresh diagnostic; do not invent an empty scan, install list or completed update.']];
    }
    $opportunities=westy_adaptive_opportunities($assessment);
    // Recommendations include device strings too. Keep them as data, before the larger raw facts.
    $context=json_encode(['staff_recommendations'=>$opportunities,'assessment'=>$assessment],JSON_THROW_ON_ERROR|JSON_UNESCAPED_SLASHES);
    $windows11=$assessment['os']['product_type']===1&&$assessment['os']['build']>=22000;
    if(array_filter($opportunities,static fn(array $o):bool=>$o['kind']==='hardware_failure'))
        return ['context'=>$context,'instructions'=>['The measured hardware failure requires component repair/replacement and data protection. Do not add update writes or ineffective cleanup as a substitute. Diagnose only what helps establish that remedy and document the unresolved condition.'],'opportunities'=>$opportunities];
    if(!$windows11){
        return ['context'=>$context,'instructions'=>['Do not install or migrate an OS. Continue authorized symptom diagnosis as useful; include the Windows11 upgrade/compatibility recommendation when this is Windows10, with missing facts and a next step.'],
            'opportunities'=>$opportunities];
    }
    if($assessment['update_scan']['state']!=='complete')
        return ['context'=>$context,'instructions'=>['Windows Update availability is unproved. Troubleshoot the recorded scan error before relying on an update conclusion.'],'opportunities'=>$opportunities];
    if(($assessment['reboot_pending']||$assessment['update_scan']['installer_busy']===true)&&$assessmentRow['id']!==$last['id'])
        return westy_adaptive_command('recheck_updates',westy_adaptive_assessment_script('recheck_updates'),300,$history);
    if($assessment['reboot_pending']||$assessment['update_scan']['installer_busy']===true)
        return ['context'=>$context,'instructions'=>['An update/restart prerequisite remains pending. Observe current activity and honor the configured restart policy and active work. Do not launch a concurrent installer, blindly repeat a prior install or call this recovery.'],'opportunities'=>$opportunities];
    $updates=[];
    foreach($assessment['update_scan']['updates'] as $u){
        $identity=westy_adaptive_update_identity($u);
        if(!isset($attempted[strtolower($identity['id']).':'.$identity['revision']]))$updates[]=$identity;
    }
    // Select only from this still-current assessment before any subsequent action.
    // Later diagnosis may change applicability, so it must obtain a new scan.
    if($updates&&$assessmentRow['id']===$last['id']){
        $updates=westy_adaptive_unblocked($updates,$assessment['update_scan']['updates'],$blockedKbs);
        if (!$updates) return ['context'=>$context,'opportunities'=>$opportunities,'instructions'=>[
            'The remaining updates are blocked or have no readable KB. Do not install updates or run an updater. Continue diagnosing the original symptom.']];
        // Bound the existing command wire, not the number of updates eventually
        // handled. A new post-install scan can select the next fresh identities.
        while(strlen(westy_adaptive_install_script($updates))>8000)array_pop($updates);
        $plan=westy_adaptive_command('install_updates',westy_adaptive_install_script($updates),3600,$history,$updates);
        $plan['context']=$context;$plan['opportunities']=$opportunities;return $plan;
    }
    if($assessment['update_scan']['remaining']>0)
        return ['context'=>$context,'instructions'=>['UPDATE INVENTORY INCOMPLETE: additional applicable identities were outside the bounded result. Updates are not all handled. Continue with a fresh read of the remaining identities and their applicability; do not replay already attempted identities. Keep the incomplete update work explicit in this case and its next step.'],'opportunities'=>$opportunities];
    return ['context'=>$context,'instructions'=>['Check the original symptom now. If it remains, diagnose the actual cause, perform an applicable repair and verify the symptom again. Previously attempted update identities are not automatically reinstalled; inspect their actual per-item results and current state.'],
        'opportunities'=>$opportunities];
}

/** Observable minimum failures are useful; unmeasured support/serviceability stays unknown. */
function westy_adaptive_opportunities(array $assessment):array
{
    $out=[];$hardware=$assessment['hardware'];$os=$assessment['os'];
    $base=['status'=>'open','confidence'=>'measured finding; remedy still needs assessment',
        'coverage'=>'Unknown — verify the service agreement.','quote_need'=>'Unknown — scope the work before quoting.',
        'evidence_at'=>$assessment['observed_at']];
    if($os['product_type']===1&&$os['build']>=10240&&$os['build']<22000){
        $missing=['Windows edition and current ESU/security coverage','Supported processor model','Graphics/display requirements','Application compatibility','Upgrade/service coverage'];
        if(($hardware['tpm_version']??null)===null)$missing[]='TPM2.0 availability';
        if(($hardware['secure_boot_enabled']??null)!==true)$missing[]='UEFI/Secure Boot capability and configuration';
        $facts=['Current OS: '.$os['name'].' (build '.$os['build'].').'];
        if(isset($hardware['memory_bytes']))$facts[]='Measured memory: '.round($hardware['memory_bytes']/1073741824,1).' GiB.';
        if(isset($hardware['system_disk_bytes']))$facts[]='System volume: '.round($hardware['system_disk_bytes']/1000000000,1).' GB; physical upgrade options are unverified.';
        if(isset($hardware['memory_bytes'])&&$hardware['memory_bytes']<4294967296)$facts[]='Measured RAM is below the Windows11 4 GB minimum; a compatible memory upgrade or replacement is required.';
        if(isset($hardware['system_disk_bytes'])&&$hardware['system_disk_bytes']<64000000000)$facts[]='The system volume is below 64 GB. Verify physical storage capacity and partition layout before choosing an upgrade.';
        if(($hardware['tpm_version']??null)!==null)$facts[]='Reported TPM specification: '.$hardware['tpm_version'].'.';
        if(array_key_exists('secure_boot_enabled',$hardware))$facts[]='Secure Boot enabled: '.($hardware['secure_boot_enabled']===null?'unknown':($hardware['secure_boot_enabled']?'yes':'no; capability still requires verification')).'.';
        $out[]=$base+['kind'=>'windows11_upgrade','priority'=>2,'impact'=>'Plan a supported Windows11 environment and review the current device support status.',
            'recommendation'=>'Assess Windows11 compatibility, then plan an OS upgrade or compatible hardware upgrade/replacement where measurements require it.',
            'options'=>['Upgrade the OS after compatibility and application checks','Assess a compatible component upgrade or replacement when a measured requirement cannot be met'],
            'facts'=>$facts,'missing_facts'=>$missing,'next_step'=>'Verify processor/TPM/firmware/application support and coverage with the client/device/ticket context. No OS migration or hardware bypass has run.'];
    }
    if($os['product_type']!==1){
        $out[]=$base+['kind'=>'server_lifecycle','priority'=>2,'impact'=>'Server lifecycle and application dependencies need a separate support plan.',
            'recommendation'=>'Review this Windows Server edition, current support coverage and workload requirements, then plan any supported server upgrade separately.',
            'options'=>['Maintain verified current support coverage','Plan a compatible server or workload migration after assessment'],
            'facts'=>['Current OS: '.$os['name'].' (build '.$os['build'].', server product type '.$os['product_type'].').'],
            'missing_facts'=>['Exact edition and servicing coverage','Workload dependencies','Hardware support','Service agreement and quote'],
            'next_step'=>'MSP staff should inventory the server workload and support terms. No Windows11 or server migration has run.'];
    }
    foreach($hardware['disks']??[] as $disk)if(($disk['Status']??null)==='Pred Fail'){
        $out[]=$base+['kind'=>'hardware_failure','priority'=>1,'impact'=>'A physical disk reports predicted failure; retained data may be at risk.',
            'recommendation'=>'Arrange verified data protection and replacement of the affected disk; compare a replacement computer if it is not serviceable.',
            'options'=>['Replace the confirmed affected component','Replace the computer if the component cannot be serviced'],
            'facts'=>['Disk model: '.(string)($disk['Model']??'unknown').'; status: Pred Fail.'],
            'missing_facts'=>['Backup verification','Component compatibility','Serviceability','Coverage and quote'],
            'next_step'=>'Have MSP staff confirm the component and data-protection plan. A software cleanup is not a repair for predicted hardware failure.'];
    }
    usort($out,static fn(array $a,array $b):int=>$a['priority']<=>$b['priority']);return $out;
}

/** Pure: drop a planned install and tell the model, in server words, to carry on without it.
 * The facts and staff recommendations stay; no stage or turn remains, so nothing is dispatched.
 */
function westy_adaptive_without_install(array $plan):array
{
    if(($plan['stage']['name']??null)!=='install_updates')return $plan;
    return ['context'=>$plan['context']??'','opportunities'=>$plan['opportunities']??[],'instructions'=>[
        'The current scan lists '.count($plan['stage']['updates']).' applicable Windows or driver update(s), but automatic update installation is turned off for this workspace. '
        .'Do not install updates and do not start any updater. Continue with the original symptom, and name the pending updates in your report as a recommendation for staff.']];
}

function westy_adaptive_install_window(PDO $pdo,int $agentId,int $now): bool
{
    try {
        return mp_active_tenant_write($pdo,tenant_require(),static fn()=>
            maintenance_active_for_agent($agentId,$now,$now+900,'restart'));
    } catch (Throwable) {
        return false;
    }
}

function westy_adaptive_outside_window(array $plan): array
{
    if (($plan['stage']['name']??null)!=='install_updates') return $plan;
    return ['context'=>$plan['context']??'','opportunities'=>$plan['opportunities']??[],'instructions'=>[
        'Windows or driver updates are pending and this computer is outside its restart window. Do not install updates or start an updater. '
        .'Continue with the original symptom and name the pending updates in your report for staff.']];
}

/** The tenant lock serializes concurrent planner ticks and the audit insert. */
function westy_adaptive_note_install_deferred(PDO $pdo,array $session): void
{
    $tid=tenant_require();
    mp_active_tenant_write($pdo,$tid,static function() use ($pdo,$tid,$session):void {
        $detail='session='.(int)$session['id'].' reason=outside_window';
        $agent=(int)$session['agent_id'];
        $seen=$pdo->prepare("SELECT id FROM audit_log WHERE tenant_id=? AND agent_id=?
            AND action='westy_install_deferred' AND detail=? LIMIT 1 FOR UPDATE");
        $seen->execute([$tid,$agent,$detail]);
        if ($seen->fetchColumn()===false) mp_audit_write($pdo,$tid,null,$agent,'westy_install_deferred',$detail,'',true);
    });
}

/** The helper ran after the assessment. Its receipt returns the next decision to the planner. */
function westy_adaptive_after_helper(array $plan,string $finding): array
{
    $plan['instructions'][]=$finding;
    return $plan;
}

function westy_adaptive_plan(PDO $pdo,array $session,array $agent):?array
{
    if(!str_contains(strtolower((string)($agent['os_name']??'')),'windows')
        ||version_compare((string)($agent['agent_version']??'0'),'1.26.9','<'))return null;
    $history=westy_adaptive_history($pdo,$session);
    if(!westy_adaptive_eligible($agent,$history))return null;
    $plan=westy_adaptive_reduce($history);
    if (($plan['stage']['name']??null)==='install_updates') {
        require_once __DIR__.'/patch_stop.php';
        require_once __DIR__.'/westy_stop.php';
        try {
            $stop=patch_tenant_stop($pdo);
            if ($stop['stopped_at']!==null) $plan=westy_adaptive_without_install($plan);
            elseif ($stop['blocked_kbs']) $plan=westy_adaptive_reduce($history,$stop['blocked_kbs']);
        } catch (Throwable $e) {
            if (westy_stop_retryable_database_error($e)) throw $e;
            $plan=westy_adaptive_without_install($plan);
        }
    }
    if(($plan['stage']['name']??null)==='install_updates'&&westy_adaptive_active_update($pdo,(int)$session['agent_id'])!==null)
        $plan=['context'=>$plan['context'],'waiting'=>'A Windows update is already queued or running on this computer. This case will continue after that update returns its result.'];
    if(($plan['stage']['name']??null)==='install_updates'){
        // C2-updates. With automatic_updates off, an attended session keeps the exact-approval card.
        // An unattended one does not propose the install at all: nobody is watching for a card, and
        // a parked or declined card would end the case before the real symptom was ever looked at.
        require_once __DIR__.'/westy_autonomy.php';
        $level=westy_autonomy_effective($pdo,$session,'C2-updates')['level'];
        if($level==='off'||($level==='propose'&&westy_autonomy_unattended($pdo,(int)$session['id'])))
            $plan=westy_adaptive_without_install($plan);
        elseif (westy_autonomy_unattended($pdo,(int)$session['id']) && !westy_adaptive_install_window($pdo,(int)$session['agent_id'],time())) {
            $plan=westy_adaptive_outside_window($plan);
            westy_adaptive_note_install_deferred($pdo,$session);
        }
    }
    $plan['history']=$history;
    // Read effective policy now; a failed policy read is explicitly unknown.
    try{
        require_once __DIR__.'/patch.php';
        $effective=effective_policy_for_agent((int)$session['agent_id'])['effective'];
        $restart=array_replace(patch_default_settings()['reboot'],$effective['patch_settings']['reboot']??[]);
        $restart['prompt_user']=true;
        if(patch_restart_needs_person_now($pdo,(int)$session['agent_id'],$agent))$restart['policy']='never';
        $plan['instructions'][]='Current configured restart policy: '.json_encode($restart,JSON_THROW_ON_ERROR)
            .'. Honor its grace/prompt rules and current interactive work; use the existing independently reviewed action/approval path. Updates do not restart automatically.';
    }catch(TenantScopeMissing|TenantNotScoped $e){throw $e;}
    catch(Throwable){$plan['instructions'][]='Current restart policy could not be read. Its value is unknown; do not invent a permitted restart or claim that pending reboot work completed.';}
    $plan['reasoning_count']=count(array_filter($history,static function(array $r):bool{
        $stage=westy_adaptive_saved_stage($r);return !$stage||in_array($stage['name'],['diagnose','repair','verify'],true);
    }));
    return $plan;
}

/** The normal job allocator holds the same agent lock for both known update paths. */
function westy_adaptive_active_update(PDO $pdo,int $agent,int $ownJob=0):?int
{
    $q=$pdo->prepare("SELECT id FROM jobs WHERE agent_id=? AND id<>? AND job_type IN ('patch_install','patch_rollback')
        AND status IN ('queued','running') ORDER BY id LIMIT 1");
    $q->execute([$agent,$ownJob]);$id=$q->fetchColumn();if($id!==false)return (int)$id;
    try{
        $q=tenant_query($pdo,"SELECT j.id FROM westy_diag_sessions s JOIN westy_diag_probes p ON p.session_id=s.id
            JOIN jobs j ON j.id=p.job_id AND j.agent_id=s.agent_id
            WHERE s.tenant_id=? AND s.agent_id=? AND j.id<>? AND j.status IN ('queued','running')
                AND JSON_UNQUOTE(JSON_EXTRACT(p.terminal_review_json,'$.stage.name'))='install_updates' ORDER BY j.id LIMIT 1",[tenant_require(),$agent,$ownJob]);
        $id=$q->fetchColumn();
    }catch(PDOException $e){
        if(!in_array($e->errorInfo[1]??0,[1054,1146],true))throw $e;
        return null; // Legacy schemas have no adaptive native updater.
    }
    return $id===false?null:(int)$id;
}

/** Continue this case after a settled transport loss; never release/rewrite the old receipt.
 * The existing validator excludes live jobs/leases and checks the original native lineage.
 * Staff admission still honors Stop, identity changes and explicit execution-guard Deny.
 */
function westy_adaptive_unknown_continuation(PDO $pdo,array $item):bool
{
    if(!endpoint_shell_installed($pdo)||!westy_adaptive_has_stages($pdo,(int)$item['session_id']))return false;
    return mp_active_tenant_write($pdo,tenant_require(),static function()use($pdo,$item):bool{
        $queue=westy_queue_get($pdo,(string)$item['queue_id']);
        if(!$queue||$queue['status']!=='running'||$item['status']!=='active'||!westy_queue_enabled())return false;
        $unknown=westy_queue_unknown_jobs($pdo,$item);if(!$unknown)return false;
        $session=westy_diag_session_get($pdo,tenant_require(),(int)$item['session_id']);
        if(!$session||!in_array($session['status'],['active','done'],true))return false;
        $closing=$session['status']==='done';
        $prerequisites=$closing?westy_adaptive_recovery_prerequisites($pdo,$session):[];
        $history=westy_adaptive_history($pdo,$session);$covered=[];
        foreach($history as $row)if(in_array((int)$row['job_id'],$unknown,true)){
            $stage=westy_adaptive_saved_stage($row);
            if(!$stage||$stage['name']!=='install_updates'||($closing&&!in_array((int)$row['id'],$prerequisites,true)))return false;
            $covered[]=(int)$row['job_id'];
        }
        if(array_diff($unknown,$covered))return false;
        // A done session may reconcile its original symptom, but cannot mint another command.
        try{repair_execution_staff_assert_idle($pdo,(int)$item['agent_id'],(int)$session['user_id'],$closing?null:(int)$session['id'],caseSessionId:(int)$session['id']);}
        catch(RepairExecutionStaffRefused){return false;}
        return true;
    });
}

function westy_adaptive_has_stages(PDO $pdo,int $sid):bool
{
    try{
        $q=tenant_prepare($pdo,"SELECT p.id FROM westy_diag_sessions s JOIN westy_diag_probes p ON p.session_id=s.id
            WHERE s.tenant_id=? AND s.id=? AND JSON_EXTRACT(p.terminal_review_json,'$.version')=3 LIMIT 1");
        $q->execute([tenant_require(),$sid]);return $q->fetchColumn()!==false;
    }catch(PDOException $e){if(in_array($e->errorInfo[1]??0,[1054,1146],true))return false;throw $e;}
}

/** Durable facts for staff surfaces and the same-ticket outbox; no mail, quote or CRM writes. */
function westy_adaptive_case_opportunities(array $history):array
{
    $found=[];$latest=null;
    foreach($history as $row){
        $facts=westy_adaptive_assessment($row);if(!$facts)continue;$latest=$facts;
        foreach(westy_adaptive_opportunities($facts) as $opportunity){
            $key=$opportunity['kind'].':'.hash('sha256',json_encode($opportunity['facts'],JSON_THROW_ON_ERROR));
            $found[$key]=$opportunity+['probe_id'=>(int)$row['id'],'job_id'=>(int)$row['job_id']];
        }
    }
    foreach($found as &$opportunity){
        // This resolves only the observed OS-upgrade condition, not a claim about
        // who performed it, service coverage, or the original incident recovery.
        if($opportunity['kind']==='windows11_upgrade'&&$latest&&$latest['os']['product_type']===1&&$latest['os']['build']>=22000){
            $opportunity['status']='resolved';
            $opportunity['next_step']='A later native observation reports Windows11 ('.$latest['observed_at'].'). Verify servicing and application support; the original symptom has its own recovery evidence.';
        }
    }unset($opportunity);
    $out=array_values($found);usort($out,static fn(array $a,array $b):int=>[$a['status']==='resolved',$a['priority']]<=>[$b['status']==='resolved',$b['priority']]);
    return $out;
}

function westy_adaptive_ticket_note(PDO $pdo,array $session):string
{
    if(!westy_adaptive_has_stages($pdo,(int)$session['id']))return '';
    require_once __DIR__.'/westy_workflow_learning.php';
    $history=westy_adaptive_history($pdo,$session);if(!$history||!westy_adaptive_saved_stage($history[0]))return '';
    $notes=[];
    foreach(array_slice($history,-4) as $row){
        $stage=westy_adaptive_saved_stage($row);if(!$stage)continue;
        $label='Stage '.$stage['name'].', job '.$row['job_id'].': '.$row['job_status'].'; exit '.($row['exit_code']??'unknown').'.';
        $result=westy_adaptive_result($row);
        if($result&&$stage['name']==='install_updates'){
            $label.=' Update result '.(string)($result['state']??'unavailable').'; restart '.(!empty($result['reboot_pending'])?'pending':'not reported').'.';
            foreach(array_slice($result['results']??[],0,5) as $update)$label.=' '.($update['type']??'Update').' '.($update['id']??'?').' revision '.($update['revision']??'?').': '.($update['state']??'unknown').'.';
        }elseif($facts=westy_adaptive_assessment($row)){
            $label.=' '.$facts['os']['name'].' build '.$facts['os']['build'].'. Scan '.$facts['update_scan']['state'].'; '.$facts['update_scan']['total'].' pending, '.$facts['update_scan']['remaining'].' identities outside this result; restart '.($facts['reboot_pending']?'pending':'not reported').'.';
        }else $label.=' '.westy_case_text((string)$row['output'],260);
        $notes[]=westy_case_text($label,650);
    }
    foreach(array_slice(westy_adaptive_case_opportunities($history),0,2) as $opportunity)
        $notes[]=westy_case_text('Staff recommendation ('.$opportunity['status'].', priority '.$opportunity['priority'].'): '.$opportunity['recommendation'].' Evidence: '.implode(' ',$opportunity['facts']).' Next: '.$opportunity['next_step'].' Coverage/quote: unknown unless separately verified.',650);
    return mb_strcut(implode("\n",$notes),0,1600,'UTF-8');
}

/** Recovery still uses the original rule's independent fresh monitoring evidence. */
function westy_adaptive_recovery_ready(PDO $pdo,array $session):bool
{
    if(!westy_adaptive_has_stages($pdo,(int)$session['id']))return true;
    $history=westy_adaptive_history($pdo,$session);
    if(!$history||!westy_adaptive_saved_stage($history[0]))return true; // Existing cases keep their contract.
    // Preparation and unrelated opportunities are not a blanket recovery guard.
    // Require a new symptom-check step, then let the original alert/monitoring
    // contract decide recovery. Pending update/hardware findings stay visible.
    $last=$history[count($history)-1];
    $stage=westy_adaptive_saved_stage($last);
    return $stage&&in_array($stage['name'],['diagnose','verify'],true)&&$last['job_status']==='done'
        &&$last['exit_code']!==null&&(int)$last['exit_code']===0;
}

/** Only authenticated historical prerequisites may be separate from symptom recovery.
 * This returns probe IDs, never successful update outcomes or permission to replay.
 */
function westy_adaptive_recovery_prerequisites(PDO $pdo,array $session):array
{
    if(!westy_adaptive_has_stages($pdo,(int)$session['id']))return [];
    return mp_active_tenant_write($pdo,tenant_require(),static function()use($pdo,$session):array{
        $current=westy_diag_session_get($pdo,tenant_require(),(int)$session['id']);
        if(!$current||$current['status']!=='done'||(int)$current['agent_id']!==(int)$session['agent_id']
            ||(int)$current['user_id']!==(int)$session['user_id']||!westy_adaptive_recovery_ready($pdo,$current))return [];
        $history=westy_adaptive_history($pdo,$current);
        if(!$history||!westy_adaptive_saved_stage($history[0]))return [];
        // Reconciliation retains current device/user authority, active execution and explicit Deny checks.
        try{repair_execution_staff_assert_idle($pdo,(int)$current['agent_id'],(int)$current['user_id'],caseSessionId:(int)$current['id']);}
        catch(RepairExecutionStaffRefused){return [];}
        $item=westy_queue_item_for_session($pdo,(int)$current['id']);
        if($item){
            $queue=westy_queue_get($pdo,$item['queue_id']);
            if(!$queue||$queue['status']!=='running'||$item['status']!=='active')return [];
        }
        $scope=$item;
        if(!$scope){
            // Direct staff alert workflows own the same receipts without a queue item.
            $workflow=westy_workflow_for_session($pdo,(int)$current['id']);
            $q=$pdo->prepare('SELECT client_id FROM agents WHERE id=? AND tenant_id=?');
            $q->execute([$current['agent_id'],tenant_require()]);$client=$q->fetchColumn();
            if(!$workflow||$client===false||(int)$workflow['agent_id']!==(int)$current['agent_id'])return [];
            $scope=['session_id'=>$current['id'],'agent_id'=>$current['agent_id'],'client_id'=>$client,'customer_id'=>$workflow['customer_id']];
        }
        $unknown=westy_queue_unknown_jobs($pdo,$scope);
        $ids=[];
        foreach($history as $row){
            $stage=westy_adaptive_saved_stage($row);
            if(!$stage||!in_array($stage['name'],['assess','install_updates','recheck_updates'],true)
                ||!in_array($row['decision'],['auto','approved'],true)||$row['finished_at']===null)continue;
            $q=$pdo->prepare('SELECT * FROM westy_diag_probes WHERE id=? AND session_id=?');
            $q->execute([$row['id'],$current['id']]);$probe=$q->fetch(PDO::FETCH_ASSOC);
            $native=endpoint_shell_alert_for_job($pdo,(int)$current['agent_id'],(int)$row['job_id'],true);
            if(!$probe||!$native||$native['origin_channel']!=='alert'||$native['started_at']===null
                ||$native['terminal_dispatched_at']===null||$native['finished_at']===null||$native['finished_at']>gmdate('Y-m-d H:i:s')
                ||$native['result_json']!==$row['result_json'])continue;
            try{
                $review=endpoint_terminal_alert_probe($pdo,$current,$probe);
                if(($review['version']??null)!==3)continue;
                [$receipt,$job]=endpoint_shell_alert_binding($pdo,$native);
                if($receipt['delivered_at']===null||$receipt['refused_at']!==null)continue;
                $meta=endpoint_terminal_metadata($native);
                if($meta['authority_kind']!=='staff'||$meta['execution_context']!=='system')continue;
                // The existing validator accepts authenticated expiry without a final frame,
                // or explicit UNKNOWN, while rejecting absent/malformed execution lineage.
                if($stage['name']==='install_updates'&&$native['state']==='unknown'&&is_array($unknown)
                    &&in_array((int)$row['job_id'],$unknown,true)){$ids[]=(int)$row['id'];continue;}
                $progress=endpoint_terminal_progress(json_decode($native['terminal_progress_json']??'null',true,32,JSON_THROW_ON_ERROR));
                $hash=hash('sha256',json_encode($progress,JSON_THROW_ON_ERROR));
                $result=json_decode($native['result_json']??'null',true,32,JSON_THROW_ON_ERROR);
                $expected=array_intersect_key($progress,array_flip(['state','stdout','stderr','exit_code','duration_ms','truncated']));
                if($progress['action_id']!==$native['action_id']||!hash_equals($meta['fingerprint'],$progress['fingerprint'])
                    ||!hash_equals($hash,(string)($meta['progress_sha256']??''))||!hash_equals($hash,(string)$native['result_hash'])
                    ||!is_array($result)||!endpoint_terminal_keys($result,array_keys($expected))||array_replace($expected,$result)!==$expected)continue;
            }catch(DesktopRefused|JsonException|InvalidArgumentException){continue;}
            if($native['state']==='completed'&&$progress['state']==='completed'&&!$progress['truncated']
                &&$job['status']==='error'&&$job['exit_code']!==null&&(int)$job['exit_code']!==0
                &&$progress['exit_code']===(int)$job['exit_code'])$ids[]=(int)$row['id'];
        }
        return $ids;
    });
}

/** Exact operator approval includes the deterministic prerequisite commands too. */
function westy_adaptive_material():string
{
    $identity=[['id'=>'12345678-1234-1234-1234-123456789abc','revision'=>1,'type'=>'Driver']];
    return WESTY_ADAPTIVE_PROMPT."\nassessment_sha256=".hash('sha256',westy_adaptive_assessment_script())
        ."\ninstall_template_sha256=".hash('sha256',westy_adaptive_install_script($identity));
}
