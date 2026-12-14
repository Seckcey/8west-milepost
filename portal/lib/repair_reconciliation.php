<?php
/** Four reviewed legacy jobs only. Receipts prove cessation, never successful repair. */
declare(strict_types=1);

function repair_reconciliation_manifest(): array
{
    return json_decode(file_get_contents(__DIR__.'/../resources/repair_reconciliation_20260917.json'), true, 32, JSON_THROW_ON_ERROR);
}

function repair_reconciliation_enabled(): bool
{
    return (cfg('repair_reconciliation', [])['enabled'] ?? false) === true;
}

function repair_reconciliation_installed(PDO $pdo): bool
{
    try { tenant_query($pdo,'SELECT job_id FROM repair_reconciliations WHERE tenant_id=? LIMIT 0',[tenant_require()]); return true; }
    catch (PDOException $e) { if (($e->errorInfo[1]??null)===1146) return false; throw $e; }
}

function repair_reconciliation_time(string $value): int
{
    if (!preg_match('/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/D',$value)) throw new RuntimeException('Invalid evidence timestamp');
    $stamp=strtotime($value.' UTC');
    if ($stamp===false || gmdate('Y-m-d H:i:s',$stamp)!==$value) throw new RuntimeException('Invalid evidence timestamp');
    return $stamp;
}

/** Only the pinned authenticated diagnostic output is accepted; no submitted evidence or AI prose. */
function repair_reconciliation_proof(array $evidence, array $manifest): array
{
    if ((int)$evidence['id']!==(int)$manifest['evidence_job_id']
        || (int)$evidence['agent_id']!==(int)$manifest['agent_id']
        || $evidence['job_type']!=='powershell' || $evidence['status']!=='done'
        || $evidence['exit_code']===null || (int)$evidence['exit_code']!==0
        || !hash_equals($manifest['evidence_payload_sha256'],hash('sha256',$evidence['payload']))
        || !hash_equals($manifest['evidence_output_sha256'],hash('sha256',(string)$evidence['output']))) {
        throw new RuntimeException('Reviewed diagnostic result changed or is incomplete');
    }
    $lines=array_values(array_filter(preg_split('/\r?\n/', $evidence['output']),static fn($line)=>str_starts_with($line,'{"schema":')));
    if (count($lines)!==1) throw new RuntimeException('Diagnostic report is ambiguous');
    $proof=json_decode($lines[0],true,32,JSON_THROW_ON_ERROR);
    if (($proof['schema']??null)!==1 || ($proof['hostname']??'')!==$manifest['hostname']
        || ($proof['firewall_query_succeeded']??null)!==true || ($proof['old_drill_firewall_rules']??null)!==[]
        || ($proof['state_file_exists']??null)!==true || ($proof['old_job_results']??null)!==[]) {
        throw new RuntimeException('Cessation or drill cleanup evidence is incomplete');
    }
    $boot=strtotime($proof['boot_at_utc']??''); $observed=strtotime($proof['collected_at_utc']??'');
    $picked=repair_reconciliation_time((string)$evidence['picked_at']);
    $finished=repair_reconciliation_time((string)$evidence['finished_at']);
    if (!$boot || !$observed || $boot>=$observed || $observed<$picked-120 || $observed>$finished+120
        || $finished<$picked || $finished-$picked>300) throw new RuntimeException('Diagnostic timing is invalid');
    $services=[];
    foreach ($proof['services']??[] as $service) {
        if (($service['State']??'')==='Running' && ($service['StartMode']??'')==='Auto') $services[$service['Name']]=(int)$service['ProcessId'];
    }
    if (empty($services['EightWestAgent']) || empty($services['Spooler'])) throw new RuntimeException('Required service evidence is missing');
    $agentSeen=false; $diagnosticSeen=false;
    foreach ($proof['related_processes']??[] as $process) {
        $created=strtotime($process['created_at_utc']??'');
        if (!$created || $created<$boot || $created>$observed+120 || ($process['contains_old_drill_marker']??null)!==false) {
            throw new RuntimeException('Old process evidence is unresolved');
        }
        $agentSeen=$agentSeen || ($process['name']==='EightWestAgent.exe' && (int)$process['pid']===$services['EightWestAgent']);
        $diagnosticSeen=$diagnosticSeen || ($process['name']==='powershell.exe' && (int)$process['parent_pid']===$services['EightWestAgent'] && $created>=$picked-120);
    }
    if (!$agentSeen || !$diagnosticSeen) throw new RuntimeException('Process inspection is incomplete');
    return ['boot_at'=>gmdate('Y-m-d H:i:s',$boot),'observed_at'=>gmdate('Y-m-d H:i:s',$observed)];
}

/** One reviewed same-tenant assignment can preserve a historical fact, never execution authority. */
function repair_reconciliation_assignment_at(PDO $pdo, array $manifest, array $agent, bool $snapshot = false): ?string
{
    $lock = $snapshot ? '' : ' FOR UPDATE';
    $path=__DIR__.'/../resources/repair_assignment_continuity_20261003.json';
    if (!is_file($path)) return null;
    try { $move=json_decode((string)file_get_contents($path),true,8,JSON_THROW_ON_ERROR); }
    catch (Throwable) { return null; }
    if (!is_array($move) || count($move)!==11 || ($move['version']??null)!==1) return null;
    foreach (['tenant_id','agent_id','from_client_id','to_client_id','audit_id'] as $field) {
        if (!is_int($move[$field]??null) || $move[$field]<=0) return null;
    }
    if ($move['tenant_id']!==tenant_require() || $move['tenant_id']!==(int)$manifest['tenant_id']
        || $move['agent_id']!==(int)$manifest['agent_id'] || $move['agent_id']!==(int)$agent['id']
        || $move['from_client_id']!==(int)$manifest['client_id'] || $move['to_client_id']!==(int)$agent['client_id']
        || $move['from_client_id']===$move['to_client_id']
        || !is_string($move['agent_uid_sha256']??null) || preg_match('/^[a-f0-9]{64}$/D',$move['agent_uid_sha256'])!==1
        || !is_string($agent['agent_uid']??null) || $agent['agent_uid']===''
        || !hash_equals($move['agent_uid_sha256'],hash('sha256',$agent['agent_uid']))
        || !is_string($move['to_customer_id']??null) || preg_match('/^[a-f0-9-]{36}$/D',$move['to_customer_id'])!==1
        || !is_string($move['audit_at']??null) || !is_string($move['audit_detail']??null)
        || ($move['audit_action']??null)!=='customer_device_assignment_corrected') return null;
    repair_reconciliation_time($move['audit_at']);
    $q=tenant_query($pdo,'SELECT suite_customer_id FROM clients WHERE tenant_id=? AND id=?' . $lock,
        [tenant_require(),$move['to_client_id']]);
    if ($q->fetchColumn()!==$move['to_customer_id']) return null;
    $q=$pdo->prepare('SELECT created_at FROM audit_log WHERE id=? AND tenant_id=? AND agent_id=?
        AND user_id IS NULL AND action=? AND detail=?' . $lock);
    $q->execute([$move['audit_id'],tenant_require(),$move['agent_id'],$move['audit_action'],$move['audit_detail']]);
    if ($q->fetchColumn()!==$move['audit_at']) return null;
    // A later enrollment generation requires its own review; the pinned move preserved identity.
    $q=$pdo->prepare("SELECT id FROM audit_log WHERE tenant_id=? AND agent_id=? AND id>?
        AND action IN ('enroll','enroll_reattach','enrollment_receipt','token_reset','archive','customer_device_assignment_corrected') LIMIT 1" . $lock);
    $q->execute([tenant_require(),$move['agent_id'],$move['audit_id']]);
    return $q->fetchColumn()===false ? $move['audit_at'] : null;
}

/** Caller owns tenant then device locks. Does not mint, deliver, cancel, or complete any job. */
function repair_reconciliation_context(PDO $pdo, int $jobId, bool $fresh, bool $historicalRead = false, bool $snapshot = false): array
{
    $lock = $snapshot ? '' : ' FOR UPDATE';
    if (!$pdo->inTransaction()) throw new LogicException('Reconciliation requires an ownership transaction');
    $m=repair_reconciliation_manifest();
    if (tenant_require()!==(int)$m['tenant_id'] || !isset($m['jobs'][$jobId])) throw new RuntimeException('Job is outside the reviewed closeout');
    $t=$pdo->prepare('SELECT status FROM tenants WHERE id=?' . $lock); $t->execute([tenant_require()]);
    if ($t->fetchColumn()!=='active') throw new RuntimeException('Tenant is inactive');
    $q=$pdo->prepare('SELECT * FROM agents WHERE id=? AND tenant_id=?' . $lock); $q->execute([$m['agent_id'],tenant_require()]); $a=$q->fetch(PDO::FETCH_ASSOC);
    if (!$a || $a['hostname']!==$m['hostname'] || !empty($a['is_archived']) || !empty($a['isolated'])) throw new RuntimeException('Device ownership or availability changed');
    $assignmentAt=null;
    if ((int)$a['client_id']!==(int)$m['client_id']) {
        if (!$historicalRead || $fresh || ($assignmentAt=repair_reconciliation_assignment_at($pdo,$m,$a,$snapshot))===null) {
            throw new RuntimeException('Device ownership or availability changed');
        }
    }
    $q=tenant_query($pdo,'SELECT suite_customer_id FROM clients WHERE id=? AND tenant_id=?' . $lock,[$m['client_id'],tenant_require()]);
    if ($q->fetchColumn()!==$m['customer_id']) throw new RuntimeException('Customer binding changed');
    $q=$pdo->prepare('SELECT * FROM jobs WHERE id=? AND agent_id=?' . $lock); $q->execute([$jobId,$m['agent_id']]); $job=$q->fetch(PDO::FETCH_ASSOC);
    if (!$job || $job['job_type']!=='powershell' || $job['status']!=='expired' || $job['exit_code']!==null
        || $job['output']!==null || $job['picked_at']!==$m['jobs'][$jobId]['picked_at']
        || !hash_equals($m['jobs'][$jobId]['sha256'],hash('sha256',$job['payload']))) throw new RuntimeException('Original job changed or has a result');
    // This historical exception must never retire a fenced repair or a self-healing attempt.
    if (repair_execution_required($pdo)) {
        $q=tenant_query($pdo,'SELECT generation FROM repair_executions WHERE tenant_id=? AND job_id=?' . $lock,[tenant_require(),$jobId]);
        if ($q->fetchColumn()) throw new RuntimeException('Fenced executions are outside this legacy closeout');
    }
    $q=$pdo->prepare('SELECT id FROM automation_runs WHERE job_id=?' . $lock); $q->execute([$jobId]);
    if ($q->fetchColumn()) throw new RuntimeException('Repair attempts are outside this legacy closeout');
    $q=$pdo->prepare('SELECT * FROM jobs WHERE id=? AND agent_id=?' . $lock); $q->execute([$m['evidence_job_id'],$m['agent_id']]); $e=$q->fetch(PDO::FETCH_ASSOC);
    if (!$e) throw new RuntimeException('Diagnostic evidence is missing');
    $proof=repair_reconciliation_proof($e,$m);
    if (repair_reconciliation_time($proof['boot_at'])<=repair_reconciliation_time($job['picked_at'])) throw new RuntimeException('Boot does not prove the old execution ended');
    if ($fresh) {
        $q=$pdo->prepare('SELECT uptime_secs,sampled_at FROM agent_metrics_latest WHERE agent_id=?' . $lock); $q->execute([$m['agent_id']]); $metric=$q->fetch(PDO::FETCH_ASSOC);
        $now=time(); $seen=repair_reconciliation_time((string)$a['last_seen_at']);
        $sample=$metric?repair_reconciliation_time($metric['sampled_at']):0;
        if (!$metric || $metric['uptime_secs']===null || $now-$seen>300 || $seen>$now+120 || $now-$sample>120 || $sample>$now+120
            || $sample-(int)$metric['uptime_secs']<repair_reconciliation_time($proof['boot_at'])-120) throw new RuntimeException('Fresh device continuity evidence is required');
    }
    $material=[$m,$job['id'],$job['picked_at'],$job['finished_at'],$e['picked_at'],$e['finished_at'],$proof];
    return ['manifest'=>$m,'job'=>$job,'proof'=>$proof,'fingerprint'=>hash('sha256',json_encode($material,JSON_THROW_ON_ERROR)),
        'assignment_at'=>$assignmentAt];
}

/** Historical receipts remain facts when the write switch is off; they grant no execution authority.
 * The saved-run caller already owns the tenant mutex and affected job rows. Its snapshot
 * read avoids acquiring historical client/evidence-job locks after new job/repair locks.
 * The default locking behavior for existing callers is unchanged.
 */
function repair_reconciliation_released(PDO $pdo, int $jobId, bool $snapshot = false): bool
{
    $lock = $snapshot ? '' : ' FOR UPDATE';
    if (!repair_reconciliation_installed($pdo)) return false;
    $q=tenant_query($pdo,'SELECT * FROM repair_reconciliations WHERE tenant_id=? AND job_id=?' . $lock,[tenant_require(),$jobId]);
    $r=$q->fetch(PDO::FETCH_ASSOC); if (!$r) return false;
    // Only a receipt needs a transaction. Re-read it with its evidence in one snapshot.
    if ($snapshot && !$pdo->inTransaction()) {
        $pdo->beginTransaction();
        try { return repair_reconciliation_released($pdo,$jobId,true); }
        finally { if ($pdo->inTransaction()) $pdo->rollBack(); }
    }
    try { $c=repair_reconciliation_context($pdo,$jobId,false,true,$snapshot); }
    catch (RuntimeException $e) { if ($e instanceof PDOException) throw $e; return false; }
    $m=$c['manifest'];
    if ($c['assignment_at']!==null && repair_reconciliation_time((string)$r['created_at'])>repair_reconciliation_time($c['assignment_at'])) return false;
    return $r['disposition']==='ended_result_unknown' && (int)$r['actor_id']>0
        && (int)$r['agent_id']===(int)$m['agent_id'] && (int)$r['client_id']===(int)$m['client_id'] && $r['customer_id']===$m['customer_id']
        && (int)$r['evidence_job_id']===(int)$m['evidence_job_id'] && $r['job_picked_at']===$c['job']['picked_at']
        && $r['boot_at']===$c['proof']['boot_at'] && $r['observed_at']===$c['proof']['observed_at']
        && hash_equals($m['jobs'][$jobId]['sha256'],$r['job_sha256']) && hash_equals($m['evidence_output_sha256'],$r['evidence_sha256'])
        && hash_equals($c['fingerprint'],$r['review_fingerprint']);
}

function repair_reconciliation_record(PDO $pdo, int $jobId, int $actorId, string $reviewFingerprint): array
{
    if ($pdo->inTransaction()) throw new LogicException('Closeout owns its transaction');
    $pdo->beginTransaction();
    try {
        if (!repair_reconciliation_enabled() || !repair_reconciliation_installed($pdo)) throw new RuntimeException('Operator closeout is not activated');
        $c=repair_reconciliation_context($pdo,$jobId,true); $m=$c['manifest'];
        $q=tenant_query($pdo,"SELECT id FROM users WHERE tenant_id=? AND id=? AND is_active=1 AND role='admin' FOR UPDATE",[tenant_require(),$actorId]);
        if (!$q->fetchColumn()) throw new RuntimeException('Current administrator permission is required');
        if (!hash_equals($c['fingerprint'],$reviewFingerprint)) throw new RuntimeException('Reviewed evidence changed; review again');
        $q=$pdo->prepare("SELECT id FROM jobs WHERE agent_id=? AND job_type IN ('powershell','cmd') AND status IN ('queued','running') LIMIT 1 FOR UPDATE"); $q->execute([$m['agent_id']]);
        if ($q->fetchColumn()) throw new RuntimeException('Current device work must finish first');
        if (repair_reconciliation_released($pdo,$jobId)) { $pdo->commit(); return ['job_id'=>$jobId,'already_recorded'=>true]; }
        tenant_query($pdo,'INSERT INTO repair_reconciliations
            (job_id,tenant_id,agent_id,client_id,customer_id,actor_id,evidence_job_id,review_fingerprint,job_sha256,evidence_sha256,job_picked_at,boot_at,observed_at)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)',[$jobId,tenant_require(),$m['agent_id'],$m['client_id'],$m['customer_id'],$actorId,$m['evidence_job_id'],$c['fingerprint'],$m['jobs'][$jobId]['sha256'],$m['evidence_output_sha256'],$c['job']['picked_at'],$c['proof']['boot_at'],$c['proof']['observed_at']]);
        // Audit must commit atomically with the receipt. No job-result, learning, or billing hooks.
        mp_audit_write($pdo,tenant_require(),$actorId,(int)$m['agent_id'],'repair_reconciled',
            'job='.$jobId.' evidence_job='.$m['evidence_job_id'].' disposition=ended_result_unknown','',true);
        if (!repair_reconciliation_released($pdo,$jobId)) throw new RuntimeException('Closeout readback failed');
        $pdo->commit(); return ['job_id'=>$jobId,'already_recorded'=>false];
    } catch (Throwable $e) { if ($pdo->inTransaction()) $pdo->rollBack(); throw $e; }
}
