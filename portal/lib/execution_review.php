<?php
/** Human closeout is evidence of an end with unknown result. It never supplies a result. */
declare(strict_types=1);
require_once __DIR__.'/repair_settlement.php';

function execution_review_enabled(): bool
{
    return (cfg('repair_execution', [])['manual_close'] ?? true) === true;
}

function execution_review_proof(PDO $pdo, array $agent, bool $lock): array
{
    require_once __DIR__.'/capabilities.php';
    $q = $pdo->prepare('SELECT m.uptime_secs,m.sampled_at FROM agent_metrics_latest m JOIN agents a ON a.id=m.agent_id
        WHERE a.tenant_id=? AND a.id=? AND a.is_archived=0'.($lock?' FOR UPDATE':''));
    $q->execute([tenant_require(),$agent['id']]);
    $metric = $q->fetch(PDO::FETCH_ASSOC) ?: null;
    $now = time();
    $seen = westy_workflow_utc($agent['last_seen_at']);
    $sample = westy_workflow_utc($metric['sampled_at'] ?? null);
    $uptime = $metric['uptime_secs'] ?? null;
    $state = match (true) {
        $seen === null || $seen < $now-300 => 'offline',
        mp_agent_platform($agent)!=='windows' || $sample === null || !(is_string($uptime) || is_int($uptime)) || !ctype_digit((string)$uptime) => 'no_reading',
        $seen > $now+120 || abs($now-$sample)>120 => 'stale_reading',
        default => 'ready',
    };
    return ['state'=>$state, 'metric'=>$metric];
}

/** These are also the only fields used to reconstruct evidence on the admission path. */
function execution_review_jobs(PDO $pdo, int $agentId, ?int $jobId, bool $lock): array
{
    $params = [tenant_require(),$agentId];
    if ($jobId!==null) $params[]=$jobId;
    return tenant_query($pdo,"SELECT j.id,j.status,j.job_type,j.picked_at,j.finished_at,j.exit_code,j.created_at,
        j.delivered_via,j.script_run_id,SHA2(j.payload,256) AS sha,a.client_id
        FROM agents a JOIN jobs j ON j.agent_id=a.id
        WHERE a.tenant_id=? AND a.id=? AND a.is_archived=0 AND j.job_type IN ('powershell','cmd')
        AND (j.status IN ('queued','running') OR (j.status='expired' AND j.exit_code IS NULL
            AND (j.picked_at IS NOT NULL OR EXISTS (SELECT 1 FROM repair_executions r
                WHERE r.tenant_id=a.tenant_id AND r.agent_id=a.id AND r.job_id=j.id
                AND (r.refused_at IS NULL OR r.delivered_at IS NOT NULL)))))"
        .($jobId===null?'':' AND j.id=?').' ORDER BY j.id'.($lock?' FOR UPDATE':''),$params)->fetchAll(PDO::FETCH_ASSOC);
}

function execution_review_shells(PDO $pdo, int $agentId, ?string $actionId, bool $lock): array
{
    $params = [tenant_require(),$agentId];
    if ($actionId!==null) $params[]=$actionId;
    return tenant_query($pdo,"SELECT n.action_id,n.state,n.started_at,n.expires_at,n.created_at,n.job_id,
        n.script_sha256,n.client_id,a.client_id AS current_client
        FROM endpoint_shell_actions n JOIN agents a ON a.tenant_id=n.tenant_id AND a.id=n.agent_id
        WHERE n.tenant_id=? AND n.agent_id=? AND a.is_archived=0 AND n.mode='script'
          AND n.state IN ('unknown','queued','claimed','running')"
        .($actionId===null?'':' AND n.action_id=?').' ORDER BY n.action_id'.($lock?' FOR UPDATE':''),$params)->fetchAll(PDO::FETCH_ASSOC);
}

/** Use the same creation time displayed and bound in the unsent confirmation. */
function execution_review_old_queue(array $job, int $now): bool
{
    if ($job['status']!=='queued') return false;
    $created=westy_workflow_utc($job['created_at']);
    return $created!==null && $created<=$now-86400;
}

function execution_review_job_detail(array $job, int $now): ?string
{
    if ($job['script_run_id']!==null || $job['exit_code']!==null || !in_array($job['delivered_via'],['poll','realtime'],true)
        || !in_array($job['job_type'],['powershell','cmd'],true) || !is_string($job['sha'])) return null;
    if ($job['status']==='queued' && $job['delivered_via']==='poll' && $job['picked_at']===null
        && $job['finished_at']===null && execution_review_old_queue($job,$now)) return 'job='.$job['id'].' created='.$job['created_at'];
    $picked = westy_workflow_utc($job['picked_at']);
    $expiry = westy_workflow_utc($job['finished_at'] ?? $job['picked_at']);
    if ($job['status']!=='expired' || $picked===null || $expiry===null || $expiry<$picked || $expiry>$now) return null;
    return 'job='.$job['id'].' generation=0 picked='.$job['picked_at'].' sha='.$job['sha']
        .' client='.(int)$job['client_id'].' outcome=ended_unknown basis=reboot_proven_admin';
}

function execution_review_shell_detail(array $row): ?string
{
    if ($row['state']!=='unknown' || $row['job_id']!==null || (int)$row['client_id']<1
        || (int)$row['client_id']!==(int)$row['current_client'] || westy_workflow_utc($row['started_at'])===null
        || westy_workflow_utc($row['expires_at'])===null || !preg_match('/^[a-f0-9]{64}$/D',(string)$row['script_sha256'])) return null;
    $start = max($row['started_at'],$row['expires_at']);
    return 'shell='.$row['action_id'].' started='.$start.' sha='.$row['script_sha256']
        .' client='.$row['client_id'].' outcome=ended_unknown basis=reboot_proven_admin';
}

/** Avoid fetching or hashing job material for the common case with no manual evidence.
 * Both reads are ordinary consistent reads, including inside a device transaction. */
function execution_review_record(PDO $pdo, int $agentId, string $prefix, ?string $detail=null): bool
{
    $params = [tenant_require(),$agentId,$detail ?? ($prefix.' %')];
    if ($detail===null) {
        $q=$pdo->prepare("SELECT 1 FROM audit_log WHERE tenant_id=? AND agent_id=? AND action='execution_closed_unknown'
            AND detail LIKE ? LIMIT 1");
        $q->execute($params);
        return $q->fetchColumn()!==false;
    }
    $sqlite=$pdo->getAttribute(PDO::ATTR_DRIVER_NAME)==='sqlite';
    $binary=$sqlite?'detail COLLATE BINARY':'BINARY detail';
    $action=$sqlite?'action COLLATE BINARY':'BINARY action';
    try {
        $q = $pdo->prepare("SELECT 1 FROM audit_log WHERE tenant_id=? AND agent_id=? AND action='execution_closed_unknown'
            AND $action='execution_closed_unknown' AND user_id IS NOT NULL AND actor_type='user' AND $binary=? LIMIT 1");
        $q->execute($params);
    } catch (PDOException $e) {
        // Older audit storage has no actor_type. Never drop the predicate on a different error.
        if (!str_contains($e->getMessage(),'actor_type') || (($e->errorInfo[1]??null)!==1054
            && !str_contains($e->getMessage(),'no such column'))) throw $e;
        $q = $pdo->prepare("SELECT 1 FROM audit_log WHERE tenant_id=? AND agent_id=? AND action='execution_closed_unknown'
            AND $action='execution_closed_unknown' AND user_id IS NOT NULL AND $binary=? LIMIT 1");
        $q->execute($params);
    }
    return $q->fetchColumn()!==false;
}

function execution_closed_by_admin(PDO $pdo, int $agentId, int $jobId): bool
{
    try {
        if (!execution_review_record($pdo,$agentId,'job='.$jobId)) return false;
        $job = execution_review_jobs($pdo,$agentId,$jobId,false)[0] ?? null;
        if (!$job || $job['status']!=='expired' || tenant_device_job_has_receipt($pdo,$agentId,$jobId,false)
            || tenant_device_has_native_job($pdo,$agentId,$jobId,false)) return false;
        $detail = execution_review_job_detail($job,time());
        return $detail!==null && execution_review_record($pdo,$agentId,'job='.$jobId,$detail);
    } catch (PDOException $e) {
        require_once __DIR__.'/westy_stop.php';
        if (!westy_stop_missing_table($pdo,$e)) throw $e;
        return false;
    }
}

function execution_review_bar(PDO $pdo, int $agentId, bool $admin): void
{
    try {
        if (execution_review_notice($pdo,$agentId)<1) return;
        if ($admin) $href=e('execution_review.php?id='.$agentId);
    } catch (Throwable $e) {
        if ($e instanceof TenantScopeMissing || $e instanceof TenantNotScoped) throw $e;
        if ($e instanceof PDOException) {
            try {
                require_once __DIR__.'/westy_stop.php';
                if (westy_stop_missing_table($pdo,$e)) return;
            } catch (Throwable) {
                // If classification fails, log the original notice failure below.
            }
        }
        error_log('Execution review notice failed: '.$e::class.' at '.basename($e->getFile()).':'.$e->getLine());
        return;
    }
    ?>
    <div class="alert alert-warning" role="status">
      This computer has old commands that stop new scripts.
      <?php if ($admin): ?><a href="<?= $href ?>"><strong>Review old commands</strong></a>
      <?php else: ?>Ask an administrator to review them.<?php endif; ?>
    </div>
    <?php
}


/** $tokens is the exact server-side selection made on the confirmation screen.
 * Results use the same keys. No writes at all on a changed waiting list. */
function execution_review_apply(PDO $pdo, int $agentId, int $userId, array $tokens): array
{
    require_once __DIR__.'/ai_staff.php';
    if ($pdo->inTransaction()) throw new LogicException('Manual review owns its transaction');
    if (empty($tokens['items']) || !is_array($tokens['items']) || !is_array($tokens['waiting'] ?? null)) return ['changed'];
    $tid=tenant_require();
    return mp_active_tenant_write($pdo,$tid,static function () use ($pdo,$tid,$agentId,$userId,$tokens): array {
        $results=array_fill_keys(array_keys($tokens['items']),'access');
        $agent=execution_review_agent($pdo,$agentId,true);
        if (!$agent) return $results; // Never attach history to a foreign or missing device.
        $user=tenant_query($pdo,'SELECT id,role,is_active FROM users WHERE tenant_id=? AND id=? FOR UPDATE',
            [$tid,$userId])->fetch(PDO::FETCH_ASSOC);
        $actorId=$user && ai_staff_current()===null ? $userId : null;
        $view=null;
        if ((string)$agent['is_archived']==='0' && $actorId!==null && $user['role']==='admin' && (int)$user['is_active']===1) {
            $view=execution_review_collect($pdo,$agent,true);
            if (array_diff(array_keys($view['waiting']),$tokens['waiting'])) return array_fill_keys(array_keys($results),'waiting');
        }
        if ($view!==null && $view['scope']===($tokens['scope'] ?? null)) {
            $results=array_fill_keys(array_keys($results),'changed');
            foreach ($view['items'] as $item) {
                if ($item['kind']==='other' && $item['why']==='progress' && $item['sent']) {
                    foreach ($tokens['items'] as $key=>$wanted) {
                        if ($wanted['kind']==='queued' && $wanted['ref']===$item['ref']) $results[$key]='picked';
                    }
                    continue;
                }
                $key=$item['token'];
                $wanted=$tokens['items'][$key] ?? null;
                if (!$wanted || $key==='' || $wanted['binding']!==$item['binding'] || $wanted['ref']!==$item['ref']
                    || $wanted['kind']!==$item['kind'] || !execution_review_enabled()) continue;
                if ($item['can']===null || $item['can']!==$wanted['can']) {
                    $results[$key]=match ($item['why']) {
                        'offline','stale_reading','no_reading'=>'no_reading',
                        'no_restart'=>'no_restart',
                        default=>'changed',
                    };
                    continue;
                }
                if ($item['can']==='cancel') {
                    // Same tenant, device and job locks as polling. No new work or result.
                    $q=$pdo->prepare(script_runs_legacy_sql($pdo,"UPDATE jobs j JOIN agents a ON a.id=j.agent_id
                        SET j.status='expired',j.finished_at=UTC_TIMESTAMP(),j.output='Cancelled by an administrator before it was sent.'
                        WHERE a.tenant_id=? AND a.id=? AND j.id=? AND j.status='queued' AND j.picked_at IS NULL
                        AND j.exit_code IS NULL AND j.finished_at IS NULL AND j.delivered_via='poll'
                        AND j.job_type IN ('powershell','cmd')/*script_run_legacy*/",'j'));
                    $q->execute([tenant_require(),$agentId,$item['ref']]);
                    if ($q->rowCount()!==1) continue;
                    mp_audit_write($pdo,$tid,$userId,$agentId,'execution_cancelled_unsent',$item['detail'],'',true);
                    $results[$key]='cancelled';
                } elseif ($item['can']==='close') {
                    // Earlier records in a batch may have taken time. Check the clock
                    // again against the same locked evidence immediately before writing.
                    if (!repair_settlement_restart_after($item['start'],$item['metric'],$agent['last_seen_at'],time())['proven']) {
                        $results[$key]='no_reading';
                        continue;
                    }
                    mp_audit_write($pdo,$tid,$userId,$agentId,'execution_closed_unknown',$item['detail'],'',true);
                    $readable=$item['kind']==='native'
                        ? endpoint_shell_closed_by_admin($pdo,$agentId,$item['ref'])
                        : execution_closed_by_admin($pdo,$agentId,$item['ref']);
                    if (!$readable) throw new RuntimeException('Manual evidence readback failed');
                    $results[$key]='closed';
                }
            }
        }
        $refused=array_diff($results,['closed','cancelled']);
        if ($refused) mp_audit_write($pdo,$tid,$actorId,$agentId,'execution_review_refused',
            'refused='.count($refused).' reasons='.implode(',',array_unique($refused)),'',true);
        return $results;
    });
}

/** Only show saved runs for this device and its current client. A stopped run
 * stays stopped by the existing run controls, never by the review writer. */
function execution_review_waiting(PDO $pdo, int $agentId, bool $lock): array
{
    require_once __DIR__.'/script_runs.php';
    $rows=script_runs_waiting_on_execution($pdo,$agentId,$lock);
    $runs = [];
    foreach ($rows as $row) {
        $creator = json_decode($row['creator_snapshot_json'],true,flags:JSON_THROW_ON_ERROR);
        $person=trim((string)($creator['display_name'] ?? ''));
        $runs[(int)$row['id']] = ['name'=>$row['script_name'],'person'=>$person,'when'=>$row['created_at']];
    }
    return $runs;
}

/** All receipts belong to their existing owner, including saved runs. An open
 * diagnostic case can own a legacy probe even without a repair receipt. */
function execution_review_job_owner(PDO $pdo, array $agent, array $job, bool $lock): ?string
{
    $tid=tenant_require();
    $aid=(int)$agent['id'];
    $jid=(int)$job['id'];
    $suffix=$lock?' FOR UPDATE':'';
    if (tenant_device_job_has_receipt($pdo,$aid,$jid,$lock)) {
        [$joins,$closed]=repair_settlement_case_scope($pdo);
        $r=tenant_query($pdo,"SELECT r.client_id,r.customer_id,r.delivered_at,r.refused_at,($closed) AS case_closed
            FROM repair_executions r $joins WHERE r.tenant_id=? AND r.agent_id=? AND r.job_id=?".$suffix,
            [$tid,$aid,$jid])->fetch(PDO::FETCH_ASSOC);
        if (!$r) return 'contact';
        if ($job['status']==='expired' && $job['picked_at']===null && $r['delivered_at']===null
            && ($r['refused_at']!==null || repair_execution_unsent_candidates($pdo,1,$jid))) return 'omit';
        if ((int)$r['client_id']!==(int)$agent['client_id'] || $r['customer_id']!==$agent['customer_id']) return 'contact';
        if ($job['script_run_id']!==null) return $job['status']==='queued'?'saved':'contact';
        if (!$r['case_closed']) return 'open_case';
        if ($job['status']!=='expired') return 'progress';
        return $r['delivered_at']!==null && $job['picked_at']!==null && $r['refused_at']===null ? 'automatic' : 'contact';
    }
    if ($job['status']==='expired' && $job['picked_at']===null) return 'omit';
    if ($job['status']==='queued' && tenant_device_job_has_prior_claim($pdo,$aid,$jid)) return 'prior_claim';
    if ($job['script_run_id']!==null) return $job['status']==='queued'?'saved':'contact';
    // Start at the current device. A missing or foreign session is not proof of a closed case.
    $probe=tenant_query($pdo,"SELECT 1 FROM agents a JOIN jobs j ON j.agent_id=a.id
        JOIN westy_diag_probes p ON p.job_id=j.id
        LEFT JOIN westy_diag_sessions s ON s.id=p.session_id AND s.tenant_id=a.tenant_id AND s.agent_id=a.id
        LEFT JOIN westy_alert_queue_items i ON i.tenant_id=s.tenant_id AND i.session_id=s.id
        WHERE a.tenant_id=? AND a.id=? AND j.id=? AND (s.closed_at IS NULL OR s.status IS NULL
          OR s.status NOT IN ('done','error','aborted') OR (i.id IS NOT NULL AND (i.agent_id<>s.agent_id
          OR i.finished_at IS NULL OR i.status NOT IN ('needs_human','verified','seen','skipped')))) LIMIT 1".$suffix,
        [$tid,$aid,$jid])->fetchColumn();
    return $probe!==false?'open_case':null;
}

function execution_review_agent(PDO $pdo, int $agentId, bool $lock): ?array
{
    // Only confirmation needs to distinguish an archived device from one no longer in this tenant.
    $q=$pdo->prepare('SELECT id,hostname,display_name,client_id,last_seen_at,os_name,is_archived FROM agents
        WHERE tenant_id=? AND id=?'.($lock?' FOR UPDATE':' AND is_archived=0'));
    $q->execute([tenant_require(),$agentId]);
    return $q->fetch(PDO::FETCH_ASSOC) ?: null;
}

/** The public projection carries fingerprints only. Keep the exact audit strings
 * private to the locked rebuild. The extra binding also detects edited queued bytes. */
function execution_review_collect(PDO $pdo, array $agent, bool $lock, bool $noticeOnly=false): array
{
    require_once __DIR__.'/repair_execution.php';
    require_once __DIR__.'/repair_reconciliation.php';
    $aid=(int)$agent['id'];
    $customer=null;
    if ($agent['client_id']!==null) {
        $customer=tenant_query($pdo,'SELECT suite_customer_id FROM clients WHERE tenant_id=? AND id=?'.($lock?' FOR UPDATE':''),
            [tenant_require(),$agent['client_id']])->fetchColumn();
        if ($customer===false) throw new RuntimeException('Device assignment changed');
    }
    $agent['customer_id']=$customer;
    $scope=hash('sha256',json_encode([tenant_require(),$aid,$agent['client_id'],$customer],JSON_THROW_ON_ERROR));
    $jobs=execution_review_jobs($pdo,$aid,null,$lock);
    $now=time();
    if ($noticeOnly) {
        $jobs=array_filter($jobs,static fn(array $job):bool=>$job['status']==='expired' || execution_review_old_queue($job,$now));
    }
    $owners=[];
    foreach ($jobs as $job) $owners[$job['id']]=execution_review_job_owner($pdo,$agent,$job,$lock);
    $shells=execution_review_shells($pdo,$aid,null,$lock);
    foreach ($jobs as $job) {
        $id=(int)$job['id'];
        if ($owners[$id]===null && tenant_device_has_native_job($pdo,$aid,$id,$lock)) $owners[$id]='contact';
    }
    $waiting=$noticeOnly ? [] : execution_review_waiting($pdo,$aid,$lock);
    $proof=$noticeOnly ? ['state'=>'no_reading','metric'=>null] : execution_review_proof($pdo,$agent,$lock);
    $items=[];
    foreach ($jobs as $job) {
        $id=(int)$job['id'];
        $why=$owners[$id];
        if ($why==='omit') continue;
        if ($job['status']==='expired' && (repair_execution_ended($pdo,$aid,$id)
            || repair_reconciliation_released($pdo,$id,true))) continue;
        $queued=$job['status']==='queued' && $job['picked_at']===null && $job['delivered_via']==='poll' && $why!=='prior_claim';
        $kind=$queued?'queued':($job['status']==='expired' && $job['picked_at']!==null?'delivered':'other');
        $type=$job['job_type']==='cmd'?'Command Prompt command':'PowerShell command';
        $since=$job['picked_at'] ?? $job['created_at'];
        $detail=execution_review_job_detail($job,$now);
        if ($job['status']==='running') $why='progress';
        elseif ($job['status']==='queued' && !execution_review_old_queue($job,$now)) $why ??= 'progress';
        elseif ($detail===null) $why ??= 'contact';
        $items[]=execution_review_item($agent,$proof,$kind,$id,$type,$since,$detail,$job['sha'],$why,$lock,channel:$job['delivered_via'])
            + ['sent'=>$job['picked_at']!==null];
    }
    foreach ($shells as $row) {
        if ($noticeOnly && $row['state']!=='unknown') continue;
        $id=$row['action_id'];
        $linked=$row['state']==='unknown' && $row['job_id']!==null ? repair_execution_native_job($pdo,$aid,$id) : null;
        if ($row['state']==='unknown' && (($linked!==null && repair_execution_ended($pdo,$aid,$linked))
            || endpoint_shell_closed_by_admin($pdo,$aid,$id))) continue;
        $detail=execution_review_shell_detail($row);
        $why=$row['state']!=='unknown'?'progress':($detail===null?'contact':null);
        if ($linked!==null && ($owners[$linked]??null)==='automatic' && repair_settlement_enabled()) $why='native_automatic';
        $items[]=execution_review_item($agent,$proof,'native',$id,'Westy Companion command',
            $row['started_at'] ?? $row['created_at'],$detail,$row['script_sha256'],$why,$lock,
            max($row['started_at'],$row['expires_at'])) + ['started'=>$row['started_at']!==null];
    }
    return compact('items','waiting','scope');
}

function execution_review_item(array $agent, array $proof, string $kind, int|string $ref, string $type, string $since,
    ?string $detail, ?string $sha, ?string $why, bool $lock, ?string $start=null, ?string $channel=null): array
{
    $token=$detail===null?'':hash('sha256',$detail);
    $binding=hash('sha256',json_encode([$kind,$ref,$type,$since,$sha,$token,$channel],JSON_THROW_ON_ERROR));
    $boot=null;
    $can=null;
    if ($why===null && !execution_review_enabled()) $why='contact';
    if ($why===null && $kind==='queued' && $detail!==null) {
        $can='cancel';
        $why='unsent';
    } elseif ($why===null && $detail!==null) {
        $why=$proof['state'];
        $instant=westy_workflow_utc($start ?? $since);
        if ($why==='ready' && $instant===null) $why='contact';
        if ($why==='ready') {
            $metric=$proof['metric'];
            $result=repair_settlement_restart_after($instant,$metric,$agent['last_seen_at'],time());
            if ($result['proven']) {
                $can='close';
                $boot=gmdate('Y-m-d H:i:s',westy_workflow_utc($metric['sampled_at'])-(int)$metric['uptime_secs']);
            } else $why='no_restart';
        }
    }
    $item=compact('kind','ref','type','since','can','why','token','binding','boot');
    if ($lock) {
        $item['detail']=$detail;
        if ($can==='close') $item+=['start'=>$instant,'metric'=>$metric];
    }
    return $item;
}

function execution_review_snapshot(PDO $pdo, int $agentId): array
{
    $agent=execution_review_agent($pdo,$agentId,false);
    if (!$agent) return ['items'=>[],'waiting'=>[],'scope'=>''];
    return execution_review_collect($pdo,$agent,false);
}

function execution_review_list(PDO $pdo, int $agentId): array
{
    return execution_review_snapshot($pdo,$agentId)['items'];
}

function execution_review_notice(PDO $pdo, int $agentId): int
{
    $agent=execution_review_agent($pdo,$agentId,false);
    return $agent ? count(execution_review_collect($pdo,$agent,false,true)['items']) : 0;
}

/** Server-side preview only. Neither "all" nor an item id is an instruction to
 * select whatever happens to be eligible at confirmation time. */
function execution_review_selection(array $view, array $tokens): array
{
    $items=[];
    foreach ($view['items'] as $item) {
        if ($item['can']!==null && in_array($item['token'],$tokens,true)) {
            $items[$item['token']]=array_intersect_key($item,array_flip(['kind','ref','binding','can']));
        }
    }
    if (!$items || count($items)!==count($tokens)) throw new InvalidArgumentException('Review selection changed');
    return ['scope'=>$view['scope'],'waiting'=>array_keys($view['waiting']),'items'=>$items];
}

function endpoint_shell_closed_by_admin(PDO $pdo, int $agentId, string $actionId): bool
{
    try {
        if (!execution_review_record($pdo,$agentId,'shell='.$actionId)) return false;
        $row = execution_review_shells($pdo,$agentId,$actionId,false)[0] ?? null;
        $detail = $row ? execution_review_shell_detail($row) : null;
        return $detail!==null && execution_review_record($pdo,$agentId,'shell='.$actionId,$detail);
    } catch (PDOException $e) {
        require_once __DIR__.'/westy_stop.php';
        if (!westy_stop_missing_table($pdo,$e)) throw $e;
        return false;
    }
}
