<?php
/** End-of-execution evidence for a delivered command whose result never arrived. */
declare(strict_types=1);
require_once __DIR__.'/westy_workflow_policy.php';

// Metrics reach the server after uptime was measured. Allow the reconciliation clock tolerance.
const REPAIR_SETTLEMENT_BOOT_MARGIN = 120;

function repair_settlement_enabled(): bool
{
    return (cfg('repair_execution',[])['auto_settle']??true)===true;
}

function repair_settlement_decide(array $row,?array $metric,bool $readOnly,int $now):array
{
    $picked=westy_workflow_utc($row['picked_at']??null);$expires=westy_workflow_utc($row['expires_at']??null);
    $delivered=westy_workflow_utc($row['delivered_at']??null);
    $hold=['settle'=>false,'basis'=>null];
    if (($row['status']??null)!=='expired' || !array_key_exists('exit_code',$row) || $row['exit_code']!==null
        || $picked===null || $picked>$now || $delivered===null || $delivered>$now || !array_key_exists('refused_at',$row) || $row['refused_at']!==null
        || $expires===null || $expires>$now) return $hold+['reason'=>'execution_changed'];
    $sample=westy_workflow_utc($metric['sampled_at']??null);$seen=westy_workflow_utc($row['last_seen_at']??null);
    $uptime=$metric['uptime_secs']??null;
    if ($sample!==null && $seen!==null && $sample>=$now-120 && $sample<=$now+120 && $seen>=$now-300 && $seen<=$now+120
        && (is_int($uptime)||is_string($uptime)) && ctype_digit((string)$uptime)
        && $sample-(int)$uptime>max($picked,$delivered)+REPAIR_SETTLEMENT_BOOT_MARGIN) {
        return ['settle'=>true,'basis'=>'reboot_proven','reason'=>'ended_unknown'];
    }
    if ($row['owner_kind']==='westy' && $readOnly && $expires<=$now-86400)
        return ['settle'=>true,'basis'=>'read_only_deadline','reason'=>'ended_unknown'];
    return $hold+['reason'=>'proof_missing'];
}

/** Human review accepts only the restart branch, even for very old commands. */
function repair_settlement_restart_after(int $startUtc, ?array $metric, ?string $lastSeenAt, int $now): array
{
    $start = gmdate('Y-m-d H:i:s', $startUtc);
    $proof = repair_settlement_decide([
        'owner_kind'=>'operator', 'status'=>'expired', 'exit_code'=>null, 'refused_at'=>null,
        'picked_at'=>$start, 'delivered_at'=>$start, 'expires_at'=>$start, 'last_seen_at'=>$lastSeenAt,
    ], $metric, false, $now);
    return ['proven'=>$proof['basis'] === 'reboot_proven', 'why'=>$proof['reason']];
}

function repair_settlement_detail(array $row): string
{
    return 'job='.(int)$row['job_id'].' generation='.(int)$row['generation'].' sha='.$row['script_sha256'].' outcome=ended_unknown basis=';
}

function repair_settlement_recorded(PDO $pdo,int $agentId,int $jobId):bool
{
    try {
        $r=tenant_query($pdo,'SELECT r.job_id,r.generation,r.script_sha256 FROM repair_executions r
        JOIN agents a ON a.id=r.agent_id AND a.tenant_id=r.tenant_id JOIN jobs j ON j.id=r.job_id AND j.agent_id=a.id
        LEFT JOIN clients c ON c.tenant_id=a.tenant_id AND c.id=a.client_id
        WHERE r.tenant_id=? AND r.agent_id=? AND r.job_id=? AND (a.client_id=r.client_id OR (a.client_id IS NULL AND r.client_id IS NULL))
        AND (a.client_id IS NULL OR c.id IS NOT NULL) AND (c.suite_customer_id=r.customer_id OR (c.suite_customer_id IS NULL AND r.customer_id IS NULL))',
            [tenant_require(),$agentId,$jobId])->fetch(PDO::FETCH_ASSOC);
        if (!$r) return false;
        $prefix=repair_settlement_detail($r);
        $detail=$pdo->getAttribute(PDO::ATTR_DRIVER_NAME)==='sqlite'?'detail COLLATE BINARY':'BINARY detail';
        $q=$pdo->prepare("SELECT 1 FROM audit_log WHERE tenant_id=? AND agent_id=? AND action='repair_auto_settled'
            AND $detail IN (?,?) LIMIT 1");
        $q->execute([tenant_require(),$agentId,$prefix.'reboot_proven',$prefix.'read_only_deadline']);
        return $q->fetchColumn()!==false;
    } catch(PDOException $error) {
        require_once __DIR__.'/westy_stop.php';
        if (!westy_stop_missing_table($pdo,$error)) throw $error;
        return false;
    }
}

/** An open case owns its UNKNOWN disposition. Use the same closure condition at discovery and under lock. */
function repair_settlement_case_scope(PDO $pdo):array
{
    require_once __DIR__.'/westy_alert_queue.php';
    $joins=' LEFT JOIN westy_diag_sessions s ON s.tenant_id=r.tenant_id AND s.id=r.session_id ';
    $closed="s.agent_id=r.agent_id AND s.closed_at IS NOT NULL AND s.status IN ('done','error','aborted')";
    if (westy_queue_installed($pdo)) {
        $joins.=' LEFT JOIN westy_alert_queue_items i ON i.tenant_id=r.tenant_id AND i.session_id=r.session_id ';
        $closed.=" AND (i.id IS NULL OR (i.agent_id=s.agent_id AND i.finished_at IS NOT NULL AND i.status IN ('needs_human','verified','seen','skipped')))";
    }
    return [$joins,"((r.session_id IS NULL AND r.owner_kind<>'westy') OR ($closed))"];
}

/** The device and customer on the receipt must still be the current owners. */
function repair_settlement_candidates(PDO $pdo,int $limit=20):array
{
    require_once __DIR__.'/endpoint_shell.php';
    require_once __DIR__.'/script_runs.php';
    $native=endpoint_shell_installed($pdo)?" AND NOT EXISTS (SELECT 1 FROM endpoint_shell_actions n
        WHERE n.agent_id=a.id AND n.tenant_id=a.tenant_id AND (n.state IN ('queued','claimed','running')
        OR (n.state='unknown' AND n.expires_at>UTC_TIMESTAMP())))":'';
    $limit=max(1,min(100,$limit));
    [$caseJoin,$closed]=repair_settlement_case_scope($pdo);
    $margin=REPAIR_SETTLEMENT_BOOT_MARGIN;
    return tenant_query($pdo,script_runs_legacy_sql($pdo,"SELECT r.*,j.status,j.exit_code,j.picked_at,j.payload,a.last_seen_at,
        m.sampled_at,m.uptime_secs FROM repair_executions r JOIN agents a ON a.id=r.agent_id AND a.tenant_id=r.tenant_id
        JOIN jobs j ON j.id=r.job_id AND j.agent_id=a.id LEFT JOIN clients c ON c.id=a.client_id AND c.tenant_id=a.tenant_id
        LEFT JOIN agent_metrics_latest m ON m.agent_id=a.id $caseJoin
        WHERE r.tenant_id=? AND $closed AND a.is_archived=0 AND a.client_id<=>r.client_id AND (a.client_id IS NULL OR c.id IS NOT NULL)
        AND c.suite_customer_id<=>r.customer_id
        AND j.status='expired' AND j.picked_at IS NOT NULL AND j.exit_code IS NULL AND r.delivered_at IS NOT NULL
        AND r.refused_at IS NULL AND r.expires_at<=UTC_TIMESTAMP() /*script_run_legacy*/
        AND NOT EXISTS (SELECT 1 FROM jobs live WHERE live.agent_id=a.id AND live.status IN ('queued','running')) $native
        AND NOT EXISTS (SELECT 1 FROM audit_log l WHERE l.tenant_id=r.tenant_id AND l.agent_id=r.agent_id
            AND l.action='repair_auto_settled' AND BINARY l.detail IN
            (CONCAT('job=',r.job_id,' generation=',r.generation,' sha=',r.script_sha256,' outcome=ended_unknown basis=reboot_proven'),
             CONCAT('job=',r.job_id,' generation=',r.generation,' sha=',r.script_sha256,' outcome=ended_unknown basis=read_only_deadline')))
        ORDER BY (m.sampled_at BETWEEN UTC_TIMESTAMP()-INTERVAL 120 SECOND AND UTC_TIMESTAMP()+INTERVAL 120 SECOND
            AND a.last_seen_at BETWEEN UTC_TIMESTAMP()-INTERVAL 300 SECOND AND UTC_TIMESTAMP()+INTERVAL 120 SECOND
            AND TIMESTAMPDIFF(SECOND,GREATEST(j.picked_at,r.delivered_at),m.sampled_at)-$margin>m.uptime_secs) DESC,
            (r.owner_kind='westy' AND r.expires_at<=UTC_TIMESTAMP()-INTERVAL 24 HOUR) DESC,
            CRC32(CONCAT(r.generation,DATE_FORMAT(UTC_TIMESTAMP(),'%Y%m%d%H%i'))),r.generation LIMIT $limit",'j'),
        [tenant_require()])->fetchAll(PDO::FETCH_ASSOC);
}

/** A deadline applies only to the exact C0 command bound to this case's delivered probe. */
function repair_settlement_proof(PDO $pdo,array $r,?array $metric,string $payload,int $now,bool $lock=false):array
{
    if (!hash_equals($r['script_sha256'],hash('sha256',$payload))) return ['settle'=>false,'basis'=>null,'reason'=>'execution_changed'];
    $proof=repair_settlement_decide($r,$metric,false,$now);
    if ($proof['settle'] || empty($r['session_id']) || !repair_settlement_decide($r,$metric,true,$now)['settle']) return $proof;
    require_once __DIR__.'/westy_autonomy.php';
    require_once __DIR__.'/westy_adaptive.php';
    $p=tenant_query($pdo,'SELECT p.script_sha256,p.terminal_review_json,p.decision FROM westy_diag_sessions s
        JOIN westy_diag_probes p ON p.session_id=s.id WHERE s.tenant_id=? AND s.agent_id=? AND s.id=?
        AND p.id=? AND p.job_id=?'.($lock?' FOR UPDATE':''),[tenant_require(),$r['agent_id'],$r['session_id'],$r['subject_id'],$r['job_id']])->fetch(PDO::FETCH_ASSOC);
    if (!$p || !in_array($p['decision'],['auto','approved'],true) || !hash_equals($r['script_sha256'],$p['script_sha256'])) return $proof;
    $stage=westy_adaptive_saved_stage($p);
    if (($stage['name']??null)==='install_updates') return $proof;
    return repair_settlement_decide($r,$metric,westy_autonomy_class($payload,$stage)==='C0',$now);
}

function repair_settlement_apply(PDO $pdo,array $row,array $decision):bool
{
    if (!repair_settlement_enabled() || empty($decision['settle']) || (int)$row['tenant_id']!==tenant_require()) return false;
    require_once __DIR__.'/script_runs.php';
    require_once __DIR__.'/endpoint_shell.php';
    return mp_active_tenant_write($pdo,tenant_require(),static function()use($pdo,$row):bool{
        $tid=tenant_require();$aid=(int)$row['agent_id'];$jid=(int)$row['job_id'];
        $q=$pdo->prepare('SELECT id,client_id,last_seen_at FROM agents WHERE tenant_id=? AND id=? AND is_archived=0 FOR UPDATE');
        $q->execute([$tid,$aid]);$agent=$q->fetch(PDO::FETCH_ASSOC);
        if (!$agent) return false;
        $q=$pdo->prepare('SELECT j.* FROM jobs j JOIN agents a ON a.id=j.agent_id WHERE a.tenant_id=? AND a.id=? AND j.id=? FOR UPDATE');
        $q->execute([$tid,$aid,$jid]);$job=$q->fetch(PDO::FETCH_ASSOC);
        // With the tenant, agent and job locked, this join locks the execution and its matching
        // session and queue item together. The client lock follows. The case stays closed through commit.
        [$caseJoin,$closed]=repair_settlement_case_scope($pdo);
        $r=tenant_query($pdo,"SELECT r.* FROM repair_executions r $caseJoin WHERE r.tenant_id=? AND r.agent_id=? AND r.job_id=? AND $closed FOR UPDATE",[$tid,$aid,$jid])->fetch(PDO::FETCH_ASSOC);
        if (!$job || !$r || (string)$r['generation']!==(string)$row['generation'] || !hash_equals($r['script_sha256'],$row['script_sha256'])
            || (int)$r['client_id']!==(int)$agent['client_id']
            || script_runs_job_is_linked($pdo,$jid,$aid) || repair_settlement_recorded($pdo,$aid,$jid)) return false;
        if ($agent['client_id']!==null) {
            $customer=tenant_query($pdo,'SELECT suite_customer_id FROM clients WHERE tenant_id=? AND id=? FOR UPDATE',[$tid,$agent['client_id']])->fetchColumn();
            if ($customer!==$r['customer_id']) return false;
        } elseif ($r['customer_id']!==null) return false;
        $q=$pdo->prepare("SELECT j.id FROM jobs j JOIN agents a ON a.id=j.agent_id WHERE a.tenant_id=? AND a.id=?
            AND j.status IN ('queued','running') LIMIT 1 FOR UPDATE");
        $q->execute([$tid,$aid]);
        if ($q->fetchColumn()!==false || tenant_device_has_foreign_live_execution($pdo,$aid)) return false;
        if (endpoint_shell_installed($pdo) && (tenant_device_has_foreign_active_native($pdo,$aid)
            || tenant_query($pdo,"SELECT action_id FROM endpoint_shell_actions WHERE tenant_id=? AND agent_id=?
                AND (state IN ('queued','claimed','running') OR (state='unknown' AND expires_at>UTC_TIMESTAMP())) LIMIT 1 FOR UPDATE",[$tid,$aid])->fetchColumn()!==false)) return false;
        $q=$pdo->prepare('SELECT m.uptime_secs,m.sampled_at FROM agent_metrics_latest m JOIN agents a ON a.id=m.agent_id
            WHERE a.tenant_id=? AND a.id=? FOR UPDATE');
        $q->execute([$tid,$aid]);$metric=$q->fetch(PDO::FETCH_ASSOC)?:null;
        $current=$r+['status'=>$job['status'],'picked_at'=>$job['picked_at'],'exit_code'=>$job['exit_code'],'last_seen_at'=>$agent['last_seen_at']];
        $proof=repair_settlement_proof($pdo,$current,$metric,$job['payload'],time(),true);
        if (!$proof['settle']) return false;
        mp_audit_write($pdo,$tid,null,$aid,'repair_auto_settled',repair_settlement_detail($r).$proof['basis'],'',true);
        require_once __DIR__.'/ai_staff.php';
        ai_staff_record_after($pdo,static fn()=>ai_staff_settle_job($pdo,$jid,$aid,'ended_unknown'));
        return true;
    });
}

function repair_settlement_tick(PDO $pdo):array
{
    $counts=['settled'=>0,'held'=>0,'unattributed'=>0];
    if (!repair_settlement_enabled() || !repair_execution_required($pdo)) return $counts;
    foreach (repair_settlement_candidates($pdo) as $row) {
        $decision=repair_settlement_proof($pdo,$row,$row,$row['payload'],time());
        if (!$decision['settle'] || tenant_device_has_foreign_live_execution($pdo,(int)$row['agent_id'],false)
            || (endpoint_shell_installed($pdo) && tenant_device_has_foreign_active_native($pdo,(int)$row['agent_id'],false))) continue;
        if (!repair_settlement_apply($pdo,$row,$decision)) { ++$counts['held'];continue; }
        ++$counts['settled'];
        if (empty($row['ai_staff_id']) || !ai_staff_installed($pdo) || !tenant_query($pdo,"SELECT id FROM ai_actions
            WHERE tenant_id=? AND agent_id=? AND job_id=? AND execution_generation=? AND script_sha256=?
            AND action='execution' AND phase='settled' AND outcome='ended_unknown' LIMIT 1",
            [tenant_require(),$row['agent_id'],$row['job_id'],$row['generation'],$row['script_sha256']])->fetchColumn()) ++$counts['unattributed'];
    }
    return $counts;
}
