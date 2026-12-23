<?php
/** Customer-authorized native installation. Never stores a private download URL. */
declare(strict_types=1);
require_once __DIR__ . '/script_runs.php';
require_once __DIR__.'/customer_security_orders.php';
require_once __DIR__.'/jobs.php';
require_once __DIR__.'/customer_security_order_recovery.php';

function mp_cso_dispatch(PDO $pdo,array $scope,string $action,array $input,?callable $transport=null): array
{
    if (($scope['provider_slug']??null)!=='8west') mp_cso_fail('orders_unavailable',404);
    if ($action==='security_orders') return mp_cso_list($pdo,$scope,$input['device_reference']);
    if (!in_array($scope['role'],MP_CP_WRITE_ROLES,true)) mp_cso_fail('role',403);
    if ($action==='security_refresh') {
        $row=mp_cso_get($pdo,$scope,$input['reference']);
        $installed=tenant_query($pdo,'SELECT id FROM customer_security_installations WHERE tenant_id=? AND order_id=?',[$scope['tenant_id'],$row['id']])->fetchColumn();
        $result=$installed===false?mp_cso_refresh($pdo,$scope,$input['reference'],$transport):mp_csi_reconcile($pdo,$scope,$input['reference'],$transport);
    } else {
        $result=match($action) {
            'security_review'=>mp_cso_review($pdo,$scope,$input,$transport),
            'security_accept'=>mp_cso_accept($pdo,$scope,$input,$transport),
            'security_continue'=>mp_cso_continue($pdo,$scope,$input['reference'],$transport),
            'security_install'=>mp_csi_install($pdo,$scope,$input,$transport),
            default=>mp_cso_fail('invalid_request',400),
        };
    }
    return mp_cso_order_view($pdo,mp_cso_get($pdo,$scope,$result['reference']),$scope,time());
}

/** Durable receipts remain enforced after the feature is disabled. A reassigned
 * job is refused using boolean lineage metadata; former tenant receipts are
 * never returned to the current device owner. No browser uses this helper. */
function mp_csi_for_job(PDO $pdo,int $agentId,int $jobId,bool $lock=false): ?array
{
    try {
        $q=tenant_query($pdo,'SELECT i.* FROM customer_security_installations i JOIN agents a ON a.id=i.agent_id
            WHERE i.tenant_id=? AND i.job_id=? AND a.id=? AND a.tenant_id=?'.($lock?' FOR UPDATE':''),
            [tenant_require(),$jobId,$agentId,tenant_require()]);
        $row=$q->fetch(PDO::FETCH_ASSOC);
        if (!$row && tenant_device_has_customer_installation($pdo,$agentId,$jobId,$lock)) mp_cso_fail('order_authorization_changed');
        return $row?:null;
    } catch (PDOException $e) {
        if (($e->errorInfo[1]??null)===1146 && (cfg('customer_security_orders',[])['enabled']??false)!==true) return null;
        throw $e;
    }
}

function mp_csi_agent_lock(PDO $pdo,int $agentId): void
{
    if (!$pdo->inTransaction()) throw new LogicException('Installation lock requires transaction');
    tenant_query($pdo,'INSERT INTO customer_security_agent_locks (tenant_id,agent_id) VALUES (?,?)
        ON DUPLICATE KEY UPDATE agent_id=agent_id',[tenant_require(),$agentId]);
    tenant_query($pdo,'SELECT agent_id FROM customer_security_agent_locks WHERE tenant_id=? AND agent_id=? FOR UPDATE',[tenant_require(),$agentId]);
}

function mp_csi_idle(PDO $pdo,int $agentId,?int $ownJob=null): void
{
    mp_csi_agent_lock($pdo,$agentId);
    // Unknown legacy results are not proof that it is safe to run another installer.
    if (tenant_query($pdo,"SELECT id FROM bitdefender_deployments WHERE tenant_id=? AND agent_id=?
        AND (state NOT IN ('succeeded','failed','canceled') OR (link_delivered_at IS NOT NULL AND installer_exit_code IS NULL)) LIMIT 1 FOR UPDATE",
        [tenant_require(),$agentId])->fetchColumn()!==false) mp_cso_fail('installation_busy');
    $q=$pdo->prepare("SELECT id FROM jobs WHERE agent_id=? AND job_type='bitdefender_install' AND id<>?
        AND (status IN ('queued','running') OR (picked_at IS NOT NULL AND exit_code IS NULL)) LIMIT 1 FOR UPDATE");
    $q->execute([$agentId,$ownJob??0]);
    if ($q->fetchColumn()!==false) mp_cso_fail('installation_busy');
    if ($ownJob===null) {
        // A staff installation an earlier version closed without proof holds the computer before anyone looks at it again.
        require_once __DIR__.'/bitdefender_install_recovery.php';
        if (bd_deploy_unproven_ending($pdo,$agentId)!==null) mp_cso_fail('installation_busy');
    }
    repair_execution_assert_idle($pdo,$agentId,false);
}

/** Re-read the exact company/package/license without fetching a private URL. */
function mp_csi_validate_remote(array $row,?callable $transport=null): array
{
    $config=mp_cso_config();
    $receipt=mp_cso_commercial_receipt($config,$row,$transport);
    $operation=mp_cso_operation(mp_cso_request($config,'gateway','validate-installation',mp_cso_order_scope($row),
        ['plan_reference'=>$row['plan_reference'],'receipt'=>$receipt],$transport),$row['commercial_reference']);
    $stored=json_decode((string)$row['gateway_json'],true,16,JSON_THROW_ON_ERROR);
    if ($operation['stage']!=='ready' || !is_array($stored)) mp_cso_fail('order_unavailable');
    foreach (['company_ref','package_ref','package_facts_hash'] as $key) {
        if (!is_string($stored[$key]??null) || $stored[$key]!==$operation[$key]) mp_cso_fail('order_authorization_changed');
    }
    return $operation;
}

/** A separate customer click queues exactly one typed job for the accepted order. */
function mp_csi_install(PDO $pdo,array $scope,array $input,?callable $transport=null): array
{
    if (!suite_revocation_exact_keys($input,['reference','approval_fingerprint']) || !mp_cso_hex($input['reference'],32)
        || !mp_cso_hex($input['approval_fingerprint'])) mp_cso_fail('invalid_request',400);
    $row=mp_cso_current($pdo,$scope,$input['reference']);
    if ($row['state']!=='accepted' || $row['gateway_stage']!=='ready'
        || !hash_equals((string)$row['approval_fingerprint'],$input['approval_fingerprint'])
        || !hash_equals(mp_cso_approval($row,mp_cso_stored_quote($row)),$input['approval_fingerprint'])) mp_cso_fail('approval_changed');
    $existing=tenant_query($pdo,'SELECT id FROM customer_security_installations WHERE tenant_id=? AND order_id=?',[$scope['tenant_id'],$row['id']])->fetchColumn();
    if ($existing!==false) return mp_cso_order_view($pdo,$row,$scope,time());
    $operation=mp_csi_validate_remote($row,$transport);
    return mp_active_tenant_write($pdo,(int)$scope['tenant_id'],static function()use($pdo,$scope,$row,$operation):array {
        $current=mp_cso_current($pdo,$scope,$row['reference']);
        mp_csi_agent_lock($pdo,(int)$row['agent_id']);
        $existing=tenant_query($pdo,'SELECT id FROM customer_security_installations WHERE tenant_id=? AND order_id=? FOR UPDATE',[$scope['tenant_id'],$row['id']])->fetchColumn();
        if ($existing!==false) return mp_cso_order_view($pdo,$current,$scope,time());
        mp_csi_idle($pdo,(int)$row['agent_id']);
        $ticket=bin2hex(random_bytes(32));
        tenant_query($pdo,"INSERT INTO customer_security_installations
            (tenant_id,order_id,agent_id,package_ref,package_facts_hash,ticket_hash,state,created_at,updated_at)
            VALUES (?,?,?,?,?,?,'queued',UTC_TIMESTAMP(),UTC_TIMESTAMP())",
            [$scope['tenant_id'],$row['id'],$row['agent_id'],$operation['package_ref'],$operation['package_facts_hash'],hash('sha256',$ticket)]);
        $id=(int)$pdo->lastInsertId();
        $payload=json_encode(['deployment_id'=>$id,'package_ref'=>$operation['package_ref'],'ticket'=>$ticket],JSON_THROW_ON_ERROR);
        $job=mp_job_insert($pdo,(int)$row['agent_id'],null,'bitdefender_install',$payload,
            ['status'=>'queued','delivered_via'=>'poll','execution'=>['customer_installation'=>$id]]);
        tenant_query($pdo,'UPDATE customer_security_installations SET job_id=? WHERE tenant_id=? AND id=? AND job_id IS NULL',[$job,$scope['tenant_id'],$id]);
        mp_cp_audit($pdo,$scope,'security_installation_queued',$row['reference']);
        return mp_cso_order_view($pdo,$current,$scope,time());
    });
}

/** Caller owns tenant lock. Return only internally scoped immutable context. */
function mp_csi_context(PDO $pdo,array $installation,bool $execute=true): array
{
    if (!$pdo->inTransaction() || (int)$installation['tenant_id']!==tenant_require()) mp_cso_fail('order_authorization_changed');
    $row=tenant_query($pdo,'SELECT * FROM customer_security_orders WHERE tenant_id=? AND id=? FOR UPDATE',
        [tenant_require(),$installation['order_id']])->fetch(PDO::FETCH_ASSOC);
    $q=$pdo->prepare('SELECT * FROM agents WHERE tenant_id=? AND id=? FOR UPDATE');$q->execute([tenant_require(),$installation['agent_id']]);
    $agent=$q->fetch(PDO::FETCH_ASSOC);
    if (!$row || !$agent || (int)$row['agent_id']!==(int)$installation['agent_id']) mp_cso_fail('order_authorization_changed');
    mp_cso_authority($pdo,$row,$agent,time(),$execute,$execute);
    $gateway=json_decode((string)$row['gateway_json'],true,16,JSON_THROW_ON_ERROR);
    if ($row['state']!=='accepted' || $row['gateway_stage']!=='ready' || !is_array($gateway)
        || $installation['package_ref']!==($gateway['package_ref']??null)
        || $installation['package_facts_hash']!==($gateway['package_facts_hash']??null)) mp_cso_fail('order_authorization_changed');
    return [$row,$agent];
}

function mp_csi_job_matches(array $installation,array $job): bool
{
    try { $p=json_decode((string)($job['payload']??''),true,8,JSON_THROW_ON_ERROR); } catch (JsonException) { return false; }
    return ($job['script_run_id'] ?? null) === null && is_array($p) && suite_revocation_exact_keys($p,['deployment_id','package_ref','ticket'])
        && $p['deployment_id']===(int)$installation['id'] && $p['package_ref']===$installation['package_ref']
        && is_string($p['ticket']) && mp_cso_hex($p['ticket']) && hash_equals($installation['ticket_hash'],hash('sha256',$p['ticket']))
        && (int)$job['id']===(int)$installation['job_id'] && ($job['job_type']??'')==='bitdefender_install'
        && (!array_key_exists('created_by',$job) || $job['created_by']===null);
}

function mp_csi_mint_guard(PDO $pdo,int $agentId,int $id,string $payload): void
{
    $i=tenant_query($pdo,'SELECT * FROM customer_security_installations WHERE tenant_id=? AND id=? AND agent_id=? FOR UPDATE',
        [tenant_require(),$id,$agentId])->fetch(PDO::FETCH_ASSOC);
    if (!$i || $i['state']!=='queued' || $i['job_id']!==null) mp_cso_fail('installation_unavailable');
    $probe=$i;$probe['job_id']=0;
    if (!mp_csi_job_matches($probe,['id'=>0,'job_type'=>'bitdefender_install','created_by'=>null,'payload'=>$payload])) mp_cso_fail('installation_unavailable');
    mp_csi_context($pdo,$i);
}

/** Claim is already inside jobs.php's tenant/device transaction. A transient
 * service failure leaves it queued; a known authority refusal cannot dispatch. */
function mp_csi_claim(PDO $pdo,array $installation,array $job,?callable $transport=null): bool
{
    script_runs_assert_legacy_job($pdo, (int)$job['id'], (int)$installation['agent_id']);
    try {
        if ($installation['state']!=='queued' || !mp_csi_job_matches($installation,$job)) mp_cso_fail('order_authorization_changed');
        [$row]=mp_csi_context($pdo,$installation);
        mp_csi_idle($pdo,(int)$installation['agent_id'],(int)$job['id']);
        mp_csi_validate_remote($row,$transport);
        mp_csi_context($pdo,$installation); // approval/identity may expire during provider reads
        $q=tenant_query($pdo,"UPDATE customer_security_installations SET state='claimed',claimed_at=UTC_TIMESTAMP(),updated_at=UTC_TIMESTAMP()
            WHERE tenant_id=? AND id=? AND state='queued'",[tenant_require(),$installation['id']]);
        return $q->rowCount()===1;
    } catch (CustomerPortalRefused $e) {
        if ($e->status===503) return false;
        tenant_query($pdo,"UPDATE customer_security_installations SET state='refused',outcome='authorization_changed',updated_at=UTC_TIMESTAMP()
            WHERE tenant_id=? AND id=? AND state='queued' AND link_delivered_at IS NULL",[tenant_require(),$installation['id']]);
        $pdo->prepare(script_runs_legacy_sql($pdo, "UPDATE jobs SET status='error',finished_at=UTC_TIMESTAMP(),output='Installation authorization changed.' WHERE id=? AND agent_id=? AND status='queued'/*script_run_legacy*/"))
            ->execute([$job['id'],$installation['agent_id']]);
        return false;
    }
}

/** The final locked handoff consumes the ticket before exposing the private URL.
 * A lost response stays consumed; repeating a request never returns the URL. */
function mp_csi_link(PDO $pdo,array $installation,array $input,?callable $transport=null): array
{
    script_runs_assert_legacy_job($pdo, (int)$installation['job_id'], (int)$installation['agent_id']);
    if (!suite_revocation_exact_keys($input,['job_id','action','ticket']) || $input['action']!=='link'
        || $input['job_id']!==(int)$installation['job_id'] || !mp_cso_hex($input['ticket'])) mp_cso_fail('invalid_request',400);
    $check=static function()use($pdo,$installation,$input):array {
        $fresh=mp_csi_for_job($pdo,(int)$installation['agent_id'],(int)$installation['job_id'],true);
        if (!$fresh || $fresh['state']!=='claimed' || $fresh['link_delivered_at']!==null
            || !hash_equals($fresh['ticket_hash'],hash('sha256',$input['ticket']))) mp_cso_fail('installation_unavailable');
        [$row]=mp_csi_context($pdo,$fresh);
        $q=$pdo->prepare('SELECT * FROM jobs WHERE id=? AND agent_id=? FOR UPDATE');$q->execute([$fresh['job_id'],$fresh['agent_id']]);$job=$q->fetch(PDO::FETCH_ASSOC);
        if (!$job || $job['status']!=='running' || !mp_csi_job_matches($fresh,$job)) mp_cso_fail('installation_unavailable');
        mp_csi_idle($pdo,(int)$fresh['agent_id'],(int)$fresh['job_id']);
        return [$fresh,$row];
    };
    [, $row]=mp_active_tenant_write($pdo,tenant_require(),$check);
    $config=mp_cso_config();$receipt=mp_cso_commercial_receipt($config,$row,$transport);
    mp_active_tenant_write($pdo,tenant_require(),$check);
    mp_cso_physical_send($pdo,$config,tenant_require(),static fn():array=>$check()[1],$transport);
    // Re-take the installation, order and agent locks after the sidecar wait and use this FRESH
    // row; the ticket is consumed only by the final locked handoff below (A58).
    [, $row]=mp_active_tenant_write($pdo,tenant_require(),$check);
    $response=mp_cso_request($config,'gateway','installation-link',mp_cso_order_scope($row),
        ['plan_reference'=>$row['plan_reference'],'receipt'=>$receipt],$transport);
    if (!suite_revocation_exact_keys($response,['installation_url']) || !mp_security_gateway_installer_url_valid($response['installation_url'])) mp_cso_fail();
    mp_active_tenant_write($pdo,tenant_require(),static function()use($pdo,$check):void {
        [$fresh]=$check();
        $q=tenant_query($pdo,"UPDATE customer_security_installations SET state='link_delivered',link_delivered_at=UTC_TIMESTAMP(),updated_at=UTC_TIMESTAMP()
            WHERE tenant_id=? AND id=? AND state='claimed' AND link_delivered_at IS NULL",[tenant_require(),$fresh['id']]);
        if ($q->rowCount()!==1) mp_cso_fail('installation_unavailable');
    });
    return ['ok'=>true,'installation_link'=>$response['installation_url']];
}

/** Agent text never reaches storage. Stage/outcome/exit/reboot are a closed contract. */
function mp_csi_report(PDO $pdo,array $installation,array $input,bool $jobResult=false): array
{
    script_runs_assert_legacy_job($pdo, (int)$installation['job_id'], (int)$installation['agent_id']);
    if (!mp_security_gateway_keys_exact($input,['job_id','action','outcome'],['stage','exit_code','reboot_pending'])
        || $input['action']!=='progress' || $input['job_id']!==(int)$installation['job_id']
        || !in_array($input['outcome'],bd_deploy_outcome_codes(),true)
        || (isset($input['stage']) && !in_array($input['stage'],['downloading','verified','installing'],true))
        || (isset($input['exit_code']) && (!is_int($input['exit_code']) || $input['exit_code'] < -2147483648 || $input['exit_code'] > 2147483647))
        || (isset($input['reboot_pending']) && !is_bool($input['reboot_pending']))) mp_cso_fail('invalid_request',400);
    return mp_active_tenant_write($pdo,tenant_require(),static function()use($pdo,$installation,$input,$jobResult):array {
        $i=mp_csi_for_job($pdo,(int)$installation['agent_id'],(int)$installation['job_id'],true);
        if (!$i || (int)$i['tenant_id']!==tenant_require()) mp_cso_fail('order_authorization_changed');
        $q=$pdo->prepare('SELECT * FROM jobs WHERE id=? AND agent_id=? FOR UPDATE');$q->execute([$i['job_id'],$i['agent_id']]);$job=$q->fetch(PDO::FETCH_ASSOC);
        if (!$job || !mp_csi_job_matches($i,$job) || !in_array($job['status'],['running','expired','done','error'],true)
            || $i['claimed_at']===null) mp_cso_fail('installation_unavailable');
        if (in_array($i['state'],['installed','refused'],true)) return ['ok'=>true,'accepted'=>false,'state'=>$i['state']];
        $authorized=true;
        try { mp_csi_context($pdo,$i,false); } catch (CustomerPortalRefused) { $authorized=false; }
        $stage=$input['stage']??null;$outcome=$input['outcome'];$exit=$input['exit_code']??null;
        $state=$i['state'];$terminal=$stage===null;
        if (!$authorized) $state='unknown';
        elseif ($terminal) {
            // Success/absence of an error is only an installer report. Provider
            // enrollment and protection are verified separately, including late reports.
            $state=in_array($outcome,['ok','already_installed','reboot_required'],true)?'awaiting_verification'
                :($i['link_delivered_at']===null?'refused':'unknown');
        } elseif ($i['link_delivered_at']!==null && !in_array($state,['unknown','awaiting_verification'],true)) {
            $ladder=['link_delivered','downloading','verified','installing'];
            if (array_search($stage,$ladder,true)>array_search($state,$ladder,true)) $state=$stage;
        }
        // Once an uncertain receipt is recorded, a later report cannot clear its
        // installation fence. Only provider reconciliation can establish installation.
        if ($i['state']==='unknown') $state='unknown';
        if ($i['result_at']!==null && $terminal) {
            if ($i['outcome']!==$outcome || ($i['installer_exit_code']!==null && (int)$i['installer_exit_code']!==$exit)) $state='unknown';
            $outcome=$i['outcome'];$exit=$i['installer_exit_code']===null?null:(int)$i['installer_exit_code'];
        }
        tenant_query($pdo,'UPDATE customer_security_installations SET state=?,outcome=?,installer_exit_code=?,reboot_pending=?,
            result_at=IF(?=1,COALESCE(result_at,UTC_TIMESTAMP()),result_at),updated_at=UTC_TIMESTAMP() WHERE tenant_id=? AND id=?',
            [$state,$terminal?$outcome:$i['outcome'],$terminal?$exit:$i['installer_exit_code'],
                (int)((bool)$i['reboot_pending'] || ($input['reboot_pending']??false)),$terminal?1:0,tenant_require(),$i['id']]);
        if ($jobResult) {
            $pdo->prepare(script_runs_legacy_sql($pdo, "UPDATE jobs SET status=?,exit_code=?,output='Customer installation result is recorded in its protected receipt.',
                finished_at=COALESCE(finished_at,UTC_TIMESTAMP()) WHERE id=? AND agent_id=? AND status IN ('running','expired')/*script_run_legacy*/"))
                ->execute([in_array($outcome,['ok','already_installed','reboot_required'],true)?'done':'error',$exit,$i['job_id'],$i['agent_id']]);
        }
        return ['ok'=>true,'accepted'=>true,'state'=>$state];
    });
}

/** Polling fallback extracts only the native coded prefix. Everything else is discarded. */
function mp_csi_job_result(PDO $pdo,array $installation,array $result,string $output): array
{
    $outcome='unknown_error';$exit=$result['exit_code'];
    if (preg_match('/^outcome=([a-z_]{2,40})(?![a-z_])/',substr($output,0,256),$m)===1) $outcome=bd_deploy_outcome_code($m[1]);
    if ($result['status']==='error' && in_array($outcome,['ok','already_installed','reboot_required'],true)) $outcome='unknown_error';
    return mp_csi_report($pdo,$installation,['job_id'=>(int)$installation['job_id'],'action'=>'progress',
        'outcome'=>$outcome,'exit_code'=>$exit,'reboot_pending'=>preg_match('/(?:^| )reboot_pending=true(?: |$)/',substr($output,0,256))===1],true);
}

/** Observe provider enrollment and health. This route cannot fetch a link or
 * enqueue work, including when the original commercial approval has expired. */
function mp_csi_reconcile(PDO $pdo,array $scope,string $reference,?callable $transport=null): array
{
    require_once __DIR__.'/bitdefender_customer_deployment.php';
    $row=mp_cso_current($pdo,$scope,$reference,false,false);
    $i=tenant_query($pdo,'SELECT * FROM customer_security_installations WHERE tenant_id=? AND order_id=?',[$scope['tenant_id'],$row['id']])->fetch(PDO::FETCH_ASSOC);
    if (!$i || !in_array($i['state'],['awaiting_verification','unknown','installed'],true)
        || $i['result_at']===null || !in_array($i['outcome'],['ok','already_installed','reboot_required'],true)
        || ($i['link_delivered_at']===null && $i['outcome']!=='already_installed')) return mp_cso_order_view($pdo,$row,$scope,time());
    $config=mp_cso_config();
    $r=mp_cso_request($config,'coastmark','status',mp_cso_order_scope($row),['reference'=>$row['commercial_reference']],$transport);
    $receipt=mp_cso_receipt($r,mp_cso_stored_quote($row),$row['commercial_reference']);
    if (!hash_equals($row['commercial_receipt_hash'],$receipt['receipt_sha256'])) mp_cso_fail();
    mp_cso_current($pdo,$scope,$reference,false,false);
    $r=mp_cso_request($config,'gateway','installation-evidence',mp_cso_order_scope($row),['plan_reference'=>$row['plan_reference'],'receipt'=>$receipt],$transport);
    if (!suite_revocation_exact_keys($r,['operation','endpoints','license']) || !is_array($r['operation'])
        || !is_array($r['endpoints']) || !is_array($r['license'])) mp_cso_fail();
    $operation=mp_cso_operation(['operation'=>$r['operation']],$row['commercial_reference']);
    $catalogue=$r['endpoints'];$license=$r['license'];$now=time();
    if ($operation['stage']!=='ready' || $operation['package_ref']!==$i['package_ref'] || $operation['package_facts_hash']!==$i['package_facts_hash']
        || !suite_revocation_exact_keys($catalogue,['binding','source_mode','observed_at','items']) || $catalogue['source_mode']!=='live'
        || !bd_customer_binding_valid($catalogue['binding']) || $catalogue['binding']['tenant']!=='8west'
        || $catalogue['binding']['customer_id']!==$row['customer_id'] || $catalogue['binding']['company_ref']!==$operation['company_ref']
        || ($observed=mp_cso_observation($catalogue['observed_at']))===null || $observed<$now-300 || $observed>$now+5
        || !is_array($catalogue['items']) || !array_is_list($catalogue['items']) || count($catalogue['items'])>500
        || !suite_revocation_exact_keys($license,['source_mode','observed_at','secure_plus','edr_available','mdr_service_state','mdr_enrollment_state'])
        || $license['source_mode']!=='live' || !is_bool($license['secure_plus']) || !is_bool($license['edr_available'])
        || ($licenseAt=mp_cso_observation($license['observed_at']))===null || $licenseAt<$now-300 || $licenseAt>$now+5
        || !in_array($license['mdr_service_state'],['active','inactive','onboarding','switching','disabling','unknown'],true)
        || !in_array($license['mdr_enrollment_state'],['active','inactive','enrolling','disabling','unknown'],true)) mp_cso_fail();
    $endpoints=[];$seen=[];
    foreach ($catalogue['items'] as $item) {
        $ref=$item['endpoint_ref']??null;
        $detail=is_array($item) && is_string($ref)?mp_security_gateway_normalize_endpoint_detail(['endpoint'=>$item],'8west',$ref):null;
        if (!$detail || isset($seen[$ref]) || $detail['detail_state']!=='complete' || mp_cso_observation($detail['observed_at'])!==$observed) mp_cso_fail();
        $seen[$ref]=true;$endpoints[]=$detail;
    }
    return mp_active_tenant_write($pdo,(int)$scope['tenant_id'],static function()use($pdo,$scope,$row,$i,$endpoints,$license,$observed):array {
        $current=mp_cso_current($pdo,$scope,$row['reference'],false,false);
        $fresh=mp_csi_for_job($pdo,(int)$i['agent_id'],(int)$i['job_id'],true);
        if (!$fresh) mp_cso_fail('installation_unavailable');
        [, $agent]=mp_csi_context($pdo,$fresh,false);
        if (!in_array($fresh['state'],['awaiting_verification','unknown','installed'],true)) return mp_cso_order_view($pdo,$current,$scope,time());
        // Name-only matches are allowed only when both complete catalogues are unique.
        $q=$pdo->prepare('SELECT COUNT(*) FROM agents WHERE tenant_id=? AND is_archived=0 AND LOWER(TRIM(hostname))=LOWER(TRIM(?))');
        $q->execute([$scope['tenant_id'],$agent['hostname']]);$ambiguous=(int)$q->fetchColumn()!==1;
        $links=[];
        $rows=array_merge(
            tenant_query($pdo,'SELECT agent_id,endpoint_ref FROM bitdefender_deployments WHERE tenant_id=? AND endpoint_ref IS NOT NULL FOR UPDATE',[$scope['tenant_id']])->fetchAll(PDO::FETCH_ASSOC),
            tenant_query($pdo,'SELECT agent_id,endpoint_ref FROM customer_security_installations WHERE tenant_id=? AND endpoint_ref IS NOT NULL FOR UPDATE',[$scope['tenant_id']])->fetchAll(PDO::FETCH_ASSOC));
        foreach($rows as $link) $links[]=['agent_id'=>(int)$link['agent_id'],'endpoint_ref'=>$link['endpoint_ref']];
        $candidates=bd_deploy_apply_ledger_links($endpoints,$links,(int)$agent['id']);
        $owned=array_filter($candidates,static fn(array $d):bool=>($d['milepost_linked']??false)===true);
        $match=count($owned)>1?['confidence'=>'low','endpoint_ref'=>null]:bd_deploy_match_confidence($agent,$candidates,$ambiguous);
        $selected=null;
        if (bd_deploy_match_autolink($match)) foreach($candidates as $detail) if ($detail['endpoint_ref']===$match['endpoint_ref']) $selected=$detail;
        $state=$fresh['state'];$endpoint=$fresh['endpoint_ref'];$protection='unknown';
        if ($selected!==null && in_array($selected['protection_state'],['agent_current','attention_required'],true)
            && ($endpoint===null || $endpoint===$selected['endpoint_ref'])) {
            $state='installed';$endpoint=$selected['endpoint_ref'];
            $protection=bd_deploy_evidence_state($selected)==='edr_active' && $selected['security_agent']['signatures_outdated']==='no'
                && $selected['license_state']==='active' && $license['secure_plus'] && $license['edr_available'] ? 'current':'attention';
            foreach(['antimalware','advanced_threat_control','advanced_anti_exploit','network_attack_defense','firewall','content_control','edr_sensor'] as $module) {
                if ($selected['modules'][$module]!=='enabled') $protection='attention';
            }
        }
        $mdr=$license['mdr_enrollment_state'];
        if ($mdr==='active' && $license['mdr_service_state']!=='active') $mdr='unknown';
        tenant_query($pdo,'UPDATE customer_security_installations SET state=?,endpoint_ref=?,provider_observed_at=?,protection_state=?,mdr_state=?,updated_at=UTC_TIMESTAMP()
            WHERE tenant_id=? AND id=? AND (provider_observed_at IS NULL OR provider_observed_at<=?)',
            [$state,$endpoint,gmdate('Y-m-d H:i:s',$observed),$protection,$mdr,$scope['tenant_id'],$i['id'],gmdate('Y-m-d H:i:s',$observed)]);
        return mp_cso_order_view($pdo,$current,$scope,time());
    });
}
