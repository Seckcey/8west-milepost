<?php
/** Explicit admin commands use the admin's preference, without impersonating a customer actor. */
declare(strict_types=1);
require_once __DIR__.'/endpoint_shell.php';

final class MpManualCommandRefused extends RuntimeException
{
    public function __construct(public readonly string $reason)
    {
        parent::__construct(match($reason){
            'execution_busy'=>'A command is already queued or running on this device. Check its status before starting another.',
            'execution_unresolved'=>'Your execution guard is set to Deny and earlier work has an unknown result. Review that work or change your execution guard to Allow.',
            default=>'Your admin access or the device assignment changed. Reload this page before sending a command.',
        });
    }
}

/** All checks are locking reads: admission never expires, retires or rewrites older work. */
function manual_admin_command_assert_idle(PDO $pdo,int $agentId,int $userId,?int $ownJob=null): void
{
    if(!$pdo->inTransaction())throw new LogicException('Manual command admission requires tenant/device locks');
    $tenant=tenant_require();
    // agents uses the same explicit lineage query as the canonical mint helper.
    $agentQuery=$pdo->prepare('SELECT client_id FROM agents WHERE id=? AND tenant_id=? AND is_archived=0 FOR UPDATE');
    $agentQuery->execute([$agentId,$tenant]);
    $agent=$agentQuery->fetch(PDO::FETCH_ASSOC);
    $user=tenant_query($pdo,"SELECT * FROM users WHERE id=? AND tenant_id=? AND is_active=1 AND role='admin' FOR UPDATE",
        [$userId,$tenant])->fetch(PDO::FETCH_ASSOC);
    if(!$agent||!$user)throw new MpManualCommandRefused('actor_changed');
    // suite_subject is the persisted immutable identity, never email, POST data or a customer guess.
    // Local admins and unassigned devices have no preference under this existing per-client key.
    $subject=$user['suite_subject']??null;
    $allow=$subject===null||(int)$agent['client_id']<1
        ?true:endpoint_execution_guard_subject_allows($pdo,(int)$agent['client_id'],(string)$subject);
    if(endpoint_shell_installed($pdo)){
        $rows=tenant_query($pdo,"SELECT action_id,state,mode FROM endpoint_shell_actions
            WHERE tenant_id=? AND agent_id=? AND state IN ('queued','claimed','running','unknown') FOR UPDATE",
            [$tenant,$agentId])->fetchAll(PDO::FETCH_ASSOC);
        foreach($rows as $row){
            if(in_array($row['state'],['queued','claimed','running'],true))throw new MpManualCommandRefused('execution_busy');
            require_once __DIR__.'/execution_review.php';
            if(!$allow&&$row['mode']==='script'&&!repair_execution_native_ended($pdo,$agentId,$row['action_id'])
                &&!endpoint_shell_closed_by_admin($pdo,$agentId,$row['action_id']))throw new MpManualCommandRefused('execution_unresolved');
        }
    }
    // The active agent row is already locked; this legacy table has no tenant_id column.
    $q=$pdo->prepare("SELECT id,status FROM jobs WHERE agent_id=? AND job_type IN ('powershell','cmd')
        AND (status IN ('queued','running') OR (status='expired' AND picked_at IS NOT NULL AND exit_code IS NULL)) FOR UPDATE");
    $q->execute([$agentId]);
    foreach($q->fetchAll(PDO::FETCH_ASSOC) as $job){
        if($ownJob!==null&&(int)$job['id']===$ownJob)continue;
        if(in_array($job['status'],['queued','running'],true))throw new MpManualCommandRefused('execution_busy');
        if(!$allow&&!repair_execution_ended($pdo,$agentId,(int)$job['id'])){
            require_once __DIR__.'/repair_reconciliation.php';
            if(!repair_reconciliation_released($pdo,(int)$job['id']))throw new MpManualCommandRefused('execution_unresolved');
        }
    }
    if($allow)return;
    $rows=tenant_query($pdo,"SELECT r.*,j.status,j.exit_code FROM repair_executions r
        JOIN jobs j ON j.id=r.job_id AND j.agent_id=r.agent_id WHERE r.tenant_id=? AND r.agent_id=?
        AND (r.refused_at IS NULL OR r.delivered_at IS NOT NULL)
        AND (j.status NOT IN ('done','error') OR j.exit_code IS NULL) FOR UPDATE",[$tenant,$agentId])->fetchAll(PDO::FETCH_ASSOC);
    foreach($rows as $row){
        if($ownJob!==null&&(int)$row['job_id']===$ownJob)continue;
        if(repair_execution_unsettled($row,$pdo))throw new MpManualCommandRefused('execution_unresolved');
    }
}

/** Existing operator ledger fields bind the authenticated submitter through mint and delivery. */
function manual_admin_command_authorized(PDO $pdo,array $execution,array $job,array $agent): bool
{
    $userId=(int)($execution['subject_id']??0);
    if($userId<1||$execution['session_id']!==null||$execution['approval_fingerprint']!==null)return false;
    $q=$pdo->prepare('SELECT created_by FROM jobs WHERE id=? AND agent_id=? FOR UPDATE');
    $q->execute([(int)$job['id'],(int)$agent['id']]);
    $createdBy=$q->fetchColumn();
    if($createdBy===false||(int)$createdBy!==$userId)return false;
    try { manual_admin_command_assert_idle($pdo,(int)$agent['id'],$userId,(int)$job['id']); }
    catch(MpManualCommandRefused){return false;}
    return true;
}
