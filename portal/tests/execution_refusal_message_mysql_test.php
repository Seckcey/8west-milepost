<?php
declare(strict_types=1);
if (PHP_SAPI !== 'cli') exit(2);
define('WESTY_SETTLEMENT_TEST_FIXTURE', true);
require __DIR__.'/westy_intake_fence_mysql_test.php';
require_once $root.'/lib/scripts.php';
require_once $root.'/lib/tools.php';
$GLOBALS['CONFIG']['repair_execution']['scope']='all';
$GLOBALS['CONFIG']['tools']['enabled']=true;
$GLOBALS['CONFIG']['realtime']['enabled']=false;
// The legacy retirement query excludes jobs linked to a multi-computer run.
$p->exec('ALTER TABLE jobs ADD COLUMN script_run_id INT UNSIGNED NULL');
$p->exec("INSERT INTO scripts(id,tenant_id,name,language,platform,body)
    VALUES(2,1,'Synthetic script','powershell','powershell','Synthetic script body')");

function refusal_counts(PDO $p): array
{
    return $p->query('SELECT (SELECT COUNT(*) FROM jobs), (SELECT COUNT(*) FROM repair_executions),
        (SELECT run_count FROM scripts WHERE id=2)')->fetch(PDO::FETCH_NUM);
}

function refused_script(PDO $p, string $state, string $message): RepairExecutionRefused
{
    $before=refusal_counts($p);
    try { script_run_on_agent(2,3,1); }
    catch (RepairExecutionRefused $e) {
        check($e->state===$state && $e->getMessage()===$message, "script refusal: $state");
        check(!$p->inTransaction() && refusal_counts($p)===$before, "$state leaves jobs, receipts and run count unchanged");
        return $e;
    }
    throw new RuntimeException("Expected script refusal: $state");
}

$legacy='Earlier device execution is unresolved';
$receipt='Device execution requires reconciliation';
repair_test_seed_unknown_job($p,41001,3,'Synthetic observation');
$unknownLegacy=refused_script($p,'unknown_legacy',$legacy);
$p->exec("UPDATE jobs SET status='queued',picked_at=NULL,finished_at=NULL WHERE id=41001");
$active=refused_script($p,'active',$legacy);
$p->exec("INSERT INTO repair_executions(tenant_id,agent_id,client_id,customer_id,job_id,owner_token,owner_kind,
    script_sha256,expires_at,delivered_at)
    SELECT 1,3,1,suite_customer_id,41001,'synthetic','operator',SHA2('Synthetic observation',256),
        UTC_TIMESTAMP()+INTERVAL 1 HOUR,UTC_TIMESTAMP() FROM clients WHERE id=1");
refused_script($p,'active',$receipt);
$p->exec("UPDATE jobs SET status='running',picked_at=UTC_TIMESTAMP() WHERE id=41001");
refused_script($p,'active',$receipt);
$p->exec('UPDATE repair_executions SET expires_at=UTC_TIMESTAMP()-INTERVAL 1 HOUR WHERE job_id=41001');
refused_script($p,'unknown_receipt',$receipt);
$p->exec("UPDATE jobs SET status='queued',picked_at=NULL WHERE id=41001");
refused_script($p,'active',$receipt);
$p->exec('UPDATE jobs SET script_run_id=1 WHERE id=41001');
$p->exec('UPDATE repair_executions SET delivered_at=NULL WHERE job_id=41001');
refused_script($p,'active',$receipt);
$p->exec("UPDATE jobs SET status='expired',finished_at=UTC_TIMESTAMP(),script_run_id=NULL WHERE id=41001");
refused_script($p,'unknown_receipt',$receipt);
$p->exec('UPDATE repair_executions SET delivered_at=UTC_TIMESTAMP() WHERE job_id=41001');
$p->exec("UPDATE jobs SET status='expired',picked_at=UTC_TIMESTAMP(),finished_at=UTC_TIMESTAMP() WHERE id=41001");
$unknownReceipt=refused_script($p,'unknown_receipt',$receipt);
$p->exec('UPDATE repair_executions SET expires_at=UTC_TIMESTAMP()+INTERVAL 1 HOUR WHERE job_id=41001');
refused_script($p,'unknown_receipt',$receipt);
foreach (['error','done'] as $status) {
    intake_sql($p,'UPDATE jobs SET status=?,exit_code=NULL WHERE id=41001',[$status]);
    refused_script($p,'unknown_receipt',$receipt);
}
$p->exec("UPDATE jobs SET status='expired' WHERE id=41001");

foreach ([new RuntimeException($legacy),new PDOException($receipt),new MpJobContractRefused($legacy),
          new DesktopRefused('capability_disabled')] as $error) {
    check(repair_execution_refusal_text($error,'this script')===null,'unrelated refusal passes through: '.get_class($error));
}
foreach ([true,false] as $admin) {
    $contact=$admin?'contact 8 West':'ask an administrator to contact 8 West';
    $unknown="An earlier command on this computer has no known result, so this script was not sent. Nothing new was queued or run. ";
    foreach ([
        [$active,"Another command is already queued or running on this computer, so this script was not sent. Nothing new was queued or run. Check its status, then try again. If it has been waiting for days, an administrator can cancel it under Old commands."],
        [$unknownReceipt,$unknown."This can clear after the computer restarts and checks in. If it doesn't, $contact."],
        [$unknownLegacy,$unknown.($admin?'You can review it':'Ask an administrator to review it')." under Old commands on this computer's page."],
        [new DesktopRefused('execution_unresolved'),"Another command on this computer is still in progress or has no known result, so this script was not sent. Nothing new was queued or run. "
            .($admin?'If it is an old command, you can review it':'If this keeps happening, ask an administrator to review it')." under Old commands on this computer's page."],
    ] as [$error,$expected]) {
        check(repair_execution_refusal_text($error,'this script',$admin)===$expected,$expected);
    }
}

$p->exec("CREATE TABLE tool_actions(id VARCHAR(64) PRIMARY KEY,tenant_id INT,is_enabled INT,tier VARCHAR(20),
    job_type VARCHAR(40),params_schema TEXT,payload_tmpl TEXT)");
$p->exec("CREATE TABLE tool_invocations(id INT AUTO_INCREMENT PRIMARY KEY,action_id VARCHAR(64),agent_id INT,
    params_json TEXT,tier VARCHAR(20),blast_radius INT,requested_by VARCHAR(64),status VARCHAR(20),
    approved_by INT,decided_at DATETIME,reason VARCHAR(64),job_id INT NULL)");
$p->exec("INSERT INTO tool_actions VALUES('observe',1,1,'read','powershell','{}','Synthetic observation')");
$before=refusal_counts($p);
$tech=['id'=>1,'role'=>'tech'];
$result=tool_invoke('observe',3,[],$tech,true);
check($result['ok']===false && $result['code']===409 && $result['error']===
    "An earlier command on this computer has no known result, so this action was not sent. Nothing new was queued or run. This can clear after the computer restarts and checks in. If it doesn't, ask an administrator to contact 8 West.",
    'technician sees the refusal');
check(refusal_counts($p)===$before && (int)$p->query("SELECT COUNT(*) FROM tool_invocations WHERE status='error' AND job_id IS NULL")->fetchColumn()===1,
    'failed invocation has no new job');
check($p->query("SELECT detail FROM audit_log WHERE action='tool_action_denied' ORDER BY id DESC LIMIT 1")->fetchColumn()==='action=observe reason=execution_refused',
    'execution refusal audited');
$result=tool_invoke('observe',3,[],['id'=>1,'role'=>'admin'],true);
check($result['ok']===false && $result['code']===409 && $result['error']===
    "An earlier command on this computer has no known result, so this action was not sent. Nothing new was queued or run. This can clear after the computer restarts and checks in. If it doesn't, contact 8 West.",
    'administrator sees the refusal');
$p->exec("UPDATE tool_actions SET job_type='invalid' WHERE id='observe'");
$result=tool_invoke('observe',3,[],$tech,true);
check($result['ok']===false && $result['code']===500 && $result['error']===
    'The action was approved but could not be dispatched — no command reached the device. The failure has been logged for review.',
    'unrelated dispatch failure keeps its answer');
