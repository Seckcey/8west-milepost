<?php
/** Staff-only queue control. Polling reads state; the existing cron advances it. */
declare(strict_types=1);
require_once __DIR__.'/../../lib/auth.php';
require_once __DIR__.'/../../lib/westy_diag_driver.php';
enforce_https();
$user=current_user();
if (!$user) json_err('Unauthorized',401);
if (($_SERVER['REQUEST_METHOD']??'')!=='POST') json_err('POST required',405);
csrf_check();
$role=(string)($user['role']??''); $uid=(int)$user['id'];
if (!in_array($role,['admin','tech'],true)) json_err('Only authorized support staff can control Westy queues.',403);
$pdo=db(); $tid=tenant_require();
$action=(string)($_POST['action']??'snapshot');
// Safety controls must preempt a slow provider turn. Their tenant transaction serializes with
// dispatch/delivery; they do not need the worker's named driver lock or its network call to end.
$needsLock=!in_array($action,['snapshot','pause','stop','skip','deny'],true);
// The minute job holds the queue while it works. A click waits a moment for it, without holding this person's other clicks:
// Stop must get through while Approve waits. The bound tenant keeps the session from reopening.
tenant_bind($tid);
if (session_status()===PHP_SESSION_ACTIVE) session_write_close();
$lock=$needsLock?diag_lock($pdo,'queue',5):null;
if ($needsLock && $lock===null) json_err('Westy is busy right now. Nothing was changed. Try again in a moment.',409);
register_shutdown_function(static function()use($pdo,$lock):void {diag_unlock($pdo,$lock);});
try {
    if (!westy_queue_installed($pdo)) throw new WestyQueueRefused('storage_unavailable');
    $id=(string)($_POST['queue_id']??'');
    if ($action==='start') {
        $raw=$_POST['alert_ids']??'';
        $ids=json_decode(is_string($raw)?$raw:'',true,8,JSON_THROW_ON_ERROR);
        if (!is_array($ids) || !array_is_list($ids)) throw new InvalidArgumentException('Choose valid alerts.');
        $queue=westy_queue_start($pdo,$uid,$ids,(string)($_POST['request_key']??''));
        $id=$queue['id'];
    } else {
        if (!westy_workflow_uuid_valid($id)) throw new InvalidArgumentException('Choose a queue.');
        $queue=westy_queue_get($pdo,$id);
        if (!$queue) json_err('Queue not found.',404);
        westy_queue_assert_owner($pdo,$queue,$uid,$role);
        if (in_array($action,['pause','resume','stop','skip','retry'],true)) {
            westy_queue_control($pdo,$id,$uid,$role,$action,isset($_POST['item_id'])?(int)$_POST['item_id']:null);
        } elseif (in_array($action,['approve','deny'],true)) {
            westy_queue_decide($pdo,$id,$uid,$role,(int)($_POST['approval_id']??0),(string)($_POST['script_sha256']??''),$action==='approve');
        } elseif ($action!=='snapshot') throw new InvalidArgumentException('Unknown queue action.');
    }
    json_out(westy_queue_snapshot($pdo,westy_queue_get($pdo,$id)));
} catch (WestyQueueRefused $e) {
    json_out(['ok'=>false,'error'=>$e->getMessage(),'reason'=>$e->reason],409);
} catch (InvalidArgumentException|JsonException $e) {
    json_err('The request is invalid or the queue changed. Refresh and review it before trying again.',400);
} catch (Throwable $e) {
    error_log('Westy queue control failed: '.get_class($e));
    json_err('Westy could not confirm this request. Refresh the queue before retrying; saved commands remain tracked.',503);
}
