<?php
declare(strict_types=1);
require_once __DIR__.'/desktop_contract.php';
require_once __DIR__.'/desktop_cleanup_readiness.php';
function desktop_http_cleanup_gate(string $operation):void
{
    if(!in_array($operation,['preview','stop','sign_out','state','result','shell_result','shell_cancel','shell_finish','shell_refuse','shell_stop','shell_pause','shell_lease','shell_preferences',
        'terminal_progress','terminal_stop','terminal_result','terminal_cancel','terminal_preferences','terminal_tasks','terminal_task_result','terminal_task_cancel','terminal_recovery','terminal_reconcile','control_result','control_cancel','cua_result'],true)&&!desktop_cleanup_available()){
        error_log('[milepost] desktop cleanup gate refused operation='.(preg_match('/\A[a-z_]{1,40}\z/',$operation)===1?$operation:'other'));
        throw new DesktopRefused('cleanup_unavailable',503);
    }
}
// Stop/read-only receipts must survive a missing or failed volatile mount.
function desktop_http_service_prune(string $action):void
{
    if(!in_array($action,['preview','stop','sign_out','state','result','shell_result','shell_cancel','shell_preferences','terminal_result','terminal_cancel','terminal_preferences','control_result','control_cancel','cua_result'],true))desktop_transient_prune();
}
function desktop_http_headers(): void
{
    header('Cache-Control: no-store, private');header('Pragma: no-cache');
    header('Content-Type: application/json');header('Referrer-Policy: no-referrer');
    header('X-Content-Type-Options: nosniff');header("Content-Security-Policy: default-src 'none'; frame-ancestors 'none'");
}
function desktop_http_body(int $limit): string
{
    enforce_https();
    if(($_SERVER['REQUEST_METHOD']??'')!=='POST')throw new DesktopRefused('method',405);
    if(strtolower(trim(explode(';',$_SERVER['CONTENT_TYPE']??'')[0]))!=='application/json')throw new DesktopRefused('content_type',415);
    $body=file_get_contents('php://input',false,null,0,$limit+1);
    if(!is_string($body)||strlen($body)>$limit)throw new DesktopRefused('request_too_large',413);
    return $body;
}
function desktop_http_request(string $body): array
{
    $request=json_decode($body,true,32,JSON_THROW_ON_ERROR);
    if(!is_array($request)||array_is_list($request))throw new DesktopRefused('invalid_request',400);
    return $request;
}
function desktop_http_fail(Throwable $error): void
{
    $reason='service_unavailable';$status=503;
    if($error instanceof DesktopRefused||$error instanceof CustomerPortalRefused){$reason=$error->reason;$status=$error->status;}
    elseif($error instanceof JsonException){$reason='invalid_request';$status=400;}
    elseif($error instanceof PDOException){
        $driver=$error->errorInfo[1]??null;
        $state=(string)($error->errorInfo[0]??$error->getCode());
        error_log('[milepost] desktop database error driver='.(is_numeric($driver)?(int)$driver:'unknown')
            .' SQLSTATE='.(preg_match('/\A[0-9A-Z]{5}\z/',$state)===1?$state:'unknown'));
    }
    http_response_code($status);echo json_encode(['ok'=>false,'reason'=>$reason],JSON_THROW_ON_ERROR);
}
