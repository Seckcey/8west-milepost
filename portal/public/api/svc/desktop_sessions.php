<?php
declare(strict_types=1);
require_once __DIR__.'/../../../lib/bootstrap.php';
require_once __DIR__.'/../../../lib/tenancy.php';
require_once __DIR__.'/../../../lib/desktop_service.php';
require_once __DIR__.'/../../../lib/desktop_http.php';
enforce_https();desktop_http_headers();
try{
    $body=desktop_http_body(131072);desktop_service_auth(db(),$body,$_SERVER,time());
    $request=desktop_http_request($body);
    $action=is_string($request['action']??null)?$request['action']:'';
    desktop_http_cleanup_gate($action);
    desktop_http_service_prune($action);
    $result=desktop_service_dispatch(db(),$request);
    echo json_encode(['contract'=>MP_DESKTOP_SERVICE_CONTEXT,'ok'=>true,'result'=>$result],JSON_THROW_ON_ERROR);
}catch(Throwable $error){desktop_http_fail($error);}
