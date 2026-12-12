<?php
declare(strict_types=1);
require_once __DIR__ . '/../../../lib/bootstrap.php';
require_once __DIR__ . '/../../../lib/tenancy.php';
require_once __DIR__ . '/../../../lib/customer_portal.php';
require_once __DIR__ . '/../../../lib/customer_device_operations.php';
require_once __DIR__ . '/../../../lib/customer_security_installations.php';
require_once __DIR__ . '/../../../lib/customer_benefit_protection.php';
header('Cache-Control: no-store, private');
header('Referrer-Policy: no-referrer');
header('Content-Type: application/json');
header('X-Content-Type-Options: nosniff');
try {
    enforce_https();
    $config = mp_cp_config(cfg('customer_portal', []));
    $body = file_get_contents('php://input', false, null, 0, 4097);
    if (!is_string($body)) throw new CustomerPortalRefused('invalid_request', 400);
    mp_cp_auth(db(), $config, $body, $_SERVER, time());
    $request = mp_cp_request($body);
    if (in_array($request['action'], ['wfh_devices', 'wfh_check'], true)) {
        require_once __DIR__ . '/../../../lib/frontera_wfh.php';
        $result = $request['action'] === 'wfh_devices'
            ? mp_frontera_wfh_devices(db(), $config, $request['scope'])
            : mp_frontera_wfh_check(db(), $config, $request['scope'], $request['input']['reference']);
        echo json_encode(['contract' => MP_CP_CONTEXT, 'ok' => true, 'result' => $result], JSON_THROW_ON_ERROR);
        exit;
    }
    if (in_array($request['action'], MP_CP_WFH_SESSION_ACTIONS, true)) {
        require_once __DIR__ . '/../../../lib/frontera_wfh_session.php';
        $result = mp_frontera_wfh_session(db(), $config, $request['scope'], $request['action'], $request['input']);
        echo json_encode(['contract' => MP_CP_CONTEXT, 'ok' => true, 'result' => $result], JSON_THROW_ON_ERROR);
        exit;
    }
    mp_cp_authorized($request['scope']);
    if($request['action']==='access_list') {
        $result=mp_ca_list(db(),$config,$request['scope']);
        echo json_encode(['contract'=>MP_CP_CONTEXT,'ok'=>true,'result'=>$result],JSON_THROW_ON_ERROR);
        exit;
    }
    if($request['action']==='access_resolve') {
        $result=mp_ca_access_resolve(db(),$config,$request['scope'],$request['input']['provider_slug'],$request['input']['customer_id'],
            ($request['input']['use']??false)===true);
        echo json_encode(['contract'=>MP_CP_CONTEXT,'ok'=>true,'result'=>$result],JSON_THROW_ON_ERROR);
        exit;
    }
    if($request['action']==='staff_pairing_scope') {
        $result=mp_ca_staff_pairing_scope(db(),$config,$request['scope'],$request['input']['session_id']);
        echo json_encode(['contract'=>MP_CP_CONTEXT,'ok'=>true,'result'=>$result],JSON_THROW_ON_ERROR);
        exit;
    }
    $scope = mp_cp_binding(db(), $config, $request['scope']);
    $result = tenant_scope($scope['tenant_id'], static function () use ($config, $request, $scope): array {
        return match ($request['action']) {
            'devices' => mp_cp_devices(db(), $scope, $config['secret'], $request['input']['after'], time()),
            'device_access_list','device_access_create','device_access_redeem','device_access_revoke'
                => mp_da_dispatch(db(), $config, $request['scope'], $request['action'], $request['input'], time()),
            'enrollments' => ['items'=>mp_cp_enrollments(db(), $scope, time())],
            'enrollment_create' => mp_cp_enrollment_create(db(), $config, $request['scope'], $request['input'], time()),
            'operations' => mp_co_list(db(), $scope, time(), $request['input']['device_reference']),
            'health_start' => mp_co_start(db(), $config, $request['scope'], $request['input'], 'health', time()),
            'temp_start' => mp_co_start(db(), $config, $request['scope'], $request['input'], 'temp_preview', time()),
            'repair_propose' => mp_co_start(db(), $config, $request['scope'], $request['input'], 'spooler_restart', time()),
            'repair_approve' => mp_co_approve(db(), $config, $request['scope'], $request['input'], time()),
            'operation_cancel' => mp_co_cancel(db(), $config, $request['scope'], $request['input'], time()),
            'security_orders','security_review','security_accept','security_continue','security_install','security_refresh'
                => mp_cso_dispatch(db(),$scope,$request['action'],$request['input']),
            'protection_request' => mp_cbp_owner_request(db(), $config, $request['scope'], $request['input'], time()),
            'employee_protection_choices' => mp_cbea_choices(db(), $config, $request['scope'], $request['input'], time()),
            'employee_protection_request' => mp_cbea_request(db(), $config, $request['scope'], $request['input'], time()),
            'employee_protection_status' => mp_cbea_status(db(), $config, $request['scope'], $request['input']),
            default =>mp_cp_enrollment_action(db(), $config, $request['scope'], $request['action'], $request['input']['reference'], time()),
        };
    });
    if (mp_cp_binding(db(), $config, $request['scope']) !== $scope) throw new CustomerPortalRefused('customer_unavailable');
    mp_cp_authorized($request['scope']);
    echo json_encode(['contract'=>MP_CP_CONTEXT,'ok'=>true,'result'=>$result], JSON_THROW_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE);
} catch (CustomerPortalRefused $e) {
    http_response_code($e->status);
    echo json_encode(['ok'=>false,'reason'=>$e->reason], JSON_THROW_ON_ERROR);
} catch (Throwable) {
    http_response_code(503);
    echo '{"ok":false,"reason":"service_unavailable"}';
}
