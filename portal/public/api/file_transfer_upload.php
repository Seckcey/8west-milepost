<?php
/** Accept at most one bounded chunk for the authenticated device's running pull. */
declare(strict_types=1);
require_once __DIR__ . '/../../lib/auth.php';
require_once __DIR__ . '/../../lib/tenancy.php';
require_once __DIR__ . '/../../lib/file_transfer.php';
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');
if (cfg('force_https') && (empty($_SERVER['HTTPS']) || $_SERVER['HTTPS']==='off')
    && ($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '')!=='https') json_out(['ok'=>false],403);
enforce_https();
if (($_SERVER['REQUEST_METHOD'] ?? '')!=='POST') json_out(['ok'=>false],405);
$agent=require_agent();
tenant_bind(tenant_of_agent($agent));
try {
    $query=ft_wire_query($_SERVER['QUERY_STRING'] ?? '',true);
    if (!ft_enabled()) throw new FtRefused(503);
    if (!ft_pilot_allows(tenant_require(),(int)$agent['id'])) throw new FtRefused(404);
    $pdo=db();
    $hold=ft_hold($pdo,tenant_require(),(int)$agent['id']);
    register_shutdown_function('ft_release',$pdo,$hold);
    $declared=$_SERVER['CONTENT_LENGTH'] ?? null;
    if ($declared!==null && (!ctype_digit((string)$declared) || (int)$declared>FT_CHUNK_BYTES)) throw new FtRefused(413);
    $input=fopen('php://input','rb');
    if ($input===false) throw new FtRefused(400);
    try { $body=ft_read_upload($pdo,$hold,$input,$declared===null?null:(int)$declared); }
    finally { fclose($input); }
    $bytes=ft_upload($pdo,$agent,$query['job'],$query['offset'],$body,$query['bytes'] ?? null,$query['sha256'] ?? null);
    json_out(['ok'=>true,'bytes'=>$bytes]);
} catch (FtRefused $e) {
    if ($e->getCode()===429) header('Retry-After: 2');
    $response=['ok'=>false];
    if ($e->bytes!==null) $response['bytes']=$e->bytes;
    json_out($response,$e->getCode());
} catch (TenantLifecycleInvalid) { json_out(['ok'=>false],404); }
catch (Throwable) { json_out(['ok'=>false],503); }
