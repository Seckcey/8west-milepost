<?php
/** Stream only the authenticated device's verified, running push. */
declare(strict_types=1);
require_once __DIR__ . '/../../lib/auth.php';
require_once __DIR__ . '/../../lib/tenancy.php';
require_once __DIR__ . '/../../lib/file_transfer.php';
require_once __DIR__ . '/../../lib/agent_modules.php';
header('Cache-Control: no-store, no-transform');
header('X-Content-Type-Options: nosniff');
if (cfg('force_https') && (empty($_SERVER['HTTPS']) || $_SERVER['HTTPS']==='off')
    && ($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '')!=='https') json_out(['ok'=>false],403);
enforce_https();
if (($_SERVER['REQUEST_METHOD'] ?? '')!=='GET') json_out(['ok'=>false],405);
$agent=require_agent();
tenant_bind(tenant_of_agent($agent));
try {
    $query=ft_wire_query($_SERVER['QUERY_STRING'] ?? '',false);
    if (!ft_enabled()) throw new FtRefused(503);
    if (!ft_pilot_allows(tenant_require(),(int)$agent['id'])) throw new FtRefused(404);
    $pdo=db();
    $hold=ft_hold($pdo,tenant_require(),(int)$agent['id']);
    register_shutdown_function('ft_release',$pdo,$hold);
    $open=ft_content($pdo,$agent,$query['job']);
    ft_check_slot($pdo,$hold);
} catch (FtRefused $e) {
    if ($e->getCode()===429) header('Retry-After: 2');
    json_out(['ok'=>false],$e->getCode());
} catch (TenantLifecycleInvalid) { json_out(['ok'=>false],404); }
catch (Throwable) { json_out(['ok'=>false],503); }
$file=$open['handle'];
$size=$open['bytes'];
$range=$_SERVER['HTTP_RANGE'] ?? null;
$offset=mp_agent_module_offset($range,$size);
header('Accept-Ranges: bytes');
if ($offset===null) {
    header('Content-Range: bytes */'.$size);
    json_out(['ok'=>false],416);
}
if (fseek($file,$offset)!==0 || time()>=$open['deadline']) json_out(['ok'=>false],410);
if (session_status()===PHP_SESSION_ACTIVE) session_write_close();
set_time_limit(FT_SLOT_IDLE_SECONDS);
// Let the loop record previously flushed bytes when the client disconnects.
ignore_user_abort(true);
ini_set('zlib.output_compression','0');
while (ob_get_level()>0 && ob_end_clean()) {}
if ($range!==null) {
    http_response_code(206);
    header('Content-Range: bytes '.$offset.'-'.($size-1).'/'.$size);
}
$remaining=$size-$offset;
header('Content-Type: application/octet-stream');
header('Content-Length: '.$remaining);
$lastFlush=hrtime(true);
$lastSlot=$lastProgress=$lastFlush;
try {
    while ($remaining>0 && !connection_aborted() && time()<$open['deadline']) {
        if (fstat($file)['nlink']!==1) break;
        $data=fread($file,min($remaining,65536));
        if ($data===false || $data==='') break;
        echo $data;
        flush();
        $now=hrtime(true);
        if (connection_aborted()) break;
        $idle=$now-$lastFlush>=FT_SLOT_IDLE_SECONDS*1_000_000_000;
        $lastFlush=$now;
        if ($idle) break;
        $remaining-=strlen($data);
        if ($remaining===0 || $now-$lastSlot>=1_000_000_000) {
            ft_check_slot($pdo,$hold);
            set_time_limit(FT_SLOT_IDLE_SECONDS);
            $lastSlot=$now;
        }
        if (ft_stream_progress_due($remaining,$now-$lastProgress)) {
            ft_stream_progress($pdo,$agent,$query['job'],$open['transfer']);
            $lastProgress=$now;
        }
    }
    if ($lastFlush>$lastProgress) ft_stream_progress($pdo,$agent,$query['job'],$open['transfer']);
} catch (Throwable) {
    // Headers and some bytes may already be on the wire. The agent resumes the short response by Range.
} finally { fclose($file); }
