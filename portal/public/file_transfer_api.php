<?php
/** Administrator session routes. Transfer IDs resolve their own computer and requester. */
declare(strict_types=1);
require_once __DIR__ . '/../lib/render.php';
require_once __DIR__ . '/../lib/tenancy.php';
require_once __DIR__ . '/../lib/terminal_grant.php';
require_once __DIR__ . '/../lib/file_transfer.php';

function transfer_error(string|array $error, int $status): void
{
    // Only an inert status can load in the download target. JSON stays unframeable.
    if (($_POST['action'] ?? null)==='download' && ($_POST['frame'] ?? null)==='1') {
        http_response_code($status);
        security_headers();
        header('X-Frame-Options: SAMEORIGIN');
        header("Content-Security-Policy: default-src 'none'; frame-ancestors 'self'");
        header('Content-Type: text/plain; charset=utf-8');
        exit((string)$status);
    }
    if (is_array($error)) json_out($error,$status);
    json_err($error,$status);
}

enforce_https();
$user = current_user();
header('Cache-Control: no-store, no-transform');
if (!$user) transfer_error('Unauthorized', 401);
if ($user['role'] !== 'admin') transfer_error('Not found', 404);
$method = $_SERVER['REQUEST_METHOD'] ?? '';
if (!in_array($method, ['GET','POST'], true)) json_err('Method not allowed', 405);
if ($method === 'POST') csrf_check();

$action = $method === 'POST' ? mp_term_post_string($_POST,'action') : 'list';
$uid = (int)$user['id'];
$tenant = tenant_require();
$pdo = db();
try {
    if (in_array($action,['send_chunk','send_finish','cancel','download'],true)) {
        $id = filter_var($_POST['transfer'] ?? null, FILTER_VALIDATE_INT, ['options'=>['min_range'=>1]]);
        if (!$id) transfer_error('Not found', 404);
        $agent = tenant_query($pdo,'SELECT a.* FROM agents a JOIN clients c ON c.id=a.client_id AND c.tenant_id=?
            JOIN file_transfers f ON f.agent_id=a.id AND f.tenant_id=a.tenant_id
            WHERE f.id=? AND f.requester_id=? AND a.is_archived=0 AND a.tenant_id=?',[$tenant,$id,$uid,$tenant])->fetch();
    } else {
        $input = $method === 'GET' ? $_GET : $_POST;
        $id = filter_var($input['agent'] ?? null, FILTER_VALIDATE_INT, ['options'=>['min_range'=>1]]);
        if (!$id) json_err('Not found', 404);
        $agent = tenant_query($pdo,'SELECT a.* FROM agents a JOIN clients c ON c.id=a.client_id AND c.tenant_id=?
            WHERE a.id=? AND a.is_archived=0 AND a.tenant_id=?',[$tenant,$id,$tenant])->fetch();
    }
    if (!$agent || mp_agent_platform($agent)!=='windows') transfer_error('Not found', 404);
    $agentId = (int)$agent['id'];
    if (!ft_pilot_allows($tenant,$agentId)) {
        // Switch-off still permits cleanup by the requester on a listed computer.
        if ($action!=='cancel') transfer_error('Not found', 404);
        $pilot = ft_pilot_parse(cfg('file_transfer',[])['pilot_computers'] ?? []);
        if (!in_array($agentId,$pilot[$tenant] ?? [],true)) json_err('Not found', 404);
    }
    tenant_bind($tenant); // Keep library calls from reopening the session after we release its lock.
    session_write_close();
    $online = agent_is_online($agent);
    $ready = mp_agent_job_decision($agent,'file_push')['ok'];
    if ($method === 'GET') {
        $rows = tenant_query($pdo,"SELECT f.id,f.direction,f.state,f.reason_code,f.file_name,f.file_bytes,f.stored_bytes,
                f.created_at,f.expires_at,f.requester_id,IF(f.requester_id=?,f.remote_path,NULL) AS remote_path,
                u.full_name,u.username,j.picked_at
            FROM file_transfers f LEFT JOIN users u ON u.id=f.requester_id AND u.tenant_id=f.tenant_id
            LEFT JOIN jobs j ON j.id=f.job_id AND j.agent_id=f.agent_id
            WHERE f.tenant_id=? AND f.agent_id=? AND f.created_at>UTC_TIMESTAMP()-INTERVAL 2 DAY
            ORDER BY f.created_at DESC,f.id DESC LIMIT 20",[$uid,$tenant,$agentId]);
        $transfers = [];
        foreach ($rows as $row) {
            $mine = (int)$row['requester_id']===$uid;
            $reason = $row['reason_code'];
            if ($reason==='cancelled' && $row['direction']==='push' && $row['picked_at']!==null) {
                $reason = 'cancelled_after_pickup';
            }
            $item = ['id'=>(int)$row['id'],'direction'=>$row['direction'],'state'=>$row['state'],'reason'=>$reason,
                'name'=>$row['file_name'],'bytes'=>$row['file_bytes']===null?null:(int)$row['file_bytes'],
                'stored_bytes'=>(int)$row['stored_bytes'],'requester_name'=>$row['full_name'] ?: ($row['username'] ?? 'Administrator'),
                'mine'=>$mine,'created_at'=>str_replace(' ','T',$row['created_at']).'Z',
                'expires_at'=>gmdate('Y-m-d\TH:i:s\Z',ft_deadline($row))];
            if ($mine) $item['path'] = $row['remote_path'];
            $transfers[] = $item;
        }
        json_out(['ok'=>true,'computer'=>['name'=>$agent['display_name'] ?: $agent['hostname'],
            'online'=>$online,'agent_version'=>$agent['agent_version'],'ready'=>$ready],
            'limits'=>['max_bytes'=>FT_MAX_BYTES,'chunk_bytes'=>FT_CHUNK_BYTES,'send_dir'=>FT_SEND_DIR],
            'transfers'=>$transfers]);
    }

    if ($action==='send_begin' || $action==='get_request') {
        if (!mp_term_confirm_matches($agent,mp_term_post_string($_POST,'confirm') ?? '')) {
            json_out(['ok'=>false,'problem'=>'confirm'],400);
        }
        if (!$online || !$ready) throw new FtRefused(409);
        if ($action==='send_begin') {
            $bytes = mp_term_post_string($_POST,'bytes');
            if (!is_string($bytes) || !ctype_digit($bytes)) throw new FtRefused(400);
            $transfer = ft_begin_push($pdo,$agentId,$uid,mp_term_post_string($_POST,'name') ?? '',(int)$bytes);
        } else {
            $path = mp_term_post_string($_POST,'path') ?? '';
            $problem = ft_pull_path_problem($path);
            if ($problem!==null) json_out(['ok'=>false,'problem'=>$problem],400);
            $transfer = ft_request_pull($pdo,$agentId,$uid,$path);
        }
        json_out(['ok'=>true,'transfer'=>$transfer]);
    }
    if ($action==='send_chunk') {
        $offset = mp_term_post_string($_POST,'offset');
        $part = $_FILES['chunk'] ?? [];
        $error = $part['error'] ?? UPLOAD_ERR_NO_FILE;
        if (in_array($error,[UPLOAD_ERR_INI_SIZE,UPLOAD_ERR_FORM_SIZE],true)) throw new FtRefused(413);
        if ($error!==UPLOAD_ERR_OK || !is_uploaded_file($part['tmp_name']) || !$part['size']
            || !is_string($offset) || !ctype_digit($offset)) throw new FtRefused(400);
        if ($part['size']>FT_CHUNK_BYTES) throw new FtRefused(413);
        $chunk = file_get_contents($part['tmp_name'],false,null,0,FT_CHUNK_BYTES+1);
        if ($chunk===false || strlen($chunk)!==$part['size']) throw new FtRefused(503);
        json_out(['ok'=>true,'bytes'=>ft_append_browser_chunk($pdo,$uid,$id,(int)$offset,$chunk)]);
    }
    if ($action==='send_finish') {
        ft_complete_push($pdo,$uid,$id,mp_term_post_string($_POST,'sha256') ?? '');
        json_out(['ok'=>true]);
    }
    if ($action==='cancel') {
        ft_cancel($pdo,$uid,$id);
        json_out(['ok'=>true]);
    }
    if ($action!=='download') throw new FtRefused(400);
    ini_set('zlib.output_compression','0');
    while (ob_get_level()>0) {
        if (!ob_end_clean()) throw new FtRefused(503);
    }
    $open = ft_open_download($pdo,$uid,$id);
} catch (FtRefused $e) {
    $reply = ['ok'=>false];
    if ($e->bytes!==null) $reply['bytes'] = $e->bytes;
    transfer_error($reply,$e->getCode());
} catch (TenantLifecycleInvalid) {
    transfer_error('Not found',404);
} catch (Throwable) {
    transfer_error(['ok'=>false],503);
}

$file = $open['handle'];
$remaining = $open['bytes'];
$fallback = preg_replace('/[^A-Za-z0-9._-]/','_',$open['name']);
header('Content-Type: application/octet-stream');
header('Content-Disposition: attachment; filename="'.$fallback.'"; filename*=UTF-8\'\''.rawurlencode($open['name']));
header('X-Content-Type-Options: nosniff');
header("Content-Security-Policy: sandbox; default-src 'none'");
header('Content-Length: '.$remaining);
try {
    while ($remaining>0 && !connection_aborted() && time()<$open['deadline']) {
        set_time_limit(FT_SLOT_IDLE_SECONDS);
        if (fstat($file)['nlink']!==1) break;
        $data = fread($file,min($remaining,65536));
        if ($data===false || $data==='' || time()>=$open['deadline']) break;
        echo $data;
        flush();
        $remaining -= strlen($data);
    }
} finally { fclose($file); }
