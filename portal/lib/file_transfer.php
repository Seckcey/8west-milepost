<?php
/** One administrator, one device, one private file. The wire decisions below need no portal bootstrap. */
declare(strict_types=1);
require_once __DIR__ . '/script_runs.php';

const FT_MAX_BYTES = 104857600;
const FT_CHUNK_BYTES = 1048576;
const FT_NAME_BYTES = 120;
const FT_TENANT_ACTIVE = 4;
const FT_TENANT_BYTES = 536870912;
const FT_GLOBAL_REQUESTS = 4;
const FT_TENANT_REQUESTS = 2;
const FT_SLOT_IDLE_SECONDS = 120;
const FT_IDLE_SECONDS = 1800;
const FT_RETENTION_SECONDS = 86400;
const FT_AUDIT_ACTIONS = ['file_transfer_request','file_transfer_result','file_transfer_download','file_transfer_refused'];
const FT_SEND_DIR = 'C:\\ProgramData\\Milepost\\Transfers';
const FT_DEFAULT_STORAGE = '/srv/8west/apps/milepost/file-transfers';
const FT_AGENT_REASONS = ['too_large','not_found','not_a_file','is_a_link','protected_path','hash_mismatch',
    'no_space','access_denied','write_failed','download_failed','upload_failed','timed_out'];

final class FtRefused extends RuntimeException
{
    public function __construct(int $status, public readonly ?int $bytes = null)
    {
        parent::__construct($status === 503 ? 'File transfer is not available on this server.' : 'Transfer unavailable.', $status);
    }
}

function ft_clean_name(mixed $value, bool $requireComplete=false): ?string
{
    if (!is_string($value) || strlen($value)>4096 || !mb_check_encoding($value,'UTF-8')) return null;
    $parts = explode('/',str_replace('\\','/',$value));
    $name=end($parts);
    if ($requireComplete && strlen($name)>FT_NAME_BYTES) return null;
    $base = preg_replace('/[\p{Cc}\p{Cf}]/u','',$name);
    $base = rtrim(mb_strcut(trim($base),0,FT_NAME_BYTES,'UTF-8'),". ");
    if ($base === '' || preg_match('/[<>:"|?*]/u',$base)
        || preg_match('/\A(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:LPT|COM)[0-9¹²³])(?:\.|\z)/iu',$base)) return null;
    return $base;
}

/** Closed credential-store rules for normalized, slash-separated, case-folded path components. */
const FT_CREDENTIAL_STORES = [
    'component'=>['.ssh','.gnupg','.aws','.azure','.kube','credentials','protect','vault',
        'keyrings','cryptneturlcache','ngc','key4.db','logins.json','login data','web data','cookies'],
    'subpath'=>['/microsoft/crypto/','/microsoft/credentials/','/system32/config/','/windows/repair/',
        '/system volume information/','/windows/ntds/','/microsoft/tokenbroker/','/programdata/8westit/',
        '/rustdesk/config/','/wlansvc/profiles/'],
    'path_ending'=>['/.docker/config.json'],
    'basename'=>['local state','signons.sqlite','unattend.xml','autounattend.xml','.git-credentials','.netrc','_netrc'],
    'basename_pattern'=>[
        '/\A(?:ntuser\.dat|usrclass\.dat|ntds\.dit|login data(?: for account)?|web data|cookies|key[34]\.db)(?:[.-].*)?\z/D',
        '/\Aid_(?:rsa|ecdsa|ed25519|dsa)(?:-cert(?:\.pub)?)?\z/D',
        '/\.(?:kdbx?|pfx|p12|keychain(?:-db)?|ppk|pem|key)\z/D',
        '/\A(?:sam|security|system)(?:\.(?:sav|save|hiv|hive|bak|old|reg))?\z/D',
        '/\Alsass.*\.dmp\z/D'
    ]
];

function ft_pull_path(mixed $path): bool
{
    return is_string($path) && ft_pull_path_problem($path)===null;
}

/** Windows must also check the actual opened file, volume, aliases and reparse points in slice 2. */
function ft_pull_path_problem(string $path): ?string
{
    if (strlen($path)>240 || !preg_match('~\A[A-Za-z]:\\\\~D',$path)
        || !mb_check_encoding($path,'UTF-8') || preg_match('~[/<>"|?*\p{Cc}\p{Cf}]~u',$path)) return 'format';
    $parts = explode('\\',substr($path,3));
    foreach ($parts as $part) {
        if ($part === '' || trim($part) !== $part || str_ends_with($part,'.') || str_contains($part,':')
            || ft_clean_name($part) === null) return 'format';
    }
    if (ft_clean_name(end($parts),true)===null) return 'format';
    $lower = array_map('strtolower',$parts);
    $base = end($lower);
    $normalized='/'.implode('/',$lower);
    if (array_intersect($lower,FT_CREDENTIAL_STORES['component']) || in_array($base,FT_CREDENTIAL_STORES['basename'],true)) return 'protected';
    foreach (FT_CREDENTIAL_STORES['subpath'] as $store) if (str_contains($normalized.'/',$store)) return 'protected';
    foreach (FT_CREDENTIAL_STORES['path_ending'] as $store) if (str_ends_with($normalized,$store)) return 'protected';
    foreach (FT_CREDENTIAL_STORES['basename_pattern'] as $pattern) if (preg_match($pattern,$base)) return 'protected';
    return null;
}

function ft_bytes(mixed $value): bool
{
    return is_int($value) && $value >= 0 && $value <= FT_MAX_BYTES;
}

function ft_digest(mixed $value): bool
{
    return is_string($value) && preg_match('/\A[0-9a-f]{64}\z/D',$value) === 1;
}

function ft_keys(array $object, array $keys): bool
{
    return count($object) === count($keys) && !array_diff($keys,array_keys($object));
}

/** Both wire records are flat. PHP collapses duplicate object members; count the original keys first. */
function ft_wire_object(mixed $json): ?array
{
    if (!is_string($json) || strlen($json)>2048) return null;
    $object=json_decode($json,true,4);
    if (!is_array($object) || array_is_list($object)) return null;
    preg_match_all('/"(?:[^"\\\\]++|\\\\.)*+"\s*(:)?/s',$json,$strings,PREG_SET_ORDER);
    $members=0;
    foreach ($strings as $string) if (isset($string[1])) $members++;
    return $members===count($object)?$object:null;
}

function ft_parse_payload(string $type, string $json): ?array
{
    $p = ft_wire_object($json);
    if (!is_array($p) || ($p['v'] ?? null)!==1 || !is_int($p['transfer'] ?? null)
        || $p['transfer']<1 || $p['transfer']>4294967295) return null;
    $common = ['v'=>1,'transfer'=>$p['transfer']];
    if ($type==='file_push' && ft_keys($p,['v','transfer','name','bytes','sha256']) && is_string($p['name'])
        && ft_clean_name($p['name'],true)===$p['name'] && ft_bytes($p['bytes']) && ft_digest($p['sha256'])) {
        return $common + ['name'=>$p['name'],'bytes'=>$p['bytes'],'sha256'=>$p['sha256']];
    }
    if ($type==='file_pull' && ft_keys($p,['v','transfer','path','max_bytes'])
        && ft_pull_path($p['path']) && $p['max_bytes']===FT_MAX_BYTES) {
        return $common + ['path'=>$p['path'],'max_bytes'=>FT_MAX_BYTES];
    }
    return null;
}

function ft_payload(array $row): array
{
    $base = ['v'=>1,'transfer'=>(int)$row['id']];
    return match ($row['direction']) {
        'push' => $base + ['name'=>$row['file_name'],'bytes'=>(int)$row['file_bytes'],'sha256'=>$row['sha256']],
        'pull' => $base + ['path'=>$row['remote_path'],'max_bytes'=>FT_MAX_BYTES],
        default => throw new FtRefused(409)
    };
}

function ft_parse_result(string $direction, #[\SensitiveParameter] mixed $output, string $name): array
{
    $p = ft_wire_object($output);
    $bad = ['ok'=>false,'reason'=>'invalid_result'];
    if (!is_array($p)) return $bad;
    if (($p['ok'] ?? null)===false && ft_keys($p,['ok','reason']) && in_array($p['reason'],FT_AGENT_REASONS,true)) {
        return ['ok'=>false,'reason'=>$p['reason']];
    }
    $location = match ($direction) { 'push'=>['saved_as'=>FT_SEND_DIR.'\\'.$name], 'pull'=>['name'=>$name], default=>[] };
    $field = array_key_first($location);
    if ($field===null || !ft_keys($p,['ok','bytes','sha256',$field]) || $p['ok']!==true
        || !ft_bytes($p['bytes']) || !ft_digest($p['sha256']) || $p[$field]!==$location[$field]) return $bad;
    return ['ok'=>true,'bytes'=>$p['bytes'],'sha256'=>$p['sha256']] + $location;
}

function ft_can_move(string $direction, string $from, string $to): bool
{
    $next = match ($direction) {
        'push'=>['uploading'=>'queued','queued'=>'delivering','delivering'=>'done'],
        'pull'=>['queued'=>'receiving','receiving'=>'ready','ready'=>'downloaded','downloaded'=>'downloaded'],
        default=>[],
    };
    return isset($next[$from]) && ($to===$next[$from] || in_array($to,['failed','expired'],true));
}

function ft_storage_path(string $base, int $tenant, string $name): ?string
{
    return $tenant>0 && preg_match('/\A[0-9a-f]{32}\z/D',$name)===1 ? "$base/$tenant/$name" : null;
}

function ft_enabled(): bool
{
    $config = cfg('file_transfer',[]);
    return is_array($config) && (!array_key_exists('enabled',$config) || $config['enabled']===true);
}

function ft_pilot_parse(mixed $raw): array
{
    if (!is_array($raw) || array_is_list($raw) || count($raw)>20) return [];
    foreach ($raw as $tenant=>$agents) {
        if (!is_int($tenant) || $tenant<1 || !is_array($agents) || !array_is_list($agents)
            || !$agents || count($agents)>50) return [];
        $seen=[];
        foreach ($agents as $agent) {
            if (!is_int($agent) || $agent<1 || isset($seen[$agent])) return [];
            $seen[$agent]=true;
        }
    }
    return $raw;
}

function ft_pilot_allows(int $tenant, int $agent): bool
{
    if (!ft_enabled()) return false;
    $pilot=ft_pilot_parse(cfg('file_transfer',[])['pilot_computers'] ?? []);
    return in_array($agent,$pilot[$tenant] ?? [],true);
}

/** Only a canonical private directory, disjoint from both application roots, can hold server bytes. */
function ft_base(): string
{
    $setting = cfg('file_transfer',[]);
    $path = is_array($setting) ? ($setting['storage_dir'] ?? FT_DEFAULT_STORAGE) : null;
    if (!is_string($path) || !str_starts_with($path,'/') || str_contains($path,"\0")) throw new FtRefused(503);
    $path = rtrim($path,'/');
    clearstatcache(true);
    if ($path==='' || realpath($path)!==$path || !is_dir($path) || !is_writable($path)
        || !is_executable($path) || (fileperms($path)&0022)!==0) throw new FtRefused(503);
    foreach ([APP_ROOT,APP_ROOT.'/public',$_SERVER['DOCUMENT_ROOT'] ?? ''] as $root) {
        if ($root==='') continue;
        $real = realpath($root);
        if ($real===false || $real===$path || str_starts_with($path.'/',rtrim($real,'/').'/')
            || str_starts_with($real.'/',$path.'/')) throw new FtRefused(503);
    }
    return $path;
}

function ft_directory(int $tenant, bool $create): string
{
    if ($tenant<1) throw new FtRefused(404);
    $dir = ft_base().'/'.$tenant;
    if ($create && !is_dir($dir) && !@mkdir($dir,0700) && !is_dir($dir)) throw new FtRefused(503);
    clearstatcache(true);
    if (is_link($dir) || (file_exists($dir) && (realpath($dir)!==$dir || !is_dir($dir)
        || (fileperms($dir)&0777)!==0700 || !is_executable($dir) || !is_writable($dir)))) throw new FtRefused(503);
    return $dir;
}

function ft_file_path(array $row, bool $createDirectory=false): string
{
    $tenant = tenant_require();
    if ((int)$row['tenant_id']!==$tenant) throw new FtRefused(404);
    $dir = ft_directory($tenant,$createDirectory);
    return ft_storage_path(dirname($dir),$tenant,$row['storage_name']) ?? throw new FtRefused(503);
}

/** Never truncate while opening. Pin the named inode and refuse links, devices and unsafe modes. */
function ft_open_file(array $row, string $mode)
{
    $path = ft_file_path($row,$mode==='x+b');
    clearstatcache(true);
    if ($mode!=='x+b') {
        $stat = @lstat($path);
        if (!$stat || ($stat['mode']&0177777)!==0100600 || $stat['nlink']!==1) throw new FtRefused(410);
    }
    $mask = umask(0077);
    try { $file = @fopen($path,$mode); } finally { umask($mask); }
    if ($file===false) throw new FtRefused($mode==='x+b'?503:410);
    clearstatcache(true);
    $stat = @lstat($path);
    $opened = fstat($file);
    if (!$stat || !$opened || ($stat['mode']&0177777)!==0100600 || $stat['nlink']!==1
        || $stat['ino']!==$opened['ino'] || $stat['dev']!==$opened['dev'] || realpath($path)!==$path) {
        fclose($file);
        throw new FtRefused(410);
    }
    return $file;
}

/** Hash the very handle returned to the reader, starting at byte zero. */
function ft_verified(array $row, int $bytes, string $digest)
{
    $file = ft_open_file($row,'rb');
    $hash = hash_init('sha256');
    if (!ft_bytes($bytes) || !ft_digest($digest) || fstat($file)['size']!==$bytes
        || hash_update_stream($hash,$file)!==$bytes || !hash_equals($digest,hash_final($hash)) || !rewind($file)) {
        fclose($file);
        throw new FtRefused(410);
    }
    return $file;
}

function ft_remove_file(array $row): void
{
    $path = ft_file_path($row);
    clearstatcache(true);
    if ((file_exists($path) || is_link($path)) && !@unlink($path)) throw new FtRefused(503);
}

/** Return a deliberate refusal after committing its cleanup, never roll terminal evidence back. */
function ft_active(PDO $pdo, callable $work): mixed
{
    $result = mp_active_tenant_write($pdo,tenant_require(),$work);
    if ($result instanceof FtRefused) throw $result;
    return $result;
}

function ft_admin(PDO $pdo, int $requester): bool
{
    return tenant_query($pdo,"SELECT id FROM users WHERE tenant_id=? AND id=? AND role='admin' AND is_active=1 FOR SHARE",
        [tenant_require(),$requester])->fetchColumn()!==false;
}

function ft_agent(PDO $pdo, int $id, ?string $tokenHash=null): array
{
    $q = $pdo->prepare('SELECT id,os_name,agent_version,capabilities_json,auth_token_hash FROM agents
        WHERE tenant_id=? AND id=? AND is_archived=0 FOR UPDATE');
    $q->execute([tenant_require(),$id]);
    $agent = $q->fetch(PDO::FETCH_ASSOC);
    if (!$agent || ($tokenHash!==null && !hash_equals($agent['auth_token_hash'],$tokenHash))) throw new FtRefused(404);
    return $agent;
}

function ft_row(PDO $pdo, int $id): ?array
{
    return tenant_query($pdo,'SELECT * FROM file_transfers WHERE tenant_id=? AND id=? FOR UPDATE',
        [tenant_require(),$id])->fetch(PDO::FETCH_ASSOC) ?: null;
}

function ft_job_row(PDO $pdo, int $agent, int $id): ?array
{
    $q = $pdo->prepare(script_runs_legacy_sql($pdo,'SELECT j.id,j.agent_id,j.created_by,j.job_type,j.status,j.payload,j.delivered_via,j.output
        FROM jobs j JOIN agents a ON a.id=j.agent_id WHERE a.tenant_id=? AND j.agent_id=? AND j.id=?
        AND j.job_type IN ("file_push","file_pull")/*script_run_legacy*/ FOR UPDATE','j'));
    $q->execute([tenant_require(),$agent,$id]);
    return $q->fetch(PDO::FETCH_ASSOC) ?: null;
}

function ft_for_job(PDO $pdo, int $agent, int $id): ?array
{
    return tenant_query($pdo,'SELECT * FROM file_transfers WHERE tenant_id=? AND agent_id=? AND job_id=? FOR UPDATE',
        [tenant_require(),$agent,$id])->fetch(PDO::FETCH_ASSOC) ?: null;
}

function ft_pinned(array $row, array $job): bool
{
    $validFile=match ($row['direction']) {
        'push'=>$row['remote_path']===null && $row['file_bytes']!==null && ft_bytes((int)$row['file_bytes'])
            && (int)$row['stored_bytes']===(int)$row['file_bytes'] && ft_digest($row['sha256']),
        'pull'=>ft_clean_name($row['remote_path'],true)===$row['file_name'],
        default=>false
    };
    return $validFile && $job['delivered_via']==='poll' && $row['requester_id']!==null
        && (int)$job['created_by']===(int)$row['requester_id'] && (int)$job['id']===(int)$row['job_id']
        && (int)$job['agent_id']===(int)$row['agent_id'] && $job['job_type']==='file_'.$row['direction']
        && ft_parse_payload($job['job_type'],$job['payload'])===ft_payload($row);
}

function ft_deadline(array $row): int
{
    return min((int)strtotime($row['created_at'].' UTC')+FT_RETENTION_SECONDS,(int)strtotime($row['expires_at'].' UTC'));
}

function ft_stalled(array $row): bool
{
    return in_array($row['state'],['uploading','queued','delivering','receiving'],true)
        && strtotime($row['last_progress_at'].' UTC')+FT_IDLE_SECONDS<=time();
}

/** One line of server-selected metadata. A pull path includes its exact display basename. */
function ft_audit(PDO $pdo, array $row, string $action, string $outcome, ?string $reason=null): void
{
    if (!in_array($action,FT_AUDIT_ACTIONS,true)) throw new LogicException('Unknown transfer audit action.');
    $detail = 'transfer='.(int)$row['id'].' direction='.$row['direction'].' outcome='.$outcome;
    if ($reason!==null) $detail .= ' reason='.$reason;
    if ($row['file_bytes']!==null) $detail .= ' bytes='.(int)$row['file_bytes'];
    if (ft_digest($row['sha256'])) $detail .= ' sha256='.$row['sha256'];
    $detail .= $row['direction']==='pull' ? ' path='.$row['remote_path'] : ' name='.$row['file_name'];
    mp_audit_write($pdo,tenant_require(),$row['requester_id']===null?null:(int)$row['requester_id'],
        $row['agent_id']===null?null:(int)$row['agent_id'],$action,$detail,'',true);
}

/** All state changes compare the locked prior state. Same-state download retries keep the first timestamp. */
function ft_move(PDO $pdo, array $row, string $next, ?string $reason=null, bool $purged=false): void
{
    if (!ft_can_move($row['direction'],$row['state'],$next)) throw new FtRefused(409);
    if ($row['state']===$next) return;
    $q = tenant_query($pdo,'UPDATE file_transfers SET state=?,reason_code=?,
        last_progress_at=IF(?=1,UTC_TIMESTAMP(6),last_progress_at),
        finished_at=IF(?=1,COALESCE(finished_at,UTC_TIMESTAMP()),finished_at),
        downloaded_at=IF(?=1,COALESCE(downloaded_at,UTC_TIMESTAMP()),downloaded_at),
        purged_at=IF(?=1,UTC_TIMESTAMP(),purged_at)
        WHERE tenant_id=? AND id=? AND state=?',
        [$next,$reason,(int)in_array($next,['queued','delivering','receiving'],true),
         (int)in_array($next,['done','ready','failed','expired'],true),(int)($next==='downloaded'),
         (int)$purged,tenant_require(),$row['id'],$row['state']]);
    if ($q->rowCount()!==1) throw new RuntimeException('Transfer state changed.');
}

function ft_write_job(PDO $pdo, array $job, string $status, ?int $exit, array $receipt): void
{
    $q = $pdo->prepare(script_runs_legacy_sql($pdo,'UPDATE jobs j JOIN agents a ON a.id=j.agent_id
        SET j.status=?,j.exit_code=?,j.output=?,j.finished_at=UTC_TIMESTAMP()
        WHERE j.id=? AND j.agent_id=? AND a.tenant_id=? AND j.job_type IN ("file_push","file_pull")
        AND j.status=?/*script_run_legacy*/','j'));
    $q->execute([$status,$exit,json_encode($receipt,JSON_THROW_ON_ERROR),$job['id'],$job['agent_id'],tenant_require(),$job['status']]);
    if ($q->rowCount()!==1) throw new RuntimeException('Transfer job changed.');
}

function ft_missing_job(PDO $pdo, array $job, bool $claim): void
{
    ft_write_job($pdo,$job,'error',1,['ok'=>false,'reason'=>'transfer_missing']);
    $actor=(int)$job['created_by'];
    mp_audit_write($pdo,tenant_require(),ft_admin($pdo,$actor)?$actor:null,(int)$job['agent_id'],
        $claim?'file_transfer_refused':'file_transfer_result','job='.(int)$job['id'].' outcome=failed reason=transfer_missing','',true);
}

function ft_close(PDO $pdo, array $row, ?array $job, string $reason, string $action='file_transfer_result'): bool
{
    $expired = $reason==='expired';
    if ($job && (in_array($job['status'],['running','queued'],true)
        || ($job['status']==='expired' && $action==='file_transfer_refused'))) {
        ft_write_job($pdo,$job,$expired?'expired':'error',$expired?null:1,['ok'=>false,'reason'=>$reason]);
    }
    $next = $expired?'expired':'failed';
    if (!ft_can_move($row['direction'],$row['state'],$next)) {
        if ($action==='file_transfer_refused') ft_audit($pdo,$row,$action,'refused',$reason);
        return $row['purged_at']!==null;
    }
    $purged = true;
    try { ft_remove_file($row); }
    catch (FtRefused) { $purged=false; }
    // An unreadable/unmounted base is not proof of erasure. Expiry is inaccessible by the clock
    // immediately; leave it due so the sweep retries deletion before recording expired.
    if ($expired && !$purged) {
        if ($action==='file_transfer_refused') ft_audit($pdo,$row,$action,'refused',$reason);
        return false;
    }
    ft_move($pdo,$row,$next,$reason,$purged);
    ft_audit($pdo,$row,$action,$next,$reason);
    return $purged;
}

/** Only the verified library operation opens this exact, transaction-local canonical mint. */
final class FtJobMint
{
    private static ?array $current = null;

    public static function allows(PDO $pdo, int $agent, ?int $user, string $type, string $payload, array $options): bool
    {
        return $pdo->inTransaction() && $options===[] && self::$current===[$pdo,$agent,$user,$type,$payload];
    }

    public static function insert(PDO $pdo, int $transfer): int
    {
        require_once __DIR__ . '/jobs.php';
        if (!$pdo->inTransaction() || self::$current!==null) throw new FtRefused(409);
        $row = ft_row($pdo,$transfer);
        if (!$row || $row['job_id']!==null || !ft_pilot_allows(tenant_require(),(int)$row['agent_id'])
            || ft_deadline($row)<=time() || ft_stalled($row)
            || !ft_admin($pdo,(int)$row['requester_id'])
            || $row['state']!==($row['direction']==='push'?'uploading':'queued')) throw new FtRefused(409);
        $type = 'file_'.$row['direction'];
        $payload = json_encode(ft_payload($row),JSON_THROW_ON_ERROR|JSON_UNESCAPED_SLASHES);
        $agent = (int)$row['agent_id'];
        $user = (int)$row['requester_id'];
        if (ft_parse_payload($type,$payload)===null) throw new FtRefused(409);
        self::$current = [$pdo,$agent,$user,$type,$payload];
        try { $id = mp_job_insert($pdo,$agent,$user,$type,$payload); }
        finally { self::$current = null; }
        $q = tenant_query($pdo,'UPDATE file_transfers SET job_id=? WHERE tenant_id=? AND id=? AND job_id IS NULL AND state=?',
            [$id,tenant_require(),$row['id'],$row['state']]);
        if ($q->rowCount()!==1) throw new RuntimeException('Transfer job already assigned.');
        return $id;
    }
}

function ft_create(PDO $pdo, int $agent, int $user, string $direction, string $name, ?string $path, ?int $bytes): int
{
    if (ft_clean_name($name)!==$name || !match ($direction) {
        'push' => $path===null && ft_bytes($bytes),
        'pull' => $bytes===null && ft_pull_path($path) && ft_clean_name($path)===$name,
        default => false
    }) throw new FtRefused(400);
    return ft_active($pdo,static function () use ($pdo,$agent,$user,$direction,$name,$path,$bytes): int {
        if (!ft_enabled()) throw new FtRefused(503);
        $tenant = tenant_require();
        if (!ft_pilot_allows($tenant,$agent)) throw new FtRefused(404);
        ft_base();
        if (!ft_admin($pdo,$user)) throw new FtRefused(404);
        require_once __DIR__ . '/capabilities.php';
        if (!mp_agent_job_decision(ft_agent($pdo,$agent),'file_'.$direction)['ok']) throw new FtRefused(409);
        // The tenant row serializes new reservations, including concurrent requests on different devices.
        $usage = tenant_query($pdo,"SELECT
            COALESCE(SUM(state IN ('uploading','queued','delivering','receiving')),0) AS active_count,
            COALESCE(SUM(agent_id=? AND state IN ('uploading','queued','delivering','receiving')),0) AS on_device,
            COALESCE(SUM(COALESCE(file_bytes,?)),0) AS reserved_bytes
            FROM file_transfers WHERE tenant_id=? AND purged_at IS NULL FOR UPDATE",[$agent,FT_MAX_BYTES,$tenant])->fetch();
        if ((int)$usage['on_device']>0) throw new FtRefused(409);
        if ((int)$usage['active_count']>=FT_TENANT_ACTIVE
            || (int)$usage['reserved_bytes']+($bytes ?? FT_MAX_BYTES)>FT_TENANT_BYTES) throw new FtRefused(429);
        $state = $direction==='push'?'uploading':'queued';
        tenant_query($pdo,'INSERT INTO file_transfers
            (tenant_id,agent_id,requester_id,direction,state,file_name,remote_path,file_bytes,storage_name,created_at,last_progress_at,expires_at)
            VALUES (?,?,?,?,?,?,?,?,?,UTC_TIMESTAMP(),UTC_TIMESTAMP(6),TIMESTAMPADD(SECOND,?,UTC_TIMESTAMP()))',
            [$tenant,$agent,$user,$direction,$state,$name,$path,$bytes,bin2hex(random_bytes(16)),FT_RETENTION_SECONDS]);
        $id = (int)$pdo->lastInsertId();
        $row = ft_row($pdo,$id);
        // A failure after exclusive creation can only leave an unreferenced private file for the orphan sweep.
        fclose(ft_open_file($row,'x+b'));
        if ($direction==='pull') FtJobMint::insert($pdo,$id);
        ft_audit($pdo,$row,'file_transfer_request',$state);
        return $id;
    });
}

function ft_begin_push(PDO $pdo, int $agent, int $requester, string $name, int $bytes): int
{
    $clean = ft_clean_name($name,true);
    if ($clean===null) throw new FtRefused(400);
    if (!ft_bytes($bytes)) throw new FtRefused(413);
    return ft_create($pdo,$agent,$requester,'push',$clean,null,$bytes);
}

function ft_request_pull(PDO $pdo, int $agent, int $requester, string $path): int
{
    if (!ft_pull_path($path)) throw new FtRefused(400);
    return ft_create($pdo,$agent,$requester,'pull',ft_clean_name($path,true),$path,null);
}

function ft_requester_row(PDO $pdo, int $requester, int $id, string $direction): array
{
    $row = ft_row($pdo,$id);
    if (!$row || (int)$row['requester_id']!==$requester || $row['direction']!==$direction
        || ft_deadline($row)<=time() || ft_stalled($row) || !ft_admin($pdo,$requester)) throw new FtRefused(404);
    ft_agent($pdo,(int)$row['agent_id']);
    if (!ft_enabled()) throw new FtRefused(503);
    if (!ft_pilot_allows(tenant_require(),(int)$row['agent_id'])) throw new FtRefused(404);
    return $row;
}

/** Requester cancellation remains available while byte delivery is disabled or the device is offline. */
function ft_cancel(PDO $pdo, int $requester, int $id): void
{
    ft_active($pdo,static function () use ($pdo,$requester,$id) {
        $row=ft_row($pdo,$id);
        if (!$row || (int)$row['requester_id']!==$requester || !ft_admin($pdo,$requester)) throw new FtRefused(404);
        if ($row['state']==='failed' && $row['reason_code']==='cancelled') return $row['purged_at']===null?new FtRefused(503):null;
        if (!in_array($row['state'],['uploading','queued','delivering','receiving'],true) || ft_deadline($row)<=time()) throw new FtRefused(409);
        $job=$row['job_id']===null?null:ft_job_row($pdo,(int)$row['agent_id'],(int)$row['job_id']);
        return ft_close($pdo,$row,$job,'cancelled')?null:new FtRefused(503);
    });
}

/** The DB offset is the committed boundary. A crashed/rolled-back append can leave only a private tail. */
function ft_append(PDO $pdo, array $row, int $offset, #[\SensitiveParameter] string $chunk): int
{
    $current = (int)$row['stored_bytes'];
    $length = strlen($chunk);
    if ($length>FT_CHUNK_BYTES) throw new FtRefused(413);
    if ($offset<0) throw new FtRefused(400);
    $last = $length>0 && $length===(int)$row['last_chunk_bytes'] && $offset===$current-$length;
    if ($offset!==$current && !$last) throw new FtRefused(409,$current);
    if (!$last && $current+$length>(int)($row['file_bytes'] ?? FT_MAX_BYTES)) throw new FtRefused(413);
    $file = ft_open_file($row,'r+b');
    try {
        $physical = fstat($file)['size'];
        if ($physical<$current) throw new FtRefused(410);
        if ($physical>$current && !ftruncate($file,$current)) throw new FtRefused(503);
        if (fseek($file,$offset)!==0) throw new FtRefused(503);
        if ($last) {
            if (fread($file,$length)!==$chunk) throw new FtRefused(409,$current);
            return $current;
        }
        if ($length===0) return $current;
        if (fwrite($file,$chunk)!==$length || !fflush($file) || !fsync($file)) throw new FtRefused(503);
        $q = tenant_query($pdo,'UPDATE file_transfers SET stored_bytes=?,last_chunk_bytes=?,last_progress_at=UTC_TIMESTAMP(6)
            WHERE tenant_id=? AND id=? AND state=? AND stored_bytes=?',
            [$current+$length,$length,tenant_require(),$row['id'],$row['state'],$current]);
        if ($q->rowCount()!==1) throw new RuntimeException('Transfer offset changed.');
        return $current+$length;
    } finally { fclose($file); }
}

function ft_append_browser_chunk(PDO $pdo, int $requester, int $id, int $offset, #[\SensitiveParameter] string $chunk): int
{
    return ft_active($pdo,static function () use ($pdo,$requester,$id,$offset,$chunk) {
        $row = ft_requester_row($pdo,$requester,$id,'push');
        if ($row['state']!=='uploading') throw new FtRefused(409);
        try { return ft_append($pdo,$row,$offset,$chunk); }
        catch (FtRefused $e) {
            if ($e->getCode()!==410) throw $e;
            ft_close($pdo,$row,null,'hash_mismatch');
            return $e;
        }
    });
}

function ft_complete_push(PDO $pdo, int $requester, int $id, string $sha256): int
{
    if (!ft_digest($sha256)) throw new FtRefused(400);
    return ft_active($pdo,static function () use ($pdo,$requester,$id,$sha256) {
        $row = ft_requester_row($pdo,$requester,$id,'push');
        if ($row['state']==='queued' && $row['sha256']===$sha256 && $row['job_id']!==null) return (int)$row['job_id'];
        if ($row['state']!=='uploading') throw new FtRefused(409);
        if ((int)$row['stored_bytes']<(int)$row['file_bytes']) throw new FtRefused(409,(int)$row['stored_bytes']);
        try {
            if ((int)$row['stored_bytes']!==(int)$row['file_bytes']) throw new FtRefused(410);
            fclose(ft_verified($row,(int)$row['file_bytes'],$sha256));
        } catch (FtRefused $e) {
            if ($e->getCode()!==410) throw $e;
            ft_close($pdo,$row,null,'hash_mismatch');
            return $e;
        }
        tenant_query($pdo,"UPDATE file_transfers SET sha256=? WHERE tenant_id=? AND id=? AND state='uploading'",
            [$sha256,tenant_require(),$id]);
        $job = FtJobMint::insert($pdo,$id);
        ft_move($pdo,$row,'queued');
        return $job;
    });
}

/** Called inside the poller's tenant/agent/job transaction, before any payload leaves it. */
function ft_claim_locked(PDO $pdo, int $agent, int $id, ?array $unsupportedJob=null): bool
{
    if (!$pdo->inTransaction()) throw new LogicException('Transfer claim needs the pickup transaction.');
    $job = $unsupportedJob ?? ft_job_row($pdo,$agent,$id);
    if (!$job || $job['status']!==($unsupportedJob!==null?'expired':'queued')) throw new FtRefused(409);
    $row = ft_for_job($pdo,$agent,$id);
    if (!$row) {
        ft_missing_job($pdo,$job,true);
        return false;
    }
    $reason = match (true) {
        ft_deadline($row)<=time() => 'expired',
        ft_stalled($row) => 'stalled',
        $unsupportedJob!==null => 'unsupported_agent',
        !ft_pilot_allows(tenant_require(),$agent) => 'disabled',
        $row['state']!=='queued' => 'state_changed',
        !ft_pinned($row,$job) => 'invalid_payload',
        !ft_admin($pdo,(int)$row['requester_id']) => 'requester_inactive',
        default => null,
    };
    if ($reason===null) {
        try {
            $file = $row['direction']==='push' ? ft_verified($row,(int)$row['file_bytes'],$row['sha256']) : ft_open_file($row,'rb');
            fclose($file);
        } catch (FtRefused $e) { $reason=$e->getCode()===410?'hash_mismatch':'storage_unavailable'; }
    }
    if (ft_deadline($row)<=time()) $reason='expired';
    elseif (ft_stalled($row)) $reason='stalled';
    if ($reason!==null) {
        ft_close($pdo,$row,$job,$reason,'file_transfer_refused');
        return false;
    }
    ft_move($pdo,$row,$row['direction']==='push'?'delivering':'receiving');
    return true;
}

function ft_refuse_unsupported(PDO $pdo, int $agent, int $id): bool
{
    $job=ft_job_row($pdo,$agent,$id);
    if ($job===null) return false;
    ft_claim_locked($pdo,$agent,$id,$job);
    return true;
}

/** Only the current token and exact polling job can address a file. No transfer ID comes from the URL. */
function ft_running(PDO $pdo, array $agent, int $id, string $type): array
{
    $current = ft_agent($pdo,(int)$agent['id'],$agent['auth_token_hash']);
    if (!ft_pilot_allows(tenant_require(),(int)$current['id'])) throw new FtRefused(404);
    $job = ft_job_row($pdo,(int)$current['id'],$id);
    if (!$job || $job['job_type']!==$type || $job['status']!=='running' || $job['delivered_via']!=='poll') throw new FtRefused(404);
    $row = ft_for_job($pdo,(int)$current['id'],$id);
    if (!$row || $row['state']!==($type==='file_push'?'delivering':'receiving') || ft_deadline($row)<=time()
        || ft_stalled($row) || !ft_admin($pdo,(int)$row['requester_id'])) throw new FtRefused(404);
    return [$row,$job];
}

function ft_content(PDO $pdo, array $agent, int $id): array
{
    return ft_active($pdo,static function () use ($pdo,$agent,$id) {
        if (!ft_enabled()) throw new FtRefused(503);
        [$row,$job]=ft_running($pdo,$agent,$id,'file_push');
        try {
            if (!ft_pinned($row,$job)) throw new FtRefused(410);
            $file = ft_verified($row,(int)$row['file_bytes'],$row['sha256']);
        } catch (FtRefused $e) {
            if ($e->getCode()!==410) throw $e;
            ft_close($pdo,$row,$job,'hash_mismatch');
            return $e;
        }
        if (ft_deadline($row)<=time()) {
            fclose($file);
            ft_close($pdo,$row,$job,'expired');
            return new FtRefused(404);
        }
        return ['handle'=>$file,'transfer'=>(int)$row['id'],'bytes'=>(int)$row['file_bytes'],'deadline'=>ft_deadline($row)];
    });
}

function ft_stream_progress_due(int $remaining, int $elapsedNs): bool
{
    return $remaining===0 || $elapsedNs>=10_000_000_000;
}

/** Called by the content handler only after a nonempty write and flush have returned. */
function ft_stream_progress(PDO $pdo, array $agent, int $jobId, int $transfer): void
{
    ft_active($pdo,static function () use ($pdo,$agent,$jobId,$transfer): void {
        [$row,$job]=ft_running($pdo,$agent,$jobId,'file_push');
        if ((int)$row['id']!==$transfer || !ft_pinned($row,$job)) throw new FtRefused(404);
        tenant_query($pdo,"UPDATE file_transfers SET last_progress_at=UTC_TIMESTAMP(6)
            WHERE tenant_id=? AND id=? AND job_id=? AND state='delivering'",[tenant_require(),$transfer,$jobId]);
    });
}

function ft_upload(PDO $pdo, array $agent, int $id, int $offset, #[\SensitiveParameter] string $chunk,
    ?int $bytes=null, ?string $sha256=null): int
{
    if (($bytes===null)!==($sha256===null) || ($bytes!==null && (!ft_bytes($bytes) || !ft_digest($sha256)))
        || ($bytes===null && $chunk==='')) throw new FtRefused(400);
    return ft_active($pdo,static function () use ($pdo,$agent,$id,$offset,$chunk,$bytes,$sha256) {
        if (!ft_enabled()) throw new FtRefused(503);
        [$row,$job]=ft_running($pdo,$agent,$id,'file_pull');
        try {
            if (!ft_pinned($row,$job)) throw new FtRefused(410);
            $current = (int)$row['stored_bytes'];
            if ($row['sha256']!==null) {
                // A lost final response can be replayed, including its last data chunk. Never append after sealing.
                if ($bytes!==$current || $sha256!==$row['sha256']
                    || ($chunk==='' ? $offset!==$current : $offset+strlen($chunk)!==$current)) throw new FtRefused(409,$current);
                $file=ft_verified($row,$bytes,$sha256);
                try {
                    if ($chunk!=='' && (strlen($chunk)!==(int)$row['last_chunk_bytes'] || fseek($file,$offset)!==0
                        || fread($file,strlen($chunk))!==$chunk)) throw new FtRefused(409,$current);
                } finally { fclose($file); }
            } else {
                $current = ft_append($pdo,$row,$offset,$chunk);
                if ($bytes!==null) {
                    if ($bytes!==$current) throw new FtRefused(410);
                    fclose(ft_verified($row,$bytes,$sha256));
                    $q = tenant_query($pdo,"UPDATE file_transfers SET file_bytes=?,sha256=?,last_progress_at=UTC_TIMESTAMP(6)
                        WHERE tenant_id=? AND id=? AND state='receiving' AND sha256 IS NULL AND stored_bytes=?",
                        [$bytes,$sha256,tenant_require(),$row['id'],$bytes]);
                    if ($q->rowCount()!==1) throw new RuntimeException('Transfer finalization changed.');
                }
            }
            if (ft_deadline($row)<=time()) {
                ft_close($pdo,$row,$job,'expired');
                return new FtRefused(404);
            }
            return $current;
        } catch (FtRefused $e) {
            if ($e->getCode()!==410) throw $e;
            ft_close($pdo,$row,$job,'hash_mismatch');
            return $e;
        }
    });
}

function ft_apply_result(PDO $pdo, array $agent, int $id, string $status, ?int $exit, #[\SensitiveParameter] mixed $output): void
{
    ft_active($pdo,static function () use ($pdo,$agent,$id,$status,$exit,$output) {
        ft_agent($pdo,(int)$agent['id'],$agent['auth_token_hash']);
        $job = ft_job_row($pdo,(int)$agent['id'],$id);
        if (!$job || $job['delivered_via']!=='poll' || !in_array($job['status'],['running','done'],true)) throw new FtRefused(404);
        $row = ft_for_job($pdo,(int)$agent['id'],$id);
        // A lost reply must not cause the agent to remove a successfully delivered file.
        if ($job['status']==='done') {
            if (!$row || $status!=='done' || ($exit!==null && $exit!==0)
                || $job['job_type']!=='file_'.$row['direction']) throw new FtRefused(404);
            $settled=$row['direction']==='push' ? $row['state']==='done'
                : in_array($row['state'],['ready','downloaded'],true) && ft_deadline($row)>time();
            $receipt=ft_parse_result($row['direction'],$output,$row['file_name']);
            if (!$settled || !$receipt['ok']
                || $receipt!==ft_parse_result($row['direction'],$job['output'],$row['file_name'])) throw new FtRefused(404);
            return null;
        }
        if (!$row) {
            ft_missing_job($pdo,$job,false);
            return new FtRefused(404);
        }
        if ($row['state']!==($job['job_type']==='file_push'?'delivering':'receiving')) throw new FtRefused(404);
        if (ft_deadline($row)<=time() || ft_stalled($row)) {
            ft_close($pdo,$row,$job,ft_deadline($row)<=time()?'expired':'stalled');
            return new FtRefused(404);
        }
        $receipt = ft_parse_result($row['direction'],$output,$row['file_name']);
        $reason = match (true) {
            !ft_pinned($row,$job) => 'invalid_payload',
            !$receipt['ok'] => $receipt['reason'],
            $status!=='done' || ($exit!==null && $exit!==0) => 'invalid_result',
            $row['sha256']===null => 'upload_incomplete',
            $receipt['bytes']!==(int)$row['file_bytes'] || $receipt['sha256']!==$row['sha256'] => 'hash_mismatch',
            default => null,
        };
        if ($reason===null && $row['direction']==='pull') {
            try { fclose(ft_verified($row,$receipt['bytes'],$receipt['sha256'])); }
            catch (FtRefused $e) {
                if ($e->getCode()!==410) throw $e;
                $reason='hash_mismatch';
            }
        }
        if (ft_deadline($row)<=time()) {
            ft_close($pdo,$row,$job,'expired');
            return new FtRefused(404);
        }
        if ($reason!==null) {
            ft_close($pdo,$row,$job,$reason);
            return null;
        }
        $push = $row['direction']==='push';
        if ($push) ft_remove_file($row);
        $next = $push?'done':'ready';
        ft_move($pdo,$row,$next,null,$push);
        ft_write_job($pdo,$job,'done',$exit,$receipt);
        ft_audit($pdo,$row,'file_transfer_result',$next);
        return null;
    });
}

function ft_open_download(PDO $pdo, int $requester, int $id): array
{
    return ft_active($pdo,static function () use ($pdo,$requester,$id) {
        $row = ft_requester_row($pdo,$requester,$id,'pull');
        if (!in_array($row['state'],['ready','downloaded'],true)) throw new FtRefused(404);
        try {
            if (!ft_digest($row['sha256'])) throw new FtRefused(410);
            $file = ft_verified($row,(int)$row['file_bytes'],$row['sha256']);
        } catch (FtRefused $e) {
            if ($e->getCode()!==410) throw $e;
            ft_close($pdo,$row,null,'hash_mismatch');
            return $e;
        }
        if (ft_deadline($row)<=time()) {
            fclose($file);
            ft_close($pdo,$row,null,'expired');
            return new FtRefused(404);
        }
        ft_move($pdo,$row,'downloaded');
        ft_audit($pdo,$row,'file_transfer_download','downloaded');
        return ['handle'=>$file,'name'=>$row['file_name'],'bytes'=>(int)$row['file_bytes'],'deadline'=>ft_deadline($row)];
    });
}

/** One nonpersistent request connection owns all slots. MySQL drops them when even a blocked writer goes idle. */
function ft_hold(PDO $pdo, int $tenant, int $agent): array
{
    $timeout=$pdo->prepare('SET SESSION wait_timeout=CAST(? AS UNSIGNED)');
    $timeout->bindValue(1,FT_SLOT_IDLE_SECONDS,PDO::PARAM_INT);
    $timeout->execute();
    $namespace = $pdo->prepare("SELECT CONCAT('mpft-',LEFT(SHA2(DATABASE(),256),16),'-')");
    $namespace->execute();
    $prefix = $namespace->fetchColumn();
    $try = $pdo->prepare('SELECT IF(IS_FREE_LOCK(?)=1,GET_LOCK(?,0),0)');
    $take = static function (string $name) use ($try): bool {
        $try->execute([$name,$name]);
        return (int)$try->fetchColumn()===1;
    };
    $own = $prefix.$tenant.'-'.$agent;
    if (!$take($own)) throw new FtRefused(429);
    $held=[$own];
    try {
        foreach (['tenant-'.$tenant.'-'=>FT_TENANT_REQUESTS,'global-'=>FT_GLOBAL_REQUESTS] as $group=>$limit) {
            for ($slot=0; $slot<$limit; $slot++) {
                $name=$prefix.$group.$slot;
                if ($take($name)) { $held[]=$name; continue 2; }
            }
            throw new FtRefused(429);
        }
        return $held;
    } catch (Throwable $e) { ft_release($pdo,$held); throw $e; }
}

function ft_check_slot(PDO $pdo, array $held): void
{
    try {
        $q=$pdo->prepare('SELECT IS_USED_LOCK(?)=CONNECTION_ID()');
        $q->execute([$held[0]]);
        if ((int)$q->fetchColumn()!==1) throw new FtRefused(429);
    } catch (PDOException $e) {
        if (ft_disconnected($e)) throw new FtRefused(429);
        throw $e;
    }
}

function ft_disconnected(PDOException $e): bool
{
    return in_array((int)($e->errorInfo[1]??0),[2006,2013,4031],true);
}

/** Renew the request slot only while bytes arrive. The transfer clock advances after disk commit. */
function ft_read_upload(PDO $pdo, array $held, $input, ?int $declared): string
{
    $body='';
    $checkpoint=hrtime(true);
    while (!feof($input)) {
        $part=fread($input,min(4096,FT_CHUNK_BYTES+1-strlen($body)));
        if ($part===false || ($part==='' && !feof($input))) throw new FtRefused(400);
        $body.=$part;
        if (strlen($body)>FT_CHUNK_BYTES) throw new FtRefused(413);
        $now=hrtime(true);
        if ($part!=='' && $now-$checkpoint>=1_000_000_000) {
            ft_check_slot($pdo,$held);
            $checkpoint=$now;
        }
    }
    if ($declared!==null && strlen($body)!==$declared) throw new FtRefused(400);
    ft_check_slot($pdo,$held);
    return $body;
}

function ft_release(PDO $pdo, array $names): void
{
    // mysqlnd can warn about the dropped session before throwing its disconnect exception.
    set_error_handler(static fn(): bool=>true,E_WARNING);
    try {
        $q = $pdo->prepare('SELECT RELEASE_LOCK(?)');
        foreach (array_reverse($names) as $name) { $q->execute([$name]); $q->closeCursor(); }
    } catch (PDOException $e) {
        // A timed-out/disconnected MySQL session has already relinquished all its named locks.
        if (!ft_disconnected($e)) throw $e;
    } finally { restore_error_handler(); }
}

/** Reject PHP-normalized duplicates, arrays, overflow and partial final metadata on the wire. */
function ft_wire_query(string $raw, bool $upload): array
{
    if (strlen($raw)>256) throw new FtRefused(400);
    $q=[];
    foreach (explode('&',$raw) as $part) {
        $pair=explode('=',$part,2);
        if (count($pair)!==2 || isset($q[$pair[0]])) throw new FtRefused(400);
        $q[$pair[0]]=$pair[1];
    }
    $keys=$upload?['job','offset']:['job'];
    if ($upload && isset($q['final'])) array_push($keys,'final','bytes','sha256');
    if (!ft_keys($q,$keys)) throw new FtRefused(400);
    foreach (['job','offset','bytes'] as $key) {
        if (!isset($q[$key])) continue;
        if (!preg_match('/\A(?:0|[1-9][0-9]{0,9})\z/D',$q[$key])) throw new FtRefused(400);
        $q[$key]=(int)$q[$key];
    }
    if ($q['job']<1 || $q['job']>4294967295 || (isset($q['final'])
        && ($q['final']!=='1' || !ft_digest($q['sha256']) || !ft_bytes($q['bytes'])))) throw new FtRefused(400);
    return $q;
}

/** Retention also runs for suspended tenants. Use the same first lock as admission. */
function ft_retention_transaction(PDO $pdo, callable $work, bool $removedTenant=false): void
{
    if ($pdo->inTransaction() || !$pdo->beginTransaction()) throw new LogicException('Retention needs its own transaction.');
    try {
        $q=$pdo->prepare('SELECT id FROM tenants WHERE id=? FOR UPDATE');
        $q->execute([tenant_require()]);
        $missing=$q->fetchColumn()===false;
        if ($missing===$removedTenant) $work();
        $pdo->commit();
    } catch (Throwable $e) {
        if ($pdo->inTransaction()) $pdo->rollBack();
        throw $e;
    }
}

function ft_sweep(PDO $pdo): void
{
    $tenant=tenant_require();
    $after=0;
    $pending=false;
    do {
        try {
            $ids=tenant_query($pdo,"SELECT f.id FROM file_transfers f
                LEFT JOIN agents a ON a.id=f.agent_id AND a.tenant_id=f.tenant_id
                LEFT JOIN jobs j ON j.id=f.job_id AND j.agent_id=a.id
                WHERE f.tenant_id=? AND f.id>? AND f.purged_at IS NULL
                AND (f.expires_at<=UTC_TIMESTAMP() OR f.created_at<=TIMESTAMPADD(SECOND,?,UTC_TIMESTAMP())
                  OR (f.state IN ('uploading','queued','delivering','receiving') AND f.last_progress_at<=TIMESTAMPADD(SECOND,?,UTC_TIMESTAMP(6)))
                  OR f.state IN ('failed','done') OR (f.state IN ('queued','delivering','receiving')
                  AND (j.id IS NULL OR j.status NOT IN ('queued','running'))))
                ORDER BY f.id LIMIT 64",[$tenant,$after,-FT_RETENTION_SECONDS,-FT_IDLE_SECONDS])->fetchAll(PDO::FETCH_COLUMN);
        } catch (PDOException $e) {
            // Existing cron also runs in installations whose transfer migration has not shipped.
            if ((int)($e->errorInfo[1] ?? 0)===1146 && str_contains($e->getMessage(),'file_transfers')) return;
            throw $e;
        }
        foreach ($ids as $value) {
            $after=(int)$value;
            try {
                ft_retention_transaction($pdo,static function () use ($pdo,$tenant,$after,&$pending): void {
                    $row=ft_row($pdo,$after);
                    if (!$row || $row['purged_at']!==null) return;
                    if (in_array($row['state'],['done','failed'],true)) {
                        ft_remove_file($row);
                        tenant_query($pdo,'UPDATE file_transfers SET purged_at=UTC_TIMESTAMP()
                            WHERE tenant_id=? AND id=? AND state=? AND purged_at IS NULL',[$tenant,$after,$row['state']]);
                        return;
                    }
                    $job=$row['job_id']===null?null:ft_job_row($pdo,(int)$row['agent_id'],(int)$row['job_id']);
                    if (ft_deadline($row)<=time()) {
                        if (!ft_close($pdo,$row,$job,'expired')) $pending=true;
                    } elseif (in_array($row['state'],['queued','delivering','receiving'],true)
                        && (!$job || !in_array($job['status'],['queued','running'],true))) {
                        if (!ft_close($pdo,$row,null,'job_closed')) $pending=true;
                    } elseif (ft_stalled($row)) {
                        if (!ft_close($pdo,$row,$job,'stalled')) $pending=true;
                    }
                });
            } catch (Throwable) { $pending=true; }
        }
    } while (count($ids)===64);

    ft_sweep_orphans($pdo);
    if ($pending) throw new FtRefused(503);
}

function ft_sweep_orphans(PDO $pdo, bool $removedTenant=false): void
{
    $tenant=tenant_require();
    try { $dir=ft_directory($tenant,false); }
    catch (FtRefused) { return; }
    if (!is_dir($dir)) return;
    $cutoff=time()-FT_RETENTION_SECONDS;
    foreach (new DirectoryIterator($dir) as $entry) {
        $name=$entry->getFilename();
        if (!preg_match('/\A[0-9a-f]{32}\z/D',$name)) continue;
        $info=@lstat($entry->getPathname());
        if (!$info || $info['mtime']>$cutoff || !in_array($info['mode']&0170000,[0100000,0120000],true)) continue;
        ft_retention_transaction($pdo,static function () use ($pdo,$tenant,$name,$cutoff): void {
            try {
                $live=tenant_query($pdo,'SELECT id FROM file_transfers WHERE tenant_id=? AND storage_name=? AND purged_at IS NULL FOR SHARE',
                    [$tenant,$name])->fetchColumn();
            } catch (PDOException $e) {
                if ((int)($e->errorInfo[1]??0)===1146 && str_contains($e->getMessage(),'file_transfers')) return;
                throw $e;
            }
            if ($live!==false) return;
            $row=['tenant_id'=>$tenant,'storage_name'=>$name];
            $path=ft_file_path($row);
            clearstatcache(true);
            $stat=@lstat($path);
            if ($stat && in_array($stat['mode']&0170000,[0100000,0120000],true) && $stat['mtime']<=$cutoff) ft_remove_file($row);
        },$removedTenant);
    }
}

/** An unbound cron can also find private files left after a rolled-back request and later tenant deletion. */
function ft_sweep_removed_tenants(PDO $pdo): void
{
    if (PHP_SAPI!=='cli' || tenant_bound()!==null) throw new LogicException('Unbound retention worker required.');
    try { $base=ft_base(); }
    catch (FtRefused) { return; }
    $exists=$pdo->prepare('SELECT id FROM tenants WHERE id=?');
    foreach (new DirectoryIterator($base) as $entry) {
        $name=$entry->getFilename();
        if (!preg_match('/\A[1-9][0-9]{0,9}\z/D',$name) || (int)$name>4294967295
            || $entry->isLink() || !$entry->isDir()) continue;
        $exists->execute([(int)$name]);
        if ($exists->fetchColumn()===false) tenant_scope((int)$name,static fn()=>ft_sweep_orphans($pdo,true));
    }
}
