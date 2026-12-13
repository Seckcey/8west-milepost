<?php
/** Local operational health, never identity, consent or task authority. */
declare(strict_types=1);
require_once __DIR__.'/private_runtime_identity.php';

const DESKTOP_CLEANUP_ROOT='/run/8west-desktop-cleanup';
const DESKTOP_CLEANUP_RETRY_MICROSECONDS=80000;

function desktop_cleanup_record_valid(array $r,string $job,int $now,string $boot):bool
{
    $keys=['schema','job','boot_id','started_at','completed_at','exit_code','successful_runs','healthy'];
    if(array_keys($r)!==$keys||$r['schema']!==1||$r['job']!==$job||$r['boot_id']!==$boot
        ||!is_int($r['started_at'])||!is_int($r['completed_at'])||!is_int($r['exit_code'])
        ||!is_int($r['successful_runs'])||!is_bool($r['healthy']))return false;
    return $r['started_at']>0&&$r['completed_at']>=$r['started_at']
        &&$r['completed_at']-$r['started_at']<=45&&$r['completed_at']<=$now
        &&$now-$r['completed_at']<=90&&$r['exit_code']===0
        &&$r['successful_runs']===2&&$r['healthy']===true;
}

/**
 * The shared receipt root is exactly the physical root:root 0755 base-only fixed directory (no named, mask or
 * default entry). This is a trusted-root-namespace, serialized-carrier-transition assumption, not a
 * malicious-root ABA or directory-descriptor proof.
 * @return array|null its lstat, for the before/after identity comparison
 */
function desktop_cleanup_parent_exact(string $directory):?array
{
    clearstatcache(true,$directory);$st=@lstat($directory);
    if($directory!==DESKTOP_CLEANUP_ROOT||realpath($directory)!==$directory||!is_array($st)
        ||($st['mode']&0170000)!==0040000||($st['mode']&07777)!==0755||$st['uid']!==0||$st['gid']!==0
        ||private_runtime_acl($directory)!==private_runtime_acl_base(0755))return null;
    clearstatcache(true,$directory);
    return private_runtime_identity_same(@lstat($directory),$st,PRIVATE_RUNTIME_DIRECTORY_STAT)?$st:null;
}

/**
 * Explicit arguments support hermetic filesystem tests; runtime never takes a caller path or owner.
 * $owners maps each job to its selected owner pair ['uid'=>int,'gid'=>int]; its directory and receipt carry
 * exactly that pair. Legacy keeps exact 0700 directories and 0600 receipts. Isolated requires each job's own
 * owner plus exactly one peer entry: the directory 0710 with peer --x only, and status.json 0640 with peer r--
 * only. A broad mode alone never suffices.
 * Under the fixed root (the only runtime caller, and required for isolated) the root is exact before and after,
 * and every job directory and receipt ACL is exact in both modes, so legacy refuses an extended or default ACL.
 * Directory ACLs are readable only by fixed literal path, so a hermetic legacy fixture elsewhere keeps only the
 * owner, mode and stat checks. A receipt must be unchanged across the read on its descriptor and its name; a
 * job directory keeps its physical identity and exact ACL, never its size or times, which rotation changes.
 * @param array<string,array{uid:int,gid:int}> $owners
 */
function desktop_cleanup_receipts_ready(string $directory,int $now,string $boot,array $owners,bool $isolated=false):bool
{
    if(preg_match('/\A[0-9a-f-]{36}\z/D',$boot)!==1)return false;
    $fixed=$directory===DESKTOP_CLEANUP_ROOT;
    if($isolated&&!$fixed)return false;
    $root=$fixed?desktop_cleanup_parent_exact($directory):null;
    if($fixed&&$root===null)return false;
    $same=PRIVATE_RUNTIME_DIRECTORY_STAT;$leaf=PRIVATE_RUNTIME_LEAF_STAT;
    $pair=static fn($value):bool=>is_array($value)&&is_int($value['uid']??null)&&is_int($value['gid']??null);
    foreach(['milepost'=>'safeharbor','safeharbor'=>'milepost'] as $job=>$other){
        $owner=$owners[$job]??null;$peerPair=$owners[$other]??null;
        if(!$pair($owner)||!$pair($peerPair)
            ||($isolated&&($owner['uid']===$peerPair['uid']||$owner['gid']===$peerPair['gid'])))return false;
        $peer=$peerPair['uid'];
        $dirAcl=$isolated?['user::rwx','user:'.$peer.':--x','group::---','mask::--x','other::---']:private_runtime_acl_base(0700);
        $fileAcl=$isolated?['user::rw-','user:'.$peer.':r--','group::---','mask::r--','other::---']:private_runtime_acl_base(0600);
        $dir=$directory.'/'.$job;$file=$dir.'/status.json';
        clearstatcache(true,$dir);clearstatcache(true,$file);$dirBefore=@lstat($dir);
        if(is_link($directory)||realpath($directory)!==$directory||!is_array($dirBefore)||realpath($dir)!==$dir
            ||($dirBefore['mode']&0170000)!==0040000||($dirBefore['mode']&0777)!==($isolated?0710:0700)
            ||$dirBefore['uid']!==$owner['uid']||$dirBefore['gid']!==$owner['gid']
            ||($fixed&&private_runtime_acl($dir)!==$dirAcl)||is_link($file)||!is_file($file))return false;
        $fd=@fopen($file,'rb');if($fd===false)return false;
        try{
            $stat=fstat($fd);clearstatcache(true,$file);
            if(!$stat||!private_runtime_identity_same(@lstat($file),$stat,$leaf)
                ||($stat['mode']&0170000)!==0100000||($stat['mode']&0777)!==($isolated?0640:0600)
                ||$stat['uid']!==$owner['uid']||$stat['gid']!==$owner['gid']||$stat['nlink']!==1||$stat['size']>1024
                ||($fixed&&private_runtime_acl($fd)!==$fileAcl))return false;
            $wire=stream_get_contents($fd,1025);clearstatcache(true,$file);
            if(!is_string($wire)||strlen($wire)!==$stat['size']||!private_runtime_identity_same(fstat($fd),$stat,$leaf)
                ||!private_runtime_identity_same(@lstat($file),$stat,$leaf)
                ||preg_match_all('/"[a-z_]+"\s*:/',$wire)!==8)return false;
            $r=json_decode($wire,true,4,JSON_THROW_ON_ERROR);
            if(!is_array($r)||!desktop_cleanup_record_valid($r,$job,$now,$boot))return false;
        }catch(Throwable){return false;}finally{fclose($fd);}
        clearstatcache(true,$dir);
        if(!private_runtime_identity_same(@lstat($dir),$dirBefore,$same)||($fixed&&private_runtime_acl($dir)!==$dirAcl))return false;
    }
    return !$fixed||private_runtime_identity_same(desktop_cleanup_parent_exact($directory),$root,$same);
}

/** A receipt can rotate during a read. Only a complete successful read counts. */
function desktop_cleanup_settled(callable $read,?callable $pause=null):bool
{
    if($read())return true;
    if($pause===null)usleep(DESKTOP_CLEANUP_RETRY_MICROSECONDS);
    else $pause();
    if(!$read())return false;
    error_log('[milepost] desktop cleanup readiness settled on retry');
    return true;
}

/** Both owner pairs and the mode come only from the protected selector; this runtime must be its selected pair. */
function desktop_cleanup_available():bool
{
    $selection=private_runtime_identity_selection();
    if($selection===null||!private_runtime_identity_effective($selection,'milepost'))return false;
    $boot=@file_get_contents('/proc/sys/kernel/random/boot_id');
    if(!is_string($boot))return false;
    $owners=[];
    foreach($selection['apps'] as $app=>$e)$owners[$app]=['uid'=>$e['uid'],'gid'=>$e['gid']];
    $read=static fn():bool=>desktop_cleanup_receipts_ready(DESKTOP_CLEANUP_ROOT,time(),trim($boot),$owners,$selection['mode']==='isolated');
    return desktop_cleanup_settled($read);
}
