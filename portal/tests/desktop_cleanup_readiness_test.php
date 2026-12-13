<?php
declare(strict_types=1);
require_once __DIR__.'/../lib/desktop_cleanup_readiness.php';
$checks=0;
function cr_check(bool $ok,string $name):void{global $checks;if(!$ok)throw new RuntimeException($name);$checks++;}
$boot='12345678-1234-1234-1234-123456789abc';
$r=['schema'=>1,'job'=>'milepost','boot_id'=>$boot,'started_at'=>1000,'completed_at'=>1001,'exit_code'=>0,'successful_runs'=>2,'healthy'=>true];
cr_check(desktop_cleanup_record_valid($r,'milepost',1091,$boot),'90-second boundary accepted');
foreach([
 ['completed_at',999],['completed_at',1046],['completed_at',1101],['completed_at','1001'],
 ['exit_code',1],['exit_code',124],['exit_code',false],['successful_runs',1],['successful_runs',3],
 ['healthy',false],['healthy','true'],['job','safeharbor'],['boot_id','other'],['schema','1']
] as [$key,$value]){cr_check(!desktop_cleanup_record_valid(array_replace($r,[$key=>$value]),'milepost',1100,$boot),'refuse '.$key);}
cr_check(!desktop_cleanup_record_valid($r,'milepost',1092,$boot),'stale refuses');
cr_check(!desktop_cleanup_record_valid($r+['extra'=>true],'milepost',1002,$boot),'unknown field refuses');
cr_check(!desktop_cleanup_record_valid(array_diff_key($r,['healthy'=>true]),'milepost',1002,$boot),'missing field refuses');
if(function_exists('posix_geteuid')){
    $dir=sys_get_temp_dir().'/desktop-cleanup-test-'.bin2hex(random_bytes(8));mkdir($dir,0700);
    try{
        foreach(['milepost','safeharbor'] as $job){mkdir($dir.'/'.$job,0700);file_put_contents($dir.'/'.$job.'/status.json',json_encode(array_replace($r,['job'=>$job])));chmod($dir.'/'.$job.'/status.json',0600);}
        $own=['uid'=>posix_geteuid(),'gid'=>posix_getegid()];
        $legacy=['milepost'=>$own,'safeharbor'=>$own];
        $ready=static fn()=>desktop_cleanup_receipts_ready($dir,1002,$boot,$legacy);
        cr_check($ready(),'both actual files accepted');
        $stale=static fn()=>desktop_cleanup_receipts_ready($dir,1092,$boot,$legacy);
        cr_check(!desktop_cleanup_settled($stale,static fn()=>null),'91-second-old receipts still refuse after retry');
        cr_check(!desktop_cleanup_receipts_ready($dir,1002,$boot,['milepost'=>$own,'safeharbor'=>['uid'=>$own['uid']+1,'gid'=>$own['gid']]]),'receipt not owned by its selected UID refuses');
        cr_check(!desktop_cleanup_receipts_ready($dir,1002,$boot,['milepost'=>$own,'safeharbor'=>['uid'=>$own['uid'],'gid'=>$own['gid']+1]]),'receipt not owned by its selected GID refuses');
        cr_check(!desktop_cleanup_receipts_ready($dir,1002,$boot,['milepost'=>$own,'safeharbor'=>$own['uid']]),'a UID without its selected GID refuses');
        cr_check(!desktop_cleanup_receipts_ready($dir,1002,$boot,['milepost'=>$own]),'missing selected owner refuses');
        cr_check(!desktop_cleanup_receipts_ready($dir,1002,$boot,['milepost'=>$own,'safeharbor'=>['uid'=>$own['uid']+1,'gid'=>$own['gid']+1]],true),'isolated refuses any parent but the fixed root-owned one');
        cr_check(desktop_cleanup_parent_exact($dir)===null,'a fixture parent is never the exact shared root');
        $file=$dir.'/safeharbor/status.json';
        chmod($file,0644);cr_check(!$ready(),'public receipt refuses');chmod($file,0600);
        file_put_contents($file,'{bad');cr_check(!$ready(),'malformed refuses');
        file_put_contents($file,json_encode(array_replace($r,['job'=>'safeharbor','exit_code'=>1])));cr_check(!$ready(),'peer failure blocks both');
        cr_check(!desktop_cleanup_settled($ready,static fn()=>null),'failed peer receipt still refuses after retry');
        file_put_contents($file,json_encode(array_replace($r,['job'=>'safeharbor'])));cr_check($ready(),'real peer success restores');
        rename($file,$dir.'/saved');symlink($dir.'/saved',$file);cr_check(!$ready(),'symlink refuses');unlink($file);
        link($dir.'/saved',$file);cr_check(!$ready(),'hardlink refuses');unlink($file);rename($dir.'/saved',$file);
        chmod($dir.'/safeharbor',0755);cr_check(!$ready(),'unsafe directory refuses');chmod($dir.'/safeharbor',0700);
        file_put_contents($file,'{"schema":1,'.substr(json_encode(array_replace($r,['job'=>'safeharbor'])),1));cr_check(!$ready(),'duplicate field refuses');
        unlink($file);cr_check(!$ready(),'missing peer refuses');
    }finally{
        foreach(['milepost','safeharbor'] as $job){$p=$dir.'/'.$job.'/status.json';if(file_exists($p)||is_link($p))unlink($p);rmdir($dir.'/'.$job);}
        if(file_exists($dir.'/saved'))unlink($dir.'/saved');rmdir($dir);
    }
}
// The ACL reader takes only an open stream or a fixed literal directory, never a caller path.
cr_check(private_runtime_acl(sys_get_temp_dir())===null&&private_runtime_acl('/run/8west-desktop-cleanup/../milepost')===null,'caller path never reaches getfacl');
$readinessSource=(string)file_get_contents(__DIR__.'/../lib/private_runtime_identity.php');
cr_check(str_contains($readinessSource,"proc_open(['/usr/bin/getfacl','-ncp','--',\$path]")&&str_contains($readinessSource,"\$spec[3]=\$target;\$path='/proc/self/fd/3';"),'getfacl is the fixed literal argument array bound to descriptor 3');
$readerSource=(string)file_get_contents(__DIR__.'/../lib/desktop_cleanup_readiness.php');
cr_check(str_contains($readerSource,"(\$st['mode']&07777)!==0755||\$st['uid']!==0||\$st['gid']!==0")&&str_contains($readerSource,'private_runtime_acl($directory)!==private_runtime_acl_base(0755)')
    &&str_contains($readerSource,'return !$fixed||private_runtime_identity_same(desktop_cleanup_parent_exact($directory),$root,$same);'),'the shared root is exact physical root:root 0755 base-only, before and after');
cr_check(str_contains($readerSource,"(\$fixed&&private_runtime_acl(\$dir)!==\$dirAcl)")&&str_contains($readerSource,"(\$fixed&&private_runtime_acl(\$fd)!==\$fileAcl)")
    &&str_contains($readerSource,':private_runtime_acl_base(0700);')&&str_contains($readerSource,':private_runtime_acl_base(0600);'),'fixed-root legacy directories and receipts refuse any extended or default ACL');
cr_check(str_contains($readerSource,"!private_runtime_identity_same(fstat(\$fd),\$stat,\$leaf)")&&str_contains($readerSource,"!private_runtime_identity_same(@lstat(\$file),\$stat,\$leaf)")
    &&str_contains($readerSource,"if(!private_runtime_identity_same(@lstat(\$dir),\$dirBefore,\$same)||(\$fixed&&private_runtime_acl(\$dir)!==\$dirAcl))return false;")
    &&PRIVATE_RUNTIME_LEAF_STAT===[...PRIVATE_RUNTIME_DIRECTORY_STAT,'size','mtime','ctime']&&!array_intersect(['size','mtime','ctime'],PRIVATE_RUNTIME_DIRECTORY_STAT),
    'a read receipt is unchanged in size and times on its descriptor and name; a directory compares identity and ACL only');
// The test host has no selector, so availability returns before it builds the receipt reader.
$availableSource=strstr($readerSource,'function desktop_cleanup_available():bool');
cr_check(is_string($availableSource)&&str_contains($availableSource,'$read=static fn():bool=>desktop_cleanup_receipts_ready(DESKTOP_CLEANUP_ROOT,time(),'),
    'runtime reads the current time inside the strict receipt check on each attempt');
cr_check(str_contains($availableSource,'return desktop_cleanup_settled($read);'),'runtime retries the strict receipt check through desktop_cleanup_settled');
cr_check(str_contains($readerSource,'if($pause===null)usleep(DESKTOP_CLEANUP_RETRY_MICROSECONDS);'),'the default pause uses the cleanup retry constant');
require_once __DIR__.'/../lib/desktop_http.php';
// CI/dev only: no installed cleanup receipts, selector record, database or application bootstrap.
cr_check(private_runtime_identity_selection()===null,'test host has no protected runtime identity selector');
cr_check(!desktop_cleanup_available(),'test host has no live cleanup authority');
$log=tempnam(sys_get_temp_dir(),'desktop-cleanup-');
$priorLog=ini_set('error_log',$log);
try{
    foreach([
        'ready'=>[[true],true,['read']],
        'settled'=>[[false,true],true,['read','pause','read']],
        'unavailable'=>[[false,false],false,['read','pause','read']],
    ] as $name=>[$results,$expected,$sequence]){
        $calls=[];
        $read=static function()use(&$calls,&$results):bool{$calls[]='read';return array_shift($results);};
        $pause=static function()use(&$calls):void{$calls[]='pause';};
        cr_check(desktop_cleanup_settled($read,$pause)===$expected&&$calls===$sequence,'read and pause sequence for '.$name);
        $lines=file($log,FILE_IGNORE_NEW_LINES);
        cr_check($name==='settled'?count($lines)===1&&str_ends_with($lines[0],'[milepost] desktop cleanup readiness settled on retry'):$lines===[],
            'only a recovered read logs a retry for '.$name);
        file_put_contents($log,'');
    }
    cr_check(DESKTOP_CLEANUP_RETRY_MICROSECONDS===80000,'cleanup retry delay is 80 ms');
    $blocked=['pair','start','bind','consent','poll','lease','observe','observation','action','cua_result',str_repeat('a',40)];
    $invalid=['','Poll','poll1',"poll\n",str_repeat('a',41)];
    foreach([...$blocked,...$invalid] as $operation){
        try{desktop_http_cleanup_gate($operation);throw new RuntimeException('admission unexpectedly allowed');}
        catch(DesktopRefused $e){cr_check($e->reason==='cleanup_unavailable'&&$e->status===503,'blocked '.$operation);}
        $op=in_array($operation,$invalid,true)?'other':$operation;
        $lines=file($log,FILE_IGNORE_NEW_LINES);
        cr_check(count($lines)===1&&str_ends_with($lines[0],'[milepost] desktop cleanup gate refused operation='.$op),'filtered refusal log for '.$op);
        file_put_contents($log,'');
    }
    foreach(['stop','sign_out','state','result'] as $operation){desktop_http_cleanup_gate($operation);cr_check(true,'preserved '.$operation);}
    cr_check(file_get_contents($log)==='','preserved operations do not log a refusal');
}finally{ini_set('error_log',(string)$priorLog);unlink($log);}
echo "PASS $checks desktop cleanup readiness checks\n";
