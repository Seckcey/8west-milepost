<?php
/** Saved sign-in identity and reply boundaries on the synthetic desktop harness. */
declare(strict_types=1);
require __DIR__.'/endpoint_terminal_mysql_test.php';

$uid='ABCDEF01-2345-4678-9ABC-DEF012345678';
$agent=['id'=>1,'tenant_id'=>1,'agent_uid'=>$uid];
$session=['tenant_id'=>1,'client_id'=>10,'agent_id'=>1,'windows_sid'=>'S-1-5-21-1-2-3-1001'];
$expected=hash('sha256',"westy-companion-seat-v1\n1\n10\n1\nabcdef01-2345-4678-9abc-def012345678\nS-1-5-21-1-2-3-1001");
dx_check(desktop_seat($session,$agent)===$expected,'seat uses the exact Windows identity and lowercase install GUID');
dx_check(desktop_seat($session,array_replace($agent,['id'=>2]))===null,'a mismatched agent cannot supply a seat');
dx_check(desktop_seat($session,array_replace($agent,['agent_uid'=>null]))===null,'a missing install GUID supplies no seat');
dx_check(desktop_seat(array_replace($session,['windows_sid'=>$session['windows_sid']."\n"]),$agent)===null,
    'a malformed Windows SID supplies no seat');

// M2: change just one identity component at a time, keeping the install GUID fixed.
foreach(['windows_sid'=>'S-1-5-21-1-2-3-1002','agent_id'=>2,'client_id'=>11,'tenant_id'=>2] as $field=>$value){
    $other=array_replace($session,[$field=>$value]);
    $seat=desktop_seat($other,array_replace($agent,['id'=>$other['agent_id'],'tenant_id'=>$other['tenant_id']]));
    dx_check($seat!==null&&$seat!==$expected,'a different '.$field.' changes the seat');
}

dx_feed();tenant_bind(1);
$p->exec('UPDATE desktop_interactive_sessions SET created_at=UTC_TIMESTAMP()-INTERVAL 2 MINUTE WHERE tenant_id=1 AND agent_id=1');
$setUid=$p->prepare('UPDATE agents SET agent_uid=? WHERE tenant_id=1 AND id=1');
$setUid->execute([$uid]);
$pairSeat=static fn(int $number):array=>desktop_pair($p,$agent,['contract'=>MP_DESKTOP_CONTRACT,
    'windows_sid'=>$session['windows_sid'],'logon_sid'=>'S-1-5-5-9-'.$number,'windows_session'=>$number,'companion_version'=>'0.1.0']);

// M1 and M7: preview, first bind and repeated bind agree across logons without disclosing the inputs.
foreach([41,42] as $number){
    $paired=$pairSeat($number);
    $input=['session_id'=>$paired['pairing_id']];
    dx_check(!array_key_exists('seat',$paired),'native pairing omits the seat');
    foreach(['preview','bind','bind'] as $action){
        $reply=$shellSvc($action,$input);
        dx_check(($reply['seat']??null)===$expected&&preg_match('/\A[a-f0-9]{64}\z/D',$reply['seat'])===1,
            $action.' returns the same opaque seat across Windows logons');
        $json=strtolower(json_encode($reply,JSON_THROW_ON_ERROR));
        dx_check(!str_contains($json,'windows_sid')&&!str_contains($json,'logon_sid')&&!str_contains($json,'agent_uid')
            &&!str_contains($json,'s-1-')&&!str_contains($json,strtolower($uid)),$action.' keeps SIDs and install GUID private');
    }
}

// M4: replies outside the sign-in exchange never carry a seat.
dx_check(!array_key_exists('seat',$shellSvc('state',$input)),'state omits the seat');
desktop_native_dispatch($p,$paired['native_capability'],['contract'=>MP_DESKTOP_CONTRACT,'pairing_id'=>$paired['pairing_id'],
    'operation'=>'connection','data'=>['version'=>1]]);
$renew=$shellSvc('renew',$input+['issued_at'=>time()-60,'authority_expires_at'=>time()+3600,'authority_key'=>bin2hex(random_bytes(32))]);
dx_check(!array_key_exists('seat',$renew),'renew omits the seat');
dx_check(!array_key_exists('seat',$shellSvc('stop',$input+['task_id'=>null])),'stop omits the seat');
dx_check(!array_key_exists('seat',$shellSvc('sign_out',$input)),'sign-out omits the seat');

// M5: change the harness secret between pairings, including the proof used by the new handoff.
$originalSecret=$GLOBALS['CONFIG']['desktop_companion']['service_secret'];
try{
    $GLOBALS['CONFIG']['desktop_companion']['service_secret']=bin2hex(random_bytes(32));
    dx_check(desktop_config()['service_secret']!==$originalSecret,'the pairing uses the rotated service secret');
    $input=['session_id'=>$pairSeat(43)['pairing_id']];
    dx_check(($shellSvc('preview',$input)['seat']??null)===$expected&&($shellSvc('bind',$input)['seat']??null)===$expected,
        'rotating the service secret leaves the seat unchanged');
}finally{$GLOBALS['CONFIG']['desktop_companion']['service_secret']=$originalSecret;}

// M6: use the current locked agent row even for an already bound pairing.
$setUid->execute([$uuid(44)]);
$changed=$shellSvc('preview',$input)['seat']??null;
dx_check($changed!==null&&$changed!==$expected&&($shellSvc('bind',$input)['seat']??null)===$changed,
    'a new install GUID changes the seat');
$setUid->execute(['Z'.substr($uid,1)]);
$input=['session_id'=>$pairSeat(44)['pairing_id']];
foreach(['preview','bind','bind'] as $action)
    dx_check(!array_key_exists('seat',$shellSvc($action,$input)),'invalid install GUID leaves ordinary '.$action.' available without a seat');

// M3: a real Mac pairing has a valid install GUID but no Windows SID.
$p->exec('ALTER TABLE agents ADD COLUMN capabilities_json TEXT NULL, ADD COLUMN agent_version VARCHAR(32) NULL');
$p->prepare("INSERT INTO agents(id,tenant_id,client_id,hostname,display_name,os_name,agent_uid,capabilities_json,agent_version)
    VALUES(3,1,10,'','','macOS 26.1',?,?,'0.6.0')")->execute([$uuid(45),json_encode([MP_DESKTOP_MAC_COMPANION_CAPABILITY])]);
$mac=$p->query('SELECT * FROM agents WHERE tenant_id=1 AND id=3')->fetch();
$macPair=desktop_pair($p,$mac,['contract'=>MP_DESKTOP_CONTRACT,'macos_uid'=>501,'macos_session'=>100017,'companion_version'=>'0.1.0']);
foreach(['preview','bind','bind'] as $action)
    dx_check(!array_key_exists('seat',$shellSvc($action,['session_id'=>$macPair['pairing_id']])),'Mac '.$action.' omits the seat');
echo "PASS $checks desktop seat database assertions\n";
