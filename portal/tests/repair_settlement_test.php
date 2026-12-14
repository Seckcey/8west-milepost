<?php
declare(strict_types=1);
if (PHP_SAPI!=='cli') exit(2);
require_once __DIR__.'/../lib/repair_settlement.php';
$now=strtotime('2026-12-05 12:00:00 UTC');
$stamp=static fn(int $age)=>gmdate('Y-m-d H:i:s',$now-$age);
$r=['owner_kind'=>'westy','status'=>'expired','exit_code'=>null,'picked_at'=>$stamp(26*3600),
    'delivered_at'=>$stamp(26*3600),'refused_at'=>null,'expires_at'=>$stamp(25*3600),'last_seen_at'=>$stamp(10)];
$fresh=['sampled_at'=>$stamp(10),'uptime_secs'=>1000];
$expect=static function(array $row,?array $metric,bool $readOnly,?string $basis)use($now):void{
    $result=repair_settlement_decide($row,$metric,$readOnly,$now);
    if($result['basis']!==$basis || $result['settle']!==($basis!==null))throw new RuntimeException(json_encode($result));
};
$expect(array_replace($r,['expires_at'=>$stamp(23*3600)]),null,true,null);
$expect($r,null,true,'read_only_deadline');
$expect($r,null,false,null); // update install without reboot
$expect($r,$fresh,false,'reboot_proven');
// The boot estimate must clear the later of pickup and delivery by more than two minutes.
foreach ([119,120,121] as $margin) {
    foreach (['picked_at','delivered_at'] as $later) {
        $row=array_replace($r,[$later=>$stamp(1000+$margin)]);
        $expect($row,['sampled_at'=>$stamp(0),'uptime_secs'=>1000],false,$margin>120?'reboot_proven':null);
    }
}
foreach(['automation','rollback','operator'] as $owner){
    $row=array_replace($r,['owner_kind'=>$owner]);
    $expect($row,null,true,null);$expect($row,$fresh,false,'reboot_proven');
}
$expect($r,array_replace($fresh,['sampled_at'=>$stamp(121)]),false,null);
$expect($r,array_replace($fresh,['uptime_secs'=>26*3600]),false,null);
$expect($r,array_replace($fresh,['uptime_secs'=>null]),false,null);
$expect(array_replace($r,['status'=>'running']),$fresh,false,null);
$expect(array_replace($r,['expires_at'=>$stamp(-5)]),$fresh,false,null);
$expect(array_replace($r,['refused_at'=>$stamp(10)]),$fresh,false,null);
$expect(array_replace($r,['picked_at'=>'yesterday']),$fresh,true,null);
$expect($r,array_replace($fresh,['uptime_secs'=>[]]),false,null);
// A human review never inherits the automatic read-only deadline.
foreach ([
    [1131,$fresh,300,true], [1130,$fresh,300,false], [1129,$fresh,300,false],
    [900,$fresh,10,false], [86401,null,10,false], [86401,$fresh,301,false],
    [86401,$fresh,null,false], [-1,$fresh,0,false],
    [86401,['sampled_at'=>$stamp(120),'uptime_secs'=>'0'],10,true],
    [86401,['sampled_at'=>$stamp(121),'uptime_secs'=>1],10,false],
    [86401,['sampled_at'=>$stamp(-121),'uptime_secs'=>1],10,false],
    [86401,['sampled_at'=>$stamp(0),'uptime_secs'=>null],10,false],
    [86401,['sampled_at'=>$stamp(0),'uptime_secs'=>'-2'],10,false],
] as [$age,$metric,$seen,$proven]) {
    $answer=repair_settlement_restart_after($now-$age,$metric,$seen===null?null:$stamp($seen),$now);
    if ($answer['proven']!==$proven || !isset($answer['why'])) throw new RuntimeException('Manual restart boundary '.json_encode($answer));
}
echo "Repair settlement decision matrix passed.\n";
