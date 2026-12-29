<?php
declare(strict_types=1);
require_once __DIR__.'/../lib/endpoint_shell_policy.php';
$checks=0;
function shell_check(bool $ok,string $label):void{global $checks;if(!$ok)throw new RuntimeException($label);$checks++;}
$stage=static fn(string $command,array $parameters=[]):array=>['command'=>$command,'parameters'=>array_map(static fn(string $name,array $values):array=>['name'=>$name,'values'=>$values],array_keys($parameters),array_values($parameters))];
$plans=[
 [$stage('Get-Process'),$stage('Sort-Object',['Property'=>['WorkingSet64'],'Descending'=>[]]),$stage('Select-Object',['Property'=>['Id','ProcessName','WorkingSet64'],'First'=>['10']])],
 [$stage('Get-WinEvent',['LogName'=>['System'],'MaxEvents'=>['100']]),$stage('Where-Object',['Property'=>['Level'],'Value'=>['2'],'EQ'=>[]]),$stage('Select-Object',['Property'=>['Id','TimeCreated','Message']])],
 [$stage('Get-CimInstance',['ClassName'=>['Win32_OperatingSystem']]),$stage('Select-Object',['Property'=>['LastBootUpTime','FreePhysicalMemory']])],
 [$stage('Get-Service',['Name'=>["literal' ; Stop-Process -Name *; #",'$(Remove-Item anything)','a|b,c']])],
];
foreach($plans as $plan){$script=endpoint_shell_compile($plan);shell_check(endpoint_shell_script_plan($script)===$plan,'compiler/parser exact roundtrip');
 foreach(['; Stop-Process -Id 1',' | Invoke-Expression',"\n# changed"] as $suffix)shell_check(endpoint_shell_script_plan($script.$suffix)===null,'trailing code refused');
 shell_check(endpoint_shell_script_plan(str_replace('Microsoft.PowerShell.','Evil.PowerShell.',$script))===null,'module substitution refused');
}
$invalid=[[],[$stage('Remove-Item',['Path'=>['C:\\']])],[$stage('Get-Process',['ComputerName'=>['remote']])],
 [$stage('Get-CimInstance',['ClassName'=>['Win32_Product']])],[$stage('Get-WinEvent',['LogName'=>['Security'],'MaxEvents'=>['1']])],
 [$stage('Get-WinEvent',['LogName'=>['System'],'MaxEvents'=>['0']])],[$stage('Get-Process'),$stage('Get-Service')],
 [$stage('Select-Object')],[$stage('Get-Process'),$stage('Select-Object',['Property'=>['@{expression={evil}}']])],
 [$stage('Get-Process'),$stage('Where-Object',['Property'=>['Id'],'Value'=>['1'],'EQ'=>[],'NE'=>[]])],
 [$stage('Get-Process',['Name'=>["line\nnext"]])],[$stage('Get-Process',['Id'=>['1; exit']])],
 [$stage('Get-Service',['Name'=>["literal’; Stop-Process -Name *; ‘"]])]];
foreach($invalid as $plan){$denied=false;try{endpoint_shell_compile($plan);}catch(InvalidArgumentException){$denied=true;}shell_check($denied,'unsafe/invalid plan refused');}
$prefix='$ErrorActionPreference = '.chr(39).'Stop'.chr(39).'; $ProgressPreference = '.chr(39).'SilentlyContinue'.chr(39).'; ';
$suffix=' | Microsoft.PowerShell.Utility\\Select-Object -First 100 | Microsoft.PowerShell.Utility\\ConvertTo-Json -Depth 4 -Compress';
$eventPlan=static fn(string $v):array=>[$stage('Get-WinEvent',['LogName'=>['System'],'MaxEvents'=>['1'],'FilterXPath'=>[$v]])];
$eventBody="Microsoft.PowerShell.Diagnostics\\Get-WinEvent -LogName 'System' -MaxEvents '1' -FilterXPath ";
$cases=static fn(string $v):array=>[
    [[$stage('Get-Service',['Name'=>[$v]])],'Microsoft.PowerShell.Management\\Get-Service -Name '],
    [[$stage('Get-CimInstance',['ClassName'=>['Win32_OperatingSystem'],'Filter'=>[$v]])],
        'CimCmdlets\\Get-CimInstance -ClassName '.endpoint_shell_literal('Win32_OperatingSystem').' -Filter '],
    [[$stage('Get-Process'),$stage('Where-Object',['Property'=>['Id'],'EQ'=>[],'Value'=>[$v]])],
        'Microsoft.PowerShell.Management\\Get-Process | Microsoft.PowerShell.Core\\Where-Object -Property '.endpoint_shell_literal('Id').' -EQ -Value '],
];
$filters=['*[System[(Level<4)]]','Event/System[EventID=1]','Event','Event[System[(Level<4)]]','*/System[(Level<=3)]'];
foreach(range(0x20,0x7E) as $point){
    $value='a'.chr($point).'b';
    $quote=$point===0x22?"'":'"';
    $filters[]='*[EventData[Data='.$quote.chr($point).$quote.']]';
    foreach($cases($value) as [$plan,$body]){
        $script=$prefix.$body.endpoint_shell_literal($value).$suffix;
        shell_check(endpoint_shell_compile($plan)===$script&&endpoint_shell_script_plan($script)===$plan,'plain printable values round-trip');
    }
}
foreach($filters as $filter){
    $plan=$eventPlan($filter);
    $script=$prefix.$eventBody.endpoint_shell_literal($filter).$suffix;
    shell_check(endpoint_shell_compile($plan)===$script&&endpoint_shell_script_plan($script)===$plan,'event filter round-trip');
}
$query='<QueryList><Query Id="0"><Select Path="System">*</Select></Query></QueryList>';
foreach([$query,' '.$query,'<!--test-->'.$query,'*[System]'.$query,' *',' Event','event','System','*<tag>','Event</tag>','*<!--test-->','*<?xml?>','*<_tag>','*<:tag>'] as $filter){
    $reason=null;
    try{endpoint_shell_compile($eventPlan($filter));}catch(InvalidArgumentException $e){$reason=$e->getMessage();}
    shell_check($reason==='unsupported_value','event filter format refused');
    shell_check(endpoint_shell_script_plan($prefix.$eventBody.endpoint_shell_literal($filter).$suffix)===null,'event filter format checked on parse');
}
$outside=[chr(0xC0).chr(0xA7),chr(0xE2).chr(0x80),chr(0xFF)];
foreach([[0,0x1F],[0x7F,0x24F],[0x2B0,0x2FF],[0x2000,0x206F],[0x2212,0x2212],[0x3000,0x301F],
    [0xFEFF,0xFEFF],[0xFF00,0xFF5E],[0x4E00,0x4E00],[0x1F600,0x1F600]] as [$first,$last])
    foreach(range($first,$last) as $point)$outside[]=mb_chr($point,'UTF-8');
foreach($outside as $part)foreach([$part.'ab','a'.$part.'b','ab'.$part] as $value){
    foreach([...$cases($value),[$eventPlan($value),$eventBody]] as [$plan,$body]){
        $reason=null;
        try{endpoint_shell_compile($plan);}catch(InvalidArgumentException $e){$reason=$e->getMessage();}
        shell_check($reason==='invalid_value','values outside plain printable text are refused');
        shell_check(endpoint_shell_script_plan($prefix.$body.endpoint_shell_literal($value).$suffix)===null,'built-in checks accept plain values only');
    }
}
$dup=$stage('Get-Process',['Id'=>['1']]);$dup['parameters'][]=$dup['parameters'][0];
try{endpoint_shell_compile([$dup]);shell_check(false,'duplicate parameters');}catch(InvalidArgumentException){shell_check(true,'duplicate parameters refused');}
// What is said back about a broken rule names the place and the rule, and never repeats what was sent.
$rule=static function(array $plan):string{try{endpoint_shell_compile($plan);}catch(InvalidArgumentException $e){return endpoint_shell_rule($e);}return '';};
$secret='evil-text';
foreach([
    [[],['one to six commands']],
    [[$stage($secret)],['command 1','not in the catalog']],
    [[$stage('Get-Process'),$stage('Get-Service')],['command 2','only the first command']],
    [[$stage('Get-Process',[$secret=>['x']])],['command 1 (Get-Process)','parameter is not in the catalog']],
    [[$stage('Get-Process',['Name'=>[]])],['Get-Process -Name','1 to 20 values']],
    [[$stage('Get-Process',['Name'=>[str_repeat($secret,30)]])],['Get-Process -Name','at most 200']],
    [[$stage('Get-WinEvent',['LogName'=>['System'],'MaxEvents'=>['500']])],['Get-WinEvent -MaxEvents','whole number from 1 to 100']],
    [[$stage('Get-WinEvent',['LogName'=>[$secret],'MaxEvents'=>['5']])],['Get-WinEvent -LogName','listed in the catalog']],
    [[$stage('Get-WinEvent',['LogName'=>['System']])],['Get-WinEvent','LogName, MaxEvents']],
    [[$stage('Get-Process'),$stage('Select-Object',['Property'=>['@{n='.$secret.'}']])],['command 2 (Select-Object -Property)','no expressions']],
    [[$stage('Get-Process'),$stage('Where-Object',['Property'=>['Id'],'Value'=>['1']])],['command 2 (Where-Object)','exactly one comparison']],
] as [$plan,$parts]){
    $said=$rule($plan);
    foreach($parts as $part)shell_check(str_contains($said,$part),'broken rule is named: '.$part.' in '.$said);
    shell_check(!str_contains($said,$secret)&&strlen($said)<=200,'the words are the server\'s and fit the record');
}
shell_check(str_contains(endpoint_shell_rule(new JsonException('x')),'not valid JSON'),'broken JSON is named');
$text="password=synthetic-secret\nordinary observation\n".str_repeat('é',10000);
$scrub=endpoint_shell_scrub($text);shell_check(!str_contains($scrub,'synthetic-secret')&&str_contains($scrub,'ordinary observation')&&strlen($scrub)<=16384&&mb_check_encoding($scrub,'UTF-8'),'bounded UTF8 redaction');
if(in_array('--fixtures',$argv,true)){echo json_encode(array_map(static fn(array $plan):array=>['plan'=>$plan,'script'=>endpoint_shell_compile($plan)],$plans),JSON_THROW_ON_ERROR);exit;}
shell_check(json_decode(file_get_contents(__DIR__.'/fixtures/endpoint_shell_policy.json'),true)===array_map(static fn(array $plan):array=>['plan'=>$plan,'script'=>endpoint_shell_compile($plan)],$plans),'hosted Windows parity fixtures match actual PHP compiler');
echo "endpoint_shell_policy_test: $checks checks passed\n";
