<?php
/** Pure wire, path, state and platform contracts. No portal configuration or database. */
declare(strict_types=1);
require_once __DIR__ . '/../lib/file_transfer.php';
require_once __DIR__ . '/../lib/capabilities.php';

function ft_expect(bool $ok, string $label): void
{
    if (!$ok) throw new RuntimeException($label);
}

$full=array_fill(1,20,range(1,50));
foreach ([[7=>[1234]],[1=>[2,1],8=>[3]],$full] as $valid) {
    ft_expect(ft_pilot_parse($valid)===$valid,'valid tenant and computer lists');
}
foreach ([null,false,true,1,'all',[],[[1]],[0=>[1]],[-1=>[1]],['07'=>[1]],['all'=>[1]],
    [1=>[]],[1=>1],[1=>true],[1=>'all'],[1=>[1=>2]],[1=>[0]],[1=>[-1]],[1=>[true]],[1=>[1.0]],
    [1=>['1']],[1=>[[1]]],[1=>[2,1,2]],[1=>[1],2=>[3,'4']],[1=>range(1,51)],$full+[21=>[1]]] as $bad) {
    ft_expect(ft_pilot_parse($bad)===[],'one bad entry closes the entire pilot');
}

$fixture=json_decode(file_get_contents(__DIR__.'/fixtures/file_transfer_paths.json'),true,8,JSON_THROW_ON_ERROR);
ft_expect($fixture['v']===1 && $fixture['names'] && $fixture['paths'],'shared file transfer fixture');
foreach ($fixture['names'] as $case) {
    ft_expect(ft_clean_name($case['in'],$case['complete'])===$case['out'],'clean name: '.$case['in']);
}
foreach ($fixture['paths'] as $case) {
    $problem=ft_pull_path_problem($case['path']);
    ft_expect(($problem??'ok')===$case['verdict'] && ft_pull_path($case['path'])===($problem===null),
        'pull path: '.$case['path']);
}
ft_expect(!ft_pull_path(null) && !ft_pull_path([]) && ft_pull_path_problem("C:\\bad\xff")==='format','invalid path input');

foreach ([[FT_MAX_BYTES-FT_CHUNK_BYTES,1,false],[1,1_000_000_000,false],[1,9_999_999_999,false],
    [1,10_000_000_000,true],[1,11_000_000_000,true],[0,1,true]] as [$remaining,$elapsed,$due]) {
    ft_expect(ft_stream_progress_due($remaining,$elapsed)===$due,'stream progress every ten seconds and at completion');
}

$name = 'report.txt';
$path = 'C:\\Reports\\report.txt';
$hash = hash('sha256', 'ab');
ft_expect(ft_clean_name("C:\\unused/rep\0ort.txt") === $name, 'clean display base');
foreach (['', '..', '.', 'NUL.txt', 'COM1', 'a:b', 'a*', "bad\xff"] as $bad) {
    ft_expect(ft_clean_name($bad) === null, 'reject unsafe base');
}
ft_expect(strlen(ft_clean_name(str_repeat('a', 230))) <= 120, 'bound the display name');
ft_expect(ft_pull_path($path) && ft_pull_path('D:\\Reports\\two words.csv'), 'local single file');
foreach (['relative', 'C:relative', 'C:\\', 'C:\\a\\..\\b', 'C:\\a:stream', 'C:\\*.txt',
    '\\\\share\\dir\\file', '\\\\?\\C:\\file', 'C:\\dir.\\file', 'C:\\a\\NUL',
    'C:\\Windows\\System32\\config\\SAM', 'D:\\Profiles\\sample\\.ssh\\key',
    'C:\\Profiles\\sample\\AppData\\Local\\Browser\\User Data\\Default\\Login Data'] as $bad) {
    ft_expect(!ft_pull_path($bad), 'reject ambiguous or protected path');
}
$push = ['v'=>1,'transfer'=>8,'name'=>$name,'bytes'=>2,'sha256'=>$hash];
$pull = ['v'=>1,'transfer'=>8,'path'=>$path,'max_bytes'=>104857600];
// Reaching PDO would mean an invalid name survived request admission.
$unusedDb=new class extends PDO { public function __construct() {} };
foreach ([str_repeat("\u{754C}",41),str_repeat('x',118).'.pdf'] as $long) {
    $longPath='C:\\Reports\\'.$long;
    foreach ([fn()=>ft_begin_push($unusedDb,1,1,$long,0),fn()=>ft_request_pull($unusedDb,1,1,$longPath)] as $request) {
        try { $request(); throw new RuntimeException('overlong name admitted'); }
        catch (FtRefused $e) { ft_expect($e->getCode()===400,'Send and Get refuse before storage or job creation'); }
    }
    ft_expect(ft_parse_payload('file_push',json_encode(array_replace($push,['name'=>$long])))===null
        && ft_parse_payload('file_pull',json_encode(array_replace($pull,['path'=>$longPath])))===null,'wire rejects overlong name');
}
foreach ([str_repeat("\u{754C}",40),str_repeat('x',116).'.pdf'] as $limitName) {
    ft_expect(ft_clean_name($limitName,true)===$limitName && ft_pull_path('C:\\'.$limitName),'exact 120-byte filename is preserved');
}
foreach (['.ssh','.gnupg','.aws','.azure','.kube','Credentials','Protect','Vault','keyrings','CryptnetUrlCache',
    'Ngc','key4.db','logins.json','Login Data','Web Data','Cookies'] as $component) {
    ft_expect(!ft_pull_path('D:\\'.$component.'\\item') && ft_pull_path('D:\\'.$component.'Backup\\item'),'exact component '.$component);
}
foreach (['Microsoft\\Crypto','Microsoft\\Credentials','System32\\config','Windows\\repair','System Volume Information',
    'Windows\\NTDS','Microsoft\\TokenBroker'] as $sequence) {
    ft_expect(!ft_pull_path('D:\\'.$sequence.'\\item') && ft_pull_path('D:\\'.$sequence.'Backup\\item'),'exact directory sequence '.$sequence);
}
foreach (['NTUSER.DAT','UsrClass.dat','ntds.dit','Login Data','Login Data For Account','Web Data','Cookies','key3.db','key4.db'] as $file) {
    ft_expect(!ft_pull_path('D:\\'.$file) && !ft_pull_path('D:\\'.$file.'.bak') && !ft_pull_path('D:\\'.$file.'-journal')
        && ft_pull_path('D:\\'.$file.'Backup'),'bounded matched filename and sidecars '.$file);
}
foreach (['Local State','signons.sqlite','unattend.xml','autounattend.xml'] as $file) {
    ft_expect(!ft_pull_path('D:\\'.$file) && ft_pull_path('D:\\'.$file.'.example'),'exact filename '.$file);
}
foreach (['kdb','kdbx','pfx','p12','keychain','keychain-db','ppk'] as $extension) {
    ft_expect(!ft_pull_path('D:\\sample.'.$extension) && ft_pull_path('D:\\sample.'.$extension.'.txt'),'exact extension '.$extension);
}
foreach (['rsa','ecdsa','ed25519'] as $kind) {
    foreach (['','-cert','-cert.pub'] as $ending) ft_expect(!ft_pull_path("D:\\keys\\id_$kind".$ending),'SSH key outside .ssh');
}
foreach ([
    ['ProgramData\\8WestIT\\Agent\\state.json','ProgramData\\8WestIT-copy\\Agent\\state.json'],
    ['ProgramData\\8WeStIt\\other\\item.txt','ProgramData\\other\\item.txt'],
    ['Browser\\Login Data For Account','Browser\\Login Data For Accounts'],
    ['Browser\\Login Data For Account-journal','Browser\\Login Data For Accounting'],
    ['profile\\.git-credentials','profile\\.git-credentials-example'],
    ['profile\\_netrc','profile\\_netrc.txt'],['profile\\.netrc','profile\\.netrc.txt'],
    ['keys\\sample.PPK','keys\\sample.ppkx'],
    ['archive\\id_rsa','archive\\id_rsa.pub'],['archive\\id_ecdsa','archive\\id_ecdsa_notes'],
    ['archive\\id_ed25519','archive\\id_ed25519.txt'],
    ['keys\\id_rsa-cert','keys\\id_rsa-certificate'],
    ['keys\\id_ecdsa-cert.pub','keys\\id_ecdsa-cert.txt'],
    ['keys\\id_ed25519-cert.pub','keys\\id_ed25519-cert.pub.txt'],
    ['profile\\.docker\\config.json','profile\\config.json'],
    ['profile\\.docker\\config.json','profile\\.docker\\config.json.example'],
    ['profile\\RustDesk\\config\\RustDesk2.toml','profile\\RustDesk\\configs\\example.toml'],
    ['Wlansvc\\Profiles\\Interfaces\\sample.xml','Wlansvc\\ProfilesBackup\\sample.xml'],
] as [$blocked,$allowed]) {
    try { ft_request_pull($unusedDb,1,1,'D:\\'.$blocked); throw new RuntimeException('credential store admitted'); }
    catch (FtRefused $e) { ft_expect($e->getCode()===400,'protected file refused during Get admission: '.$blocked); }
    ft_expect(ft_pull_path('D:\\'.$allowed),'near miss stays available: '.$allowed);
}
foreach (['file_push'=>$push, 'file_pull'=>$pull] as $type=>$wire) {
    ft_expect(ft_parse_payload($type, json_encode(array_reverse($wire, true))) === $wire, 'exact canonical fields');
    foreach ([$wire + ['extra'=>0], array_replace($wire, ['v'=>'1']), array_replace($wire, ['transfer'=>0])] as $bad) {
        ft_expect(ft_parse_payload($type, json_encode($bad)) === null, 'reject non-contract payload');
    }
    $agent = ['os_name'=>'Windows','capabilities_json'=>'["file_transfer"]','agent_version'=>'1.32.0'];
    ft_expect(mp_agent_job_decision($agent, $type)['ok'], 'planned Windows job floor');
    foreach ([['agent_version'=>'1.31.9'],['capabilities_json'=>'[]'],['os_name'=>'Linux']] as $change) {
        ft_expect(!mp_agent_job_decision(array_replace($agent,$change), $type)['ok'], 'platform/capability/version required');
    }
}
$saved = FT_SEND_DIR . '\\' . $name;
foreach (['push'=>['saved_as'=>$saved], 'pull'=>['name'=>$name]] as $dir=>$extra) {
    $wire = ['ok'=>true,'bytes'=>2,'sha256'=>$hash] + $extra;
    ft_expect(ft_parse_result($dir, json_encode($wire), $name) === $wire, 'bounded success');
    foreach ([$wire + ['data'=>'x'], array_replace($wire,['bytes'=>'2']), array_replace($wire,['bytes'=>104857601]),
        array_replace($wire,['sha256'=>str_repeat('z',64)]), array_replace($wire,[key($extra)=>'untrusted']),
        ['ok'=>false,'reason'=>'untrusted'], ['ok'=>false,'reason'=>'not_found','text'=>'untrusted']] as $bad) {
        ft_expect(ft_parse_result($dir,json_encode($bad),$name) === ['ok'=>false,'reason'=>'invalid_result'], 'generic failure');
    }
    ft_expect(ft_parse_result($dir,'{"ok":false,"reason":"timed_out"}',$name) === ['ok'=>false,'reason'=>'timed_out'], 'closed reason');
    foreach (['{"ok":false,"reason":"write_failed","reason":"timed_out"}',
        '{"ok":false,"reason":"write_failed","rea\u0073on":"timed_out"}',
        str_repeat(' ',2049).'{"ok":false,"reason":"timed_out"}'] as $invalid) {
        ft_expect(ft_parse_result($dir,$invalid,$name) === ['ok'=>false,'reason'=>'invalid_result'], 'duplicate or oversized receipt');
    }
}
foreach ([['push','uploading','queued'],['push','queued','delivering'],['push','delivering','done'],
    ['pull','queued','receiving'],['pull','receiving','ready'],['pull','ready','downloaded'],['pull','downloaded','expired']] as $move) {
    ft_expect(ft_can_move(...$move), 'permitted transition');
}
foreach ([['push','done','queued'],['pull','failed','ready'],['pull','expired','receiving'],
    ['pull','queued','ready'],['push','receiving','ready'],['pull','unknown','failed']] as $move) {
    ft_expect(!ft_can_move(...$move), 'no resurrection or unknown states');
}
ft_expect(ft_storage_path('/private', 2, str_repeat('a',32)) === '/private/2/' . str_repeat('a',32), 'server address');
foreach (['../name',str_repeat('z',32),$name] as $bad) ft_expect(ft_storage_path('/private',2,$bad) === null, 'reject unsafe disk name');
ft_expect(ft_storage_path('/private',0,str_repeat('a',32)) === null, 'no tenantless address');
echo "File transfer pure tests passed\n";
