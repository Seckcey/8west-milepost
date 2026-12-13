<?php
declare(strict_types=1);
require_once __DIR__ . '/require_nonroot_signer.php';
require_once __DIR__ . '/../lib/native_contract.php';
require_once __DIR__ . '/../lib/native_telemetry.php';
require_once __DIR__ . '/../lib/native_update.php';
require_once __DIR__ . '/../lib/terminal_grant.php';
require_once __DIR__ . '/../lib/native_westy.php';
$checks = 0;
function native_check(bool $ok, string $name): void { global $checks; $checks++; if (!$ok) throw new RuntimeException($name); }
function native_refuses(callable $fn, string $name): void { try { $fn(); } catch (Throwable $e) { native_check(true, $name); return; } native_check(false, $name); }
$timelineSource=file_get_contents(__DIR__.'/../public/agent_timeline.php');
native_check(is_string($timelineSource)&&str_contains($timelineSource,"mp_native_job_visibility_sql('j')")&&str_contains($timelineSource,'WHERE j.agent_id = ? AND $nativeVisibility$bw'),'Timeline fences native job metadata to the current customer binding');
$jobsSource=file_get_contents(__DIR__.'/../public/api/jobs.php');
native_check(is_string($jobsSource)&&preg_match('/UPDATE jobs SET status=\?, exit_code=\?, output=\?, finished_at=NOW\(\)\s+WHERE id=\? AND agent_id=\? AND status IN \("running","expired"\)\s+AND job_type NOT IN \("linux_operation","macos_operation"\)/',$jobsSource)===1,'generic Windows result persistence explicitly excludes native job types');
$config = ['pilot_customers' => [['tenant_id' => 1, 'client_id' => 2]]];
$linux = ['id' => 17, 'tenant_id' => 1, 'client_id' => 2, 'os_name' => 'Ubuntu Linux', 'agent_version' => '0.2.0', 'capabilities_json' => json_encode(['native_jobs_linux','native_telemetry_linux','native_command_linux','native_privileged_linux','native_update_linux'])];
$mac = ['id' => 9, 'tenant_id' => 1, 'client_id' => 2, 'os_name' => 'macOS', 'agent_version' => '0.5.0', 'capabilities_json' => json_encode(['native_jobs_macos','native_command_macos','native_privileged_macos','native_update_macos'])];
foreach ([$linux, $mac] as $agent) {
    native_check(mp_native_operation_decision($agent, 'diagnostics', 'tech', $config)['ok'], 'technician can request scoped diagnostics');
    native_check(!mp_native_operation_decision($agent, 'command', 'tech', $config)['ok'], 'technician cannot authorize raw script');
    native_check(mp_native_operation_decision($agent, 'command', 'admin', $config)['ok'], 'administrator has isolated command capability');
    native_check(!mp_native_operation_decision($agent + ['is_archived' => 1], 'command', 'client', $config)['ok'], 'customer role has no execution');
    foreach (['powershell','cmd','restart','winget_install','patch_install','bitdefender_install'] as $type) native_check(!mp_agent_job_decision($agent, $type)['ok'], 'native agents never inherit Windows jobs');
    foreach (['tenant_id' => 2, 'client_id' => 11, 'agent_version' => '0.1.0', 'capabilities_json' => '[]'] as $key => $value) {
        native_check(!mp_native_operation_decision(array_replace($agent, [$key => $value]), 'diagnostics', 'admin', $config)['ok'], 'changed ownership/version/capabilities refuses');
    }
}
$spoofed = array_replace($linux, ['os_name' => 'Windows 11']);
native_check(!mp_agent_job_decision($spoofed, 'linux_operation')['ok'], 'forged Windows capability refuses');
native_check(!mp_agent_job_decision(array_replace($linux, ['os_name' => 'Android 17 Linux']), 'linux_operation')['ok'], 'Android cannot inherit Linux');
native_check(!mp_native_scope_allowed($linux, ['pilot_customers' => [['tenant_id' => 1, 'client_id' => '*']]]), 'scope wildcard refused');
$base = ['schema' => 'milepost.native_job.v1', 'operation' => 'diagnostics', 'args' => []];
native_check(mp_native_payload_normalize($base, 'linux')['timeout_seconds'] === 60, 'bounded diagnostic default');
foreach ([['schema' => 'wrong'], ['operation' => 'powershell'], ['timeout_seconds' => '60'], ['timeout_seconds' => 61], ['args' => ['execute' => 'rm']], ['unreviewed' => true]] as $change) native_refuses(fn() => mp_native_payload_normalize(array_replace($base, $change), 'linux'), 'malformed diagnostic refused');
$command = array_replace($base, ['operation' => 'command', 'args' => ['script' => 'id'], 'timeout_seconds' => 300]);
native_check(mp_native_payload_normalize($command, 'linux')['args']['script'] === 'id', 'script preserved byte for byte');
native_refuses(fn() => mp_native_payload_normalize(array_replace($command, ['args' => ['script' => str_repeat('x',32769)]]), 'linux'), 'oversized script refused, never truncated');
native_refuses(fn() => mp_native_payload_normalize(array_replace($command, ['args' => ['script' => "x\0y"]]), 'linux'), 'NUL command refused');
native_refuses(fn() => mp_native_payload_normalize(array_replace($command, ['args' => ['script' => 'id', 'uid' => 0]]), 'linux'), 'caller privilege overrides refused');
foreach (['../sshd.service', '-x', 'a;reboot', 'a b'] as $name) native_refuses(fn() => mp_native_payload_normalize(array_replace($base, ['operation' => 'service_control', 'args' => ['name' => $name,'action' => 'restart']]), 'linux'), 'service injection refused');
foreach (['--allow-unauthenticated', './payload.deb', 'https://example.test/p.deb', 'a;reboot'] as $name) native_refuses(fn() => mp_native_payload_normalize(array_replace($base, ['operation' => 'package_install', 'args' => ['packages' => [$name]]]), 'linux'), 'package source/flag injection refused');
native_refuses(fn() => mp_native_payload_normalize(array_replace($base, ['operation' => 'agent_update', 'args' => ['url' => 'https://example.test/payload']]), 'linux'), 'caller cannot select update source');
native_refuses(fn() => mp_native_payload_normalize(array_replace($base, ['operation' => 'reboot', 'args' => ['delay_seconds' => 0]]), 'linux'), 'restart retains notification window');
native_refuses(fn() => mp_native_payload_normalize(array_replace($base, ['operation' => 'package_install', 'args' => ['kind'=>'softwareupdate','label'=>'update','restart'=>'if_required']]), 'macos'), 'Mac package update cannot force restart');
$telemetry = ['schema'=>'milepost.native_telemetry.v1','cpu'=>['logical_count'=>4,'load_1m'=>2.0,'utilization_pct'=>20.0], 'memory'=>['total_bytes'=>1000,'available_bytes'=>400,'swap_total_bytes'=>100,'swap_free_bytes'=>20], 'disks'=>[['mountpoint'=>'/','fs_type'=>'ext4','total_bytes'=>100,'available_bytes'=>25],['mountpoint'=>'/run','fs_type'=>'tmpfs','total_bytes'=>10,'available_bytes'=>0]], 'services'=>['failed_count'=>0], 'updates'=>['available'=>null,'reboot_required'=>null], 'secrets'=>['credential'=>'should not survive'],'collection_status'=>['updates_unavailable']];
$clean = mp_native_telemetry_normalize($telemetry);
native_check(!isset($clean['secrets']), 'unrecognized observation fields dropped');
$samples = mp_native_telemetry_samples($clean);
native_check(in_array(['mem','',60.0],$samples,true), 'available memory yields usage percent');
native_check(in_array(['native_swap','',80.0],$samples,true), 'swap usage measured');
native_check(!in_array('native_pending_updates',array_column($samples,0),true), 'unknown updates never become zero');
native_check(!in_array('/run',array_column($samples,1),true), 'tmpfs not treated as system disk alarm');
native_refuses(fn()=>mp_native_telemetry_normalize(array_replace($telemetry,['cpu'=>['utilization_pct'=>'90']])), 'numeric strings refused');
native_refuses(fn()=>mp_native_telemetry_normalize(array_replace($telemetry,['memory'=>['total_bytes'=>1,'available_bytes'=>2]])), 'impossible memory refused');
native_refuses(fn()=>mp_native_telemetry_normalize(array_replace($telemetry,['updates'=>['reboot_required'=>'false']])), 'boolean strings refused');
native_refuses(fn()=>mp_native_telemetry_normalize(array_replace($telemetry,['cpu'=>['utilization_pct'=>NAN]])), 'NaN refused');
native_refuses(fn()=>mp_native_telemetry_normalize(array_replace($telemetry,['memory'=>['total_bytes'=>1.5]])), 'fractional byte counts refused');
native_refuses(fn()=>mp_native_telemetry_normalize(array_replace($telemetry,['services'=>['failed_count'=>1.5]])), 'fractional service counts refused');
$advice=['summary'=>'Need fresh evidence.','next_check'=>'diagnostics','shell_script'=>'','rationale'=>'The last report is stale.'];
native_check(mp_native_westy_normalize($advice,'linux')===$advice,'Westy can request a diagnostic without creating a job');
native_refuses(fn()=>mp_native_westy_normalize(array_replace($advice,['next_check'=>'reboot']),'linux'),'AI advice cannot disguise a restart as a read-only check');
native_refuses(fn()=>mp_native_westy_normalize($advice+['approved'=>true],'linux'),'AI output cannot supply approval');
native_refuses(fn()=>mp_native_westy_normalize(array_replace($advice,['shell_script'=>str_repeat('x',32769)]),'linux'),'oversized AI scripts fail before review');
$release = ['version'=>'0.2.0','package_version'=>'0.2.0-1','sha256'=>str_repeat('a',64),'source_commit'=>str_repeat('b',40),'size_bytes'=>4096];
$manifest=mp_native_release_manifest($release,'linux','amd64',1000);
native_check($manifest['expires_at']===2800 && $manifest['artifact_path']==='/api/native_update.php?artifact=1&arch=amd64&version=0.2.0','release signed identity includes architecture/version and expiry');
native_refuses(fn()=>mp_native_release_manifest($release,'windows','amd64',1000),'native release cannot publish Windows');
native_refuses(fn()=>mp_native_release_manifest(array_replace($release,['package_version'=>'0.1.0-1']),'linux','amd64',1000),'binary/package version mismatch refused');
$checkGoVerifier = in_array('--go-verifier', $argv ?? [], true);
if ($checkGoVerifier && !function_exists('sodium_crypto_sign_keypair')) throw new RuntimeException('The domain test requires sodium.');
if ($checkGoVerifier) {
    $go = proc_open(['go', 'version'], [1=>STDOUT, 2=>STDERR], $pipes);
    if (!is_resource($go) || proc_close($go) !== 0) throw new RuntimeException('--go-verifier requires Go on PATH.');
}
if (function_exists('sodium_crypto_sign_keypair')) {
    $root = sys_get_temp_dir() . '/mp-native-key-test-' . bin2hex(random_bytes(8));
    mkdir($root,0700); mkdir($root.'/portal',0700); $keyPath=$root.'/signing.key';
    $pair=sodium_crypto_sign_keypair(); $secret=sodium_crypto_sign_secretkey($pair); $public=sodium_crypto_sign_publickey($pair);
    file_put_contents($keyPath,base64_encode($secret)); chmod($keyPath,0600);
    try {
        $signed=mp_native_release_sign($manifest,['update_signing_key_file'=>$keyPath,'update_public_key'=>base64_encode($public)],$root.'/portal');
        native_check(sodium_crypto_sign_verify_detached(base64_decode($signed['signature_b64']),base64_decode($signed['manifest_b64']),$public),'release signature verifies exact bytes');
        native_check(!sodium_crypto_sign_verify_detached(base64_decode($signed['signature_b64']),base64_decode($signed['manifest_b64']).' ',$public),'changed release bytes fail signature');
        native_refuses(fn()=>mp_native_release_sign($manifest,['update_signing_key_file'=>$keyPath,'update_public_key'=>base64_encode(random_bytes(32))],$root.'/portal'),'changed trust key refused');
        $authority = ['update_signing_key_file' => $keyPath, 'update_public_key' => base64_encode($public)];
        $termKey = bin2hex(random_bytes(32));
        $nonce = mp_term_new_snonce();
        $mint = static fn($cfg, $mode = 'system', $role = 'admin') =>
            mp_term_mint_grant_v3($termKey, 17, 7, 3, $mode, $role, $nonce, 1000, $cfg, $root.'/portal');
        $grant = $mint($authority);
        $pubText = $authority['update_public_key'];
        native_check($mint(['update_public_key'=>substr($pubText, 0, 12)."\n".substr($pubText, 12)] + $authority) === '',
            'a public-key encoding the installer and helper refuse cannot authorize a grant');
        $badKey = $secret;
        $badKey[0] = chr(ord($badKey[0]) ^ 1);
        try {
            file_put_contents($keyPath, base64_encode($badKey));
            native_check($mint($authority) === '', 'a damaged signing seed refuses even when its embedded public bytes still match');
        } finally {
            sodium_memzero($badKey);
            file_put_contents($keyPath, base64_encode($secret));
        }
        $parts = explode('.', $grant);
        $payload = "v2.17.7.3.system.admin.$nonce.1120";
        $message = 'milepost-linux-terminal-grant-v3|' . $payload;
        native_check(count($parts) === 10 && $parts[0] === 'v3' && $parts[8] === hash_hmac('sha256', $payload, hex2bin($termKey))
            && sodium_crypto_sign_verify_detached(hex2bin($parts[9]), $message, $public), 'v3 binds both independent signatures to the same fields');
        $verify = static fn($g, $now = 1000, $id = 17) => mp_term_verify_grant_v3($termKey, $public, $g, $id, $now);
        native_check($verify($grant) === ['agent_id'=>17, 'user_id'=>7, 'tenant_id'=>3, 'mode'=>'system', 'role'=>'admin', 'snonce'=>$nonce, 'exp'=>1120],
            'the helper identity and the entire grant round trip');
        native_check($verify($grant, 1119) !== null && $verify($grant, 1120) === null && $verify($grant, 969) === null
            && $verify($grant, 970) !== null && $verify($grant, 1000, 18) === null, 'exclusive expiry, maximum future and local device binding');
        foreach ([1=>'18', 2=>'8', 3=>'4', 4=>'user', 5=>'tech', 6=>mp_term_new_snonce(), 7=>'1119', 8=>str_repeat('0',64), 9=>str_repeat('a',128)] as $i=>$changed) {
            native_check($verify(implode('.', array_replace($parts, [$i=>$changed]))) === null, 'changing grant field '.$i.' refuses');
        }
        $macOnly = mp_term_mint_grant_v2($termKey, 17, 7, 3, 'system', 'admin', $nonce, 1000);
        native_check($verify($macOnly) === null && $verify($macOnly.'.'.$parts[9]) === null, 'a v2 grant cannot authorize the helper');
        $releaseBytes = base64_decode($signed['manifest_b64']);
        $releaseSig = base64_decode($signed['signature_b64']);
        native_check(!sodium_crypto_sign_verify_detached(hex2bin($parts[9]), $releaseBytes, $public) && json_decode($message) === null,
            'a grant signature cannot sign a release manifest and the signed grant bytes are not release JSON');
        native_check($verify(implode('.', array_replace($parts, [9=>bin2hex($releaseSig)]))) === null,
            'even with a valid agent HMAC a real signed release cannot authorize a terminal');
        $macReleases = [];
        foreach (['amd64', 'arm64'] as $arch) {
            $macManifest = mp_native_release_manifest(['version'=>'9.0.0'] + $release, 'macos', $arch, 1000);
            $macReleases[$arch] = mp_native_release_sign($macManifest, $authority, $root.'/portal');
        }
        foreach (['linux'=>$signed] + $macReleases as $target=>$envelope) {
            $signature = base64_decode($envelope['signature_b64'], true);
            native_check($verify(json_encode($envelope, JSON_THROW_ON_ERROR)) === null
                && $verify(implode('.', array_replace($parts, [9=>bin2hex($signature)]))) === null,
                $target.' signed release envelope and its signature both refuse as a terminal grant');
        }
        native_check($mint([]) === '' && $mint(['update_public_key'=>base64_encode(random_bytes(32))] + $authority) === ''
            && $mint($authority, 'user') === '' && $mint($authority, 'system', 'tech') === '', 'unavailable authority or unauthorized mode or role never mint');
        if ($checkGoVerifier) {
            $goStarted = hrtime(true);
            $dir = $root.'/go';
            mkdir($dir, 0700);
            try {
                $helperDir = dirname(__DIR__, 2).'/agent-linux/cmd/milepost-helper';
                $overlay = $dir.'/linux-overlay.json';
                file_put_contents($overlay, json_encode(['Replace'=>[
                    $helperDir.'/portal_terminal_domains_test.go'=>__DIR__.'/fixtures/linux_terminal_domains_test.go',
                ]], JSON_THROW_ON_ERROR));
                file_put_contents($dir.'/vectors.json', json_encode(['PublicKey'=>base64_encode($public),
                    'Manifest'=>$signed['manifest_b64'], 'Release'=>$signed['signature_b64'], 'Grant'=>$grant,
                    'Now'=>$manifest['issued_at'], 'Mac'=>$macReleases], JSON_THROW_ON_ERROR));
                $process = proc_open(['go', 'test', '-overlay='.$overlay, '-count=1', '-run', '^TestPortalSigningDomains$',
                    '.', '-args', '-terminal-vectors='.$dir.'/vectors.json'], [1=>STDOUT, 2=>STDERR], $pipes, $helperDir);
                native_check(is_resource($process) && proc_close($process) === 0, 'the actual Go update verifier enforces both signature domains');

                $macDir = dirname(__DIR__, 2).'/agent-mac';
                $overlay = $dir.'/mac-overlay.json';
                file_put_contents($overlay, json_encode(['Replace'=>[
                    $macDir.'/portal_terminal_domains_test.go'=>__DIR__.'/fixtures/mac_terminal_domains_test.go',
                ]], JSON_THROW_ON_ERROR));
                $process = proc_open(['go', 'test', '-overlay='.$overlay, '-count=1', '-run', '^TestMacPortalSigningDomains$',
                    '.', '-args', '-terminal-vectors='.$dir.'/vectors.json'], [1=>STDOUT, 2=>STDERR], $pipes, $macDir);
                native_check(is_resource($process) && proc_close($process) === 0, 'the shipped Mac release verifier refuses portal terminal signatures');
                printf("Linux and Mac Go signature checks: %.3f seconds\n", (hrtime(true) - $goStarted) / 1e9);
            } finally {
                foreach (['mac-overlay.json', 'vectors.json', 'linux-overlay.json'] as $file) {
                    if (is_file($dir.'/'.$file)) unlink($dir.'/'.$file);
                }
                rmdir($dir);
            }
        }
    } finally { sodium_memzero($secret); sodium_memzero($pair); unlink($keyPath); rmdir($root.'/portal'); rmdir($root); }
}
$legacyApp=['mode'=>'legacy','user'=>'www-data','group'=>'www-data','uid'=>33,'gid'=>33];
$legacyRecord=['schema'=>'8west-selected-runtime-identities-v1','apps'=>['milepost'=>$legacyApp,'safeharbor'=>$legacyApp]];
$isolatedRecord=['schema'=>'8west-selected-runtime-identities-v1','apps'=>[
    'milepost'=>['mode'=>'isolated','user'=>'eightwest-milepost','group'=>'eightwest-milepost','uid'=>1601,'gid'=>1601],
    'safeharbor'=>['mode'=>'isolated','user'=>'eightwest-safeharbor','group'=>'eightwest-safeharbor','uid'=>1602,'gid'=>1602]]];
$selectorRecord=static fn(array $r):?array=>private_runtime_identity_record(json_encode($r));
native_check($selectorRecord($legacyRecord)===['mode'=>'legacy','apps'=>['milepost'=>$legacyApp,'safeharbor'=>$legacyApp]],'legacy selector is exactly www-data 33/33 for both apps and consults no account');
foreach([
    'mixed modes'=>['apps','safeharbor','mode','isolated'], 'legacy dedicated name'=>['apps','milepost','user','eightwest-milepost'],
    'legacy dedicated uid'=>['apps','milepost','uid',1601], 'string uid'=>['apps','safeharbor','uid','33'],
    'unknown mode'=>['apps','milepost','mode','shared'], 'wrong schema'=>['schema',null,null,'8west-selected-runtime-identities-v2'],
] as $name=>[$a,$b,$c,$value]) {
    $changed=$legacyRecord; if ($b===null) $changed[$a]=$value; else $changed[$a][$b][$c]=$value;
    native_check($selectorRecord($changed)===null,'selector refuses '.$name);
}
native_check($selectorRecord($legacyRecord+['default'=>'legacy'])===null&&$selectorRecord(['schema'=>$legacyRecord['schema'],'apps'=>$legacyRecord['apps']+['id'=>$legacyApp]])===null
    &&$selectorRecord(['schema'=>$legacyRecord['schema'],'apps'=>['milepost'=>$legacyApp]])===null
    &&$selectorRecord(array_replace_recursive($legacyRecord,['apps'=>['milepost'=>['pool'=>'www']]]))===null,'selector refuses extra or missing keys and apps');
native_check(private_runtime_identity_record('{"schema":"x",'.substr(json_encode($legacyRecord),1))===null&&private_runtime_identity_record('[]')===null
    &&private_runtime_identity_record('')===null&&private_runtime_identity_record(json_encode($legacyRecord).str_repeat(' ',4096))===null,'selector refuses duplicate keys, non-objects, empty and oversized records');
native_check(private_runtime_identity_record(str_replace('"schema"','"s\\u0063hema"',json_encode($legacyRecord)))===['mode'=>'legacy','apps'=>['milepost'=>$legacyApp,'safeharbor'=>$legacyApp]],'valid JSON key escaping keeps the selector meaning');
// MP's reproduced bypass: escaped "schema" plus a first milepost "uid":0 duplicate before "uid":33.
$escapedDuplicate=preg_replace('/"uid":33/','"uid":0,"uid":33',str_replace('"schema"','"s\\u0063hema"',json_encode($legacyRecord)),1);
native_check(is_string($escapedDuplicate)&&str_starts_with($escapedDuplicate,'{"s\\u0063hema":')&&substr_count($escapedDuplicate,'"uid":')===3
    &&preg_match_all('/"[a-z_]+"\s*:/',$escapedDuplicate)===14,'the escaped duplicate fixture is the reproduced case the old literal count missed');
native_check(private_runtime_identity_record($escapedDuplicate)===null,'an escaped key cannot hide a duplicate uid from the property count');
native_check(private_runtime_identity_record(str_replace('"gid":33','"g\\u0069d":33,"gid":33',json_encode($legacyRecord)))===null,'an escaped duplicate key name refuses');
foreach(['root'=>0,'frontend'=>33] as $name=>$uid) {
    native_check($selectorRecord(array_replace_recursive($isolatedRecord,['apps'=>['milepost'=>['uid'=>$uid]]]))===null,'isolated selector refuses a '.$name.' UID');
}
native_check($selectorRecord(array_replace_recursive($isolatedRecord,['apps'=>['safeharbor'=>['user'=>'eightwest-milepost','group'=>'eightwest-milepost']]]))===null,'isolated selector refuses a swapped or shared account');
native_check($selectorRecord(array_replace_recursive($isolatedRecord,['apps'=>['safeharbor'=>['gid'=>1601]]]))===null,'isolated selector refuses a shared primary GID');
$planned=$selectorRecord($isolatedRecord);
native_check($planned===['mode'=>'isolated','apps'=>$isolatedRecord['apps']],'the hermetic parser returns planned isolated pairs without any account lookup');
native_check(private_runtime_identity_accounts($selectorRecord($legacyRecord)),'legacy selection needs no account lookup');
if (!function_exists('posix_getpwnam') || posix_getpwnam('eightwest-milepost')===false) {
    native_check(!private_runtime_identity_accounts($planned),'planned isolated pairs are never account proof: absent dedicated accounts refuse');
}
$identitySource=(string)file_get_contents(__DIR__.'/../lib/private_runtime_identity.php');
$parserStart=strpos($identitySource,'function private_runtime_identity_record(');$parserEnd=strpos($identitySource,'function private_runtime_identity_accounts(');
$parserSource=is_int($parserStart)&&is_int($parserEnd)?substr($identitySource,$parserStart,$parserEnd-$parserStart):'';
native_check($parserSource!==''&&!str_contains($parserSource,'posix_')&&!str_contains($parserSource,'stat(')&&!str_contains($parserSource,'fopen(')
    &&str_contains($identitySource,'if($selection===null||!private_runtime_identity_accounts($selection))return null;'),'the record parser is bytes-only; the selection proves actual accounts right after it');
$topAcl=static fn(array $named):array=>['user::rwx',...$named,'group::r-x','mask::r-x','other::---'];
native_check(private_runtime_identity_top_acl($topAcl(['user:33:--x']),[33,33])&&private_runtime_identity_top_acl($topAcl(['user:1601:--x','user:1602:--x']),[1601,1602]),'/etc/8west admits the selected app traversal entries');
native_check(private_runtime_identity_top_acl($topAcl(['user:33:--x','user:44:--x','user:45:r--','user:46:r-x']),[33,33])
    &&private_runtime_identity_top_acl($topAcl(['user:1601:--x','user:1602:--x','user:1605:--x']),[1601,1602]),'/etc/8west admits additional root-installed numeric read/traverse users');
foreach(['-wx','rwx','rw-','-w-','---'] as $perms) native_check(!private_runtime_identity_top_acl($topAcl(['user:33:--x','user:44:'.$perms]),[33,33]),'/etc/8west refuses an additional user with '.$perms);
foreach(['r--','r-x'] as $perms) native_check(!private_runtime_identity_top_acl($topAcl(['user:33:'.$perms]),[33,33]),'/etc/8west keeps a selected app traversal-only, not '.$perms);
foreach([
    'a missing selected app'=>[$topAcl(['user:1601:--x','user:1605:--x']),[1601,1602]],
    'a named group'=>[['user::rwx','user:33:--x','group::r-x','group:44:--x','mask::r-x','other::---'],[33]],
    'a default entry'=>[[...$topAcl(['user:33:--x']),'default:user::rwx','default:group::r-x','default:other::---'],[33]],
    'a duplicate user'=>[$topAcl(['user:33:--x','user:33:--x']),[33]], 'unordered users'=>[$topAcl(['user:44:--x','user:33:--x']),[33]],
    'a root named user'=>[$topAcl(['user:0:--x','user:33:--x']),[33]], 'group write'=>[['user::rwx','user:33:--x','group::rwx','mask::rwx','other::---'],[33]],
    'other access'=>[['user::rwx','user:33:--x','group::r-x','mask::r-x','other::--x'],[33]], 'base-only rows'=>[['user::rwx','group::r-x','other::---'],[33]],
    'no ACL'=>[null,[33]],
] as $name=>[$acl,$selected]) native_check(!private_runtime_identity_top_acl($acl,$selected),'/etc/8west refuses '.$name);
native_check(private_runtime_acl_base(0040755)===['user::rwx','group::r-x','other::r-x']&&private_runtime_acl_base(0100600)===['user::rw-','group::---','other::---'],'base-only ACL rows follow the mode bits');
native_check(str_contains($identitySource,"\$chain=['/','/etc',\$top,\$php];")&&str_contains($identitySource,"foreach(['/','/etc',\$php] as \$dir)if(private_runtime_acl(\$dir)!==private_runtime_acl_base(\$before[\$dir]['mode']))return null;"),
    'the fixed selector ancestor chain includes / and /etc, base-only');
$nativeUpdateSource=(string)file_get_contents(__DIR__.'/../lib/native_update.php');
native_check(!str_contains($nativeUpdateSource,"posix_getpwnam('www-data')")&&str_contains($nativeUpdateSource,"private_runtime_identity_selection()['apps']['milepost'] ?? null")
    &&str_contains($nativeUpdateSource,'$allowed = $rootStaging ? [$runtimeOwner] : array_merge($allowed, [$runtimeOwner]);')&&str_contains($nativeUpdateSource,'$allowed = [];'),
    'root key owner comes only from the protected selector: staging exactly that owner, non-staging root or that owner, unusable selector refuses all');
native_check(private_runtime_identity_selection()===null,'test host has no protected runtime identity selector');
$health = mp_native_westy_health_evidence(['received_at'=>'2026-09-24 10:30:00','data'=>[
    'cpu'=>['logical_count'=>4,'utilization_pct'=>19.5,'note'=>'secret'],
    'services'=>['failed_count'=>0,'failed_units'=>['private-customer.service']],
    'hardware'=>['hostname'=>'private-host'], 'processes'=>['total'=>50,'command'=>'TOKEN=secret'],
    'disks'=>[['mountpoint'=>'/private-customer','total_bytes'=>100,'available_bytes'=>25]],
    'security'=>['filevault_enabled'=>null], 'logs'=>'private log payload',
]]);
native_check($health['cpu']['utilization_pct']===19.5 && $health['security']['filevault_enabled']===null,'Westy optional health preview preserves numeric readings and explicit unknowns');
native_check(!str_contains(json_encode($health),'private') && !str_contains(json_encode($health),'secret'),'Westy health evidence excludes free text, identifiers, paths, logs and process arguments');
native_check(mp_native_westy_health_evidence(null)===[],'missing health creates no fabricated evidence');
native_check(mp_native_westy_validate_evidence($health)===$health,'provider accepts exactly the selected closed health evidence');
native_refuses(fn()=>mp_native_westy_validate_evidence($health+['output'=>'private text']),'provider refuses raw output even from a new caller');
native_refuses(fn()=>mp_native_westy_validate_evidence(array_replace($health,['cpu'=>['logical_count'=>'private text']])),'provider refuses text hidden in a numeric health field');
$westySource=file_get_contents(__DIR__.'/../lib/native_westy.php');
native_check(!str_contains($westySource,'j.output') && !str_contains($westySource,'mp_westy_failure_scrub_detail'),'native assistant never automatically selects raw output or relies on a failure-message scrubber');
echo "Native operations: $checks checks passed\n";
