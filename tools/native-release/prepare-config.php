<?php
/** Stage only the approved native pilot configuration against already published, verified artifacts. */
declare(strict_types=1);
require_once __DIR__ . '/../../portal/lib/native_update.php';

function mp_native_prepare_exact_keys(array $value, array $expected, string $label): void
{
    $actual=array_keys($value); sort($actual); sort($expected);
    if ($actual!==$expected) throw new RuntimeException($label.' has an unexpected field set.');
}

function mp_native_prepare_manifest(string $path, string $platform, string $sha): array
{
    if (is_link($path) || !is_file($path) || filesize($path)<1 || filesize($path)>65536) throw new RuntimeException('Release manifest unavailable.');
    $m=json_decode((string)file_get_contents($path),true,32,JSON_THROW_ON_ERROR);
    if (!is_array($m)) throw new RuntimeException('Release manifest must be an object.');
    $linux=$platform==='linux';
    mp_native_prepare_exact_keys($m,$linux
        ? ['kind','schemaVersion','sourceCommit','agentVersion','packageVersion','artifacts']
        : ['kind','schemaVersion','sourceCommit','agentVersion','artifacts'],'Release manifest');
    $version=$linux?'0.3.0':'0.5.0';
    if (($m['kind']??null)!==($linux?'milepost-linux-agent-release':'milepost-mac-agent-release')
        || ($m['schemaVersion']??null)!=='1.0.0' || ($m['sourceCommit']??null)!==$sha
        || ($m['agentVersion']??null)!==$version || !is_array($m['artifacts']??null)
        || !array_is_list($m['artifacts']) || count($m['artifacts'])!==2) throw new RuntimeException('Bundle source/version/schema mismatch.');
    if ($linux && (!is_string($m['packageVersion']??null) || preg_match('/^0\.3\.0-[1-9][0-9]*$/D',$m['packageVersion'])!==1)) throw new RuntimeException('Linux package version mismatch.');
    $seen=[];
    foreach ($m['artifacts'] as $artifact) {
        if (!is_array($artifact)) throw new RuntimeException('Release artifact metadata is invalid.');
        mp_native_prepare_exact_keys($artifact,$linux
            ? ['architecture','file','package','version','sha256','bytes']
            : ['architecture','file','format','cpu','sha256','bytes'],'Release artifact');
        $arch=$artifact['architecture']??null;
        if (!is_string($arch) || !in_array($arch,['amd64','arm64'],true) || isset($seen[$arch])) throw new RuntimeException('Invalid or duplicate architecture.');
        $file='milepost-agent-'.$arch.($linux?'.deb':'');
        if (($artifact['file']??null)!==$file || !is_string($artifact['sha256']??null)
            || preg_match('/^[a-f0-9]{64}$/D',$artifact['sha256'])!==1
            || !is_int($artifact['bytes']??null) || $artifact['bytes']<1024 || $artifact['bytes']>104857600) throw new RuntimeException('Release artifact identity is invalid.');
        if ($linux && (($artifact['package']??null)!=='milepost-agent' || ($artifact['version']??null)!==$m['packageVersion'])) throw new RuntimeException('Linux package metadata is invalid.');
        if (!$linux && (($artifact['format']??null)!=='mach-o-64' || ($artifact['cpu']??null)!==($arch==='amd64'?'x86_64':'arm64'))) throw new RuntimeException('Mac binary metadata is invalid.');
        $seen[$arch]=true;
    }
    if (array_keys($seen)!==['amd64','arm64'] && array_keys($seen)!==['arm64','amd64']) throw new RuntimeException('Both architectures are required.');
    return $m;
}

function mp_native_prepare_preserved(array $prior, array $next, string $platform, string $root): array
{
    $pins=$prior['releases'][$platform]??null;
    if (!is_array($pins)) throw new RuntimeException('Preserved platform release pins are unavailable.');
    $architectures=array_keys($pins); sort($architectures);
    if ($architectures!==['amd64','arm64']) throw new RuntimeException('Preserved platform requires exactly amd64 and arm64 release pins.');
    $expected=$platform==='linux'
        ? ['version','sha256','size_bytes','source_commit','artifact_file','package_version']
        : ['version','sha256','size_bytes','source_commit','artifact_file'];
    $public=base64_decode((string)($next['update_public_key']??''),true);
    if (!is_string($public) || strlen($public)!==SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES) throw new RuntimeException('Preserved platform trust key is invalid.');
    foreach (['amd64','arm64'] as $arch) {
        $release=$pins[$arch];
        if (!is_array($release)) throw new RuntimeException('Preserved platform release pin is invalid.');
        mp_native_prepare_exact_keys($release,$expected,'Preserved release pin');
        $manifest=mp_native_release_manifest($release,$platform,$arch,time());
        $handle=mp_native_release_open($release,$root.'/installers'); fclose($handle);
        $signed=mp_native_release_sign($manifest,$next,$root);
        $manifestBytes=base64_decode((string)($signed['manifest_b64']??''),true);
        $signature=base64_decode((string)($signed['signature_b64']??''),true);
        if (!is_string($manifestBytes) || !is_string($signature)
            || !sodium_crypto_sign_verify_detached($signature,$manifestBytes,$public)) {
            throw new RuntimeException('Preserved platform signed manifest verification failed.');
        }
    }
    return $pins;
}

if (PHP_SAPI!=='cli') { http_response_code(404); exit; }
try {
    if (count($argv)!==7) throw new RuntimeException('usage: prepare-config.php <source-sha> <portal-root> <linux-bundle> <mac-bundle> <existing-signing-key> <new-private-config>');
    [, $sha,$root,$linux,$mac,$key,$out]=$argv;
    if ($linux==='-' && $mac==='-') throw new RuntimeException('At least one native release bundle is required.');
    if (preg_match('/^[a-f0-9]{40}$/D',$sha)!==1 || realpath($root)!==$root || is_link($root.'/config/config.php') || !is_file($root.'/config/config.php')) throw new RuntimeException('Invalid source or portal root.');
    $base=require $root.'/config/config.php';
    if (!is_array($base)) throw new RuntimeException('Invalid production configuration.');
    $encodedSecret=trim(mp_native_release_key_bytes($key,$root,true));
    $secret=base64_decode($encodedSecret,true);
    if (!is_string($secret) || !hash_equals(base64_encode($secret),$encodedSecret)
        || strlen($secret)!==SODIUM_CRYPTO_SIGN_SECRETKEYBYTES) throw new RuntimeException('Invalid signing key.');
    try { $public=base64_encode(sodium_crypto_sign_publickey_from_secretkey($secret)); } finally { sodium_memzero($secret); }
    $prior=$base['native_agent_management']??[];
    if (!is_array($prior) || (!empty($prior['update_public_key']) && !hash_equals($prior['update_public_key'],$public))) throw new RuntimeException('Refusing an unapproved trust-key rotation.');
    $scope=[['tenant_id'=>1,'client_id'=>2]];
    if (isset($prior['pilot_customers']) && $prior['pilot_customers']!==$scope) throw new RuntimeException('Existing native scope differs from this pilot release.');
    $next=$prior+['pilot_customers'=>$scope];
    $next['update_public_key']=$public; $next['update_signing_key_file']=$key; $next['releases']=[];
    foreach (['linux'=>$linux,'macos'=>$mac] as $platform=>$bundle) {
        if ($bundle==='-') {
            $next['releases'][$platform]=mp_native_prepare_preserved($prior,$next,$platform,$root);
            continue;
        }
        $manifestName=$platform==='linux'?'linux-agent-release.json':'mac-agent-release.json';
        $m=mp_native_prepare_manifest($bundle.'/'.$manifestName,$platform,$sha);
        $version=$platform==='linux'?'0.3.0':'0.5.0';
        foreach ($m['artifacts'] as $artifact) {
            $arch=$artifact['architecture']??'';
            if (!in_array($arch,['amd64','arm64'],true) || isset($next['releases'][$platform][$arch])) throw new RuntimeException('Invalid or duplicate architecture.');
            $file='milepost-agent-'.$arch.($platform==='linux'?'.deb':'');
            if (($artifact['file']??null)!==$file) throw new RuntimeException('Unexpected artifact name.');
            $r=['version'=>$version,'sha256'=>$artifact['sha256']??null,'size_bytes'=>$artifact['bytes']??null,'source_commit'=>$sha,'artifact_file'=>$root.'/installers/'.($platform==='linux'?'linux/':'mac/').$file];
            if ($platform==='linux') $r['package_version']=$m['packageVersion']??null;
            $signed=mp_native_release_manifest($r,$platform,$arch,time());
            $h=mp_native_release_open($r,$root.'/installers'); fclose($h);
            mp_native_release_sign($signed,$next,$root);
            $next['releases'][$platform][$arch]=$r;
        }
    }
    $staged=$base; $staged['native_agent_management']=$next;
    if (file_exists($out) || is_link($out) || !is_dir(dirname($out)) || is_link(dirname($out))) throw new RuntimeException('Staged configuration path is unsafe or exists.');
    $old=umask(0077);
    try { $h=fopen($out,'xb'); if (!$h) throw new RuntimeException('Cannot stage configuration.');
        $bytes="<?php\n/** Private native pilot release configuration. */\nreturn ".var_export($staged,true).";\n";
        try { if (fwrite($h,$bytes)!==strlen($bytes) || !fflush($h) || !fsync($h)) throw new RuntimeException('Incomplete staged configuration.'); } finally { fclose($h); }
        chmod($out,0600);
    } finally { umask($old); }
    echo json_encode(['source_commit'=>$sha,'pilot_tenant_id'=>1,'pilot_client_id'=>2,'release_count'=>4,'public_key_sha256'=>hash('sha256',base64_decode($public,true)),'base_config_sha256'=>hash_file('sha256',$root.'/config/config.php'),'staged_config_sha256'=>hash_file('sha256',$out)],JSON_PRETTY_PRINT|JSON_UNESCAPED_SLASHES),"\n";
} catch (Throwable $e) { fwrite(STDERR,"Native release configuration refused: ".$e->getMessage()."\n"); exit(1); }
