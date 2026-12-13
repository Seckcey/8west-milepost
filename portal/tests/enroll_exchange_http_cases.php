<?php
/** Cases for the private HTTP server and two-tenant schema in enroll_exchange_mysql_test.php. */
declare(strict_types=1);
if (!isset($post, $newKey, $resetWindow)) exit(2);

[, $goodKey, $goodToken] = $newKey();
[, $offKey, $offToken] = $newKey(10, 0);
[, $oldKey, $oldToken] = $newKey(10, 1, '2000-01-01');
[$deletedId, $deletedKey, $deletedToken] = $newKey();
$p->prepare('DELETE FROM enrollment_keys WHERE id=?')->execute([$deletedId]);
$forged = substr($goodToken, 0, -1).(str_ends_with($goodToken,'z') ? '0' : 'z');
$secrets[] = $forged;
$bad = 'Enrollment key not recognized';
$expired = 'Enrollment key has expired';
$generic = $error(403, 'Enrollment key not accepted');
$uid = $body['agent_uid'];
$stop = ['enroll_stop'=>1];

cp_check($post(true,$goodToken,[],null,'GET') === $error(405, 'POST required'), 'row 16 exchange rejects GET');
$withoutBearer = $post(true,$offToken,$stop);
$withMadeUpBearer = $post(true,$offToken,$stop,'made-up-bearer');
cp_check($withoutBearer === $error(410,$bad) && $withMadeUpBearer === $withoutBearer && (int)$refusal($uid)['refusal_count'] === 2,
    'made-up Bearer preserves the refusal status, exact response bytes, Retry-After and ordinary refusal count');
foreach ([[$offKey,$offToken,$bad,4],[$oldKey,$oldToken,$expired,5],[$deletedKey,$deletedToken,$bad,6],
          [$deletedKey,$forged,$bad,6]] as [$key,$token,$message,$row]) {
    foreach ([[], $stop] as $fields) {
        $resetWindow();
        $expected = $post(false,$key,$fields);
        $actual = $post(true,$token,$fields);
        cp_check($actual === $expected && $actual === $error($fields ? 410 : 403,$message) && $agent($uid) === null
            && (int)$one('SELECT COUNT(*) AS n FROM enroll_refusals')['n'] === 1
            && (int)$refusal($uid)['refusal_count'] === 2, "row $row refusal shares the wire response, retry header and computer history");
    }
}
cp_check($post(true,$deletedToken,$stop) === $post(true,$forged,$stop), 'row 6 deleted and forged are byte-identical');
$resetWindow();
cp_check($post(true,$forged,['enrollment_key'=>$goodKey]+$stop) === $error(410,$bad) && $agent($uid) === null,
    'row 21 caller-supplied key cannot replace the closed input');
cp_check($post(false,'',['enroll_token'=>$goodToken]) === $error(400,'Invalid enrollment key') && $agent($uid) === null,
    'row 21 direct enrollment ignores the token field');

// Check each route on first enrollment and again with the device's own bearer.
$nextDevice = 5140;
foreach ([false, true] as $exchange) {
    foreach (['Linux', 'Windows 11', 'macOS'] as $os) {
        $device = $uuid($nextDevice++);
        $fields = ['agent_uid'=>$device, 'os_name'=>$os];
        $bearer = null;
        $firstId = null;
        for ($i = 0; $i < 2; $i++) {
            $reply = $post($exchange, $exchange ? $goodToken : $goodKey, $fields, $bearer);
            $bearer = $accepted($reply, $device, 1, 10);
            if ($os === 'Linux') {
                $firstId ??= (int)$agent($device)['id'];
                cp_check((json_decode($reply[1], true)['agent_id'] ?? null) === $firstId
                    && (int)$agent($device)['id'] === $firstId
                    && (int)$one('SELECT COUNT(*) AS n FROM agents WHERE agent_uid=?', $device)['n'] === 1,
                    'Linux enrollment and reattachment return the same integer ID for a single row');
            } else {
                cp_check($reply[1] === json_encode(['ok'=>true, 'token'=>$bearer, 'heartbeat_secs'=>60,
                    'rustdesk'=>['relay_host'=>'', 'relay_key'=>'']]), "$os enrollment keeps its exact response bytes");
            }
        }
        if ($os === 'Linux') {
            foreach ([11, 20] as $client) {
                [, $foreignKey, $foreignToken] = $newKey($client);
                cp_check($post($exchange, $exchange ? $foreignToken : $foreignKey, $fields) === $generic
                    && hash_equals($agent($device)['auth_token_hash'], hash('sha256', $bearer)),
                    'another client or tenant gets a generic 403 without the Linux ID or a token change');
            }
        }
    }
}

require __DIR__.'/linux_rotation_mysql_cases.php';

// A single window covers both routes in either order, including ten exchanges and a mixed window.
foreach ([array_fill(0,10,true), array_fill(0,10,false), array_map(static fn($n)=>$n%2 === 0, range(0,9))] as $mix) {
    foreach ([true,false] as $last) {
        $resetWindow();
        foreach ($mix as $useExchange) {
            cp_check($post($useExchange,$useExchange ? $forged : $deletedKey,$stop) === $error(410,$bad), 'row 2 first ten refusals');
        }
        cp_check($post($last,$last ? $forged : $deletedKey,$stop) === $error(429,'Too many attempts')
            && (int)$refusal($uid)['refusal_count'] === 10, 'row 2 eleventh refusal on either route shares the address window');
        $accepted($post(true,$goodToken),$uid,1,10);
        cp_check($refusal($uid) === null, 'row 11 good token enrolls at the full address window and clears the computer row');
    }
}
$resetWindow();
$park = [200,'{"ok":true,"token":"","heartbeat_secs":259200}',[]];
foreach ([true,false] as $firstRoute) {
    foreach ([
        [19,23,'Windows 11',false,false,false,403], [18,25,'Windows 11',false,false,false,403],
        [19,25,'macOS',false,false,false,403], [19,25,'Windows 11',true,false,false,410],
        [19,25,'Windows 11',false,true,false,403], [19,25,'Windows 11',false,false,true,403],
        [19,24,'Microsoft Windows 11',false,false,false,200],
    ] as [$count,$age,$os,$aware,$disabled,$switchOff,$status]) {
        $resetWindow();
        $config['enroll_refusals'] = ['park_old_agents'=>!$switchOff];
        file_put_contents($root.'/config/config.php','<?php return '.var_export($config,true).';');
        $post($firstRoute,$firstRoute ? $forged : $deletedKey);
        $firstSeen = gmdate('Y-m-d H:i:s',time()-$age*3600);
        $p->prepare('UPDATE enroll_refusals SET first_seen_at=?,refusal_count=?,park_disabled=? WHERE agent_uid=?')
            ->execute([$firstSeen,$count,(int)$disabled,$uid]);
        foreach ([!$firstRoute,$firstRoute] as $index=>$route) {
            // Keep the count just short of the boundary for the second negative count probe.
            if ($index && $count === 18) $p->prepare('UPDATE enroll_refusals SET refusal_count=18 WHERE agent_uid=?')->execute([$uid]);
            $answer = $post($route,$route ? $forged : $deletedKey,['os_name'=>$os]+($aware ? $stop : []));
            cp_check($answer === ($status === 200 ? $park : $error($status,$bad))
                && ($refusal($uid)['parked_at'] !== null) === ($status === 200), 'row 4 shared Windows park count, age, setting, opt-out and stop boundaries');
        }
        if ($status === 200) {
            $accepted($post(true,$goodToken),$uid,1,10);
            cp_check($refusal($uid) === null, 'row 11 valid token clears a park reached through either route');
        }
    }
}
$resetWindow();
$echoed = ['hostname'=>'Workstation '.$offToken, 'os_name'=>'Windows '.strtoupper($offToken)];
$post(true,$offToken,$echoed);
$stored = $refusal($uid);
cp_check($stored['hostname'] === 'Workstation [redacted]' && $stored['os_name'] === 'Windows [redacted]'
    && $one("SELECT detail FROM audit_log WHERE action='enroll' ORDER BY id DESC LIMIT 1")['detail'] === 'rejected bad key host=Workstation [redacted]',
    'row 17 audit and refusal device fields redact the setup token');
$audit = $one("SELECT tenant_id,detail FROM audit_log WHERE action='installer_enrollment_check' ORDER BY id DESC LIMIT 1");
cp_check((int)($audit['tenant_id'] ?? 0) === 1 && str_contains($audit['detail'], ' phase=exchange result=refused '),
    'row 17 attributed exchange refusal writes its classified audit row');

$resetWindow();
$device = $uuid(5101);
$ownRequest = ['agent_uid'=>$device];
$initialReply = $post(true,$goodToken,$ownRequest);
$initial = $accepted($initialReply,$device,1,10);
$otherDevice = $uuid(5104);
$madeUpReply = $post(true,$goodToken,['agent_uid'=>$otherDevice],'made-up-bearer');
$otherBearer = $accepted($madeUpReply,$otherDevice,1,10);
cp_check($madeUpReply[1] === str_replace($initial, $otherBearer, $initialReply[1]),
    'successful first-install response bytes match apart from the freshly issued bearer');
$reattached = $accepted($post(true,$goodToken,$ownRequest),$device,1,10);
cp_check($initial !== $reattached && (int)$one('SELECT COUNT(*) AS n FROM agents WHERE agent_uid=?',$device)['n'] === 1,
    'row 10 repeat enrollment of the same fixture device renews one agent');
cp_check($post(true,$forged,$ownRequest+$stop,$reattached) === $error(403,$bad), 'row 11 refused rotation retains its ordinary 403');
$rotation = $one("SELECT tenant_id,agent_id,detail FROM audit_log WHERE action='token_rotation_refused' ORDER BY id DESC LIMIT 1");
cp_check($refusal($device) === null && (int)$rotation['agent_id'] === (int)$agent($device)['id']
    && (int)$rotation['tenant_id'] === 1 && $rotation['detail'] === 'reason=bad_key'
    && $one("SELECT id FROM audit_log WHERE action='enroll' AND detail LIKE 'rejected%'") === null,
    'row 11 refused bearer-authenticated rotation counts against the computer only');
[,,$otherCustomer] = $newKey(11);
[,,$otherTenant] = $newKey(20);
foreach ([$otherCustomer,$otherTenant] as $other) {
    cp_check($post(true,$other,$ownRequest) === $generic && $agent($device)['auth_token_hash'] === hash('sha256',$reattached),
        'row 9 another customer or tenant cannot move the enrolled computer');
}
$accepted($post(true,$otherTenant,['agent_uid'=>$uuid(5102)]),$uuid(5102),2,20);
[,,$orphan] = $newKey(null);
$p->exec("UPDATE tenants SET status='suspended' WHERE id=2");
foreach ([$orphan,$otherTenant] as $invalid) {
    cp_check($post(true,$invalid,['agent_uid'=>$uuid(5103)]) === $generic && $agent($uuid(5103)) === null,
        'row 8 unowned key and suspended tenant cannot enroll');
}

foreach (['consumed','revoked','expired'] as $i=>$state) {
    $resetWindow();
    $grant = mp_cp_enrollment_create($p,$cfg,$scope,['request_key'=>bin2hex(random_bytes(16)),'platform'=>'windows'],time());
    $grantKey = $one('SELECT k.id,k.key_value FROM customer_portal_enrollments g JOIN enrollment_keys k ON k.id=g.enrollment_key_id WHERE g.reference=?',$grant['reference']);
    $token = mp_et_make($config['app_secret'],(int)$grantKey['id']);
    array_push($secrets,$grantKey['key_value'],$token);
    if ($state === 'consumed') $accepted($post(true,$token,['agent_uid'=>$uuid(5110)]),$uuid(5110),1,10);
    if ($state === 'revoked') mp_cp_enrollment_action($p,$cfg,$scope,'enrollment_revoke',$grant['reference'],time());
    if ($state === 'expired') {
        $p->prepare('UPDATE customer_portal_enrollments SET created_at=UTC_TIMESTAMP()-INTERVAL 2 HOUR, expires_at=UTC_TIMESTAMP()-INTERVAL 1 HOUR WHERE reference=?')
            ->execute([$grant['reference']]);
    }
    $next = $uuid(5120+$i);
    $result = $post(true,$token,['agent_uid'=>$next]);
    $stored = $one('SELECT g.*,k.is_active,k.use_count FROM customer_portal_enrollments g JOIN enrollment_keys k ON k.id=g.enrollment_key_id WHERE g.reference=?',$grant['reference']);
    cp_check($result[0] === 403 && $agent($next) === null && (int)$stored['use_count'] === ($state === 'consumed' ? 1 : 0),
        'row 7 '.$state.' customer grant refuses a new enrollment');
    if ($state === 'consumed') cp_check($stored['consumed_at'] !== null, 'row 7 first customer enrollment consumes its grant in the transaction');
    if ($state === 'revoked') cp_check($stored['revoked_at'] !== null, 'row 7 revoked grant retains its revocation');
    if ($state === 'expired') cp_check((int)$stored['is_active'] === 1 && $result === $generic, 'row 7 expiry of the grant alone blocks the active key');
}

// Hold the actual tenant lock and observe the request waiting at the canonical re-read.
foreach (['key expiry'=>5,'tenant suspension'=>8] as $change=>$rowNumber) {
    $resetWindow();
    [$id,,$token] = $newKey();
    $p->beginTransaction();
    $socket = null;
    try {
        $p->query('SELECT id FROM tenants WHERE id=1 FOR UPDATE')->fetch();
        $socket = stream_socket_client('tcp://'.$address, $errno, $msg, 5);
        if (!$socket) throw new RuntimeException('Missing race fixture socket');
        stream_set_timeout($socket,12);
        $device = $uuid(5130+$rowNumber);
        $payload = json_encode(['enroll_token'=>$token,'agent_uid'=>$device]+$stop+$body, JSON_THROW_ON_ERROR);
        fwrite($socket,"POST /api/enroll_exchange.php HTTP/1.0\r\nHost: $address\r\nContent-Type: application/json\r\nContent-Length: ".strlen($payload)."\r\n\r\n".$payload);
        $waiting = false;
        for ($until=microtime(true)+8; microtime(true)<$until && !$waiting; usleep(10000)) {
            foreach ($p->query('SHOW FULL PROCESSLIST')->fetchAll() as $process) {
                $process = array_change_key_case($process);
                if ($process['db'] === $schema && preg_match('/^SELECT status FROM tenants WHERE id = .+ FOR UPDATE$/i',(string)$process['info'])) $waiting = true;
            }
        }
        cp_check($waiting,"row $rowNumber exchange reached the canonical tenant lock");
        if ($rowNumber === 5) $p->prepare("UPDATE enrollment_keys SET expires_at='2000-01-01' WHERE id=?")->execute([$id]);
        else $p->exec("UPDATE tenants SET status='suspended' WHERE id=1");
        $p->commit();
        [$head,$wire] = explode("\r\n\r\n",stream_get_contents($socket),2);
        cp_check($parse(explode("\r\n",$head),$wire) === $generic && $agent($device) === null
            && $refusal($device)['reason'] === ($rowNumber === 5 ? 'expired_key' : 'tenant_not_active'),
            "row $rowNumber $change between lookup and lock refuses without issuing a bearer");
    } finally {
        if ($p->inTransaction()) $p->rollBack();
        if (is_resource($socket)) fclose($socket);
    }
}
