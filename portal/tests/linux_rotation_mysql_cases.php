<?php
/** Real enrollment requests in the disposable enroll_exchange_mysql_test.php schema. */
declare(strict_types=1);
if (PHP_SAPI !== 'cli' || !isset($post, $resetWindow, $accepted)) exit(2);

$resetWindow();
[$keyId, $key, $exchangeToken] = $newKey();
$linuxUid = $uuid(5150);
$linuxFields = ['agent_uid'=>$linuxUid, 'os_name'=>'Linux', 'agent_version'=>'0.3.0'];
$current = $accepted($post(false, $key, ['agent_version'=>'0.2.4'] + $linuxFields), $linuxUid, 1, 10);
$next = bin2hex(random_bytes(32));
$proposal = hash('sha256', $next);
$bind = ['rotation_token_sha256'=>$proposal, 'hostname'=>$current, 'os_version'=>$key] + $linuxFields;
$notRotation = $error(403, 'not_rotation');
$invalid = $error(400, 'Invalid rotation request');
$uses = static fn(): int => (int)$one('SELECT use_count FROM enrollment_keys WHERE id=?', $keyId)['use_count'];
$audits = static fn(): array => $p->query('SELECT tenant_id,agent_id,action,detail FROM audit_log ORDER BY id')->fetchAll();
array_push($secrets, $current, hash('sha256', $current), $next, $proposal);
$resetWindow();

foreach ([null, false, [], 0, '', str_repeat('A', 64), str_repeat('a', 63), $proposal."\n"] as $badHash) {
    cp_check($post(false, $offKey, ['rotation_token_sha256'=>$badHash] + $bind, $current) === $invalid,
        'a malformed proposal is rejected before key resolution');
}
foreach (['Windows 11', 'macOS', 'Windows Linux', '', null] as $os) {
    cp_check($post(false, $key, ['os_name'=>$os] + $bind, $current) === $invalid, 'only Linux can propose a hash');
}
cp_check($post(true, $exchangeToken, $bind, $current)[0] === 400 && $audits() === [] && $uses() === 1,
    'invalid proposals cannot reach enrollment or create audit records');
[$restrictedId, $restrictedKey] = $newKey();
$p->prepare("UPDATE enrollment_keys SET label='Customer portal fixture' WHERE id=? AND client_id=10")->execute([$restrictedId]);
foreach ([null, $current] as $bearer) {
    cp_check($post(false, $offKey, $bind, $bearer) === $error(403, $bad)
        && $post(false, $oldKey, $bind, $bearer) === $error(403, $expired)
        && $post(false, $restrictedKey, $bind, $bearer) === $generic, 'key refusals reveal no bearer match');
}

$resetWindow();
$p->prepare("UPDATE agents SET site='Lab', tags='test', display_name='Fixture' WHERE tenant_id=1 AND agent_uid=?")->execute([$linuxUid]);
$before = $agent($linuxUid);
$id = (int)$before['id'];
$success = static fn(string $result): array => [200, json_encode(['ok'=>true, 'token'=>'', 'agent_id'=>$id,
    'rotation'=>$result, 'heartbeat_secs'=>60]), []];
cp_check($post(false, $key, $bind, $current) === $success('applied'), 'bind applies without returning a credential');
$after = $agent($linuxUid);
$changed = array_flip(['auth_token_hash', 'agent_version', 'capabilities_json']);
cp_check(hash_equals($proposal, $after['auth_token_hash']) && $after['agent_version'] === '0.3.0'
    && json_decode($after['capabilities_json'], true) === ['token_rotated_v2']
    && array_diff_key($before, $changed) === array_diff_key($after, $changed), 'only token hash, version and capabilities change');
$written = $audits();
cp_check($uses() === 2 && array_column($written, 'action') === ['enroll_reattach', 'enrollment_receipt']
    && str_ends_with($written[0]['detail'], ' rotated=yes') && $written[1]['detail'] === "v1 key=$keyId client=10"
    && array_map('intval', array_column($written, 'tenant_id')) === [1, 1]
    && array_map('intval', array_column($written, 'agent_id')) === [$id, $id], 'one key use and one scoped audit pair');
cp_check($post(false, $key, ['agent_version'=>'0.3.1'] + $bind, $next) === $success('already')
    && $uses() === 2 && $audits() === $written && $agent($linuxUid) === $after, 'a retry with the new bearer makes no writes');
cp_check($post(false, $key, $bind, $current) === $notRotation && $uses() === 2 && $agent($linuxUid) === $after
    && count($audits()) === 3 && $audits()[2]['detail'] === 'rejected not_rotation' && $refusal($linuxUid) === null,
    'the stale bearer cannot learn that the proposal is current and adds only one address refusal');

$resetWindow();
[, $otherClientKey] = $newKey(11);
[, $otherTenantKey] = $newKey(20);
$otherUid = $uuid(5151);
$other = $accepted($post(false, $otherTenantKey, ['agent_uid'=>$otherUid] + $linuxFields), $otherUid, 2, 20);
$duplicate = hash('sha256', $other);
array_push($secrets, $other, $duplicate);
$fresh = ['rotation_token_sha256'=>hash('sha256', random_bytes(32))] + $bind;
cp_check($post(false, $key, ['agent_version'=>'0.2.4'] + $fresh, $next) === $notRotation && $agent($linuxUid) === $after,
    'a rotation cannot mark an unsupported version');
foreach ([$otherClientKey, $otherTenantKey] as $wrongKey) {
    cp_check($post(false, $wrongKey, $fresh, $next) === $notRotation && $agent($linuxUid) === $after,
        'a current bearer cannot bind with another client or tenant key');
}
$unknown = $uuid(5152);
cp_check($post(false, $key, ['agent_uid'=>$unknown] + $fresh, $next) === $notRotation && $agent($unknown) === null,
    'an unknown UID is never inserted');
foreach ([0, 1] as $archived) {
    $p->prepare('UPDATE agents SET is_archived=? WHERE agent_uid=? AND tenant_id=2')->execute([$archived, $otherUid]);
    cp_check($post(false, $key, ['rotation_token_sha256'=>$duplicate] + $bind, $next) === $notRotation
        && $agent($linuxUid) === $after, 'a hash on another tenant row is reserved even after archive');
}
$setIdentity = $p->prepare('UPDATE agents SET is_archived=?, client_id=?, os_name=? WHERE id=? AND tenant_id=1');
foreach ([[1, 10, 'Linux'], [0, null, 'Linux'], [0, 10, 'Windows 11']] as $state) {
    $setIdentity->execute([...$state, $id]);
    $prior = $agent($linuxUid);
    cp_check($post(false, $key, $fresh, $next) === $notRotation && $agent($linuxUid) === $prior,
        'a bind cannot restore, assign or change the platform of a computer');
}
$setIdentity->execute([0, 10, 'Linux', $id]);
cp_check($uses() === 2 && (int)$one('SELECT COUNT(*) AS n FROM enroll_refusals')['n'] === 0, 'refused binds never consume or park');

$resetWindow();
for ($i = 0; $i < 10; ++$i) {
    cp_check($post(false, $key, $fresh) === $notRotation, 'unproven bind counts once against the address');
}
cp_check($post(false, $key, $fresh) === $error(429, 'Too many attempts') && $refusal($linuxUid) === null
    && $post(false, $key, $bind, $next) === $success('already'), 'the address limit never blocks a valid retry');
$resetWindow();

// Hold the tenant until both requests have verified the same old bearer.
$worker = <<<'PHP'
$_SERVER['REQUEST_METHOD'] = 'POST';
$_SERVER['HTTP_AUTHORIZATION'] = 'Bearer ' . trim(fgets(STDIN));
$GLOBALS['__MP_CLI_INPUT'] = stream_get_contents(STDIN);
require $argv[1];
PHP;
$children = [];
$hashes = [];
$p->beginTransaction();
try {
    $p->query('SELECT status FROM tenants WHERE id=1 FOR UPDATE')->fetch();
    for ($i = 0; $i < 2; $i++) {
        $hashes[$i] = hash('sha256', random_bytes(32));
        $secrets[] = $hashes[$i];
        $proc = proc_open([PHP_BINARY, '-r', $worker, $root.'/public/api/enroll.php'],
            [0=>['pipe','r'], 1=>['pipe','w'], 2=>['pipe','w']], $pipes);
        if (!is_resource($proc)) throw new RuntimeException('Cannot run enrollment fixture');
        $children[] = [$proc, $pipes[1], $pipes[2]];
        fwrite($pipes[0], $next."\n".json_encode(['enrollment_key'=>$key, 'rotation_token_sha256'=>$hashes[$i]] + $linuxFields));
        fclose($pipes[0]);
    }
    for ($until = microtime(true) + 8; microtime(true) < $until; usleep(20000)) {
        $waiting = 0;
        foreach ($p->query('SHOW FULL PROCESSLIST')->fetchAll() as $process) {
            $process = array_change_key_case($process);
            if ($process['db'] === $schema && preg_match('/^SELECT status FROM tenants WHERE id = .+ FOR UPDATE$/i', (string)$process['info'])) ++$waiting;
        }
        if ($waiting === 2) break;
    }
    cp_check($waiting === 2, 'both proven rotations reached the tenant lock');
    $p->commit();
} finally {
    if ($p->inTransaction()) $p->rollBack();
    $answers = [];
    foreach ($children as [$proc, $out, $err]) {
        $answers[] = stream_get_contents($out);
        $errors = stream_get_contents($err);
        fclose($out); fclose($err);
        cp_check(proc_close($proc) === 0 && $errors === '', 'rotation child completed cleanly');
    }
}
$winner = array_search($success('applied')[1], $answers, true);
cp_check($winner !== false && $answers[1 - $winner] === $notRotation[1] && $uses() === 3
    && hash_equals($hashes[$winner], $agent($linuxUid)['auth_token_hash']), 'only the winning rotation changes the token');
$resetWindow();
