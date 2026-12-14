<?php
/** Real enrollment requests in the disposable enroll_exchange_mysql_test.php schema. */
declare(strict_types=1);
if (PHP_SAPI !== 'cli' || !isset($post, $resetWindow, $accepted)) exit(2);

$resetWindow();
[$keyId, $key, $exchangeToken] = $newKey();
$linuxUid = 'ab'.substr($uuid(5150), 2);
$linuxFields = ['agent_uid'=>$linuxUid, 'os_name'=>'Linux', 'agent_version'=>'0.3.0'];
$current = $accepted($post(false, $key, ['agent_version'=>'0.2.4'] + $linuxFields), $linuxUid, 1, 10);
$next = bin2hex(random_bytes(32));
$proposal = hash('sha256', $next);
$bind = ['rotation_token_sha256'=>$proposal, 'hostname'=>$current, 'os_version'=>$key] + $linuxFields;
$notRotation = $error(403, 'not_rotation');
$invalid = $error(400, 'Invalid rotation request');
$uses = static fn(): int => (int)$one('SELECT use_count FROM enrollment_keys WHERE id=?', $keyId)['use_count'];
$audits = static fn(): array => $p->query('SELECT tenant_id,agent_id,action,detail FROM audit_log ORDER BY id')->fetchAll();
$checkRefusal = static function (array $row, int $tenant, int $computer, string $reason): void {
    cp_check($row['action'] === 'token_rotation_refused' && (int)$row['tenant_id'] === $tenant
        && (int)$row['agent_id'] === $computer && $row['detail'] === 'reason='.$reason,
        'a proven refusal records '.$reason.' on its own computer');
};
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
$p->prepare("UPDATE agents SET site='Lab', tags='test', display_name='Fixture', capabilities_json=JSON_ARRAY('native_jobs_linux')
    WHERE tenant_id=1 AND agent_uid=?")->execute([$linuxUid]);
$before = $agent($linuxUid);
$id = (int)$before['id'];
copy(__DIR__.'/../public/api/jobs.php', $root.'/public/api/jobs.php');
$p->exec("CREATE TABLE jobs(id INT PRIMARY KEY AUTO_INCREMENT, agent_id INT, job_type VARCHAR(32), payload TEXT,
    status VARCHAR(20) DEFAULT 'queued', picked_at DATETIME NULL, finished_at DATETIME NULL, output TEXT) ENGINE=InnoDB");
$diagnostics = '{"schema":"milepost.native_job.v1","operation":"diagnostics","args":{},"timeout_seconds":60}';
$p->prepare("INSERT INTO jobs(agent_id,job_type,payload) VALUES (?, 'linux_operation', ?), (?, 'linux_operation', ?)")
    ->execute([$id, $diagnostics, $id, $diagnostics]);
$linuxJobs = $p->query('SELECT id FROM jobs ORDER BY id')->fetchAll(PDO::FETCH_COLUMN);
$success = static fn(string $result, ?int $computer = null): array => [200, json_encode(['ok'=>true, 'token'=>'', 'agent_id'=>$computer ?? $id,
    'rotation'=>$result, 'heartbeat_secs'=>60]), []];
$oneRow = static fn(): bool => (int)$one('SELECT COUNT(*) AS n FROM agents WHERE agent_uid=?', $linuxUid)['n'] === 1;
$raw = substr(json_encode(['enrollment_key'=>$key] + $linuxFields, JSON_THROW_ON_ERROR), 0, -1);
$validField = ',"rotation_token_sha256":"'.hash('sha256', $current).'"';
$nullField = ',"rotation_token_sha256":null';
foreach ([[$validField.$nullField, $invalid], [$nullField.$validField, $success('already')]] as [$fields, $expected]) {
    cp_check($post(false, $key, [], $current, rawBody: $raw.$fields.'}') === $expected
        && $uses() === 1 && $audits() === [] && $agent($linuxUid) === $before && $oneRow(),
        'the last proposal wins and neither ordering permits ordinary enrollment');
}
cp_check($post(false, $key, ['rotation_token_sha256'=>hash('sha256', $current)] + $bind, $current) === $success('already')
    && $uses() === 1 && $audits() === [] && $agent($linuxUid) === $before, 'proposing the current hash is a no-op');
cp_check($post(false, $key, ['agent_uid'=>strtoupper($linuxUid)] + $bind, $current) === $success('applied') && $oneRow(),
    'bind applies to the same UID in changed case without returning a credential or adding a row');
$after = $agent($linuxUid);
$changed = array_flip(['auth_token_hash', 'agent_version', 'capabilities_json']);
cp_check(hash_equals($proposal, $after['auth_token_hash']) && $after['agent_version'] === '0.3.0'
    && json_decode($after['capabilities_json'], true) === ['token_rotated_v2', 'key_changed']
    && array_diff_key($before, $changed) === array_diff_key($after, $changed), 'only token hash, version and capabilities change');
$pollContext = stream_context_create(['http'=>['header'=>['Authorization: Bearer '.$next], 'follow_location'=>0, 'timeout'=>10]]);
$pollWire = file_get_contents('http://'.$address.'/api/jobs.php', false, $pollContext);
[$pollStatus, $pollBody] = $parse($http_response_header, $pollWire);
cp_check($pollStatus === 200 && json_decode($pollBody, true, 16, JSON_THROW_ON_ERROR) === ['ok'=>true, 'job'=>null]
    && (int)$one("SELECT COUNT(*) AS n FROM jobs WHERE agent_id=? AND status='queued' AND picked_at IS NULL AND finished_at IS NULL", $id)['n'] === 2
    && !in_array('job_contract_refuse', array_column($audits(), 'action'), true),
    'Linux rotate-only poll before check-in preserves both queued operations without refusal');
$written = $audits();
cp_check($uses() === 2 && array_column($written, 'action') === ['enroll_reattach', 'enrollment_receipt']
    && str_ends_with($written[0]['detail'], ' rotated=yes') && $written[1]['detail'] === "v1 key=$keyId client=10"
    && array_map('intval', array_column($written, 'tenant_id')) === [1, 1]
    && array_map('intval', array_column($written, 'agent_id')) === [$id, $id], 'one key use and one scoped audit pair');
cp_check($post(false, $key, ['agent_version'=>'0.3.1'] + $bind, $next) === $success('already')
    && $uses() === 2 && $audits() === $written && $agent($linuxUid) === $after, 'a retry with the new bearer makes no writes');
cp_check($post(false, $key, $bind, $current) === $notRotation && $uses() === 2 && $agent($linuxUid) === $after
    && count($audits()) === 3 && $audits()[2] === ['tenant_id'=>null, 'agent_id'=>null, 'action'=>'enroll', 'detail'=>'rejected not_rotation']
    && $refusal($linuxUid) === null,
    'the stale bearer cannot learn that the proposal is current and adds only one address refusal');

$resetWindow();
[, $otherClientKey] = $newKey(11);
[, $otherTenantKey] = $newKey(20);
$otherUid = $uuid(5151);
$other = $accepted($post(false, $otherTenantKey, ['agent_uid'=>$otherUid] + $linuxFields), $otherUid, 2, 20);
$duplicate = hash('sha256', $other);
array_push($secrets, $other, $duplicate);
$fresh = ['rotation_token_sha256'=>hash('sha256', random_bytes(32))] + $bind;
$resetWindow();
cp_check($post(false, $key, ['agent_version'=>'0.2.4'] + $fresh, $next) === $notRotation && $agent($linuxUid) === $after,
    'a rotation cannot mark an unsupported version');
$checkRefusal($audits()[0], 1, $id, 'not_rotation');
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
    $checkRefusal($audits()[4 + $archived], 1, $id, 'not_rotation');
}
$resetWindow();
$setIdentity = $p->prepare('UPDATE agents SET is_archived=?, client_id=?, os_name=? WHERE id=? AND tenant_id=1');
foreach ([[1, 10, 'Linux'], [0, null, 'Linux'], [0, 10, 'Windows 11']] as $state) {
    $setIdentity->execute([...$state, $id]);
    $prior = $agent($linuxUid);
    cp_check($post(false, $key, $fresh, $next) === $notRotation && $agent($linuxUid) === $prior,
        'a bind cannot restore, assign or change the platform of a computer');
}
$setIdentity->execute([0, 10, 'Linux', $id]);
$checkRefusal($audits()[1], 1, $id, 'customer_mismatch');
$checkRefusal($audits()[2], 1, $id, 'not_rotation');
cp_check($uses() === 2 && (int)$one('SELECT COUNT(*) AS n FROM enroll_refusals')['n'] === 0, 'refused binds never consume or park');

$resetWindow();
$refusedKeys = [
    [$oldKey, $error(403, $expired), 'expired_key'],
    [$offKey, $error(403, $bad), 'bad_key'],
    [$deletedKey, $error(403, $bad), 'bad_key'],
    [$otherClientKey, $notRotation, 'customer_mismatch'],
    [$otherTenantKey, $notRotation, 'tenant_mismatch'],
    [$restrictedKey, $generic, 'customer_enrollment_authority'],
];
foreach ($refusedKeys as [$refusedKey, $answer]) {
    cp_check($post(false, $refusedKey, $fresh) === $answer, 'unproven request gets the key or rotation refusal');
}
cp_check(count($audits()) === count($refusedKeys) && $refusal($linuxUid) === null, 'unproven refusals write one address audit each');
foreach ($audits() as $row) {
    cp_check($row['tenant_id'] === null && $row['agent_id'] === null && $row['action'] === 'enroll',
        'address accounting is independent of tenant and computer');
}
$resetWindow();
foreach ($refusedKeys as $index => [$refusedKey, $answer, $reason]) {
    cp_check($post(false, $refusedKey, $fresh, $next) === $answer && count($audits()) === $index + 1,
        'proof preserves the refusal and adds just one record');
    $checkRefusal($audits()[$index], 1, $id, $reason);
}
$recorded = $audits();
cp_check($post(false, $offKey, $fresh, $next) === $error(429, 'Too many attempts') && $audits() === $recorded
    && $refusal($linuxUid) === null && $agent($linuxUid) === $after && $uses() === 2,
    'the seventh refusal on a computer makes no write');
for ($i = 0; $i < 10; ++$i) {
    cp_check($post(false, $key, $fresh) === $notRotation, 'unproven bind counts once against the address');
}
cp_check($post(false, $key, $fresh) === $error(429, 'Too many attempts') && $refusal($linuxUid) === null
    && $post(false, $key, $bind, $next) === $success('already'), 'the address limit never blocks a valid retry');
$resetWindow();

// The intervening no-op and refusal checks preserved the held row. Complete its first check-in.
require __DIR__.'/key_change_poll_mysql_fixture.php';
copy(__DIR__.'/../public/api/heartbeat.php', $root.'/public/api/heartbeat.php');
$p->exec("ALTER TABLE agents ADD last_user VARCHAR(128), ADD public_ip VARCHAR(45), ADD local_ip VARCHAR(45),
    ADD rustdesk_id VARCHAR(32), ADD rustdesk_pass VARCHAR(128), ADD rustdesk_version VARCHAR(32), ADD isolated TINYINT DEFAULT 0");
$p->exec('CREATE TABLE users(id INT PRIMARY KEY,tenant_id INT,is_active TINYINT,role VARCHAR(20))');
$p->exec("INSERT INTO users VALUES (7,1,1,'tech')");
$p->exec('CREATE TABLE native_job_requests(job_id INT PRIMARY KEY,tenant_id INT,client_id INT,agent_id INT,requested_by INT,
    operation VARCHAR(32),payload_sha256 CHAR(64),canceled_at DATETIME NULL,created_at DATETIME,expires_at DATETIME)');
$p->prepare("INSERT INTO native_job_requests SELECT id,1,10,agent_id,7,'diagnostics',SHA2(payload,256),NULL,NOW(),NOW()+INTERVAL 30 MINUTE
    FROM jobs WHERE agent_id=?")->execute([$id]);
$linuxConfig = $config + ['native_agent_management'=>['pilot_customers'=>[['tenant_id'=>1,'client_id'=>10]]]];
file_put_contents($root.'/config/config.php', '<?php return '.var_export($linuxConfig, true).';');
$beatContext = stream_context_create(['http'=>['method'=>'POST', 'follow_location'=>0, 'timeout'=>10,
    'header'=>['Authorization: Bearer '.$next, 'Content-Type: application/json'],
    'content'=>json_encode(['agent_version'=>'0.3.0', 'capabilities'=>['native_jobs_linux']], JSON_THROW_ON_ERROR)]]);
$beatWire = file_get_contents('http://'.$address.'/api/heartbeat.php', false, $beatContext);
[$beatStatus, $beatBody] = $parse($http_response_header, $beatWire);
cp_check($beatStatus === 200 && json_decode($beatBody, true, 16, JSON_THROW_ON_ERROR)['ok'] === true
    && json_decode($agent($linuxUid)['capabilities_json'], true) === ['native_jobs_linux','token_rotated_v2'],
    'the first Linux heartbeat with the replacement key releases the hold');
$pollWire = file_get_contents('http://'.$address.'/api/jobs.php', false, $pollContext);
[$pollStatus, $pollBody] = $parse($http_response_header, $pollWire);
cp_check($pollStatus === 200 && json_decode($pollBody, true, 16, JSON_THROW_ON_ERROR) === ['ok'=>true,
    'job'=>['id'=>(int)$linuxJobs[0], 'job_type'=>'linux_operation', 'payload'=>$diagnostics]]
    && $p->query('SELECT status FROM jobs ORDER BY id')->fetchAll(PDO::FETCH_COLUMN) === ['running','queued'],
    'one Linux poll delivers the oldest operation and leaves the second queued');
file_put_contents($root.'/config/config.php', '<?php return '.var_export($config, true).';');

$deletedUid = $uuid(5153);
$deletedBearer = $accepted($post(false, $otherClientKey, ['agent_uid'=>$deletedUid] + $linuxFields), $deletedUid, 1, 11);
$secrets[] = $deletedBearer;
$p->prepare('DELETE FROM agents WHERE tenant_id=1 AND agent_uid=?')->execute([$deletedUid]);
cp_check($post(false, $otherClientKey, ['agent_uid'=>$deletedUid] + $fresh, $deletedBearer) === $notRotation
    && $agent($deletedUid) === null, 'a rotation cannot recreate a deleted computer');
$resetWindow();

// Wait for both proofs before letting the tenant lock or the proposal lock proceed.
$race = static function (array $requests, bool $sameProposal = false, ?callable $during = null)
    use ($p, $schema, $root, $scan): array {
    $worker = <<<'PHP'
$_SERVER['REQUEST_METHOD'] = 'POST';
$_SERVER['HTTP_AUTHORIZATION'] = 'Bearer ' . trim(fgets(STDIN));
$GLOBALS['__MP_CLI_INPUT'] = stream_get_contents(STDIN);
register_shutdown_function(static function () { echo "\n".http_response_code(); });
require $argv[1];
PHP;
    $children = [];
    $p->beginTransaction();
    try {
        $p->query('SELECT status FROM tenants WHERE id IN (1,2) FOR UPDATE')->fetchAll();
        foreach ($requests as [$bearer, $credential, $fields]) {
            $proc = proc_open([PHP_BINARY, '-r', $worker, $root.'/public/api/enroll.php'],
                [0=>['pipe','r'], 1=>['pipe','w'], 2=>['pipe','w']], $pipes);
            if (!is_resource($proc)) throw new RuntimeException('Cannot run enrollment fixture');
            $children[] = [$proc, $pipes[1], $pipes[2]];
            fwrite($pipes[0], $bearer."\n".json_encode(['enrollment_key'=>$credential] + $fields, JSON_THROW_ON_ERROR));
            fclose($pipes[0]);
        }
        for ($until = microtime(true) + 8; microtime(true) < $until; usleep(10000)) {
            $tenants = $claims = 0;
            foreach ($p->query('SHOW FULL PROCESSLIST')->fetchAll() as $process) {
                $process = array_change_key_case($process);
                if ($process['db'] !== $schema) continue;
                $sql = (string)$process['info'];
                if (preg_match('/^SELECT status FROM tenants WHERE id = .+ FOR UPDATE$/i', $sql)) ++$tenants;
                if (str_starts_with($sql, 'SELECT GET_LOCK(') && str_contains($sql, '/enroll-rotation/')) ++$claims;
            }
            if ($tenants + $claims === count($requests) && $claims === (int)$sameProposal) break;
        }
        cp_check($tenants === count($requests) - (int)$sameProposal && $claims === (int)$sameProposal,
            'each enrollment reached its expected lock');
        if ($during !== null) $during();
        $p->commit();
    } finally {
        if ($p->inTransaction()) $p->rollBack();
        $answers = [];
        foreach ($children as [$proc, $out, $err]) {
            $wire = stream_get_contents($out);
            $errors = stream_get_contents($err);
            fclose($out); fclose($err);
            cp_check(proc_close($proc) === 0 && $errors === '', 'enrollment child completed cleanly');
            $scan($wire);
            [$body, $status] = explode("\n", $wire, 2);
            $answers[] = [(int)$status, $body, []];
        }
    }
    return $answers;
};
$newProposal = static function () use (&$secrets, $linuxFields): array {
    $token = bin2hex(random_bytes(32));
    $hash = hash('sha256', $token);
    array_push($secrets, $token, $hash);
    return [$token, ['rotation_token_sha256'=>$hash] + $linuxFields];
};
$loser = static function () use ($audits): array {
    $rows = array_values(array_filter($audits(), static fn($row) => $row['action'] === 'token_rotation_refused'));
    cp_check(count($rows) === 1, 'exactly one proven request lost the race');
    return $rows[0];
};

$choices = [$newProposal(), $newProposal()];
$answers = $race([[$next, $key, $choices[0][1]], [$next, $key, $choices[1][1]]]);
$winner = array_search($success('applied'), $answers, true);
cp_check($winner !== false && $answers[1 - $winner] === $notRotation && $uses() === 3
    && hash_equals($choices[$winner][1]['rotation_token_sha256'], $agent($linuxUid)['auth_token_hash']),
    'only the winning rotation changes the token');
$checkRefusal($loser(), 1, $id, 'state_changed');
$resetWindow();

[$sameToken, $same] = $newProposal();
$request = [$choices[$winner][0], $key, $same];
$answers = $race([$request, $request], true);
$winner = array_search($success('applied'), $answers, true);
cp_check($winner !== false && $answers[1 - $winner] === $notRotation && $uses() === 4 && $oneRow(),
    'parallel copies with the old bearer apply once');
$checkRefusal($loser(), 1, $id, 'state_changed');
$written = $audits();
cp_check($post(false, $key, $same, $sameToken) === $success('already') && $audits() === $written && $uses() === 4,
    'the new bearer confirms the parallel proposal without another write');
$resetWindow();

$p->prepare('UPDATE agents SET is_archived=0 WHERE tenant_id=2 AND agent_uid=?')->execute([$otherUid]);
$otherId = (int)$agent($otherUid)['id'];
[$sharedToken, $shared] = $newProposal();
$answers = $race([[$sameToken, $key, $shared], [$other, $otherTenantKey, ['agent_uid'=>$otherUid] + $shared]], true);
$losingIndex = array_search($notRotation, $answers, true);
cp_check($losingIndex !== false, 'one tenant refuses the shared proposal');
$winner = 1 - $losingIndex;
$expected = $success('applied', [$id, $otherId][$winner]);
cp_check($answers[$winner] === $expected && (int)$one('SELECT COUNT(*) AS n FROM agents WHERE auth_token_hash=?',
    $shared['rotation_token_sha256'])['n'] === 1 && hash_equals($agent($linuxUid)['auth_token_hash'],
    $winner === 0 ? $shared['rotation_token_sha256'] : $same['rotation_token_sha256'])
    && hash_equals($agent($otherUid)['auth_token_hash'], $winner === 1 ? $shared['rotation_token_sha256'] : $duplicate),
    'only one tenant acquires the proposed hash and the losing computer keeps its token');
$checkRefusal($loser(), $losingIndex + 1, [$id, $otherId][$losingIndex], 'not_rotation');
$resetWindow();

$active = $winner === 0 ? $sharedToken : $sameToken;
[, $proposed] = $newProposal();
$count = $uses();
$answers = $race([[$active, $key, $proposed], [$active, $key, ['hostname'=>'Reattached'] + $linuxFields]]);
$ordinary = $accepted($answers[1], $linuxUid, 1, 10);
$secrets[] = $ordinary;
$applied = $answers[0] === $success('applied');
cp_check(($applied || $answers[0] === $notRotation) && $uses() === $count + 1 + (int)$applied && $oneRow()
    && (int)$agent($linuxUid)['id'] === $id && $agent($linuxUid)['hostname'] === 'Reattached'
    && (int)$agent($linuxUid)['is_archived'] === 0, 'ordinary re-enrollment owns the final bearer and the same row');
if (!$applied) $checkRefusal($loser(), 1, $id, 'state_changed');
$resetWindow();

$prior = $agent($linuxUid);
$count = $uses();
$answers = $race([[$ordinary, $key, $proposed]], false, static function () use ($p, $id): void {
    $p->prepare('UPDATE agents SET is_archived=1 WHERE tenant_id=1 AND id=?')->execute([$id]);
});
$archived = $agent($linuxUid);
cp_check($answers === [$notRotation] && $oneRow() && $uses() === $count && (int)$archived['is_archived'] === 1
    && $archived === array_replace($prior, ['is_archived'=>$archived['is_archived']]),
    'an archive between proof and lock changes only the archive flag');
$checkRefusal($loser(), 1, $id, 'state_changed');
$resetWindow();
