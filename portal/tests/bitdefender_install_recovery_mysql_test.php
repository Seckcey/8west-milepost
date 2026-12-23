<?php
/**
 * One approved installation, one job, one installer link: the real poll, link, report, page and
 * background check of two tenants in a disposable portal. The Gateway is a local fake that logs
 * every call. The simulated agent follows the real one step by step, and the installer it starts keeps
 * its own count, apart from the code that hands out links.
 */
declare(strict_types=1);
require_once __DIR__ . '/computer_read_mysql_fixture.php';
require_once __DIR__ . '/bitdefender_form_fixture.php';
$gateway = ['enabled' => true, 'base_url' => 'https://gateway.example.invalid', 'tenant_slugs' => ['8west'],
    'key_id' => 'reader', 'hmac_secret' => bin2hex(random_bytes(32)), 'customer_companies_enabled' => true,
    'customer_tenant_slugs' => ['8west'], 'deploy_enabled' => true, 'deploy_key_id' => 'deployer',
    'deploy_hmac_secret' => bin2hex(random_bytes(32))];
[$pdo, $app] = computer_test_portal(['bitdefender'], ['security_gateway' => $gateway]);
foreach (['jobs', 'bd_install'] as $api) core_test_put("$app/public/api/$api.php", file_get_contents(__DIR__ . "/../public/api/$api.php"));
foreach (['2026-07-01_phase2_alerting.sql', '2026-07-03_phase4_scripts_automations.sql', '2026-07-29_phase6a_script_signal.sql',
    '2026-08-21_self_healing_v2.sql', '2026-09-11_bitdefender_deployments.sql', '2026-09-14_bitdefender_customer_deployments.sql'] as $migration) {
    mp_test_execute_sql_file($pdo, mp_test_migration($migration));
}
// Counts committed deliveries, whichever code writes them.
$pdo->exec('CREATE TABLE test_deliveries(deployment_id BIGINT UNSIGNED)');
$pdo->exec('CREATE TRIGGER test_delivery AFTER UPDATE ON bitdefender_deployments FOR EACH ROW
    INSERT INTO test_deliveries SELECT NEW.id FROM DUAL WHERE NOT (NEW.link_delivered_at <=> OLD.link_delivered_at) AND NEW.link_delivered_at IS NOT NULL AND @test_ageing IS NULL');
$recoveryMigration = mp_test_migration('2026-12-22_bitdefender_install_recovery.sql');
$pdo->exec('ALTER TABLE automations ADD tenant_id INT UNSIGNED DEFAULT 1');
$pdo->exec('ALTER TABLE agents ADD site_id INT UNSIGNED, ADD group_id INT UNSIGNED, ADD isolated TINYINT DEFAULT 0');
$pdo->exec("ALTER TABLE jobs ADD queued_at DATETIME, ADD delivered_via VARCHAR(16) NOT NULL DEFAULT 'poll', ADD tool_action_id VARCHAR(64)");
$pdo->exec('ALTER TABLE clients ADD suite_customer_id CHAR(36)');
$pdo->exec('CREATE TABLE agent_metric_samples(agent_id INT, metric_key VARCHAR(64), instance VARCHAR(64), value DOUBLE, sampled_at DATETIME)');
$customerId = '01234567-89ab-4def-8123-456789abcdef';
$pdo->prepare('UPDATE clients SET suite_customer_id=? WHERE id=1')->execute([$customerId]);
$pdo->exec("INSERT INTO clients(id,tenant_id,name,suite_customer_id) VALUES(3,1,'Three','11234567-89ab-4def-8123-456789abcdef')");
$tokens = [];
$newAgent = $pdo->prepare("INSERT INTO agents(id,tenant_id,client_id,agent_uid,auth_token_hash,hostname,os_name,agent_version,capabilities_json,last_seen_at)
    VALUES(?,?,?,UUID(),?,?,'Windows 11','1.32.0',JSON_ARRAY('bitdefender_install','powershell_jobs'),UTC_TIMESTAMP())");
foreach (range(10, 138) as $id) {
    $tokens[$id] = bin2hex(random_bytes(32));
    $newAgent->execute([$id, $id === 70 ? 2 : 1, $id === 70 ? 2 : 1, hash('sha256', $tokens[$id]), "Sample-$id"]);
}

/* ── The fake Gateway, shared by this process and the HTTP server ── */
$path = "$app/lib/security_gateway.php";
core_test_put($path, str_replace('function mp_security_gateway_transport(', 'function unused_mp_security_gateway_transport(', file_get_contents($path), $count));
ft_same(1, $count, 'Gateway transport replaced');
core_test_put("$app/fake_gateway.php", <<<'PHP'
<?php
function mp_security_gateway_transport(string $url, array $headers, int $timeout, int $max, string $method, string $body): array
{
    $g = json_decode(file_get_contents(__DIR__ . '/gateway.json'), true, 64, JSON_THROW_ON_ERROR);
    // Another client with a Bitdefender company of its own, when a case provides one.
    if (isset($g['second']) && str_contains($url, $g['second']['binding']['customer_id'])) $g = $g['second'] + $g;
    $route = str_ends_with($url, '/installation-link') ? 'link' : basename($url);
    file_put_contents(__DIR__ . '/gateway.log', json_encode([$route, $method, $body]) . "\n", FILE_APPEND);
    $fail = static fn(int $status, ?string $reason): array => ['status' => $status, 'error' => '',
        'body' => json_encode(['error' => ['message' => 'refused'] + ($reason === null || $g['old'] ? [] : ['reason' => $reason])])];
    // Each queued failure answers one call of its route: [status, reason].
    $once = __DIR__ . "/once-$route";
    if (is_file($once)) { $f = json_decode(file_get_contents($once), true); unlink($once); return $fail(...$f); }
    if (isset($g['fail'][$route])) return $fail(...$g['fail'][$route]);
    // Seconds until this route answers. The caller stops waiting at its own limit, as the real one does.
    $slow = $g['slow'][$route] ?? 0;
    sleep(min($slow, $timeout));
    if ($slow > $timeout) return ['status' => 0, 'error' => 'timeout', 'body' => ''];
    // The account's own company, when a case provides it.
    if (($g['account']['down'] ?? false) && !str_contains($url, '/customers/') && (isset($g['account']['details'][$route]) || in_array($route, ['summary', 'endpoints'], true))) return $fail(504, null);
    if (isset($g['account']['details'][$route])) return ['status' => 200, 'error' => '', 'body' => json_encode(['endpoint' => $g['account']['details'][$route]])];
    if (isset($g['account']) && !str_contains($url, '/customers/') && in_array($route, ['summary', 'endpoints'], true)) {
        if ($route === 'endpoints') return ['status' => 200, 'error' => '', 'body' => json_encode(['items' => $g['account']['items'], 'count' => count($g['account']['items']), 'limit' => MP_SECURITY_GATEWAY_MAX_ENDPOINTS])];
        $component = ['state' => 'complete'];
        return ['status' => 200, 'error' => '', 'body' => json_encode(['tenant_id' => '8west', 'provider' => 'bitdefender', 'configured' => true, 'enabled' => $g['account']['enabled'] ?? true,
            'endpoint_status' => ['state' => $g['account']['status'] ?? 'complete'], 'incident_status' => $component, 'usage_status' => $component, 'last_source_mode' => $g['account']['mode'],
            'last_sync_at' => $g['account']['at'], 'sync_health' => ['scheduler_enabled' => $g['account']['scheduled'] ?? true, 'in_progress' => $g['account']['syncing'] ?? false, 'consecutive_failures' => 0, 'stale_after_seconds' => 3600,
                'last_success_at' => $g['account']['at']], 'license_evidence' => ['state' => 'unknown', 'edr_available' => 'unknown',
                'mdr_service_state' => 'unknown', 'mdr_company_enrollment_state' => 'unknown'], 'usage_by_product' => (object)[], 'usage_month' => '',
            'endpoint_count' => $g['account']['count'] ?? count($g['account']['items']), 'agent_current_count' => 0, 'attention_count' => 0, 'stale_count' => 0, 'active_incident_count' => 0, 'secure_plan_usage' => 0,
            'minimum_endpoint_commitment' => 0])];
    }
    if ($route === 'packages' && isset($g['account']['packages']) && !str_contains($url, '/customers/')) return ['status' => 200, 'error' => '', 'body' => json_encode(['items' => $g['account']['packages']])];
    if ($route === 'customer-companies' && isset($g['companies'])) return ['status' => 200, 'error' => '', 'body' => json_encode($g['companies'])];
    // Only the first client has a Bitdefender company, unless a case says otherwise.
    if (!str_contains($url, $g['binding']['customer_id'])) return $fail(409, 'not_mapped');
    $envelope = ($route === 'endpoints' ? $g['report'] ?? [] : []) + ['binding' => $g['binding'], 'source_mode' => 'live', 'observed_at' => gmdate('c')];
    if ($method === 'GET' && in_array($route, ['packages', 'endpoints'], true)) {
        $items = array_map(static fn(array $item): array => ['observed_at' => gmdate('c')] + $item, $g[$route]);
        return ['status' => 200, 'error' => '', 'body' => json_encode($envelope + ['items' => $items])];
    }
    if ($route !== 'link' || $method !== 'POST') return $fail(404, null);
    $request = json_decode($body, true, 16, JSON_THROW_ON_ERROR);
    if (isset($request['workflow']) && ($g['old'] || $request['workflow'] !== 'staff_install')) return $fail(400, null);
    // The Gateway fingerprints a request: one idempotency key, one body.
    $key = __DIR__ . '/gateway-key-' . hash('sha256', $request['idempotency_key']);
    if (is_file($key) && file_get_contents($key) !== $body) return $fail(409, 'conflict');
    file_put_contents($key, $body);
    if ($g['lose_answer'] ?? false) return ['status' => 0, 'error' => 'timeout', 'body' => ''];
    return ['status' => 200, 'error' => '', 'body' => json_encode(['binding' => $g['binding'],
        'package' => ['observed_at' => gmdate('c')] + $g['packages'][0], 'installation_link' => $g['link']])];
}
PHP);
require_once "$app/fake_gateway.php";
require_once "$app/lib/bitdefender_reconcile_worker.php";
require_once "$app/lib/bitdefender_link_exchange.php";
require_once "$app/lib/bitdefender_workspace.php";
$binding = ['tenant' => '8west', 'customer_id' => $customerId, 'company_ref' => 'cmp_' . str_repeat('a', 32), 'mapping_revision' => 1];
$modules = array_fill_keys(array_keys(mp_bd_workspace_module_labels()), 'disabled');
$modules['antimalware'] = $modules['edr_sensor'] = 'enabled';
$wirePackage = ['package_ref' => 'pkg_' . str_repeat('a', 32), 'name' => 'Sample AV and EDR', 'description' => 'Fixture', 'platform' => 'windows',
    'modules' => $modules, 'removes_competitors' => 'unknown', 'warnings' => [], 'facts_hash' => str_repeat('a', 64)];
$package = bd_customer_package($wirePackage + ['observed_at' => gmdate('c')]);
// Milepost refuses a package read more than 15 minutes ago, and this file takes longer than that on a busy machine.
$fresh = static fn(): array => array_replace($package, ['observed_at' => gmdate('c')]);
$link = 'https://download.example.invalid/private-fixture-link';
$endpoint = static fn(string $letter, string $name, array $over = []): array => array_replace(['tenant_id' => '8west', 'provider' => 'bitdefender',
    'endpoint_ref' => 'ep_' . str_repeat($letter, 32), 'name' => $name, 'fqdn' => strtolower($name) . '.example.invalid', 'machine_type' => 'computer',
    'milepost_linked' => false, 'milepost_agent_id' => null, 'detail_state' => 'complete', 'protection_state' => 'agent_current',
    'policy' => ['state' => 'applied'], 'security_agent' => ['product_version' => '8.test', 'signatures_outdated' => 'no'], 'modules' => $modules,
    'license_state' => 'unknown', 'product_outdated' => false, 'online_state' => 'online', 'malware' => ['detected_last_24h' => 'no', 'infected' => 'no']], $over);
$healthy = ['old' => false, 'binding' => $binding, 'packages' => [$wirePackage], 'endpoints' => [], 'link' => $link, 'fail' => []];
$gatewayIs = static function (array $over = []) use ($app, $healthy): void {
    core_test_put("$app/gateway.json", json_encode(array_replace($healthy, $over), JSON_THROW_ON_ERROR));
};
$calls = static function (?string $route = null) use ($app): array {
    $lines = is_file("$app/gateway.log") ? file("$app/gateway.log", FILE_IGNORE_NEW_LINES) : [];
    $all = array_map(static fn(string $line): array => json_decode($line, true), $lines);
    return $route === null ? $all : array_values(array_filter($all, static fn(array $call): bool => $call[0] === $route));
};
$gatewayIs();

/* ── The portal and the simulated agent ── */
$raw = cfg('security_gateway');
$admin = ['id' => 1, 'role' => 'admin'];
$tech = ['id' => 3, 'role' => 'tech'];
$_SESSION = [];
tenant_bind(1);
$row = static fn(string $sql, array $args = []): ?array => li_test_row($pdo, $sql, $args);
$one = static fn(string $sql, array $args = []): mixed => ($found = li_test_row($pdo, $sql, $args)) === null ? null : reset($found);
$agentRow = static fn(int $id): array => $row('SELECT * FROM agents WHERE id=?', [$id]);
$record = static fn(int $id): array => $row('SELECT * FROM bitdefender_deployments WHERE id=?', [$id]);
$exchange = static fn(int $id): ?array => $row('SELECT * FROM bitdefender_install_exchanges WHERE deployment_id=?', [$id]);
$is = static function (int $id, string $state, string $reason, string $label) use ($record): void {
    $r = $record($id);
    ft_same([$state, $reason], [$r['state'], $r['state_reason']], $label);
};
/** What a review of this computer rests on while Bitdefender lists nothing with its name. */
$reviewed = static fn(int $agent, array $refs = []): array => bd_match_evidence($pdo, $agentRow($agent), $binding['company_ref'], $refs);
$create = static function (int $agent, array $user = ['id' => 3]) use ($pdo, $fresh, $binding, $reviewed): array {
    return bd_deploy_create($pdo, $agent, $fresh(), $user['id'], 'bdc-' . bin2hex(random_bytes(16)), 'corr-' . bin2hex(random_bytes(16)),
        ['binding' => $binding, 'client_id' => 1, 'evidence' => $reviewed($agent)]);
};
$poll = static function (int $agent): ?array {
    [$status, $wire] = ft_test_http('jobs.php', $agent);
    ft_same(200, $status, "poll $agent");
    return json_decode($wire, true, 16, JSON_THROW_ON_ERROR)['job'];
};
$deliveries = [];
/** Only the request for the link. */
$ask = static function (int $agent, int $job, string $ticket) use (&$deliveries, $link): int {
    [$status, $wire] = ft_test_http('bd_install.php', $agent, json_encode(['job_id' => $job, 'action' => 'link', 'ticket' => $ticket]), ['Content-Type: application/json']);
    if ($status === 200) {
        ft_same($link, json_decode($wire, true)['installation_link'], 'the agent received the private link');
        $deliveries[$job] = ($deliveries[$job] ?? 0) + 1;
    } else ft_check(!str_contains($wire, 'download.example'), 'a refusal never carries the link');
    return $status;
};
$report = static function (int $agent, int $job, array $body): array {
    [$status, $wire] = ft_test_http('bd_install.php', $agent, json_encode(['job_id' => $job, 'action' => 'progress'] + $body), ['Content-Type: application/json']);
    return [$status, json_decode($wire, true)];
};
$finish = static function (int $agent, int $job, string $outcome, int $exit = 0, string $text = ''): int {
    return ft_test_http('jobs.php', $agent, json_encode(['job_id' => $job, 'status' => in_array($outcome, ['ok', 'already_installed', 'reboot_required'], true) ? 'done' : 'error',
        'exit_code' => $exit, 'output' => "outcome=$outcome$text"]), ['Content-Type: application/json'])[0];
};
/** The installer itself: it only knows that it was started. */
$installer = static function (int $job) use ($app): void { file_put_contents("$app/launches.log", "$job\n", FILE_APPEND); };
$starts = static fn(int $job): int => count(array_keys(is_file("$app/launches.log") ? file("$app/launches.log", FILE_IGNORE_NEW_LINES) : [], (string)$job, true));
/** One run of a claimed job, in the order of the agent's RunBitdefenderInstall. */
$run = static function (int $agent, int $job, string $ticket, array $fault = []) use ($ask, $report, $finish, $installer): string {
    $end = static function (string $outcome, ?int $exit = null) use ($agent, $job, $report, $finish): string {
        $report($agent, $job, ['outcome' => $outcome] + ($exit === null ? [] : ['exit_code' => $exit]));
        $finish($agent, $job, $outcome, $exit ?? (in_array($outcome, ['ok', 'already_installed', 'reboot_required'], true) ? 0 : 1), ' — synthetic detail');
        return $outcome;
    };
    if ($fault['present'] ?? false) return $end('already_installed');
    if ($ask($agent, $job, $ticket) !== 200) return $end('link_unavailable');
    $report($agent, $job, ['stage' => 'downloading', 'outcome' => 'ok']);
    if ($fault['download'] ?? false) return $end('download_failed');
    if ($fault['signature'] ?? false) return $end('signature_untrusted_or_invalid');
    $report($agent, $job, ['stage' => 'verified', 'outcome' => 'ok']);
    $report($agent, $job, ['stage' => 'installing', 'outcome' => 'ok']);
    $installer($job);
    return $end($fault['exit'] ?? 'ok', isset($fault['exit']) ? 1603 : 0);
};
$worker = static fn(): array => bd_worker_run_tenant(db(), '8west', static fn(): array => ['ok' => false], 40);
$running = static function (int $agent) use ($create, $poll): array {
    $made = $create($agent);
    ft_same($made['job_id'], $poll($agent)['id'] ?? null, "claim on $agent");
    return $made;
};
$age = static function (int $job, int $minutes) use ($pdo): void {
    $pdo->prepare('UPDATE jobs SET picked_at=UTC_TIMESTAMP() - INTERVAL ? MINUTE WHERE id=?')->execute([$minutes, $job]);
    $pdo->exec('SET @test_ageing=1');
    $pdo->prepare('UPDATE bitdefender_deployments SET link_delivered_at=UTC_TIMESTAMP() - INTERVAL ? MINUTE, updated_at=updated_at WHERE job_id=? AND link_delivered_at IS NOT NULL')->execute([$minutes, $job]);
    $pdo->exec('SET @test_ageing=NULL');
};
/** Start a request, hold something for a while, then read the answer. */
$during = static function (string $route, int $agent, ?string $body, callable $meanwhile) use (&$address, &$tokens): array {
    $socket = stream_socket_client("tcp://$address", $errno, $error, 5);
    stream_set_timeout($socket, 30);
    fwrite($socket, ($body === null ? 'GET' : 'POST') . " /api/$route HTTP/1.1\r\nHost: $address\r\nConnection: close\r\nX-Forwarded-Proto: https\r\nAuthorization: Bearer {$tokens[$agent]}\r\n"
        . ($body === null ? '' : "Content-Type: application/json\r\nContent-Length: " . strlen($body) . "\r\n") . "\r\n" . $body);
    $meanwhile();
    $wire = stream_get_contents($socket);
    ft_check(preg_match('~^HTTP/\S+ (\d+)~', $wire, $match) === 1, "answer from $route");
    return [(int)$match[1], json_decode(substr($wire, strpos($wire, "\r\n\r\n") + 4), true)];
};
$installs = static fn(int $agent): int => (int)$one("SELECT COUNT(*) n FROM jobs WHERE agent_id=? AND job_type='bitdefender_install'", [$agent]);
$cases = 0;
$passed = static function (string $label) use (&$cases): void { $cases++; echo "PASS  $label\n"; };
$screen = static fn(int $agent): array => bd_deploy_page_context(db(), $agentRow($agent), $tech, $raw);
/** Opening the review page keeps what it was shown with. A page that offers nothing opens none, so then the form is an older one. */
$open = static function (int $agent) use ($pdo, $screen, $binding, $fresh): string {
    $page = $screen($agent);
    return bd_customer_review($_SESSION, bd_customer_agent_owner($pdo, $agent), $page['customer']['binding'] ?? $binding, $page['packages'] ?: [$fresh()], null, 'ordinary', $page['customer']['evidence'] ?? null);
};
// The computers used below never share a name with a listed record unless a case says so.
$review = static function (int $agent, array $user = ['id' => 3, 'role' => 'tech'], ?string $token = null) use ($agentRow, $package, $open): array {
    $token ??= $open($agent);
    return [bd_deploy_handle_request(db(), $agentRow($agent), $user, ['action' => 'install_computer', 'review_token' => $token,
        'package_ref' => $package['package_ref'], 'confirm' => 'INSTALL BITDEFENDER']), $token];
};
$address = ft_test_http_start($app, ['-d', "auto_prepend_file=$app/fake_gateway.php", '-d', 'session.serialize_handler=php_serialize', '-d', 'opcache.enable=0']);

/* ── 1. Installations queued or running before the upgrade ── */
$queued = $create(10);
$claimed = $create(11);
$pdo->prepare("UPDATE jobs SET status='running', picked_at=UTC_TIMESTAMP() WHERE id=?")->execute([$claimed['job_id']]);
ft_same(null, $poll(10), 'without the new tables the job waits');
ft_same('queued', $one('SELECT status FROM jobs WHERE id=?', [$queued['job_id']]), 'and stays queued');
ft_same(503, $ask(11, $claimed['job_id'], $claimed['ticket']), 'without the new tables no link is asked for');
ft_same([], $calls(), 'nothing reached the Gateway');
$is($claimed['deployment_id'], 'authorized', '', 'and the record is unchanged');
$worker();
$is($queued['deployment_id'], 'authorized', '', 'the background check leaves both alone');
foreach ([1, 2] as $time) mp_test_execute_sql_file($pdo, $recoveryMigration);
ft_same($queued['job_id'], $poll(10)['id'] ?? null, 'the queued job goes out after the upgrade');
ft_same([200, 200], [$ask(10, $queued['job_id'], $queued['ticket']), $ask(11, $claimed['job_id'], $claimed['ticket'])], 'both receive their one link');
$passed('installations queued or running before the upgrade, and a repeatable migration');

/* ── 2. The whole path: review, one job, one link, one installer, selected modules ── */
[$flash, $token] = $review(12);
ft_same('ok', $flash[0], 'confirmed installation');
ft_same(['ok', 'This installation request is already recorded. No second job was created.', 'recorded'], $review(12, $tech, $token)[0], 'confirming twice');
$d = $row('SELECT * FROM bitdefender_deployments WHERE agent_id=12');
$wire = $poll(12);
ft_same($d['job_id'], $wire['id'], 'the agent gets that job');
ft_same(null, $poll(12), 'a second poll gets nothing');
$payload = json_decode($wire['payload'], true);
$before = count($calls('packages'));
ft_same('ok', $run(12, $wire['id'], $payload['ticket']), 'one complete run');
ft_same($before, count($calls('packages')), 'the link needs no package read of its own');
ft_same(['authorized', 'downloading', 'verified', 'installing', 'awaiting_enrollment'], array_slice($pdo->query(
    'SELECT to_state FROM bitdefender_deployment_events WHERE deployment_id=' . (int)$d['id'] . ' ORDER BY id')->fetchAll(PDO::FETCH_COLUMN), -5), 'every step in order');
ft_same(404, $ask(12, $wire['id'], $payload['ticket']), 'the same ticket never works twice');
$gatewayIs(['endpoints' => [$endpoint('1', 'Sample-12', ['modules' => ['edr_sensor' => 'disabled'] + $modules])]]);
$worker();
ft_check($record((int)$d['id'])['state'] !== 'succeeded', 'a missing selected module is not a verified installation');
require_once "$app/lib/bitdefender_deploy_panel.php";
$partsPage = static fn(): string => bd_deploy_render_panel($screen(12), 'csrf', $agentRow(12), null, $tech);
$partOff = 'these parts of the package are still off: EDR sensor.';
$before = count($calls());
ft_check(str_contains($partsPage(), $partOff), 'the page of the computer names the missing module');
ft_same(['endpoints', 'packages', 'endpoints'], array_column(array_slice($calls(), $before), 0), 'from the reads the page makes anyway');
$is((int)$d['id'], 'awaiting_enrollment', '', 'naming it changes no state');
$pdo->exec("UPDATE bitdefender_deployments SET state='pending_verification', state_reason='enrollment_overdue' WHERE id={$d['id']}");
ft_check(!str_contains($partsPage(), 'data-bd-missing'), 'nothing is named while a person has to check the computer first');
$pdo->exec("UPDATE bitdefender_deployments SET state='awaiting_enrollment', state_reason='' WHERE id={$d['id']}");
$gatewayIs(['endpoints' => [$endpoint('1', 'Sample-12', ['modules' => ['edr_sensor' => 'disabled'] + $modules, 'detail_state' => 'stale'])]]);
ft_check(!str_contains($partsPage(), 'data-bd-missing'), 'a report that is not complete names nothing');
$gatewayIs(['endpoints' => [$endpoint('1', 'Sample-12')]]);
$worker();
$is((int)$d['id'], 'succeeded', 'provider_confirmed', 'every selected module confirmed');
ft_same([1, 1, 1], [$installs(12), $deliveries[$wire['id']], $starts($wire['id'])], 'one job, one link, one installer');
$gatewayIs();
$passed('one approved installation is one job, one link, one installer start and verified modules');

/* ── 3. A Gateway problem holds back only that installation ── */
$waiting = [];
foreach (['busy' => 'customer_gateway_busy', 'provider_timeout' => 'customer_gateway_slow', 'not_mapped' => 'customer_company_not_linked',
    '' => 'customer_gateway_unavailable'] as $reason => $code) {
    $agent = 13 + count($waiting);
    $made = $create($agent);
    $waiting[] = $made;
    $later = mp_job_insert($pdo, $agent, 1, 'message', 'later work');
    $gatewayIs(['fail' => ['packages' => [$reason === 'provider_timeout' ? 504 : 409, $reason === '' ? null : $reason]]]);
    ft_same($later, $poll($agent)['id'] ?? null, "$code: later work goes ahead");
    ft_same('queued', $one('SELECT status FROM jobs WHERE id=?', [$made['job_id']]), 'the installation stays queued');
    $is($made['deployment_id'], 'authorized', '', 'the record stays open');
    ft_same($code, bd_claim_wait_reason($pdo, bd_deploy_by_id($pdo, $made['deployment_id'])), 'the reason is shown');
    $reads = count($calls('packages'));
    ft_same(null, $poll($agent), 'next poll');
    ft_same($reads, count($calls('packages')), 'waits before asking the Gateway again');
}
$made = $waiting[0];
foreach ([1 => 2, 2 => 4, 3 => 8, 4 => 15, 5 => 15] as $failures => $minutes) {
    ft_same($failures, (int)$exchange($made['deployment_id'])['claim_failures'], 'failures counted');
    $pdo->prepare('UPDATE bitdefender_install_exchanges SET claim_retry_at=UTC_TIMESTAMP() - INTERVAL 1 SECOND WHERE deployment_id=?')->execute([$made['deployment_id']]);
    $poll(13);
    $wait = (int)$one('SELECT TIMESTAMPDIFF(SECOND, UTC_TIMESTAMP(), claim_retry_at) s FROM bitdefender_install_exchanges WHERE deployment_id=?', [$made['deployment_id']]);
    ft_check(abs($wait - 60 * $minutes) <= 5, "wait $minutes minutes, not $wait seconds");
}
$gatewayIs();
$pdo->prepare('UPDATE bitdefender_install_exchanges SET claim_retry_at=UTC_TIMESTAMP() - INTERVAL 1 SECOND WHERE deployment_id=?')->execute([$made['deployment_id']]);
ft_same($made['job_id'], $poll(13)['id'] ?? null, 'the recovered Gateway lets it go');
ft_same(['0', ''], [(string)$exchange($made['deployment_id'])['claim_failures'], $exchange($made['deployment_id'])['claim_reason']], 'and clears the wait');
$first = mp_job_insert($pdo, 17, 1, 'message', 'older work');
$made = $create(17);
$reads = count($calls());
ft_same($first, $poll(17)['id'] ?? null, 'older work first');
ft_same($reads, count($calls()), 'without asking the Gateway');
// Two polls of one computer overlap, as after a restart of the agent: the second one picks the job up while the first still waits.
$made = $create(127);
$overtaken = static function () use ($poll, $made): array {
    ft_same($made['job_id'], $poll(127)['id'] ?? null, 'the second poll picks the job up');
    return ['status' => 0, 'error' => 'timeout', 'body' => ''];
};
ft_same(false, bd_claim_evidence($pdo, 127, $raw, $overtaken)['read']['ok'], 'then the first one gives up');
ft_same(['0', '', null], [(string)$exchange($made['deployment_id'])['claim_failures'], bd_claim_wait_reason($pdo, bd_deploy_by_id($pdo, $made['deployment_id'])), $exchange($made['deployment_id'])['claim_retry_at']],
    'which does not make a running installation look like a waiting one');
$passed('a failed check waits 1 to 15 minutes, says why and never blocks other work');

/* ── 4. A real change refuses the job before it is sent ── */
$refusals = ['customer_package_changed' => static fn() => $gatewayIs(['packages' => [['facts_hash' => str_repeat('b', 64)] + $wirePackage]]),
    'customer_mapping_changed' => static fn() => $gatewayIs(['binding' => ['company_ref' => 'cmp_' . str_repeat('b', 32)] + $binding]),
    'customer_authorization_changed' => static fn() => $pdo->exec('UPDATE users SET is_active=0 WHERE id=3'),
    'customer_ownership_changed' => static fn(int $agent) => $pdo->exec("UPDATE agents SET client_id=3 WHERE id=$agent")];
$agent = 18;
foreach ($refusals as $code => $change) {
    $made = $create($agent);
    $change($agent);
    ft_same(null, $poll($agent), "$code: nothing is sent");
    $is($made['deployment_id'], 'failed', $code, "$code ends the record");
    ft_same('error', $one('SELECT status FROM jobs WHERE id=?', [$made['job_id']]), 'and the job');
    $gatewayIs();
    $pdo->exec('UPDATE users SET is_active=1 WHERE id=3');
    $agent++;
}
$passed('another package, company, client or a removed requester refuses the job');

/* ── 5. Refused link requests ── */
$made = $running(22);
$other = $running(23);
$asked = count($calls('link'));
ft_same(404, $ask(22, $made['job_id'], $other['ticket']), 'another ticket');
ft_same(404, $ask(23, $made['job_id'], $made['ticket']), 'another computer');
ft_same(404, $ask(70, $made['job_id'], $made['ticket']), 'another tenant');
ft_same(401, ft_test_http('bd_install.php', 999, json_encode(['job_id' => $made['job_id'], 'action' => 'link', 'ticket' => $made['ticket']]))[0], 'no computer');
$is($made['deployment_id'], 'authorized', '', 'a wrong request changes nothing');
$pdo->exec('UPDATE users SET is_active=0 WHERE id=3');
ft_same(409, $ask(22, $made['job_id'], $made['ticket']), 'requester removed after the claim');
$pdo->exec('UPDATE users SET is_active=1 WHERE id=3');
$is($made['deployment_id'], 'failed', 'customer_authorization_changed', 'ends the record');
$pdo->exec('UPDATE agents SET client_id=3 WHERE id=23');
ft_same(409, $ask(23, $other['job_id'], $other['ticket']), 'computer moved after the claim');
$is($other['deployment_id'], 'failed', 'customer_ownership_changed', 'ends the record');
ft_same($asked, count($calls('link')), 'no refused request reached the Gateway');
$passed('a wrong ticket, computer, tenant, requester or client never receives a link');

/* ── 6. Interrupted link requests ── */
$interrupt = static function (int $id, string $phase, int $seconds) use ($pdo): void {
    $pdo->prepare("INSERT INTO bitdefender_install_exchanges(tenant_id,deployment_id,phase,actor_role,exchange_owner,reserved_at,contacted_at)
        VALUES(1,?,?,'tech',?,UTC_TIMESTAMP(),IF(?='contacted',UTC_TIMESTAMP() - INTERVAL ? SECOND,NULL))
        ON DUPLICATE KEY UPDATE phase=VALUES(phase),actor_role='tech',exchange_owner=VALUES(exchange_owner),contacted_at=VALUES(contacted_at)")
        ->execute([$id, $phase, bin2hex(random_bytes(16)), $phase, $seconds]);
};
$made = $running(24);
$interrupt($made['deployment_id'], 'reserved', 0);
ft_same(200, $ask(24, $made['job_id'], $made['ticket']), 'stopped before the Gateway was asked: continue at once');
$made = $running(25);
$interrupt($made['deployment_id'], 'contacted', 30);
$asked = count($calls('link'));
ft_same(409, $ask(25, $made['job_id'], $made['ticket']), 'the Gateway may still be answering the first request');
ft_same($asked, count($calls('link')), 'no second question');
$is($made['deployment_id'], 'authorized', '', 'the first request keeps the exchange');
$interrupt($made['deployment_id'], 'contacted', 121);
ft_same(200, $ask(25, $made['job_id'], $made['ticket']), 'an abandoned request is taken over');
$passed('an interrupted request continues before contact, and only after 120 seconds once the Gateway was asked');

// The first request is still waiting for the Gateway while a second one takes over and delivers.
$second = db();
$refused = static function (callable $call, int $status, string $label): void {
    try { $call(); } catch (BdLinkRefused $e) { ft_same($status, $e->status, $label); return; }
    throw new RuntimeException("$label: a link was returned");
};
$staffRaw = ['staff_install_workflow' => true] + $raw;
$made = $running(26);
$deployment = bd_deploy_by_id($pdo, $made['deployment_id']);
$asked = count($calls('link'));
$secondLink = null;
$slow = static function (...$args) use ($pdo, $agentRow, $second, $made, $raw, $deployment, &$secondLink): array {
    if ($secondLink === null) {
        $pdo->prepare('UPDATE bitdefender_install_exchanges SET contacted_at=UTC_TIMESTAMP() - INTERVAL 121 SECOND WHERE deployment_id=?')->execute([$made['deployment_id']]);
        $secondLink = '';
        // The setting was switched off in between. The second request still sends the first one's body.
        $secondLink = bd_link_exchange($second, $agentRow(26), $made['job_id'], $deployment, $made['ticket'], $raw);
    }
    return mp_security_gateway_transport(...$args);
};
$refused(static fn() => bd_link_exchange($pdo, $agentRow(26), $made['job_id'], $deployment, $made['ticket'], $staffRaw, $slow), 404, 'the late answer of the first request');
ft_same($link, $secondLink, 'the second request delivered');
$sent = array_slice($calls('link'), $asked);
ft_same([2, 1], [count($sent), count(array_unique(array_column($sent, 2)))], 'both sent exactly the same body');
ft_same('staff_install', json_decode($sent[0][2], true)['workflow'], 'with the workflow of the first request');
ft_same(1, (int)$one('SELECT COUNT(*) n FROM test_deliveries WHERE deployment_id=?', [$made['deployment_id']]), 'one committed delivery');
$passed('two overlapping requests deliver one link');

// Recovery settles the record while the Gateway is still answering.
$made = $running(27);
$deployment = bd_deploy_by_id($pdo, $made['deployment_id']);
$late = static function (...$args) use ($second, $made, $age): array {
    $age($made['job_id'], 61);
    bd_deploy_recover_from_job($second, bd_deploy_by_id($second, $made['deployment_id']));
    return mp_security_gateway_transport(...$args);
};
$refused(static fn() => bd_link_exchange($pdo, $agentRow(27), $made['job_id'], $deployment, $made['ticket'], $raw, $late), 404, 'an answer after recovery');
$is($made['deployment_id'], 'failed', 'not_started', 'the recovered state stands');
ft_same([null, 'settled'], [$record($made['deployment_id'])['link_delivered_at'], $exchange($made['deployment_id'])['phase']], 'no link left Milepost');
ft_same(404, $ask(27, $made['job_id'], $made['ticket']), 'and none ever will for this request');
$passed('a late Gateway answer cannot deliver a link or change a recovered record');

// The delivery was saved and the answer was lost.
$made = $running(28);
bd_link_exchange($pdo, $agentRow(28), $made['job_id'], bd_deploy_by_id($pdo, $made['deployment_id']), $made['ticket'], $raw);
ft_same(404, $ask(28, $made['job_id'], $made['ticket']), 'the ticket stays used');
$age($made['job_id'], 59);
$worker();
$is($made['deployment_id'], 'delivered', '', 'the computer still has time');
$age($made['job_id'], 61);
$worker();
$is($made['deployment_id'], 'pending_verification', 'result_missing', 'nobody knows, so Milepost says so');
try { $create(28); throw new RuntimeException('a second installation was accepted'); }
catch (MpBitdefenderDeployRefused|PDOException) { ft_same(1, $installs(28), 'the computer stays reserved'); }
ft_same('err', $review(28)[0][0], 'also from the page');
$passed('a lost answer after delivery is investigated, not repeated');

/* ── 7. The Gateway refuses, is busy or never answers ── */
$made = $running(29);
core_test_put("$app/once-link", json_encode([409, 'busy']));
$asked = count($calls('link'));
ft_same(200, $ask(29, $made['job_id'], $made['ticket']), 'busy once');
$sent = array_slice($calls('link'), $asked);
ft_same([2, 1], [count($sent), count(array_unique(array_column($sent, 2)))], 'asked again with the same body');
foreach ([30 => [504, 'provider_timeout', 'customer_gateway_slow'], 31 => [502, 'package_changed', 'customer_package_changed'], 32 => [409, null, 'link_unavailable']] as $agent => [$status, $reason, $code]) {
    $made = $running($agent);
    core_test_put("$app/once-link", json_encode([$status, $reason]));
    ft_same(502, $ask($agent, $made['job_id'], $made['ticket']), "$code: no link");
    $is($made['deployment_id'], 'failed', $code, 'the record says why');
    ft_same(200, $finish($agent, $made['job_id'], 'link_unavailable', 1), 'the agent ends its job');
    $worker();
    $is($made['deployment_id'], 'failed', $code, 'and the reason stays');
    ft_same('ok', $review($agent)[0][0], 'a new review may start again');
}
$made = $running(33);
$gatewayIs(['lose_answer' => true]);
ft_same(502, $ask(33, $made['job_id'], $made['ticket']), 'no answer');
$gatewayIs();
ft_same(null, $record($made['deployment_id'])['link_delivered_at'], 'nothing was delivered');
ft_same(['failed', 0], [$record($made['deployment_id'])['state'], $starts($made['job_id'])], 'and nothing was started');
$passed('a refused, busy or silent Gateway never delivers twice and leaves a clear reason');

/* ── 8. Both Gateway versions ── */
foreach ([34 => [true, false], 35 => [false, false], 36 => [false, true]] as $agent => [$old, $workflow]) {
    $made = $running($agent);
    $gatewayIs(['old' => $old]);
    $answer = bd_link_exchange($pdo, $agentRow($agent), $made['job_id'], bd_deploy_by_id($pdo, $made['deployment_id']), $made['ticket'], $workflow ? $staffRaw : $raw);
    $all = $calls('link');
    $body = json_decode(end($all)[2], true);
    ft_same([$link, $workflow ? 'staff_install' : null], [$answer, $body['workflow'] ?? null], ($old ? 'older' : 'newer') . ' Gateway');
}
$made = $create(37);
$gatewayIs(['old' => true, 'fail' => ['packages' => [409, 'not_mapped']]]);
ft_same(null, $poll(37), 'an older Gateway gives no reason');
ft_same('customer_gateway_unavailable', bd_claim_wait_reason($pdo, bd_deploy_by_id($pdo, $made['deployment_id'])), 'which means "could not check", never "not connected"');
$gatewayIs();
// A job the earlier version picked up. It asked the Gateway without a workflow and stopped before it saved anything.
$made = $create(33);
$pdo->prepare("UPDATE jobs SET status='running', picked_at=UTC_TIMESTAMP() WHERE id=?")->execute([$made['job_id']]);
$worker();
$deployment = bd_deploy_by_id($pdo, $made['deployment_id']);
$first = bd_customer_installation_link($deployment, bd_customer_receipt($pdo, $deployment), $raw, ['id' => 3, 'role' => 'tech'], null, '');
ft_same([true, $link], [$first['ok'], bd_link_exchange($pdo, $agentRow(33), $made['job_id'], $deployment, $made['ticket'], $staffRaw)], 'the upgraded portal asks for the same link');
$sent = array_column(array_slice($calls('link'), -2), 2);
ft_same([$sent[0], false], [$sent[1], isset(json_decode($sent[0], true)['workflow'])], 'with the same request, so the Gateway accepts it');
$passed('older and newer Gateways, with and without the staff workflow');

// The portal stopped after it had asked with the staff workflow. Then the switch went off and the older Gateway came back.
foreach ([128 => 'the computer asks again', 129 => 'the computer gives up'] as $agent => $then) {
    $made = $running($agent);
    $deployment = bd_deploy_by_id($pdo, $made['deployment_id']);
    $asked = count($calls('link'));
    bd_customer_installation_link($deployment, bd_customer_receipt($pdo, $deployment), $raw, ['id' => 3, 'role' => 'tech'], null, 'staff_install');
    $interrupt($made['deployment_id'], 'contacted', 121);
    $pdo->prepare("UPDATE bitdefender_install_exchanges SET workflow='staff_install' WHERE deployment_id=?")->execute([$made['deployment_id']]);
    $gatewayIs(['old' => true]);
    if ($agent === 128) ft_same(502, $ask($agent, $made['job_id'], $made['ticket']), "$then: the older Gateway refuses that request");
    ft_same(200, $finish($agent, $made['job_id'], 'link_unavailable', 1), "$then: its job ends");
    $worker();
    $is($made['deployment_id'], 'failed', 'link_unavailable', "$then: the installation is over");
    ft_same([null, 'settled'], [$record($made['deployment_id'])['link_delivered_at'], $exchange($made['deployment_id'])['phase']], "$then: no link left Milepost and no request is open");
    ft_same('ok', $review($agent)[0][0], "$then: a person starts again");
    $wire = $poll($agent);
    ft_same(200, $ask($agent, $wire['id'], json_decode($wire['payload'], true)['ticket']), "$then: and this installation gets its link");
    $sent = array_slice(array_column($calls('link'), 2), $asked);
    $new = json_decode(array_pop($sent), true);
    ft_same([1, 'staff_install'], [count(array_unique($sent)), json_decode($sent[0], true)['workflow']], "$then: the first key was only ever sent with its own request");
    ft_same([false, false], [$new['idempotency_key'] === json_decode($sent[0], true)['idempotency_key'], isset($new['workflow'])], "$then: the new one has its own key and no workflow");
    $gatewayIs();
}
$passed('an installation interrupted before the staff workflow was switched off ends, and a new one starts without it');

/* ── 9. What the computer reports ── */
$made = $running(38);
ft_same('pending_verification', $report(38, $made['job_id'], ['outcome' => 'already_installed'])[1]['state'], 'Bitdefender was already there');
ft_same(404, $ask(38, $made['job_id'], $made['ticket']), 'so the link is never given out');
$gatewayIs(['endpoints' => [$endpoint('2', 'Sample-38')]]);
$worker();
$is($made['deployment_id'], 'succeeded', 'provider_confirmed', 'Bitdefender itself settles it');
$gatewayIs();
foreach ([39 => ['installer_timeout', 'pending_verification'], 40 => ['unknown_error', 'pending_verification'],
    41 => ['installer_exit_nonzero', 'failed'], 42 => ['reboot_required', 'reboot_required']] as $agent => [$outcome, $state]) {
    $made = $running($agent);
    ft_same(200, $ask($agent, $made['job_id'], $made['ticket']), 'link');
    ft_same($state, $report($agent, $made['job_id'], ['outcome' => $outcome, 'exit_code' => 1])[1]['state'], $outcome);
    ft_same($state === 'failed' ? 'ok' : 'err', $review($agent)[0][0], $state === 'failed' ? 'the computer is free again' : 'the computer stays reserved');
}
$made = $running(43);
ft_same('failed', $report(43, $made['job_id'], ['outcome' => 'unknown_error'])[1]['state'], 'an unclear error before any link proves nothing was installed');
$made = $running(44);
ft_same(200, $ask(44, $made['job_id'], $made['ticket']), 'link');
$age($made['job_id'], 45);
$short = mp_job_insert($pdo, 44, 1, 'message', 'short work');
$pdo->prepare("UPDATE jobs SET status='running', picked_at=UTC_TIMESTAMP() - INTERVAL 45 MINUTE WHERE id=?")->execute([$short]);
$poll(44);
ft_same(['running', 'expired'], [$one('SELECT status FROM jobs WHERE id=?', [$made['job_id']]), $one('SELECT status FROM jobs WHERE id=?', [$short])],
    'a slow installation is not cut off, other limits are unchanged');
$age($made['job_id'], 61);
$poll(44);
ft_same('expired', $one('SELECT status FROM jobs WHERE id=?', [$made['job_id']]), 'its own limit is 60 minutes');
$worker();
$is($made['deployment_id'], 'pending_verification', 'result_missing', 'an expired job is not proof');
ft_same(200, $finish(44, $made['job_id'], 'ok'), 'a late result is still accepted');
$worker();
$is($made['deployment_id'], 'awaiting_enrollment', '', 'and settles the question');
$passed('unclear results are checked, clear ones are final, and a late result still counts');

/* ── 10. Old records and a computer that never enrolls ── */
$old = [];
foreach ([45 => ['authorized', 'expired', null], 46 => ['downloading', 'expired', 'd'], 47 => ['installing', 'done', 'd'], 48 => ['link_acquired', 'error', null]] as $agent => [$state, $status, $delivered]) {
    $made = $create($agent);
    // As left behind by earlier releases: a client receipt, no exchange row, a job that ended long ago.
    $pdo->prepare('UPDATE jobs SET status=?, picked_at=UTC_TIMESTAMP() - INTERVAL 9 DAY, finished_at=UTC_TIMESTAMP() - INTERVAL 9 DAY, output=? WHERE id=?')
        ->execute([$status, $status === 'done' ? 'outcome=ok' : null, $made['job_id']]);
    $pdo->prepare("UPDATE bitdefender_deployments SET state=?, link_delivered_at=IF(?='d', UTC_TIMESTAMP() - INTERVAL 9 DAY, NULL) WHERE id=?")
        ->execute([$state, (string)$delivered, $made['deployment_id']]);
    $old[$agent] = $made['deployment_id'];
}
// One from before client receipts existed.
$pdo->prepare('DELETE FROM bitdefender_customer_deployments WHERE deployment_id=?')->execute([$old[46]]);
$pdo->prepare("UPDATE bitdefender_deployments SET idempotency_key='idem-0123456789abcdef' WHERE id=?")->execute([$old[46]]);
// And a damaged one: its client receipt is gone. It must not stop the others, and nothing may start with it.
$damaged = $create(55)['deployment_id'];
$pdo->prepare('DELETE FROM bitdefender_customer_deployments WHERE deployment_id=?')->execute([$damaged]);
$closed = $create(49)['deployment_id'];
$pdo->prepare("UPDATE bitdefender_deployments SET state='unknown', state_reason='unknown_error' WHERE id=?")->execute([$closed]);
$jobs = (int)$one('SELECT COUNT(*) n FROM jobs');
$worker();
$is($old[45], 'failed', 'not_started', 'expired before any link');
$is($old[46], 'pending_verification', 'result_missing', 'expired after the link');
$is($old[47], 'awaiting_enrollment', '', 'finished, never followed up');
$is($old[48], 'failed', 'not_started', 'failed before any link');
$is($damaged, 'failed', 'customer_request_changed', 'a damaged approval whose link never left is over');
$is($closed, 'unknown', 'unknown_error', 'a closed record is history');
$pdo->prepare('UPDATE bitdefender_deployments SET updated_at=UTC_TIMESTAMP() - INTERVAL 25 HOUR WHERE id=?')->execute([$old[47]]);
$worker();
$is($old[47], 'pending_verification', 'enrollment_overdue', 'a day without Bitdefender showing the computer');
$gatewayIs(['endpoints' => [$endpoint('3', 'Sample-47')]]);
$worker();
$is($old[47], 'succeeded', 'provider_confirmed', 'until Bitdefender does');
$gatewayIs();
ft_same($jobs, (int)$one('SELECT COUNT(*) n FROM jobs'), 'recovery starts nothing');
$passed('old records are settled from what can be proven');

/* ── 11. A record with this computer's name ── */
$answer = static fn(int $agent, array $user, string $letter, string $decision): array => bd_match_handle_answer(db(), $agentRow($agent), $user,
    ['endpoint_ref' => 'ep_' . str_repeat($letter, 32), 'decision' => $decision]);
$gatewayIs(['endpoints' => [$endpoint('4', 'Sample-50', ['fqdn' => 'old.example.invalid'])]]);
ft_same('match_needs_answer', $screen(50)['eligibility']['reason'], 'a name proves nothing');
ft_same('err', $review(50)[0][0], 'and blocks the installation');
ft_same(0, $installs(50), 'no job');
ft_same('err', $answer(50, ['role' => 'viewer'] + $tech, '4', 'old_record')[0], 'a viewer cannot answer');
ft_same('err', $answer(50, $tech, '5', 'old_record')[0], 'only a listed record');
ft_same('err', $answer(51, $tech, '4', 'old_record')[0], 'only for the computer with that name');
ft_same(0, (int)$one('SELECT COUNT(*) n FROM bitdefender_match_decisions'), 'nothing was saved');
ft_same('ok', $answer(50, $tech, '4', 'same_computer')[0], 'the same computer');
ft_same('already_protected', $screen(50)['eligibility']['reason'], 'counts as installed');
ft_same('ok', $answer(50, $admin, '4', 'old_record')[0], 'an answer can be changed');
ft_same([1, 'old_record', 1], [(int)$one('SELECT COUNT(*) n FROM bitdefender_match_decisions'), $one('SELECT decision FROM bitdefender_match_decisions'),
    (int)$one('SELECT decided_by FROM bitdefender_match_decisions')], 'one answer, with who gave it');
ft_same(2, (int)$one("SELECT COUNT(*) n FROM audit_log WHERE action='bitdefender_match_answer' AND agent_id=50"), 'every answer is audited');
try { bd_deploy_create($pdo, 50, $fresh(), 3, 'bdc-' . bin2hex(random_bytes(16)), 'corr-' . bin2hex(random_bytes(16)), ['binding' => $binding, 'client_id' => 1,
    'evidence' => ['answers' => []] + $reviewed(50)]);
    throw new RuntimeException('an outdated check started an installation'); }
catch (MpBitdefenderDeployRefused $e) { ft_same('review_changed', $e->getMessage(), 'an answer given after the check stops the installation'); }
ft_same('ok', $review(50)[0][0], 'the installation may start');
ft_same('err', $answer(50, $tech, '4', 'same_computer')[0], 'a page opened earlier cannot change the answer now');
ft_same('old_record', $one('SELECT decision FROM bitdefender_match_decisions'), 'the answer stands');
$job = $poll(50);
$id = (int)$one('SELECT id FROM bitdefender_deployments WHERE agent_id=50');
ft_same(200, $ask(50, $job['id'], json_decode($job['payload'], true)['ticket']), 'link');
$report(50, $job['id'], ['outcome' => 'ok', 'exit_code' => 0]);
$finish(50, $job['id'], 'ok');
$worker();
$is($id, 'awaiting_enrollment', '', 'the old record never proves the new installation');
$gatewayIs(['endpoints' => [$endpoint('4', 'Sample-50', ['fqdn' => 'old.example.invalid']), $endpoint('6', 'Sample-50')]]);
$worker();
$is($id, 'succeeded', 'provider_confirmed', 'the new record does');
ft_same('ep_' . str_repeat('6', 32), $record($id)['endpoint_ref'], 'and is the linked one');
$gatewayIs();
$passed('staff decide whether a record with the same name is this computer, and an old record proves nothing');

/* ── 12. "Bitdefender is not installed on this computer" ── */
$settle = static fn(int $agent, int $id, array $user, string $confirm = 'NOT INSTALLED'): array =>
    bd_deploy_handle_not_installed(db(), $agentRow($agent), $user, ['deployment_id' => (string)$id, 'confirm' => $confirm]);
$made = $running(52);
$ask(52, $made['job_id'], $made['ticket']);
$id = $made['deployment_id'];
$report(52, $made['job_id'], ['outcome' => 'installer_timeout']);
ft_same('err', $settle(52, $id, $tech)[0], 'not while the job is still running');
$finish(52, $made['job_id'], 'installer_timeout', 1);
ft_same('err', $settle(52, $id, $tech, 'not installed')[0], 'exact words');
ft_same('err', $settle(52, $id, ['role' => 'viewer'] + $tech)[0], 'an admin or technician');
ft_same('err', $settle(52, $id + 1, $tech)[0], 'the installation on screen');
$pdo->exec('UPDATE users SET is_active=0 WHERE id=3');
ft_same('err', $settle(52, $id, $tech)[0], 'an active person');
$pdo->exec('UPDATE users SET is_active=1 WHERE id=3');
$gatewayIs(['fail' => ['endpoints' => [409, 'busy']]]);
ft_same('err', $settle(52, $id, $tech)[0], 'only with a fresh check');
$gatewayIs(['endpoints' => [$endpoint('7', 'Sample-52', ['fqdn' => 'other.example.invalid'])]]);
ft_same('err', $settle(52, $id, $tech)[0], 'not while a record with this name is open');
$gatewayIs();
$is($id, 'pending_verification', 'installer_timeout', 'every refusal changed nothing');
$jobs = $installs(52);
ft_same('ok', $settle(52, $id, $tech)[0], 'settled');
$is($id, 'failed', 'staff_not_installed', 'by a person');
ft_same([$jobs, 1], [$installs(52), (int)$one("SELECT COUNT(*) n FROM audit_log WHERE action='bitdefender_not_installed' AND agent_id=52 AND user_id=3")], 'audited, and nothing started');
ft_same('ok', $review(52)[0][0], 'a new review is a separate decision');
$passed('staff can settle an unclear installation only with proof, and it starts nothing');

/* ── 13. The background check ── */
foreach ([53, 54] as $agent) {
    $made = $create($agent);
    $pdo->prepare("UPDATE bitdefender_deployments SET state='awaiting_enrollment', link_delivered_at=UTC_TIMESTAMP() WHERE id=?")->execute([$made['deployment_id']]);
}
$reads = count($calls('endpoints'));
$pass = $worker();
ft_check($pass['checked'] >= 2, 'several computers of one client');
ft_same(1, count($calls('endpoints')) - $reads, 'one list read for all of them');
ft_same(0, (int)$one("SELECT COUNT(*) n FROM bitdefender_deployments d LEFT JOIN bitdefender_install_exchanges x ON x.deployment_id=d.id
    WHERE d.tenant_id=1 AND d.active_agent_id IS NOT NULL AND x.checked_at IS NULL"), 'every open record was looked at');
$passed('the background check reads each client once and reaches every open record');

/* ── 14. Two runs of one job, and reports that do not fit ── */
$made = $running(56);
ft_same(200, $ask(56, $made['job_id'], $made['ticket']), 'the first run has the link');
foreach (['downloading', 'verified', 'installing'] as $stage) $report(56, $made['job_id'], ['stage' => $stage]);
$installer($made['job_id']);
ft_same('link_unavailable', $run(56, $made['job_id'], $made['ticket']), 'a second run gets nothing and says so');
$is($made['deployment_id'], 'installing', '', 'which does not end the first run');
ft_same([null, 'error'], [$record($made['deployment_id'])['installer_exit_code'], $one('SELECT status FROM jobs WHERE id=?', [$made['job_id']])], 'nor write its exit code');
ft_same('err', $review(56)[0][0], 'the computer stays reserved');
foreach ([1, 2] as $time) $worker();
$is($made['deployment_id'], 'installing', '', 'nor lets the background check call it over while the first run may still install');
$age($made['job_id'], 61);
$worker();
$is($made['deployment_id'], 'pending_verification', 'result_missing', 'after the running limit nobody knows');
ft_same('awaiting_enrollment', $report(56, $made['job_id'], ['outcome' => 'ok', 'exit_code' => 0])[1]['state'], 'until the first run reports');
ft_same(1, $starts($made['job_id']), 'one installer');
$made = $running(57);
ft_same(200, $ask(57, $made['job_id'], $made['ticket']), 'link');
$report(57, $made['job_id'], ['outcome' => 'link_unavailable']);
$finish(57, $made['job_id'], 'link_unavailable', 1);
$is($made['deployment_id'], 'pending_verification', 'delivery_unconfirmed', 'sent, and reported as never received');
ft_same('err', $review(57)[0][0], 'the computer stays reserved');
ft_check(str_contains($settle(57, $made['deployment_id'], $tech)[1], 'may still be running'), 'the run that has the link may be installing, so nobody can settle it yet');
$is($made['deployment_id'], 'pending_verification', 'delivery_unconfirmed', 'nothing changed');
$age($made['job_id'], 61);
ft_same('ok', $settle(57, $made['deployment_id'], $tech)[0], 'after the running limit a person can');
// Bitdefender was found before the ticket was used. A second run, a move or a missing link disproves nothing.
$made = $running(57);
ft_same('already_installed', $run(57, $made['job_id'], $made['ticket'], ['present' => true]), 'found on the computer');
$report(57, $made['job_id'], ['outcome' => 'link_unavailable']);
$is($made['deployment_id'], 'pending_verification', 'already_installed', 'a second run without a link');
$pdo->exec('UPDATE agents SET client_id=3 WHERE id=57');
$worker();
$is($made['deployment_id'], 'pending_verification', 'already_installed', 'a move to another client');
$pdo->exec('UPDATE agents SET client_id=1 WHERE id=57');
// The live report is lost, the job result arrives.
$made = $running(59);
ft_same(200, $ask(59, $made['job_id'], $made['ticket']), 'link');
$installer($made['job_id']);
$finish(59, $made['job_id'], 'ok', 0);
$worker();
ft_same(['awaiting_enrollment', 0], [$record($made['deployment_id'])['state'], (int)($record($made['deployment_id'])['installer_exit_code'] ?? -1)], 'the exit code of a finished installer is kept');
$pdo->prepare("UPDATE bitdefender_deployments SET state='failed', state_reason='staff_not_installed' WHERE id=?")->execute([$made['deployment_id']]);
foreach ([['download' => true], ['signature' => true]] as $i => $fault) {
    $made = $running(58);
    $run(58, $made['job_id'], $made['ticket'], $fault);
    ft_same(['failed', 0], [$record($made['deployment_id'])['state'], $starts($made['job_id'])], 'a refused installer never starts, and the computer is free');
}
$made = $running(58);
$run(58, $made['job_id'], $made['ticket']);
$report(58, $made['job_id'], ['outcome' => 'installer_exit_nonzero', 'exit_code' => 5]);
$is($made['deployment_id'], 'pending_verification', 'report_conflict', 'finished and failed cannot both be true');
$made = $running(59);
ft_same(200, $ask(59, $made['job_id'], $made['ticket']), 'link');
ft_same(200, $finish(59, $made['job_id'], 'ok', 0, " — $link ticket {$made['ticket']} provider detail"), 'a talkative computer');
ft_same('outcome=ok', $one('SELECT output FROM jobs WHERE id=?', [$made['job_id']]), 'only the outcome is stored');
$passed('a second run or a contradicting report never frees a computer an installer may be running on');

/* ── 15. The computer moves, or gets a new key, during the installation ── */
$made = $running(60);
ft_same(200, $ask(60, $made['job_id'], $made['ticket']), 'link');
foreach (['downloading', 'verified', 'installing'] as $stage) $report(60, $made['job_id'], ['stage' => $stage]);
$pdo->exec('UPDATE agents SET client_id=3 WHERE id=60');
$worker();
$is($made['deployment_id'], 'installing', '', 'a move does not stop a running installer');
ft_same(200, $report(60, $made['job_id'], ['outcome' => 'ok', 'exit_code' => 0])[0], 'its report still counts');
$finish(60, $made['job_id'], 'ok');
$gatewayIs(['endpoints' => [$endpoint('8', 'Sample-60')]]);
$worker();
$is($made['deployment_id'], 'pending_verification', 'customer_ownership_changed', 'the earlier client proves nothing any more');
try { $create(60); throw new RuntimeException('a moved computer was freed'); }
catch (MpBitdefenderDeployRefused) { ft_same(1, $installs(60), 'the computer stays reserved'); }
ft_same('For the client this computer belonged to before, Bitdefender still lists a computer that may be this one, so nothing was changed. Check that record in Bitdefender first.',
    $settle(60, $made['deployment_id'], $tech)[1], 'the earlier client still lists it, which nobody can answer on this page');
$gatewayIs();
$moving = static function (...$args) use ($second): array {
    $second->exec('UPDATE agents SET client_id=1 WHERE id=60');
    return mp_security_gateway_transport(...$args);
};
ft_same('err', bd_deploy_handle_not_installed(db(), $agentRow(60), $tech, ['deployment_id' => (string)$made['deployment_id'], 'confirm' => 'NOT INSTALLED'], null, $moving)[0],
    'another move while Bitdefender answers');
$is($made['deployment_id'], 'pending_verification', 'customer_ownership_changed', 'changed nothing');
$pdo->exec('UPDATE agents SET client_id=3 WHERE id=60');
ft_same('ok', $settle(60, $made['deployment_id'], $tech)[0], 'a person can settle it');
$made = $running(61);
$deployment = bd_deploy_by_id($pdo, $made['deployment_id']);
$overtaken = false;
$archived = static function (...$args) use ($pdo, $second, $made, $raw, $deployment, $agentRow, &$overtaken): array {
    if (!$overtaken) {
        $overtaken = true;
        $pdo->prepare('UPDATE bitdefender_install_exchanges SET contacted_at=UTC_TIMESTAMP() - INTERVAL 121 SECOND WHERE deployment_id=?')->execute([$made['deployment_id']]);
        bd_link_exchange($second, $agentRow(61), $made['job_id'], $deployment, $made['ticket'], $raw);
        $second->exec('UPDATE agents SET is_archived=1 WHERE id=61');
    }
    return mp_security_gateway_transport(...$args);
};
$refused(static fn() => bd_link_exchange($pdo, $agentRow(61), $made['job_id'], $deployment, $made['ticket'], $raw, $archived), 404, 'an overtaken request');
$is($made['deployment_id'], 'delivered', '', 'cannot end the installation that got the link');
foreach (["auth_token_hash=REPEAT('9',64)", "capabilities_json=JSON_ARRAY('" . MP_KEY_CHANGED_MARKER . "')"] as $i => $change) {
    $agent = 62 + $i;
    $made = $running($agent);
    $before = $agentRow($agent);
    $enrolled = static function (...$args) use ($second, $change, $agent): array {
        $second->exec("UPDATE agents SET $change WHERE id=$agent");
        return mp_security_gateway_transport(...$args);
    };
    $refused(static fn() => bd_link_exchange($pdo, $before, $made['job_id'], bd_deploy_by_id($pdo, $made['deployment_id']), $made['ticket'], $raw, $enrolled), 401, 'a new enrollment during the request');
    $is($made['deployment_id'], 'authorized', '', 'changes nothing');
    ft_same(null, $record($made['deployment_id'])['link_delivered_at'], 'and delivers nothing');
}
$passed('a move, an archive or a new key during the installation neither frees the computer nor passes the link on');

/* ── 16. What is checked is what is true now ── */
foreach ([true, false] as $receipt) {
    $agent = $receipt ? 64 : 65;
    $made = $running($agent);
    if (!$receipt) {
        $pdo->prepare('DELETE FROM bitdefender_customer_deployments WHERE deployment_id=?')->execute([$made['deployment_id']]);
        $pdo->prepare("UPDATE bitdefender_deployments SET idempotency_key=CONCAT('idem-',LPAD(id,16,'0')) WHERE id=?")->execute([$made['deployment_id']]);
    }
    $pdo->beginTransaction();
    $deployment = bd_deploy_by_id($pdo, $made['deployment_id']);
    ft_same(true, bd_customer_validate_binding($pdo, $deployment, false)['ok'], 'the snapshot is taken');
    $second->prepare("UPDATE jobs SET payload=JSON_SET(payload,'$.package_ref',?) WHERE id=?")->execute(['pkg_' . str_repeat('f', 32), $made['job_id']]);
    ft_same('customer_request_changed', bd_customer_validate_binding($pdo, $deployment, true)['error'] ?? null, 'a payload changed after the snapshot is seen');
    $pdo->rollBack();
}
$made = $create(66);
$gatewayIs(['fail' => ['packages' => [409, 'busy']]]);
$pdo->exec('UPDATE users SET is_active=0 WHERE id=3');
$later = mp_job_insert($pdo, 66, 1, 'message', 'later work');
ft_same($later, $poll(66)['id'] ?? null, 'only the later work is sent');
$pdo->exec('UPDATE users SET is_active=1 WHERE id=3');
$gatewayIs();
$is($made['deployment_id'], 'failed', 'customer_authorization_changed', 'a removed requester is refused even while Bitdefender cannot be asked');
foreach (range(1, 6) as $i) mp_job_insert($pdo, 67, 1, 'bitdefender_install', '{}');
$made = $create(67);
$evidence = bd_claim_evidence($pdo, 67, $raw);
ft_same($made['job_id'], $evidence['job'], 'any number of older damaged jobs is passed over');
$pdo->beginTransaction();
$held = ['claim' => false, 'deployment' => null, 'refuse' => null];
ft_same($held, bd_claim_check($pdo, 67, $made['job_id'], ['until' => hrtime(true) - 1] + $evidence), 'an answer the agent no longer waits for sends nothing');
ft_same(0, (int)($exchange($made['deployment_id'])['claim_failures'] ?? 0), 'and is not a failed check');
// The answer got older than Milepost accepts while the poll waited for a lock.
$stale = $evidence;
$stale['read']['data'][0]['observed_at'] = gmdate('c', time() - 3600);
ft_same([$held, null, 'customer_gateway_slow'], [bd_claim_check($pdo, 67, $made['job_id'], $stale), $exchange($made['deployment_id'])['claimed_at'], $exchange($made['deployment_id'])['claim_reason']],
    'an answer that got too old is a failed check, not a pickup');
$pdo->rollBack();
ft_same($made['job_id'], $poll(67)['id'] ?? null, 'the next poll does');
$passed('claims and links check the current payload, requester and time');

/* ── 17. Evidence that arrives late, is incomplete or cannot be read ── */
$waitingFor = static function (int $agent) use ($create, $pdo): int {
    $id = $create($agent)['deployment_id'];
    $pdo->prepare("UPDATE bitdefender_deployments SET state='delivered', link_delivered_at=UTC_TIMESTAMP() WHERE id=?")->execute([$id]);
    ft_same(true, bd_deploy_apply($pdo, $id, ['awaiting_enrollment', ''], 'agent'), 'the installer finished');
    return $id;
};
$id = $waitingFor(68);
$gatewayIs(['endpoints' => [$endpoint('9', 'Sample-68', ['modules' => ['edr_sensor' => 'disabled'] + $modules])]]);
$worker();
ft_same(['awaiting_enrollment', null], [$record($id)['state'], $record($id)['endpoint_ref']], 'a name without proof is not kept as the link');
$gatewayIs(['endpoints' => [$endpoint('b', 'Sample-68')]]);
$pdo->exec('ALTER TABLE bitdefender_match_decisions RENAME COLUMN company_ref TO unreadable');
$worker();
$is($id, 'awaiting_enrollment', '', 'without the staff answers nothing is verified');
$pdo->exec('ALTER TABLE bitdefender_match_decisions RENAME COLUMN unreadable TO company_ref');
$settled = static function (string $scope, string $customer) use ($second, $id, $raw): array {
    $read = bd_customer_read($scope, $customer, 'endpoints', $raw);
    bd_deploy_transition($second, $id, 'failed', 'staff_not_installed', 3, 'portal');
    return $read;
};
bd_customer_reconcile($pdo, $agentRow(68), bd_deploy_by_id($pdo, $id), '8west', $settled, $raw);
ft_same(['failed', null], [$record($id)['state'], $record($id)['endpoint_ref']], 'an answer after the record was settled writes nothing');
// Linked by an earlier release to a record that never proved anything.
$id = $waitingFor(68);
$pdo->prepare("UPDATE bitdefender_deployments SET endpoint_ref=?, match_confidence='high', updated_at=UTC_TIMESTAMP() - INTERVAL 25 HOUR WHERE id=?")->execute(['ep_' . str_repeat('9', 32), $id]);
$pdo->prepare("UPDATE jobs SET status='done', output='outcome=ok' WHERE id=?")->execute([$record($id)['job_id']]);
$gatewayIs(['endpoints' => [$endpoint('9', 'Sample-68', ['modules' => ['edr_sensor' => 'disabled'] + $modules])]]);
$worker();
$is($id, 'pending_verification', 'enrollment_overdue', 'an unproven link does not hide an overdue computer');
ft_same('err', $settle(68, $id, $tech)[0], 'first whose record it is');
ft_same('ok', $answer(68, $tech, '9', 'old_record')[0], 'an old one');
ft_same(null, $record($id)['endpoint_ref'], 'the wrong link is gone');
ft_same('ok', $settle(68, $id, $tech)[0], 'and the installation can be settled');
$passed('only a record that proves the installation is linked, and a wrong link can be corrected');

/* What code from before this release would write after a rollback. */
$rejected = 'ep_' . str_repeat('9', 32);
$old = $pdo->prepare("UPDATE bitdefender_deployments SET endpoint_ref=?, match_confidence='high' WHERE id=?");
$id = $waitingFor(68);
try { $old->execute([$rejected, $id]); throw new RuntimeException('a rejected record was linked'); }
catch (PDOException $e) { ft_same(1644, $e->errorInfo[1], 'the database refuses the rejected record'); }
$is($id, 'awaiting_enrollment', '', 'so the installation cannot be called protected by it');
$old->execute(['ep_' . str_repeat('b', 32), $id]);
$other = $waitingFor(20);
$old->execute([$rejected, $other]);
ft_same([$rejected, 'ep_' . str_repeat('b', 32)], [$record($other)['endpoint_ref'], $record($id)['endpoint_ref']], 'any other record or computer is not affected');
$passed('a rejected record stays rejected for older code too');

// Older code ends an installation on any report, which would free a computer an installer may be running on. The
// database applies bd_deploy_failure_proven to what that code writes, whatever was recorded before.
$move = $pdo->prepare('UPDATE bitdefender_deployments SET state=?, state_reason=? WHERE id=?');
$note = $pdo->prepare("INSERT INTO bitdefender_deployment_events(tenant_id,deployment_id,from_state,to_state,reason_code,source) VALUES(1,?,?,?,?,'agent')");
$last = static fn(): array => array_values($row('SELECT to_state, reason_code FROM bitdefender_deployment_events WHERE deployment_id=? ORDER BY id DESC LIMIT 1', [$id]));
$ends = [['unknown', 'unknown_error'], ['unknown', 'installer_exit_nonzero'], ['canceled', 'canceled'], ['canceled', '']];
foreach ([...BD_FAILED_BEFORE_START, ...BD_FAILED_AFTER_START, 'installer_timeout', 'unknown_error', 'link_unavailable', 'already_installed', 'canceled',
    'customer_ownership_changed', 'staff_not_installed', ''] as $reason) $ends[] = ['failed', $reason];
[$tried, $freed, $wrong] = [0, 0, []];
foreach ([[], [['verified', '']], [['pending_verification', 'installer_timeout']], [['awaiting_enrollment', '']], [['reboot_required', 'reboot_required']],
    [['pending_verification', 'already_installed']], [['installing', ''], ['pending_verification', 'report_conflict']]] as $before) {
    $pdo->prepare('DELETE FROM bitdefender_deployment_events WHERE deployment_id=?')->execute([$id]);
    foreach ($before as [$to, $reason]) $note->execute([$id, 'delivered', $to, $reason]);
    foreach (['delivered', 'installing', 'awaiting_enrollment', 'pending_verification'] as $from) foreach ($ends as [$end, $reason]) {
        $facts = bd_deploy_history_facts(array_map(static fn(array $e): array => ['to_state' => $e[0], 'reason_code' => $e[1]], [...$before, [$from, '']]));
        $kept = in_array($reason, ['link_unavailable', 'canceled'], true) && ($facts['finished'] || $facts['disputed']) ? 'report_conflict' : bd_deploy_unproven_reason($reason);
        $proven = $end === 'failed' && bd_deploy_failure_proven($reason, $facts);
        $expected = $proven ? [$end, $reason] : ['pending_verification', $kept];
        $move->execute([$from, '', $id]);
        $move->execute([$end, $reason, $id]);
        $note->execute([$id, $from, $end, $reason]);
        $now = $record($id);
        if ([[$now['state'], $now['state_reason']], $last(), $now['active_agent_id'] === null] !== [$expected, $expected, $proven]) $wrong[] = [$before, $from, $end, $reason, $now['state'], $now['state_reason'], $last()];
        $pdo->exec("DELETE FROM bitdefender_deployment_events WHERE deployment_id=$id ORDER BY id DESC LIMIT 1");
        $tried++;
        $freed += (int)$proven;
    }
}
ft_same([], array_slice($wrong, 0, 3), 'the database and the code agree on every ending, in the record and in its history');
ft_check($tried === 588 && $freed > 28 && $freed < 200, "with and without proof ($freed of $tried)");
$made = $create(92);
$move->execute(['failed', 'link_unavailable', $made['deployment_id']]);
$is($made['deployment_id'], 'failed', 'link_unavailable', 'an installation whose link never left Milepost still just ends');
$passed('older code cannot free a computer after its link was delivered');

/* ── 19. Something changes while Bitdefender answers ── */
$pdo->prepare("UPDATE bitdefender_deployments SET state='failed', state_reason='staff_not_installed' WHERE agent_id IN (20,68) AND active_agent_id IS NOT NULL")->execute();
$id = $waitingFor(68);
$renamed = static function (string $scope, string $customer) use ($second, $raw): array {
    $read = bd_customer_read($scope, $customer, 'endpoints', $raw);
    $second->exec("UPDATE agents SET hostname='Renamed-68' WHERE id=68");
    return $read;
};
$gatewayIs(['endpoints' => [$endpoint('c', 'Sample-68')]]);
bd_customer_reconcile($pdo, $agentRow(68), bd_deploy_by_id($pdo, $id), '8west', $renamed, $raw);
ft_same(['awaiting_enrollment', null], [$record($id)['state'], $record($id)['endpoint_ref']], 'a record with the earlier name proves nothing');
$pdo->exec("UPDATE agents SET hostname='Sample-68' WHERE id=68");
$pdo->prepare("UPDATE bitdefender_deployments SET state='failed', state_reason='staff_not_installed' WHERE id=?")->execute([$id]);
$gatewayIs();
$submit = static function (int $agent, callable $change) use ($agentRow, $tech, $package, $open): array {
    $token = $open($agent);
    $changing = static function (string $url, ...$args) use ($change): array {
        $answer = mp_security_gateway_transport($url, ...$args);
        if (str_ends_with($url, '/endpoints')) $change();
        return $answer;
    };
    return bd_deploy_handle_request(db(), $agentRow($agent), $tech, ['action' => 'install_computer', 'review_token' => $token,
        'package_ref' => $package['package_ref'], 'confirm' => 'INSTALL BITDEFENDER'], null, $changing);
};
$jobs = $installs(68);
ft_same('err', $submit(68, static fn() => $second->exec("UPDATE agents SET hostname='Renamed-68' WHERE id=68"))[0], 'a rename during the check stops the installation');
$pdo->exec("UPDATE agents SET hostname='Sample-68' WHERE id=68");
$start = static function (array $extra) use ($pdo, $fresh, $binding): string {
    try {
        $pdo->beginTransaction();
        bd_deploy_create($pdo, 68, $fresh(), 3, 'bdc-' . bin2hex(random_bytes(16)), 'corr-' . bin2hex(random_bytes(16)), ['binding' => $binding, 'client_id' => 1] + $extra);
        return 'created';
    } catch (MpBitdefenderDeployRefused $e) { return $e->getMessage(); }
    finally { $pdo->rollBack(); }
};
$pdo->exec('UPDATE bitdefender_match_decisions SET decided_at=UTC_TIMESTAMP() - INTERVAL 1 MINUTE');
ft_same(['created', 'review_changed'], [$start(['reviewed_at' => bd_utc(-30)]), $start(['reviewed_at' => bd_utc(-90)])],
    'an approval from before the upgrade holds until anyone answers anything in that company');
$listed = 'ep_' . str_repeat('9', 32);
$gatewayIs(['endpoints' => [$endpoint('9', 'Sample-68')]]);
$seen = $screen(68)['customer']['evidence'];
ft_same(['hostname' => 'Sample-68', 'answers' => bd_match_decisions($pdo, 68, $binding['company_ref']), 'owners' => $seen['owners']], $seen, 'the name and answers behind the verdict go with it');
ft_same([20], $seen['owners'][$listed], 'and who owns each record with this name');
ft_same('created', $start(['evidence' => $seen]), 'nothing changed, so it may start');
// The record is found to be another computer, or a new answer about another computer takes it.
$pdo->prepare("INSERT INTO bitdefender_match_decisions(tenant_id,agent_id,client_id,company_ref,endpoint_ref,decision,decided_at) VALUES(1,71,1,?,?,'same_computer',UTC_TIMESTAMP())")
    ->execute([$binding['company_ref'], $listed]);
ft_same(['review_changed', 'review_changed'], [$start(['evidence' => $seen]), $start(['reviewed_at' => bd_utc(-30)])], 'an answer about another computer counts too');
$token = $open(68);
ft_same([20, 71], $screen(68)['customer']['evidence']['owners'][$listed], 'a new review sees the new owner');
$pdo->exec('DELETE FROM bitdefender_match_decisions WHERE agent_id=71');
ft_same(['err', bd_deploy_reason_text('review_changed')], $review(68, $tech, $token)[0], 'and what changed between the review and the confirmation needs a new review');
$token = $open(68);
$pdo->exec("UPDATE agents SET hostname='Renamed-68' WHERE id=68");
ft_same(['err', bd_deploy_reason_text('review_changed')], $review(68, $tech, $token)[0], 'so does another name');
$pdo->exec("UPDATE agents SET hostname='Sample-68' WHERE id=68");
ft_same($jobs, $installs(68), 'no job was created');
$gatewayIs();
$passed('a rename or a changed answer during or after the check stops the installation');

/* ── 20. Installations from before client receipts, and a rejected record ── */
$legacy = static function (int $agent, ?string $ref) use ($waitingFor, $pdo): int {
    $pdo->prepare("UPDATE bitdefender_deployments SET state='failed', state_reason='staff_not_installed' WHERE agent_id=? AND active_agent_id IS NOT NULL")->execute([$agent]);
    $id = $waitingFor($agent);
    $pdo->prepare('DELETE FROM bitdefender_customer_deployments WHERE deployment_id=?')->execute([$id]);
    // The link is older than any answer.
    $answered = $pdo->prepare('UPDATE bitdefender_match_decisions SET agent_id=? WHERE agent_id=?');
    $answered->execute([99, $agent]);
    $pdo->prepare("UPDATE bitdefender_deployments SET idempotency_key=CONCAT('idem-',LPAD(id,16,'0')), endpoint_ref=?, match_confidence=? WHERE id=?")->execute([$ref, $ref === null ? 'none' : 'high', $id]);
    $answered->execute([$agent, 99]);
    return $id;
};
$listed = $endpoint('d', 'Sample-68');
$account = static function (string $mode, int $age, array $items = []): array {
    // Every computer the latest report saw carries the time of that report.
    $at = gmdate('Y-m-d\TH:i:s\Z', time() - $age);
    return ['account' => ['mode' => $mode, 'at' => $at, 'items' => array_map(static fn(array $item): array => array_diff_key($item,
        array_flip(['detail_state', 'online_state', 'policy', 'security_agent', 'modules', 'license_state', 'malware'])) + ['observed_at' => $at], $items)]];
};
// The Gateway goes on listing a computer that Bitdefender lost, with the time of the last report that saw it.
$forgotten = ['observed_at' => gmdate('Y-m-d\TH:i:s\Z', time() - 86400), 'protection_state' => 'stale'];
$reconcile = static fn(int $id, ?callable $meanwhile = null, int $agent = 68, ?array $listing = null): array => bd_deploy_reconcile($pdo, $agentRow($agent), bd_deploy_by_id($pdo, $id), '8west',
    static fn(): array => ['ok' => true, 'data' => [$listing ?? $listed]],
    static function () use ($listed, $listing, $meanwhile): array { if ($meanwhile !== null) $meanwhile(); return ['ok' => true, 'data' => ($listing ?? $listed) + ['observed_at' => gmdate('c')]]; });
$rejected = static fn(string $when): string => "UPDATE bitdefender_match_decisions SET decided_at=UTC_TIMESTAMP() $when INTERVAL 1 MINUTE WHERE agent_id=68";
// The client's list asks its own question. The account names the record differently, so its choice must stay visible.
$id = $legacy(68, null);
ft_same(true, bd_deploy_transition($pdo, $id, 'pending_verification', 'enrollment_overdue', null, 'reconcile'), 'a day without an answer');
$gatewayIs(['endpoints' => [$endpoint('c', 'Sample-68')]] + $account('live', 60, [$listed]));
require_once "$app/lib/bitdefender_deploy_panel.php";
$html = bd_deploy_render_panel($screen(68), 'csrf', $agentRow(68), null, $tech);
ft_check(str_contains($html, 'data-bd-match') && str_contains($html, 'value="bitdefender_confirm_match"') && str_contains($html, 'value="' . $listed['endpoint_ref'] . '"'),
    'both the question and the choice from the account list are on the page');
$gatewayIs();
foreach ([null, $listed['endpoint_ref']] as $ref) {
    $id = $legacy(68, $ref);
    $found = $reconcile($id);
    ft_same(['awaiting_enrollment', null, [], [$listed['endpoint_ref']]], [$record($id)['state'], $record($id)['endpoint_ref'], $found['advanced'], array_column($found['choices'], 'endpoint_ref')],
        'after a rejection the account list only offers the record to a person');
}
$gatewayIs($account('live', 60, [$listed]));
$confirm = static fn(): string => bd_deploy_handle_match_confirmation($pdo, $agentRow(68), $tech, ['endpoint_ref' => $listed['endpoint_ref']], $raw)[0];
ft_same('ok', $confirm(), 'a person links the record');
$pdo->exec($rejected('+'));
$found = $reconcile($id);
ft_same(['awaiting_enrollment', null, 1], [$record($id)['state'], $record($id)['endpoint_ref'], count($found['choices'])], 'a rejection after that choice asks again');
$pdo->exec($rejected('-'));
ft_same('ok', $confirm(), 'a person links the record again');
$reconcile($id, static fn() => $second->exec($rejected('+')));
$is($id, 'awaiting_enrollment', '', 'a rejection of a chosen record during the read counts too');
$pdo->exec($rejected('-'));
$reconcile($id);
$is($id, 'succeeded', 'provider_confirmed', 'the last choice counts');
$again = $legacy(68, null);
ft_same([$listed['endpoint_ref']], array_column($reconcile($again)['choices'], 'endpoint_ref'), 'the next installation asks again instead of trusting that choice or going quiet');
ft_same('ok', $confirm(), 'and a person can answer');
$gatewayIs();
$pdo->prepare("UPDATE bitdefender_deployments SET state='failed', state_reason='staff_not_installed' WHERE id=?")->execute([$again]);
$pdo->exec("UPDATE bitdefender_deployments SET endpoint_ref=NULL, match_confidence='none' WHERE agent_id=68");
$id = $legacy(68, $listed['endpoint_ref']);
$pdo->exec('UPDATE bitdefender_match_decisions SET agent_id=20 WHERE agent_id=68');
$reconcile($id, static fn() => $second->exec('UPDATE bitdefender_match_decisions SET agent_id=68 WHERE agent_id=20'));
$is($id, 'awaiting_enrollment', '', 'a rejection during the read counts for a link by name');
$gatewayIs(['endpoints' => [$endpoint('e', 'Sample-87')]]);
ft_same('ok', $answer(87, $tech, 'e', 'old_record')[0], 'rejected in the client list');
$gatewayIs();
$moved = $legacy(87, null);
$pdo->exec('UPDATE agents SET client_id=3 WHERE id=87');
$found = $reconcile($moved, null, 87, $endpoint('f', 'Sample-87'));
ft_same(['awaiting_enrollment', null, 1], [$record($moved)['state'], $record($moved)['endpoint_ref'], count($found['choices'])], 'a move to another client does not undo the rejection');
try { $old->execute(['ep_' . str_repeat('f', 32), $moved]); throw new RuntimeException('a rejected computer was linked by its name'); }
catch (PDOException $e) { ft_same(1644, $e->errorInfo[1], 'the database asks for a person too, whatever the account calls the record'); }
$passed("the account's own list cannot bring back a record staff rejected");

// A name becomes a link only together with what proves the installation.
$id = $legacy(88, null);
$link88 = static fn(): array => [$record($id)['state'], $record($id)['endpoint_ref'], (int)$one("SELECT COUNT(*) n FROM bitdefender_deployment_events WHERE deployment_id=? AND reason_code='endpoint_matched'", [$id])];
$enrolled = $endpoint('0', 'Sample-88');
$reconcile($id, null, 88, ['policy' => ['state' => 'not_applied']] + $enrolled);
ft_same(['awaiting_enrollment', null, 0], $link88(), 'a record that proves nothing yet is not kept');
$reconcile($id, static fn() => $second->exec("UPDATE agents SET hostname='Renamed-88' WHERE id=88"), 88, $enrolled);
ft_same(['awaiting_enrollment', null, 0], $link88(), 'nor one with a name this computer lost during the read');
$reconcile($id, null, 88, $enrolled);
ft_same(['awaiting_enrollment', null, 0], $link88(), 'nor at the next check');
$pdo->exec("UPDATE agents SET hostname='Sample-88' WHERE id=88");
$reconcile($id, null, 88, ['observed_at' => gmdate('c', time() - 3600)] + $enrolled);
ft_same(['awaiting_enrollment', null, 0], $link88(), 'nor what Bitdefender saw before this installation');
$reconcile($id, null, 88, $enrolled);
ft_same(['succeeded', $enrolled['endpoint_ref'], 1], $link88(), 'the proof links it');
$id = $legacy(89, 'ep_' . str_repeat('5', 32));
$pdo->exec("UPDATE agents SET hostname='Renamed-89' WHERE id=89");
$reconcile($id, null, 89, $endpoint('5', 'Sample-89'));
ft_same(['awaiting_enrollment', null, 'none'], [$record($id)['state'], $record($id)['endpoint_ref'], $record($id)['match_confidence']], 'a link an earlier version kept by name goes with the name');
$passed('an account-wide record is linked only with proof from after the installation, for the computer as it is now');
$id = (int)$row('SELECT MAX(id) id FROM bitdefender_deployments WHERE agent_id=68')['id'];

/* ── 21. What "not installed" needs ── */
$pdo->prepare("UPDATE bitdefender_deployments SET state='pending_verification', state_reason='enrollment_overdue', endpoint_ref=NULL, match_confidence='none' WHERE id=?")->execute([$id]);
$pdo->prepare("UPDATE jobs SET status='done', output='outcome=ok' WHERE id=?")->execute([$record($id)['job_id']]);
$less = static fn(array $over): array => ['account' => $over + $account('live', 60)['account']];
foreach (['a test connection' => $account('mock', 60), 'an old report' => $account('live', 7200), 'no report' => [], 'a connection that is switched off' => $less(['enabled' => false]),
    'an outdated list' => $less(['status' => 'stale']), 'a list shorter than the report counts' => $less(['count' => 1])] as $label => $over) {
    $gatewayIs($over);
    ft_same('err', $settle(68, $id, $tech)[0], "$label is no evidence");
}
$gatewayIs($account('live', 60, [$listed]));
ft_same('Bitdefender still lists a computer that may be this one, so nothing was changed. Check that record in Bitdefender first.', $settle(68, $id, $tech)[1], 'the account still lists the name');
$gatewayIs(['endpoints' => [$endpoint('c', 'Sample-68')]] + $account('live', 60));
ft_same('Bitdefender lists a computer that may be this one. Answer whether it is first.', $settle(68, $id, $tech)[1], 'so does its client, whose computers are never in the account list');
$gatewayIs(['fail' => ['endpoints' => [504, 'provider_timeout']]] + $account('live', 60));
ft_same('err', $settle(68, $id, $tech)[0], 'and that list has to be read');
$gatewayIs($account('live', 60, [$forgotten + $listed]));
ft_same('ok', $settle(68, $id, $tech)[0], 'a live, recent and complete report that did not see it any more is');
$id = $waitingFor(68);
$pdo->prepare("UPDATE bitdefender_deployments SET state='pending_verification', state_reason='enrollment_overdue' WHERE id=?")->execute([$id]);
$pdo->prepare("UPDATE jobs SET status='done', output='outcome=ok' WHERE id=?")->execute([$record($id)['job_id']]);
$remapped = ['binding' => array_replace($binding, ['company_ref' => 'cmp_' . str_repeat('e', 32)])];
ft_same(true, bd_customer_binding_valid($remapped['binding']), 'a well-formed link to another company');
$looked = 'I CHECKED THE COMPUTER';
foreach (['another company' => $remapped, "the account's own company" => $remapped + $account('live', 60), 'no company' => ['fail' => ['endpoints' => [409, 'not_mapped']]]] as $label => $over) {
    $gatewayIs($over);
    ft_check(str_contains($settle(68, $id, $tech)[1], "type $looked instead"), "the empty list of $label is not, and nothing else can be asked");
}
foreach (['a failed read' => ['fail' => ['endpoints' => [504, 'provider_timeout']]], 'a record with its name' => $remapped + ['endpoints' => [$endpoint('c', 'Sample-68')]]] as $label => $over) {
    $gatewayIs($over);
    ft_same('err', $settle(68, $id, $tech, $looked)[0], "$label still counts more than a person");
}
$is($id, 'pending_verification', 'enrollment_overdue', 'none of it changed anything');
$gatewayIs($remapped);
ft_same('ok', $settle(68, $id, $tech, $looked)[0], 'a person who looked at the computer can settle it');
ft_same("deployment=$id company=unreadable", $one("SELECT detail FROM audit_log WHERE action='bitdefender_not_installed' AND agent_id=68 ORDER BY id DESC LIMIT 1"), 'and the audit says that nobody could ask Bitdefender');
$gatewayIs();
$passed('"not installed" is checked with the company the installation went to, and never with another one');

// The client the computer has now may have no Bitdefender company at all. That list is not missing, it does not exist.
$catalogue = ['source_mode' => 'live', 'connection' => ['display_name' => 'Sample', 'verified_at' => gmdate('Y-m-d\TH:i:s\Z')], 'companies' => [], 'bindings' => []];
foreach (['the Gateway says so' => [true, [], $raw], "an older Gateway's company catalogue says so" => [true, ['old' => true, 'companies' => $catalogue], $raw],
    'and so it does for the account' => [false, ['old' => true, 'companies' => $catalogue], $raw],
    'client connections are switched off' => [false, ['old' => true], ['customer_companies_enabled' => false] + $raw]] as $label => [$client, $over, $config]) {
    $id = $client ? $waitingFor(126) : $legacy(126, null);
    $pdo->prepare("UPDATE jobs SET status='done', output='outcome=ok' WHERE id=?")->execute([$record($id)['job_id']]);
    ft_same(true, bd_deploy_transition($pdo, $id, 'pending_verification', 'enrollment_overdue', null, 'reconcile'), 'a day without an answer');
    $pdo->exec('UPDATE agents SET client_id=3 WHERE id=126');
    $gatewayIs(['old' => true] + $account('live', 60));
    ft_same('Milepost could not check Bitdefender right now, so nothing was changed. Try again shortly.', $settle(126, $id, $tech)[1], 'nobody knows whether that client has a company');
    $gatewayIs($over + $account('live', 60));
    ft_same('ok', bd_deploy_handle_not_installed(db(), $agentRow(126), $tech, ['deployment_id' => (string)$id, 'confirm' => 'NOT INSTALLED'], $config)[0], $label);
    $pdo->exec('UPDATE agents SET client_id=1 WHERE id=126');
}
$gatewayIs();
$passed('a client without a Bitdefender company never keeps a computer reserved');

/* ── 22. One poll: damaged records, older work, a new key and a slow database ── */
foreach ([52, 53, 54, 55] as $agent) {
    $pdo->exec("UPDATE bitdefender_deployments SET state='failed', state_reason='staff_not_installed' WHERE agent_id=$agent AND active_agent_id IS NOT NULL");
    $pdo->exec("UPDATE jobs SET status='expired' WHERE agent_id=$agent AND status IN ('queued','running')");
}
$made = $create(55);
$pdo->prepare('DELETE FROM bitdefender_customer_deployments WHERE deployment_id=?')->execute([$made['deployment_id']]);
$later = mp_job_insert($pdo, 55, 1, 'message', 'later work');
$before = count($calls());
ft_same($later, $poll(55)['id'] ?? null, 'a damaged installation does not hold back later work');
$is($made['deployment_id'], 'failed', 'customer_request_changed', 'and is refused');
ft_same(['error', 0], [$one('SELECT status FROM jobs WHERE id=?', [$made['job_id']]), count($calls()) - $before], 'its job is never sent, and Bitdefender is not asked');
$made = $create(90);
$later = mp_job_insert($pdo, 90, 1, 'message', 'later work');
$gatewayIs(['slow' => ['packages' => 2]]);
[$status, $wire] = $during('jobs.php', 90, null, static function () use ($second, $made): void {
    usleep(900000);
    $second->prepare('DELETE FROM bitdefender_customer_deployments WHERE deployment_id=?')->execute([$made['deployment_id']]);
});
ft_same([200, $later], [$status, $wire['job']['id'] ?? null], 'nor does one that is damaged while Bitdefender answers');
$is($made['deployment_id'], 'failed', 'customer_request_changed', 'which is refused too');
$gatewayIs();
$made = $running(90);
$pdo->prepare('DELETE FROM bitdefender_customer_deployments WHERE deployment_id=?')->execute([$made['deployment_id']]);
ft_same(409, $ask(90, $made['job_id'], $made['ticket']), 'nor does a damaged one get its link');
$is($made['deployment_id'], 'failed', 'customer_request_changed', 'so it is over');
// Damaged after its link left. The installer may have run, so the computer stays reserved, every page opens and a person can settle it.
$made = $running(90);
ft_same(200, $ask(90, $made['job_id'], $made['ticket']), 'link');
$pdo->prepare('DELETE FROM bitdefender_customer_deployments WHERE deployment_id=?')->execute([$made['deployment_id']]);
ft_same([200, 'awaiting_enrollment'], [$report(90, $made['job_id'], ['outcome' => 'ok', 'exit_code' => 0])[0], $record($made['deployment_id'])['state']], 'the computer can still report');
ft_same(200, $finish(90, $made['job_id'], 'ok'), 'and finish');
$ninety = 'ep_' . str_repeat('90', 16);
$gatewayIs(['endpoints' => [$endpoint('0', 'Sample-90', ['endpoint_ref' => $ninety])]]);
$pdo->prepare("UPDATE bitdefender_deployments SET endpoint_ref=?, match_confidence='high' WHERE id=?")->execute([$ninety, $made['deployment_id']]);
ft_same('pending_verification', $screen(90)['deployment']['state'], 'the page opens and asks, whatever an earlier version linked');
$worker();
$is($made['deployment_id'], 'pending_verification', 'customer_request_changed', 'nothing is verified with a damaged approval');
ft_same('err', bd_deploy_handle_match_confirmation($pdo, $agentRow(90), $tech, ['endpoint_ref' => $ninety], $raw)[0], 'nor linked');
ft_same('Bitdefender lists a computer that may be this one. Answer whether it is first.', $settle(90, $made['deployment_id'], $tech, $looked)[1], 'nor recorded as not installed while its client lists it');
$gatewayIs($account('live', 60));
ft_same('err', $settle(90, $made['deployment_id'], $tech)[0], 'no list stands in for the company nobody can name any more');
ft_same('ok', $settle(90, $made['deployment_id'], $tech, $looked)[0], 'a person who looked at the computer can settle it');
$gatewayIs();
$older = array_map(static fn(int $i): int => mp_job_insert($pdo, 54, 1, 'powershell', "echo $i"), [1, 2, 3]);
$made = $create(54);
$gatewayIs(['fail' => ['packages' => [504, 'provider_timeout']]]);
$before = count($calls('packages'));
foreach ($older as $command) ft_same($command, $poll(54)['id'] ?? null, 'older commands go first');
ft_same([1, 1], [count($calls('packages')) - $before, (int)$exchange($made['deployment_id'])['claim_failures']], 'and wait for one failed check, not for one each');
$gatewayIs();
$made = $running(52);
ft_same(200, $ask(52, $made['job_id'], $made['ticket']), 'link');
$body = json_encode(['job_id' => $made['job_id'], 'status' => 'error', 'exit_code' => 1, 'output' => 'outcome=download_failed']);
$capabilities = $agentRow(52)['capabilities_json'];
$pdo->prepare('UPDATE agents SET capabilities_json=? WHERE id=52')->execute([json_encode([MP_KEY_CHANGED_MARKER])]);
ft_same(401, ft_test_http('jobs.php', 52, $body, ['Content-Type: application/json'])[0], 'a computer waiting for its first check-in with a new key');
$pdo->prepare('UPDATE agents SET capabilities_json=? WHERE id=52')->execute([$capabilities]);
$second->beginTransaction();
$second->query('SELECT id FROM tenants WHERE id=1 FOR UPDATE')->fetchAll();
[$status] = $during('jobs.php', 52, $body, static function () use ($second): void {
    usleep(700000);
    $second->exec("UPDATE agents SET auth_token_hash=REPEAT('8',64) WHERE id=52");
    $second->commit();
});
ft_same([401, 'running', null], [$status, $one('SELECT status FROM jobs WHERE id=?', [$made['job_id']]), $one('SELECT output FROM jobs WHERE id=?', [$made['job_id']])], 'a result sent with the earlier key ends nothing');
$pdo->prepare('UPDATE agents SET auth_token_hash=? WHERE id=52')->execute([hash('sha256', $tokens[52])]);
// The agent's patience cut to two seconds, and a database that takes three. Only for the request that is held back:
// on a busy machine an ordinary answer can take longer than two seconds.
$recovery = file_get_contents("$app/lib/bitdefender_install_recovery.php");
$shorter = str_replace('BD_AGENT_WAIT_SECONDS = 24', 'BD_AGENT_WAIT_SECONDS = 2', $recovery, $count);
ft_same(1, $count, 'shorter wait');
$impatient = static function (callable $request) use ($app, $recovery, $shorter): mixed {
    core_test_put("$app/lib/bitdefender_install_recovery.php", $shorter);
    try { return $request(); }
    finally { core_test_put("$app/lib/bitdefender_install_recovery.php", $recovery); }
};
$stuck = mp_job_insert($pdo, 53, 1, 'message', 'running too long');
$pdo->prepare("UPDATE jobs SET status='running', picked_at=UTC_TIMESTAMP() - INTERVAL 45 MINUTE WHERE id=?")->execute([$stuck]);
$made = $create(53);
$hold = static function (string $sql) use ($second): callable {
    $second->beginTransaction();
    $second->query($sql)->fetchAll();
    return static function () use ($second): void { sleep(3); $second->commit(); };
};
[$status, $wire] = $impatient(static fn() => $during('jobs.php', 53, null, $hold("SELECT id FROM jobs WHERE id=$stuck FOR UPDATE")));
ft_same([200, null, 'queued'], [$status, $wire['job'], $one('SELECT status FROM jobs WHERE id=?', [$made['job_id']])], 'an agent that stopped waiting during the clean-up gets no installation');
ft_same($made['job_id'], $poll(53)['id'] ?? null, 'the next poll does');
$asked = count($calls('link'));
[$status] = $impatient(static fn() => $during('bd_install.php', 53, json_encode(['job_id' => $made['job_id'], 'action' => 'link', 'ticket' => $made['ticket']]), $hold('SELECT id FROM tenants WHERE id=1 FOR UPDATE')));
ft_same([503, 'authorized', $asked], [$status, $record($made['deployment_id'])['state'], count($calls('link'))], 'nor a link: Bitdefender is not asked and nothing changes');
$free = static function (int $agent) use ($pdo): void {
    $pdo->exec("UPDATE jobs SET status='expired' WHERE agent_id=$agent AND status IN ('queued','running')");
    $pdo->exec("UPDATE bitdefender_deployments SET state='failed', state_reason='staff_not_installed' WHERE agent_id=$agent AND active_agent_id IS NOT NULL");
};
// Bitdefender answered in time, but the database holds the delivery back until the agent is gone.
$free(53);
$gatewayIs(['slow' => ['link' => 1]]);
$made = $running(53);
[$status] = $impatient(static fn() => $during('bd_install.php', 53, json_encode(['job_id' => $made['job_id'], 'action' => 'link', 'ticket' => $made['ticket']]), static function () use ($second): void {
    usleep(700000);
    $second->beginTransaction();
    $second->query('SELECT id FROM tenants WHERE id=1 FOR UPDATE')->fetchAll();
    sleep(3);
    $second->commit();
}));
ft_same([503, null], [$status, $record($made['deployment_id'])['link_delivered_at']], 'a link that would reach nobody is not delivered');
$finish(53, $made['job_id'], 'link_unavailable', 1);
$worker();
$is($made['deployment_id'], 'failed', 'link_unavailable', 'and the computer says that it got none');
$gatewayIs();
$free(53);
$made = $running(53);
$pdo->exec("CREATE TRIGGER test_slow_write BEFORE UPDATE ON bitdefender_deployments FOR EACH ROW
    BEGIN IF NEW.agent_id=53 AND NEW.state='delivered' THEN DO SLEEP(3); END IF; END");
ft_same([503, null], [$impatient(static fn() => $ask(53, $made['job_id'], $made['ticket'])), $record($made['deployment_id'])['link_delivered_at']], 'nor is one that takes too long to record');
$pdo->exec('DROP TRIGGER test_slow_write');
$free(53);
$made = $create(53);
[$status, $wire] = $impatient(static fn() => $during('jobs.php', 53, null, $hold('SELECT id FROM users WHERE id=3 FOR UPDATE')));
ft_same([200, null, 'queued', 0], [$status, $wire['job'], $one('SELECT status FROM jobs WHERE id=?', [$made['job_id']]), (int)($exchange($made['deployment_id'])['claim_failures'] ?? 0)],
    'nor an installation whose pickup took too long, which is not a failed check');
$message = mp_job_insert($pdo, 91, 1, 'message', 'for an agent that is gone');
[$status, $wire] = $impatient(static fn() => $during('jobs.php', 91, null, $hold('SELECT id FROM tenants WHERE id=1 FOR UPDATE')));
ft_same([200, null, 'queued'], [$status, $wire['job'], $one('SELECT status FROM jobs WHERE id=?', [$message])], 'any other work stays queued as well');
ft_same($message, $poll(91)['id'] ?? null, 'until the agent asks again');
$passed('one damaged, slow or outdated part never misleads or blocks the rest of a poll');

/* ── 23. Real waits: the agent gives up after 30 seconds ── */
$timed = static function (string $route, int $agent, ?string $body) use ($during): array {
    $began = hrtime(true);
    [$status, $wire] = $during($route, $agent, $body, static fn() => null);
    return [$status, $wire, (hrtime(true) - $began) / 1e9];
};
$pdo->exec("UPDATE jobs SET status='expired' WHERE agent_id IN (52,53) AND status IN ('queued','running')");
$pdo->exec("UPDATE bitdefender_deployments SET state='failed', state_reason='staff_not_installed' WHERE agent_id IN (52,53) AND active_agent_id IS NOT NULL");
$made = $create(53);
$later = mp_job_insert($pdo, 53, 1, 'message', 'later work');
$gatewayIs(['slow' => ['packages' => 40]]);
[$status, $wire, $seconds] = $timed('jobs.php', 53, null);
ft_same([200, $later, 'queued'], [$status, $wire['job']['id'] ?? null, $one('SELECT status FROM jobs WHERE id=?', [$made['job_id']])], 'a silent Gateway holds back only the installation');
ft_check($seconds > 14 && $seconds < 24, "and the agent has its other work in time ($seconds s)");
$gatewayIs(['slow' => ['link' => 12]]);
$pdo->prepare('UPDATE bitdefender_install_exchanges SET claim_retry_at=NULL WHERE deployment_id=?')->execute([$made['deployment_id']]);
ft_same($made['job_id'], $poll(53)['id'] ?? null, 'pickup');
$ticketBody = static fn(array $made): string => json_encode(['job_id' => $made['job_id'], 'action' => 'link', 'ticket' => $made['ticket']]);
[$status, $wire, $seconds] = $timed('bd_install.php', 53, $ticketBody($made));
ft_same([200, $link], [$status, $wire['installation_link'] ?? null], 'a slow answer still brings the link');
ft_check($seconds >= 12 && $seconds < 24, "while the agent waits ($seconds s)");
$deliveries[$made['job_id']] = ($deliveries[$made['job_id']] ?? 0) + 1;
$made = $running(52);
$gatewayIs(['slow' => ['link' => 40]]);
[$status, , $seconds] = $timed('bd_install.php', 52, $ticketBody($made));
ft_check($status === 502 && $seconds > 14 && $seconds < 24, "a silent Gateway is given up before the agent gives up ($status, $seconds s)");
$gatewayIs();
$finish(52, $made['job_id'], 'link_unavailable', 1);
$worker();
ft_same(['failed', null], [$record($made['deployment_id'])['state'], $record($made['deployment_id'])['link_delivered_at']], 'no link left, and the agent result changes nothing');
// Something else holds a job that ran too long. The next poll cleans it up, and this one goes on.
$stuck = mp_job_insert($pdo, 91, 1, 'message', 'running too long');
$pdo->prepare("UPDATE jobs SET status='running', picked_at=UTC_TIMESTAMP() - INTERVAL 45 MINUTE WHERE id=?")->execute([$stuck]);
$later = mp_job_insert($pdo, 91, 1, 'message', 'later work');
$second->beginTransaction();
$second->query("SELECT id FROM jobs WHERE id=$stuck FOR UPDATE")->fetchAll();
[$status, $wire] = $during('jobs.php', 91, null, static function () use ($second): void { sleep(7); $second->commit(); });
ft_same([200, $later], [$status, $wire['job']['id'] ?? null], 'a job that cannot be cleaned up yet does not hold back the next one');
$passed('real waits stay inside the time the agent has');

/* ── 18. Another transaction holds a lock ── */
// A paid order can hold the tenant while its own remote checks run. The agent asks for its link only once, so this request waits.
$made = $running(69);
$gatewayIs(['slow' => ['link' => 2]]);
$second->beginTransaction();
$second->query('SELECT id FROM tenants WHERE id=1 FOR UPDATE')->fetchAll();
[$status, $wire] = $during('bd_install.php', 69, $ticketBody($made), static function () use ($second): void {
    sleep(6);
    $second->commit();
    usleep(900000);
    // Now Bitdefender is being asked.
    $second->beginTransaction();
    $second->query('SELECT id FROM tenants WHERE id=1 FOR UPDATE')->fetchAll();
    sleep(7);
    $second->commit();
});
ft_same([200, $link], [$status, $wire['installation_link'] ?? null], 'a database that is busy before and after Bitdefender answers');
$deliveries[$made['job_id']] = ($deliveries[$made['job_id']] ?? 0) + 1;
$gatewayIs();
$worker();
$first = (int)bd_worker_candidates($pdo)[0]['id'];
$pdo->exec("UPDATE bitdefender_install_exchanges SET checked_at='2020-01-01'");
$second->beginTransaction();
$second->query("SELECT deployment_id FROM bitdefender_install_exchanges WHERE tenant_id=1 AND deployment_id=$first FOR UPDATE")->fetchAll();
bd_worker_run_tenant($pdo, '8west', static fn(): array => ['ok' => false], 40);
ft_same(1, (int)$one("SELECT COUNT(*) n FROM bitdefender_install_exchanges x JOIN bitdefender_deployments d ON d.id=x.deployment_id
    WHERE d.active_agent_id IS NOT NULL AND d.tenant_id=1 AND (x.checked_at<'2021-01-01' OR x.checked_at IS NULL OR d.id=$first)"), 'one held record does not stop the others');
$second->rollBack();
$passed('a held lock costs seconds, not the installation or the whole check');

/* ── 24. What earlier releases closed without proof ── */
// As such a release left it: the job is long over, the link was delivered and the computer is free.
$ended = static function (int $agent, string $state, string $reason, array $steps = []) use ($create, $pdo, $note): int {
    $made = $create($agent);
    $pdo->prepare("UPDATE jobs SET status='error', picked_at=UTC_TIMESTAMP() - INTERVAL 9 DAY, finished_at=UTC_TIMESTAMP() - INTERVAL 9 DAY, output=? WHERE id=?")->execute(["outcome=$reason", $made['job_id']]);
    foreach ([...$steps, $state] as $to) $note->execute([$made['deployment_id'], 'delivered', $to, $to === $state ? $reason : '']);
    $pdo->prepare('UPDATE bitdefender_deployments SET state=?, state_reason=?, link_delivered_at=UTC_TIMESTAMP() - INTERVAL 9 DAY WHERE id=?')->execute([$state, $reason, $made['deployment_id']]);
    return $made['deployment_id'];
};
$timeout = $ended(71, 'failed', 'installer_timeout', ['installing']);
$unclear = $ended(72, 'unknown', 'unknown_error', ['downloading']);
$missing = $ended(73, 'failed', 'link_unavailable');
$proven = $ended(74, 'failed', 'installer_exit_nonzero', ['installing']);
$contradicted = $ended(75, 'failed', 'installer_exit_nonzero', ['installing', 'awaiting_enrollment']);
$replaced = $ended(76, 'failed', 'download_failed', ['downloading']);
$newest = $ended(76, 'failed', 'signer_not_allowed', ['downloading']);
$move->execute(['failed', 'installer_timeout', $replaced]);
$overlapped = $ended(79, 'failed', 'download_failed', ['downloading']);
$early = $ended(79, 'failed', 'signer_not_allowed', ['downloading']);
$move->execute(['failed', 'installer_timeout', $overlapped]);
// A person looked at one computer while that installer could still run, and at the other when it had to be over.
$looked = [];
foreach ([100, 101] as $agent) {
    $looked[$agent] = [$ended($agent, 'failed', 'download_failed', ['downloading']), $ended($agent, 'failed', 'staff_not_installed')];
    $move->execute(['failed', 'installer_timeout', $looked[$agent][0]]);
}
$pdo->exec("UPDATE jobs j JOIN bitdefender_deployments d ON d.job_id=j.id SET j.output='outcome=installer_timeout' WHERE d.id IN ($replaced,$overlapped,{$looked[100][0]},{$looked[101][0]})");
// The computer looks for Bitdefender before it asks for a link. A later link answers for the earlier installer only when that one had to be over.
$asked = $pdo->prepare('UPDATE bitdefender_deployments SET link_delivered_at=UTC_TIMESTAMP() - INTERVAL ? MINUTE WHERE id=?');
$pdo->exec('SET @test_ageing=1');
foreach ([[$replaced, 600], [$newest, 539], [$overlapped, 600], [$early, 545]] as $times) $asked->execute([$times[1], $times[0]]);
foreach ([100 => 545, 101 => 539] as $agent => $minutes) {
    $asked->execute([600, $looked[$agent][0]]);
    $asked->execute([590, $looked[$agent][1]]);
    $pdo->prepare('UPDATE bitdefender_deployments SET updated_at=UTC_TIMESTAMP() - INTERVAL ? MINUTE WHERE id=?')->execute([$minutes, $looked[$agent][1]]);
}
$pdo->exec('SET @test_ageing=NULL');
$gone = $ended(77, 'failed', 'installer_timeout', ['installing']);
$pdo->exec('UPDATE agents SET is_archived=1 WHERE id=77');
$paid = $ended(78, 'failed', 'installer_timeout', ['installing']);
// Stands in for the guard of an open paid order, which holds the computer itself.
$pdo->exec("CREATE TRIGGER test_paid_order BEFORE UPDATE ON bitdefender_deployments FOR EACH ROW
    BEGIN IF NEW.agent_id=78 AND NEW.state='pending_verification' THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='A paid installation is open'; END IF; END");
foreach ([71, 72, 73, 75, 78, 79, 100] as $agent) {
    $before = $installs($agent);
    try { $create($agent); throw new RuntimeException('a second installation was accepted'); }
    catch (MpBitdefenderDeployRefused $e) { ft_same(['deployment_in_flight', $before], [$e->getMessage(), $installs($agent)], "nothing starts on $agent while the earlier installer may still be running"); }
}
$jobs = (int)$one('SELECT COUNT(*) n FROM jobs');
$notes = static fn(): int => (int)$one('SELECT COUNT(*) n FROM bitdefender_deployment_events WHERE deployment_id IN (?,?,?,?,?,?,?,?,?)', [$timeout, $unclear, $missing, $proven, $contradicted, $replaced, $newest, $gone, $paid]);
$before = $notes();
ft_same('deployment_in_flight', $screen(73)['eligibility']['reason'], 'the computer page says that it is not free');
$is($missing, 'pending_verification', 'delivery_unconfirmed', 'and puts the record back in question');
$worker();
$is($timeout, 'pending_verification', 'installer_timeout', 'so does the background check');
$is($unclear, 'pending_verification', 'unknown_error', 'for an unclear end');
$is($contradicted, 'pending_verification', 'report_conflict', 'and for one its own history contradicts');
$is($proven, 'failed', 'installer_exit_nonzero', 'a proven failure stays');
$is($replaced, 'failed', 'installer_timeout', 'so does one whose installer had to be over before the next one began');
$is($overlapped, 'pending_verification', 'installer_timeout', 'but not one whose installer could still run then');
ft_same($overlapped, (int)$screen(79)['deployment']['id'], 'and it is the one its page shows');
ft_same('ok', $settle(79, $overlapped, $tech)[0], 'so a person can settle it');
$is($looked[100][0], 'pending_verification', 'installer_timeout', 'nor does what a person saw while it could still run answer for it');
$is($looked[101][0], 'failed', 'installer_timeout', 'what a person saw later does');
$is($gone, 'failed', 'installer_timeout', 'and one of an archived computer');
$is($paid, 'failed', 'installer_timeout', 'an open paid order holds its computer itself');
ft_same('failed', $screen(78)['deployment']['state'], 'and its page still opens');
$pdo->exec('DROP TRIGGER test_paid_order');
$worker();
$is($paid, 'pending_verification', 'installer_timeout', 'the record follows when that order is settled');
foreach ([1, 2] as $time) $worker();
ft_same([$before + 5, $jobs], [$notes(), (int)$one('SELECT COUNT(*) n FROM jobs')], 'each record moved once and nothing was started');
$gatewayIs(['endpoints' => [$endpoint('a', 'Sample-71')]]);
$worker();
$is($timeout, 'succeeded', 'provider_confirmed', 'Bitdefender can settle such a record');
$gatewayIs();
ft_same('ok', $settle(72, $unclear, $tech)[0], 'and so can a person');
$worker();
$is($unclear, 'failed', 'staff_not_installed', 'which is not questioned again');
ft_same('ok', $review(72)[0][0], 'so a new installation can start');
$create(74);
$create(76);
$create(101);
$passed('an end an earlier version recorded without proof holds the computer until Bitdefender or a person settles it');

// That version also let a new installation start right away. It may not bring a second installer while the first one can still run.
$gatewayIs();
foreach ([102 => [59, 409], 103 => [61, 200]] as $agent => [$minutes, $status]) {
    $first = $ended($agent, 'failed', 'download_failed', ['downloading']);
    $next = $create($agent);
    $pdo->exec('SET @test_ageing=1');
    $move->execute(['failed', 'installer_timeout', $first]);
    $asked->execute([$minutes, $first]);
    $pdo->exec('SET @test_ageing=NULL');
    $pdo->prepare("UPDATE jobs SET output='outcome=installer_timeout' WHERE id=?")->execute([$record($first)['job_id']]);
    ft_same($next['job_id'], $poll($agent)['id'] ?? null, 'the computer takes the new job');
    ft_same($status, $ask($agent, $next['job_id'], $next['ticket']), "the link $minutes minutes after the first one");
    $worker();
    if ($status === 200) {
        $is($first, 'failed', 'installer_timeout', 'the first installer had to be over');
        $is($next['deployment_id'], 'delivered', '', 'so the new installation goes on');
    } else {
        $is($next['deployment_id'], 'failed', 'link_unavailable', 'the new installation ends without a link');
        $is($first, 'pending_verification', 'installer_timeout', 'and the first one is the question');
    }
}
$passed('an installation an earlier version let start too soon gets no link while the first installer can still run');

/* ── 25. What was reported before still counts after a day, a move or a late start ── */
foreach ([80 => 'enrollment_overdue', 81 => 'customer_ownership_changed'] as $agent => $reason) {
    $made = $running($agent);
    ft_same('ok', $run($agent, $made['job_id'], $made['ticket']), 'the installer finished');
    if ($agent === 80) $pdo->prepare('UPDATE bitdefender_deployments SET updated_at=UTC_TIMESTAMP() - INTERVAL 25 HOUR WHERE id=?')->execute([$made['deployment_id']]);
    else $pdo->exec('UPDATE agents SET client_id=3 WHERE id=81');
    $worker();
    $is($made['deployment_id'], 'pending_verification', $reason, "then $reason");
    ft_same('pending_verification', $report($agent, $made['job_id'], ['outcome' => 'installer_exit_nonzero', 'exit_code' => 5])[1]['state'], 'a failure of the same installer');
    $is($made['deployment_id'], 'pending_verification', 'report_conflict', 'contradicts it and frees nothing');
}
$made = $running(82);
$pdo->exec('UPDATE agents SET client_id=3 WHERE id=82');
ft_same([200, 'pending_verification'], [$report(82, $made['job_id'], ['outcome' => 'already_installed'])[0], $record($made['deployment_id'])['state']], 'Bitdefender was found on a computer that moved');
$is($made['deployment_id'], 'pending_verification', 'already_installed', 'which the move does not make untrue');
$made = $running(83);
ft_same(200, $finish(83, $made['job_id'], 'already_installed'), 'the same as a job result');
$pdo->exec('UPDATE agents SET client_id=3 WHERE id=83');
$worker();
$is($made['deployment_id'], 'pending_verification', 'already_installed', 'before the move was noticed');
$passed('a finished installer or a Bitdefender found on the computer is not forgotten');

/* ── 26. The run without the link finishes first ── */
$made = $running(84);
ft_same(200, $ask(84, $made['job_id'], $made['ticket']), 'link');
$installer($made['job_id']);
ft_same(200, $finish(84, $made['job_id'], 'link_unavailable', 1), 'the other run ends the job');
ft_same(200, $finish(84, $made['job_id'], 'ok', 0, ' — synthetic detail'), 'the real result still counts');
ft_same(['done', 'outcome=ok', 0], array_values($row('SELECT status, output, exit_code FROM jobs WHERE id=?', [$made['job_id']])), 'and replaces it');
$worker();
$is($made['deployment_id'], 'awaiting_enrollment', '', 'so the installation goes on');
ft_same(['delivery_unconfirmed'], $pdo->query("SELECT reason_code FROM bitdefender_deployment_events WHERE deployment_id={$made['deployment_id']} AND to_state='pending_verification'")->fetchAll(PDO::FETCH_COLUMN), 'with the first answer in its history');
foreach (['link_unavailable' => 1, 'unknown_error' => 1, 'installer_exit_nonzero' => 5, 'ok' => 0] as $code => $exit) ft_same(404, $finish(84, $made['job_id'], $code, $exit), "a later $code is refused");
ft_same([1, 'outcome=ok'], [(int)$one("SELECT COUNT(*) n FROM audit_log WHERE action='job_result' AND agent_id=84 AND detail LIKE '%replaces=earlier_run%'"), $one('SELECT output FROM jobs WHERE id=?', [$made['job_id']])], 'one replacement, on record');
$made = $running(85);
ft_same(200, $ask(85, $made['job_id'], $made['ticket']), 'link');
$installer($made['job_id']);
foreach (['already_installed' => 0, 'installer_exit_nonzero' => 5] as $code => $exit) ft_same(200, $finish(85, $made['job_id'], $code, $exit), $code);
$worker();
$is($made['deployment_id'], 'pending_verification', 'report_conflict', 'both answers count, so the computer stays reserved');
$made = $running(86);
ft_same(200, $finish(86, $made['job_id'], 'link_unavailable', 1), 'no link was ever delivered');
ft_same(404, $finish(86, $made['job_id'], 'ok'), 'so no installer can have finished');
$passed('the result of the run that had the link counts once, even after the other run ended the job');

/* ── 27. Evidence is about this computer, as it is now ── */
$refOf = static fn(int $agent): string => 'ep_' . substr(hash('sha256', "record of $agent"), 0, 32);
$recordOf = static fn(int $agent, array $over = []): array => $endpoint('0', "Sample-$agent", $over + ['endpoint_ref' => $refOf($agent)]);
$linked = static fn(int $id): array => [$record($id)['state'], $record($id)['endpoint_ref'], $record($id)['match_confidence']];
$asked = static fn(int $agent): array => array_map(static fn(array $choice): array => [$choice['endpoint_ref'], $choice['answer']], $screen($agent)['match_question']);
$named = $pdo->prepare('UPDATE agents SET hostname=? WHERE id=?');
// An earlier version kept a shared name as the link, before anything proved it.
$keep = $pdo->prepare("UPDATE bitdefender_deployments SET endpoint_ref=?, match_confidence='high' WHERE id=?");
$id = $waitingFor(93);
$keep->execute([$refOf(93), $id]);
$named->execute(['Renamed-93', 93]);
$gatewayIs(['endpoints' => [$recordOf(93)]]);
$worker();
ft_same(['awaiting_enrollment', null, 'none'], $linked($id), 'the name this computer lost verifies nothing');
$named->execute(['Sample-93', 93]);
$named->execute(['Sample-93', 96]);
$keep->execute([$refOf(93), $id]);
ft_same([$refOf(93)], array_column($screen(93)['match_choices'], 'endpoint_ref'), 'a name two computers share is a question');
ft_same(['awaiting_enrollment', null, 'none'], $linked($id), 'not a link');
$named->execute(['Sample-96', 96]);
$worker();
ft_same(['succeeded', $refOf(93), 'high'], $linked($id), 'the only computer with the name is verified');
// Bitdefender keeps the last details of a computer that is switched off.
$client = $waitingFor(94);
$whole = $legacy(95, null);
$shows = static function (array $over) use ($gatewayIs, $recordOf, $worker, $reconcile, $record, $client, $whole): array {
    $gatewayIs(['endpoints' => [$recordOf(94, $over)]]);
    $worker();
    $reconcile($whole, null, 95, $recordOf(95, $over));
    return [$record($client)['state'], $record($whole)['state']];
};
$off = ['online_state' => 'offline', 'protection_state' => 'attention_required'];
ft_same(['awaiting_enrollment', 'awaiting_enrollment'], $shows(['last_seen_at' => gmdate('Y-m-d\TH:i:s\Z', time() - 3600)] + $off), 'details from before the installation prove nothing');
ft_same(['awaiting_enrollment', 'awaiting_enrollment'], $shows($off), 'nor do details nobody can date');
ft_same(['succeeded', 'policy_applied'], $shows(['last_seen_at' => gmdate('Y-m-d\TH:i:s\Z')] + $off), 'details from after it do, even if the computer is off now');
$named->execute(['Sample-95', 96]);
$reconcile($whole, null, 95, $recordOf(95));
$is($whole, 'succeeded', 'provider_confirmed', 'a second computer with the name does not undo a link that was proven');
$named->execute(['Sample-96', 96]);
$gatewayIs();
$passed('only what Bitdefender saw of this computer after the approval verifies an installation');

$made = $create(96);
$pdo->prepare("UPDATE bitdefender_deployments SET state='delivered', link_delivered_at=UTC_TIMESTAMP() WHERE id=?")->execute([$made['deployment_id']]);
ft_same(true, bd_deploy_apply($pdo, $made['deployment_id'], ['reboot_required', 'reboot_required'], 'agent'), 'the installer asks for a restart');
$pdo->prepare("UPDATE jobs SET status='done', output='outcome=reboot_required' WHERE id=?")->execute([$made['job_id']]);
$worker();
$is($made['deployment_id'], 'reboot_required', 'reboot_required', 'the restart has a day');
$pdo->prepare('UPDATE bitdefender_deployments SET updated_at=UTC_TIMESTAMP() - INTERVAL 25 HOUR WHERE id=?')->execute([$made['deployment_id']]);
foreach ([1, 2] as $time) $worker();
$is($made['deployment_id'], 'pending_verification', 'enrollment_overdue', 'then somebody has to look');
ft_same('ok', $settle(96, $made['deployment_id'], $tech)[0], 'and can settle it');
$passed('a computer that is never restarted does not stay reserved for ever');

// After a move, or when the client was connected to another company, the approved company says nothing about this computer any more.
$there = ['customer_id' => '11234567-89ab-4def-8123-456789abcdef', 'company_ref' => 'cmp_' . str_repeat('d', 32)];
foreach ([97 => [$there, 'customer_ownership_changed'], 98 => [['company_ref' => 'cmp_' . str_repeat('e', 32)], 'customer_mapping_changed']] as $agent => [$now, $reason]) {
    $id = $waitingFor($agent);
    $pdo->prepare("UPDATE jobs SET status='done', output='outcome=ok' WHERE id=?")->execute([$record($id)['job_id']]);
    if ($agent === 97) $pdo->exec('UPDATE agents SET client_id=3 WHERE id=97');
    $present = static fn(array $items): array => ['binding' => array_replace($binding, $now), 'endpoints' => $items];
    $gatewayIs($present([$recordOf($agent)]));
    foreach ([1, 2] as $time) $worker();
    ft_same(['pending_verification', null, 'none'], $linked($id), 'a name in the present company settles nothing');
    $is($id, 'pending_verification', $reason, 'the reason stays');
    ft_same([$refOf($agent)], array_column($screen($agent)['match_question'], 'endpoint_ref'), 'its page asks whose record that is');
    ft_same('ok', bd_match_handle_answer(db(), $agentRow($agent), $tech, ['endpoint_ref' => $refOf($agent), 'decision' => 'same_computer'])[0], 'a person knows');
    $gatewayIs($present([$recordOf($agent, ['modules' => ['edr_sensor' => 'disabled'] + $modules])]));
    $worker();
    $is($id, 'pending_verification', $reason, 'an answer is not proof that the approved package works');
    $gatewayIs($present([$recordOf($agent)]));
    $worker();
    ft_same(['succeeded', $refOf($agent), 'high'], $linked($id), 'the record itself is');
    ft_same([[$refOf($agent), 'same_computer']], $asked($agent), 'the answer stays in view');
}
$gatewayIs();
$passed('a computer that moved, or whose client was connected to another company, is settled by the company it has now');

// A record a person chose, but which does not prove the installation. Everything about it can change later.
$chosen = static function (int $agent, ?string $state = null) use ($waitingFor, $pdo, $record, $keep, $refOf): int {
    $id = $waitingFor($agent);
    $pdo->prepare("UPDATE jobs SET status='done', output='outcome=ok' WHERE id=?")->execute([$record($id)['job_id']]);
    $keep->execute([$refOf($agent), $id]);
    $pdo->prepare("UPDATE bitdefender_deployments SET match_confidence='confirmed' WHERE id=?")->execute([$id]);
    if ($state !== null) ft_same(true, bd_deploy_transition($pdo, $id, $state, 'enrollment_overdue', null, 'reconcile'), 'a day without proof');
    return $id;
};
$says = static fn(int $agent, string $ref, string $decision): string => bd_match_handle_answer(db(), $agentRow($agent), $tech, ['endpoint_ref' => $ref, 'decision' => $decision])[0];
$other = static fn(int $agent): string => 'ep_' . substr(hash('sha256', "new record of $agent"), 0, 32);
$lacking = ['modules' => ['edr_sensor' => 'disabled'] + $modules];
$id = $chosen(104, 'pending_verification');
$named->execute(['Renamed-104', 104]);
$gatewayIs(['endpoints' => [$recordOf(104, $lacking)]]);
$worker();
ft_same(['pending_verification', $refOf(104), 'confirmed'], $linked($id), 'a choice survives another computer name');
ft_same('Bitdefender lists a computer that may be this one. Answer whether it is first.', $settle(104, $id, $tech)[1], 'so "not installed" would contradict it');
$asks = $screen(104);
ft_same([[$refOf(104), 'Sample-104', null]], array_map(static fn(array $choice): array => [$choice['endpoint_ref'], $choice['name'], $choice['answer']], $asks['match_question']), 'the page asks about it, under its own name');
ft_check(str_contains(bd_deploy_render_panel($asks, 'csrf', $agentRow(104), null, $tech), 'Bitdefender lists a computer that may be Renamed-104.'), 'in words that fit both names');
ft_same('ok', $says(104, $refOf(104), 'old_record'), 'it was another computer');
ft_same(['pending_verification', null, 'none'], $linked($id), 'the choice is gone');
ft_same('ok', $settle(104, $id, $tech)[0], 'and a person can settle the installation');
// The chosen record disappears from Bitdefender, or a person finds a better one.
$id = $chosen(105);
$gatewayIs(['endpoints' => [$recordOf(105, ['endpoint_ref' => $other(105)])]]);
$worker();
ft_same(['succeeded', $other(105), 'high'], $linked($id), 'a chosen record that is gone does not hide the one that proves the installation');
$id = $chosen(106, 'pending_verification');
$gatewayIs(['endpoints' => [$recordOf(106, $lacking), $recordOf(106, ['endpoint_ref' => $other(106)])]]);
$worker();
ft_same(['pending_verification', $refOf(106), 'confirmed'], $linked($id), 'while it is listed, the choice stands');
ft_same('ok', $says(106, $other(106), 'same_computer'), 'a person chooses the other record');
$worker();
ft_same(['succeeded', $other(106), 'high'], $linked($id), 'the latest choice counts');
$gatewayIs();
$passed('a chosen record stays a question while it is listed, and never hides a better one');

// The same for the account's own list, where Bitdefender can confirm a part first. The Gateway still answers for a
// computer that Bitdefender lost, only with old details.
foreach ([107, 108] as $agent) {
    $id = $legacy($agent, null);
    $pdo->prepare("UPDATE jobs SET status='done', output='outcome=ok' WHERE id=?")->execute([$record($id)['job_id']]);
    $reconcile($id, null, $agent, $recordOf($agent, $lacking));
    ft_same(['policy_applied', $refOf($agent), 'high'], $linked($id), 'one part is confirmed');
    $old = [$refOf($agent) => $forgotten + $recordOf($agent, ['detail_state' => 'stale'] + $lacking)];
    $shown = static fn(array $over): array => array_replace_recursive($account('live', 60, [$forgotten + $recordOf($agent)]), ['account' => ['details' => $old] + $over]);
    foreach (['a report that still saw it' => array_replace_recursive($account('live', 60, [$recordOf($agent)]), ['account' => ['details' => $old]]), 'an incomplete report' => $shown(['status' => 'stale']),
        'an incomplete report without it' => array_replace_recursive($account('live', 60, [$recordOf(109)]), ['account' => ['details' => $old, 'count' => 2]]),
        'a report with more computers' => $shown(['count' => 2]), 'a failed read' => $shown([]) + ['fail' => ['summary' => [504, null]]]] as $label => $over) {
        $gatewayIs($over);
        $screen($agent);
        ft_same(['policy_applied', $refOf($agent), 'high'], $linked($id), "$label does not make the record disappear");
    }
    $gatewayIs($shown([]));
    $screen($agent);
    ft_same(['pending_verification', null, 'none'], $linked($id), 'when the latest complete report did not see it any more, nobody knows');
    ft_same('record_gone', $one('SELECT reason_code FROM bitdefender_deployment_events WHERE deployment_id=? ORDER BY id DESC LIMIT 1', [$id]), 'and the history says why');
    $worker();
    $is($id, 'pending_verification', 'record_gone', 'the reason stays');
    if ($agent === 107) {
        ft_same('ok', $settle($agent, $id, $tech)[0], 'a person can settle it');
        $gatewayIs();
    } else {
        $reconcile($id, null, $agent, $recordOf($agent, ['endpoint_ref' => $other($agent)]));
        ft_same(['succeeded', $other($agent), 'high'], $linked($id), 'and so can a new record');
    }
}
$passed('an installation whose record disappeared from Bitdefender does not hold the computer for ever');

// A computer that enrolled again has a new row. Its record belongs to nobody any more once the old row is archived.
$id = $waitingFor(109);
$gatewayIs(['endpoints' => [$recordOf(109), $recordOf(110)]]);
$worker();
ft_same([['succeeded', $refOf(109), 'high'], 'ok'], [$linked($id), $says(110, $refOf(110), 'same_computer')], 'one record verified an installation, and a person knew the other');
foreach ([109 => 111, 110 => 112] as $before => $again) {
    $named->execute(["Sample-$before", $again]);
    ft_same([true, []], [$screen($again)['eligibility']['ok'], $screen($again)['match_question']], 'another computer in use keeps its record');
    $pdo->exec("UPDATE agents SET is_archived=1 WHERE id=$before");
    $page = $screen($again);
    ft_same(['match_needs_answer', [$refOf($before)], 'look'], [$page['eligibility']['reason'], array_column($page['match_question'], 'endpoint_ref'), $page['protection']['key']], 'then somebody has to say whose it is');
    ft_same(['err', 0], [$review($again)[0][0], $installs($again)], 'before anything is installed over it');
    ft_same('ok', $says($again, $refOf($before), 'same_computer'), 'a person knows');
    ft_same(['already_protected', 'protected'], [$screen($again)['eligibility']['reason'], $screen($again)['protection']['key']], 'and the new row is the protected computer');
}
// Both rows are in use again, and both were called the computer behind this record.
$pdo->exec('UPDATE agents SET is_archived=0 WHERE id=110');
ft_same([[[$refOf(110), 'same_computer']], [[$refOf(110), 'same_computer']]], [$asked(110), $asked(112)], 'both can take that back');
ft_same(['already_protected', 'already_protected'], [$screen(110)['eligibility']['reason'], $screen(112)['eligibility']['reason']], 'until then nothing is installed on either');
ft_same('ok', $says(112, $refOf(110), 'old_record'), 'it was the first one');
ft_same(['protected', 'unprotected'], [$screen(110)['protection']['key'], $screen(112)['protection']['key']], 'then it is the first one that is protected');
ft_same([], $asked(112), 'and nobody asks the second one about it again');
$gatewayIs();
$passed('a computer that enrolled again finds its own record, not a free place');

// Staff can call more than one record this computer, and one that verified an earlier installation can come back.
$id = $chosen(113, 'pending_verification');
$gatewayIs(['endpoints' => [$recordOf(113, $lacking), $recordOf(113, ['endpoint_ref' => $other(113)])]]);
ft_same(['ok', 'ok'], [$says(113, $refOf(113), 'same_computer'), $says(113, $other(113), 'same_computer')], 'both are called this computer');
$worker();
ft_same(['succeeded', $other(113), 'high'], $linked($id), 'the one that proves the installation verifies it');
$named->execute(['Renamed-113', 113]);
ft_same([[$refOf(113), 'same_computer'], [$other(113), 'same_computer']], $asked(113), 'both answers stay in view, also under another name');
ft_same(['ok', ['succeeded', $other(113), 'high']], [$says(113, $refOf(113), 'old_record'), $linked($id)], 'taking back the other one leaves the installation alone');
ft_same([[$refOf(113), 'old_record'], [$other(113), 'same_computer']], $asked(113), 'and that can be changed again');
$first = $waitingFor(114);
$gatewayIs(['endpoints' => [$recordOf(114)]]);
$worker();
$gatewayIs();
$id = $waitingFor(114);
$pdo->prepare("UPDATE jobs SET status='done', output='outcome=ok' WHERE id=?")->execute([$record($id)['job_id']]);
ft_same(true, bd_deploy_transition($pdo, $id, 'pending_verification', 'enrollment_overdue', null, 'reconcile'), 'a day without proof');
$gatewayIs(['endpoints' => [$recordOf(114, $lacking), $recordOf(114, ['endpoint_ref' => $other(114)])]]);
$worker();
ft_same([['succeeded', $refOf(114), 'high'], ['pending_verification', null, 'none']], [$linked($first), $linked($id)], 'the earlier record is back and proves nothing new');
ft_same([$other(114)], array_column($screen(114)['match_question'], 'endpoint_ref'), 'so the page still asks about the new one');
ft_same('ok', $says(114, $other(114), 'same_computer'), 'a person knows');
$worker();
ft_same(['succeeded', $other(114), 'high'], $linked($id), 'and it verifies the installation');
$gatewayIs();
$passed('an earlier record never hides the one that proves the installation');

// This computer takes over the name of another one, whose record Bitdefender may still list.
$id = $waitingFor(115);
$named->execute(['Front-desk', 115]);
$front = $endpoint('0', 'Front-desk', ['endpoint_ref' => $refOf(115)]);
$gatewayIs(['endpoints' => [$front]]);
$worker();
ft_same(['awaiting_enrollment', null, 'none'], $linked($id), 'a name from after the approval verifies nothing by itself');
ft_same([$refOf(115)], array_column($screen(115)['match_choices'], 'endpoint_ref'), 'the page asks');
ft_same('ok', bd_deploy_handle_match_confirmation($pdo, $agentRow(115), $tech, ['endpoint_ref' => $refOf(115)], $raw)[0], 'a person knows');
$worker();
ft_same(['succeeded', $refOf(115), 'confirmed'], $linked($id), 'then the record counts');
$id = $waitingFor(116);
$named->execute(['SAMPLE-116', 116]);
$gatewayIs(['endpoints' => [$recordOf(116)]]);
$worker();
ft_same(['succeeded', $refOf(116), 'high'], $linked($id), 'capital letters are not another name');
$gatewayIs();
$passed('a name a computer got after its approval is a question first');

// A person can be wrong. The answer can be taken back, also after that record confirmed the installation.
$taken = 'Saved as an old record. That record had confirmed the installation, so Milepost needs to check this computer again. Nothing was started.';
foreach ([121 => 'the question', 122 => 'the match'] as $agent => $where) {
    $id = $waitingFor($agent);
    $pdo->prepare("UPDATE jobs SET status='done', output='outcome=ok' WHERE id=?")->execute([$record($id)['job_id']]);
    $named->execute(["Desk-$agent", $agent]);
    $gatewayIs(['endpoints' => [$endpoint('0', "Desk-$agent", ['endpoint_ref' => $refOf($agent)])]]);
    if ($agent === 121) {
        ft_same(true, bd_deploy_transition($pdo, $id, 'pending_verification', 'enrollment_overdue', null, 'reconcile'), 'a day without proof');
        ft_same('ok', $says($agent, $refOf($agent), 'same_computer'), 'a person answers the question');
    } else {
        ft_same('ok', bd_deploy_handle_match_confirmation($pdo, $agentRow($agent), $tech, ['endpoint_ref' => $refOf($agent)], $raw)[0], 'a person links the record');
    }
    $worker();
    ft_same(['succeeded', $refOf($agent)], array_slice($linked($id), 0, 2), "with $where the record confirms the installation");
    ft_same([[$refOf($agent), 'same_computer']], $asked($agent), "what a person said with $where stays in view");
    $before = $installs($agent);
    ft_same(['ok', $taken], bd_match_handle_answer(db(), $agentRow($agent), $tech, ['endpoint_ref' => $refOf($agent), 'decision' => 'old_record']), 'and can be taken back');
    ft_same(['from_state' => 'succeeded', 'to_state' => 'pending_verification', 'reason_code' => 'record_rejected', 'actor_user_id' => 3, 'source' => 'portal'],
        $row('SELECT from_state, to_state, reason_code, actor_user_id, source FROM bitdefender_deployment_events WHERE deployment_id=? ORDER BY id DESC LIMIT 1', [$id]), 'the history says who and why');
    foreach ([1, 2] as $time) { $worker(); $page = $screen($agent); }
    ft_same(['pending_verification', null, 'none'], $linked($id), 'the rejected record confirms nothing any more');
    $is($id, 'pending_verification', 'record_rejected', 'the reason stays');
    ft_same([false, 'unprotected', $before], [$page['eligibility']['ok'], $page['protection']['key'], $installs($agent)], 'it protects nothing, the computer stays reserved, and nothing starts');
    if ($agent === 121) {
        ft_same(['ok', 'staff_not_installed'], [$settle($agent, $id, $tech)[0], $record($id)['state_reason']], 'a person can settle it');
        ft_same(true, $screen($agent)['eligibility']['ok'], 'then a new installation can be reviewed');
    } else {
        $named->execute(["Renamed-$agent", $agent]);
        ft_same([[$refOf($agent), 'old_record']], $asked($agent), 'another name does not take the question away');
        ft_same('ok', $says($agent, $refOf($agent), 'same_computer'), 'or it was this computer after all');
        $worker();
        ft_same(['succeeded', $refOf($agent), 'high'], $linked($id), 'and the record confirms the installation again');
        // Bitdefender loses the record. After the next installation it lists it again, and now a person knows that it is old.
        $gatewayIs();
        $next = $waitingFor($agent);
        $pdo->prepare("UPDATE jobs SET status='done', output='outcome=ok' WHERE id=?")->execute([$record($next)['job_id']]);
        ft_same(true, bd_deploy_transition($pdo, $next, 'pending_verification', 'enrollment_overdue', null, 'reconcile'), 'a day without proof');
        $gatewayIs(['endpoints' => [$recordOf($agent, $lacking)]]);
        ft_same('ok', $says($agent, $refOf($agent), 'old_record'), 'the answer from back then is offered for a change');
        ft_same([['succeeded', $refOf($agent), 'high'], ['pending_verification', null, 'none']], [$linked($id), $linked($next)], 'the earlier installation keeps its history');
        ft_same('ok', $settle($agent, $next, $tech)[0], 'but its record speaks for the computer no more');
    }
}
$gatewayIs();
$passed('an answer can be taken back after it confirmed an installation, and then nobody knows until somebody looks');

// Bitdefender's list is full, so a computer may be missing from it. A rejected record in it still takes a place.
$gatewayIs(['endpoints' => [$recordOf(123, ['endpoint_ref' => $other(123)])]]);
ft_same('ok', $says(123, $other(123), 'old_record'), 'an old record');
$id = $waitingFor(123);
$crowd = array_map(static fn(int $i): array => $endpoint('0', "Other-$i", ['endpoint_ref' => $refOf(1000 + $i)]), range(1, MP_SECURITY_GATEWAY_MAX_ENDPOINTS - 2));
$gatewayIs(['endpoints' => [$recordOf(123, ['endpoint_ref' => $other(123)]), $recordOf(123), ...$crowd]]);
$worker();
ft_same(['awaiting_enrollment', null, 'none'], $linked($id), 'a name in a full list verifies nothing by itself');
ft_same([$refOf(123)], array_column($screen(123)['match_choices'], 'endpoint_ref'), 'a person is asked');
ft_same('ok', bd_deploy_handle_match_confirmation($pdo, $agentRow(123), $tech, ['endpoint_ref' => $refOf(123)], $raw)[0], 'and can answer');
$worker();
ft_same(['succeeded', $refOf(123), 'confirmed'], $linked($id), 'then the record counts');
$id = $waitingFor(124);
$gatewayIs(['endpoints' => [$recordOf(124), ...$crowd]]);
$worker();
ft_same(['succeeded', $refOf(124), 'high'], $linked($id), 'with one place left a name is enough');
$gatewayIs();
$passed('a full list is never read as a complete one');

// The background check fails only when Bitdefender was asked in vain. Otherwise one such computer would raise an alarm for ever.
$pdo->exec("INSERT INTO clients(id,tenant_id,name) VALUES(4,1,'Four')");
$worker();
$before = $worker()['unavailable'];
$alone = [];
foreach ([117 => 'UPDATE agents SET is_archived=1 WHERE id=117', 118 => 'UPDATE agents SET client_id=4 WHERE id=118',
    119 => 'DELETE c FROM bitdefender_customer_deployments c JOIN bitdefender_deployments d ON d.id=c.deployment_id WHERE d.agent_id=119', 120 => 'UPDATE agents SET client_id=3 WHERE id=120'] as $agent => $change) {
    $alone[$agent] = $waitingFor($agent);
    $pdo->prepare("UPDATE jobs SET status='done', output='outcome=ok' WHERE id=?")->execute([$record($alone[$agent])['job_id']]);
    $pdo->exec($change);
}
$worker();
$pass = $worker();
ft_same($before, $pass['unavailable'], 'an installation nobody can be asked about is not a failed check');
foreach ($alone as $agent => $id) $is($id, 'pending_verification', $agent === 119 ? 'customer_request_changed' : 'customer_ownership_changed', "it waits for a person, computer $agent");
ft_same([117], array_values(array_diff(array_keys($alone), array_column(bd_worker_candidates($pdo), 'agent_id'))), 'only the archived computer takes no place in the next check');
$gatewayIs(['old' => true, 'companies' => $catalogue]);
ft_same($before, $worker()['unavailable'], 'nor when only the company catalogue says that a client has no company');
$gatewayIs(['old' => true]);
ft_check($worker()['unavailable'] > $before, 'not knowing that is one');
$waitingFor(116);
$gatewayIs(['fail' => ['endpoints' => [504, 'provider_timeout']]]);
ft_check($worker()['unavailable'] > $before, 'a failed read is');
$gatewayIs();
$passed('the background check reports a failure only when it could not ask Bitdefender');

// Every way to create an installation takes the tenant before the requester. Two of them could wait for each other otherwise.
$recorder = new class('mysql:host=' . cfg('db')['host'] . ';port=' . cfg('db')['port'] . ';dbname=' . cfg('db')['name'], cfg('db')['user'], cfg('db')['pass'],
    [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC, PDO::ATTR_EMULATE_PREPARES => false]) extends PDO {
    public array $locks = [];
    public function prepare(string $query, array $options = []): PDOStatement|false
    {
        if (str_contains($query, 'FOR UPDATE') && preg_match('/FROM (tenants|users)\b/', $query, $table) === 1) $this->locks[] = $table[1];
        return parent::prepare($query, $options);
    }
};
$recorder->exec("SET time_zone='+00:00'");
bd_deploy_create($recorder, 92, $package, 3, 'idem-' . bin2hex(random_bytes(8)), 'corr-' . bin2hex(random_bytes(16)));
ft_same(['tenants', 'users'], array_slice($recorder->locks, 0, 2), 'an account-wide installation takes the locks in the same order');
$passed('every new installation takes its locks in one order');

// While a paid order holds the computer, its rules decide. An answer that would reopen the earlier installation waits.
$id = $chosen(125, 'pending_verification');
$gatewayIs(['endpoints' => [$recordOf(125)]]);
ft_same('ok', $says(125, $refOf(125), 'same_computer'), 'a person knows');
$worker();
$pdo->exec("UPDATE bitdefender_deployments SET installer_exit_code=0 WHERE id=$id");
mp_test_execute_sql_file($pdo, mp_test_migration('2026-10-03_customer_security_orders.sql'));
$pdo->prepare("INSERT INTO customer_security_orders(tenant_id,client_id,agent_id,customer_id,identity_tenant_slug,issuer_subject,issuer_session_version,issuer_role,
    device_identity_sha256,reference,request_hash,state,created_at,expires_at,accepted_at,commercial_reference,commercial_receipt_hash)
    VALUES(1,1,125,?,'sample','t1u1','1.1','client_owner',REPEAT('a',64),REPEAT('b',32),REPEAT('c',64),'accepted',UTC_TIMESTAMP(),UTC_TIMESTAMP()+INTERVAL 5 MINUTE,
    UTC_TIMESTAMP(),REPEAT('d',32),REPEAT('e',64))")->execute([$customerId]);
$pdo->prepare("INSERT INTO customer_security_installations(tenant_id,order_id,agent_id,package_ref,package_facts_hash,ticket_hash,state,created_at,updated_at)
    VALUES(1,?,125,?,REPEAT('a',64),REPEAT('b',64),'queued',UTC_TIMESTAMP(),UTC_TIMESTAMP())")->execute([$pdo->lastInsertId(), $package['package_ref']]);
ft_same(['err', 'A paid installation for this computer is not finished yet, so nothing was saved. Answer again when it is.'],
    bd_match_handle_answer(db(), $agentRow(125), $tech, ['endpoint_ref' => $refOf(125), 'decision' => 'old_record']), 'the answer waits for the paid order');
ft_same([['succeeded', $refOf(125), 'confirmed'], 'same_computer'], [$linked($id), $one('SELECT decision FROM bitdefender_match_decisions WHERE agent_id=125')], 'and nothing changed');
$pdo->exec("UPDATE customer_security_installations SET state='refused' WHERE agent_id=125");
ft_same(['ok', ['pending_verification', null, 'none']], [$says(125, $refOf(125), 'old_record'), $linked($id)], 'afterwards it is saved');
$gatewayIs();
$passed('an answer never reopens an installation while a paid order holds the computer');

/* ── 28. An old record and a new installation ── */
// Bitdefender verified an installation in the account's own company and later stopped listing the computer. The Gateway
// keeps such a record for good, so nothing but the account's latest complete report can say that it is gone.
$verified = static function (int $agent) use ($legacy, $reconcile, $recordOf, $refOf, $linked, $record, $pdo): int {
    $id = $legacy($agent, null);
    $pdo->prepare("UPDATE jobs SET status='done', output='outcome=ok' WHERE id=?")->execute([$record($id)['job_id']]);
    $reconcile($id, null, $agent, $recordOf($agent));
    ft_same(['succeeded', $refOf($agent), 'high'], $linked($id), "an earlier installation on $agent is verified");
    return $id;
};
$lost = static function (int $agent, array $over = [], array $also = []) use ($account, $recordOf, $refOf, $forgotten): array {
    $report = $account('live', 120, [$forgotten + $recordOf($agent), $recordOf(99), ...$also])['account'];
    return ['account' => $over + $report + ['details' => [$refOf($agent) => $forgotten + $recordOf($agent, ['detail_state' => 'stale', 'detail_reason' => 'freshness_expired'])]]];
};
/** The page and a confirmed form give the same reason, and no job appears. */
$refuses = static function (int $agent, array $over, string $why, string $label) use ($gatewayIs, $screen, $review, $installs): void {
    $gatewayIs($over);
    $jobs = $installs($agent);
    ft_same([$why, ['err', bd_deploy_reason_text($why)], $jobs], [$screen($agent)['eligibility']['reason'], $review($agent)[0], $installs($agent)], $label);
};
/** The page offers it, and its form starts one installation. */
$allows = static function (int $agent, array $over, string $label) use ($gatewayIs, $screen, $review, $installs): void {
    $gatewayIs($over);
    [$page, $jobs] = [$screen($agent), $installs($agent)];
    ft_same([['ok' => true, 'reason' => 'ok'], true, null, 'unprotected'], [$page['eligibility'], $page['may_request'], $page['provider_endpoint'], $page['protection']['key']], $label);
    ft_same(['ok', $jobs + 1], [$review($agent)[0][0], $installs($agent)], "$label: one new installation");
};
$verified(130);
$allows(130, $lost(130), 'a record that is in no current report holds nothing');
$wire = $poll(130);
ft_same('ok', $run(130, $wire['id'], json_decode($wire['payload'], true)['ticket']), 'and runs to its end on the computer');
$gatewayIs(['endpoints' => [$recordOf(130, ['endpoint_ref' => $other(130)])]] + $lost(130));
$worker();
$id = (int)$row('SELECT MAX(id) id FROM bitdefender_deployments WHERE agent_id=130')['id'];
ft_same([['succeeded', $other(130), 'high'], 'already_protected'], [$linked($id), $screen(130)['eligibility']['reason']], 'the new record verifies it');
$passed('a computer Bitdefender no longer lists gets a new installation, from the form to the verified record');

$verified(131);
$current = $account('live', 120, [$recordOf(131)])['account'];
foreach (['no answer for the client' => [['fail' => ['endpoints' => [504, 'provider_timeout']]] + $lost(131), 'customer_gateway_slow'],
    'a client without a company' => [['fail' => ['endpoints' => [409, 'not_mapped'], 'packages' => [409, 'not_mapped']]] + $lost(131), 'customer_company_not_linked'],
    'a client report from 16 minutes ago' => [['report' => ['observed_at' => gmdate('c', time() - 960)]] + $lost(131), 'customer_gateway_unavailable'],
    'a client report from a test connection' => [['report' => ['source_mode' => 'mock']] + $lost(131), 'customer_gateway_unavailable'],
    'a client report with a damaged record' => [['endpoints' => [['machine_type' => 'toaster'] + $recordOf(99)]] + $lost(131), 'customer_gateway_unavailable'],
    'its name in the client report' => [['endpoints' => [$recordOf(131, ['endpoint_ref' => $other(131)])]] + $lost(131), 'match_needs_answer'],
    'an account that still sees it' => [['account' => $current + ['details' => [$refOf(131) => $recordOf(131, ['observed_at' => $current['at']])]]], 'already_protected'],
    'an account report from two hours ago' => [$lost(131, ['at' => gmdate('Y-m-d\TH:i:s\Z', time() - 7200)]), 'provider_evidence_stale'],
    'an account report that says it is incomplete' => [$lost(131, ['status' => 'stale']), 'provider_evidence_stale'],
    'an account report with fewer computers than it counts' => [$lost(131, ['count' => 3]), 'provider_evidence_stale'],
    'another record with its name in the account' => [$lost(131, [], [$recordOf(131, ['endpoint_ref' => $other(131)])]), 'record_elsewhere'],
    'its own record under another name, with details nobody can read' => [['fail' => [$refOf(131) => [504, null]]]
        + $account('live', 120, [$recordOf(131, ['name' => 'Renamed', 'fqdn' => 'renamed.example.invalid'])]), 'record_elsewhere'],
    // No sync settles these.
    'an account nobody can read' => [$lost(131, ['down' => true]), 'record_unread'],
    'an account whose report nobody can read' => [['fail' => ['summary' => [504, null]]] + $lost(131), 'record_unread'],
    'an account that is switched off' => [$lost(131, ['enabled' => false]), 'record_unread'],
    'an incomplete account report that is never synced again' => [$lost(131, ['status' => 'stale', 'scheduled' => false]), 'record_unread'],
    'a full account' => [$lost(131, [], $crowd), 'record_unread']] as $label => [$over, $why]) {
    $refuses(131, $over, $why, "$label still blocks");
}
// The client's list names this record its own way, so an answer there decides about that record only.
$gatewayIs(['endpoints' => [$recordOf(131, ['endpoint_ref' => $other(131)])]] + $lost(131));
ft_same('ok', $says(131, $other(131), 'same_computer'), 'staff know that record');
ft_same('already_protected', $screen(131)['eligibility']['reason'], 'the client report lists this computer');
ft_same('ok', $says(131, $other(131), 'old_record'), 'or it is an old record too');
$allows(131, ['endpoints' => [$recordOf(131, ['endpoint_ref' => $other(131)])]] + $lost(131), 'an old record in both lists blocks nothing');
$refuses(131, $lost(131), 'deployment_in_flight', 'an open installation still blocks');
$verified(138);
$refuses(138, $lost(138, ['status' => 'stale', 'scheduled' => false, 'syncing' => true]), 'provider_evidence_stale', 'a sync that is running can still settle it');
$allows(138, $lost(138, ['scheduled' => false]), 'a current report counts, whether another one follows or not');
// The Gateway does not know the record any more. The account's report decides all the same.
$verified(135);
$unknown = ['fail' => [$refOf(135) => [404, null]]];
$refuses(135, $unknown + $lost(135, ['status' => 'stale']), 'provider_evidence_stale', 'a lost record and an incomplete report still block');
$refuses(135, $unknown + $lost(135, [], [$recordOf(135, ['endpoint_ref' => $other(135)])]), 'record_elsewhere', 'and so does a newer record with its name');
$allows(135, $unknown + $lost(135), 'a lost record in no report holds nothing');
// Without client companies the account's report and packages are all there is.
$verified(136);
$accountOnly = ['customer_companies_enabled' => false] + $raw;
$offered = ['packages' => [array_diff_key($wirePackage, ['facts_hash' => 1]) + ['observed_at' => gmdate('c')]]];
$accountForm = static fn(?array $sent = null): array => bd_deploy_handle_request(db(), $agentRow(136), $tech,
    $sent ?? ['package_ref' => $package['package_ref'], 'confirm' => 'INSTALL BITDEFENDER'], $accountOnly);
$gatewayIs($lost(136, $offered + ['status' => 'stale']));
ft_same([['err', bd_deploy_reason_text('provider_evidence_stale')], 1], [$accountForm(), $installs(136)], 'without client companies an incomplete report still blocks');
$gatewayIs($lost(136, $offered));
$page = bd_deploy_page_context(db(), $agentRow(136), $tech, $accountOnly);
ft_same([['ok' => true, 'reason' => 'ok'], true], [$page['eligibility'], $page['may_request']], 'and a complete one without the computer frees it');
// The form on the computer's page, sent the way a browser sends it after its dialog.
$html = bd_deploy_render_panel($page, str_repeat('a', 64), $agentRow(136), null, $tech);
ft_check(bd_test_button_confirms($html, 'bitdefender_deploy', 'Deploy Bitdefender'), 'the button and its dialog confirm, with nothing to type');
$sent = bd_test_form($html, 'bitdefender_deploy')['fields'];
foreach ([['confirm' => 'install'] + $sent, array_diff_key($sent, ['confirm' => 1])] as $unconfirmed) {
    ft_same([['err', 'The installation was not confirmed. Open the page again and press the confirm button.'], 1],
        [$accountForm($unconfirmed), $installs(136)], 'a request without the confirmation starts nothing');
}
ft_same(['ok', 2], [$accountForm($sent)[0], $installs(136)], 'for one new installation');
$id = $legacy(132, $refOf(132));
$refuses(132, $lost(132), 'deployment_in_flight', 'an installation that waits for proof still blocks');
$pdo->prepare("UPDATE bitdefender_deployments SET state='unknown', state_reason='enrollment_overdue', endpoint_ref=? WHERE id=?")->execute([$refOf(132), $id]);
$refuses(132, $lost(132), 'deployment_in_flight', 'and so does one an earlier release closed without proof');
$passed('an old record blocks only while a report can still show this computer');

// The computer belongs to another client now. Its record stays in the company it was installed for.
$moved = ['second' => ['binding' => ['customer_id' => '11234567-89ab-4def-8123-456789abcdef', 'company_ref' => 'cmp_' . str_repeat('b', 32)] + $binding, 'endpoints' => [], 'fail' => []]];
$id = $waitingFor(133);
$gatewayIs(['endpoints' => [$recordOf(133)]]);
$worker();
ft_same(['succeeded', $refOf(133), 'high'], $linked($id), 'installed and verified for the first client');
$pdo->exec('UPDATE agents SET client_id=3 WHERE id=133');
$refuses(133, $moved + ['endpoints' => [$recordOf(133, ['name' => 'Renamed', 'fqdn' => 'renamed.example.invalid'])]], 'record_elsewhere', 'the former client still lists it, whatever its name');
$refuses(133, $moved + ['endpoints' => [$recordOf(133, ['endpoint_ref' => $other(133)])]], 'record_elsewhere', 'or a record with its name');
$refuses(133, $moved + ['fail' => ['endpoints' => [504, 'provider_timeout']]], 'record_unread', 'a former client nobody can read is no answer');
$gatewayIs($moved);
$page = $screen(133);
ft_same([true, null], [$page['may_request'], $page['provider_endpoint']], 'the former client no longer lists it');
$pdo->exec('UPDATE agents SET client_id=1 WHERE id=133');
$refuses(133, ['endpoints' => [$recordOf(133)]], 'already_protected', 'back with the first client it is the protected computer again');
$gatewayIs();
$asked = count($calls('endpoints'));
ft_same([true, 2], [$screen(133)['may_request'], count($calls('endpoints')) - $asked], "until that client's report no longer lists it, with as many looks at it as before");
$left = ['endpoints' => [$recordOf(133, ['endpoint_ref' => $other(133)])]];
$gatewayIs($left);
ft_same('ok', $says(133, $other(133), 'old_record'), 'staff know the other record with its name');
$pdo->exec('UPDATE agents SET client_id=3 WHERE id=133');
$allows(133, $moved + $left, 'the former client lists only a record staff called old');
$id = $waitingFor(137);
$gatewayIs(['endpoints' => [$recordOf(137)]]);
$worker();
ft_same(['succeeded', $refOf(137), 'high'], $linked($id), 'another one');
$pdo->exec('UPDATE agents SET client_id=3 WHERE id=137');
$allows(137, $moved + ['fail' => ['endpoints' => [409, 'not_mapped']]], 'a former client without a company has no list');
// Computer 97 moved during its installation, so a record in its second client's company verified the first one's approval.
$pdo->exec('UPDATE agents SET client_id=1 WHERE id=97');
$secondLists = static fn(array $items, array $fail = []): array => ['second' => ['binding' => $there + $binding, 'endpoints' => $items, 'fail' => $fail]];
$refuses(97, $secondLists([$recordOf(97)]), 'record_elsewhere', 'back with the client of the approval, the company that has the record still lists it');
$refuses(97, $secondLists([], ['endpoints' => [504, 'provider_timeout']]), 'record_unread', 'or nobody can read it');
$allows(97, $secondLists([]), 'that company no longer lists it');
$gatewayIs();
$asked = count($calls('endpoints'));
ft_same(true, $screen(134)['may_request'], 'a computer without an earlier installation');
ft_same(1, count($calls('endpoints')) - $asked, "costs one look at its client's list, as before");
$passed('a computer that moved to another client is checked with the company that has its record');

/* ── Never stored, never repeated ── */
foreach ($pdo->query("SELECT table_name t FROM information_schema.tables WHERE table_schema=DATABASE()")->fetchAll(PDO::FETCH_COLUMN) as $table) {
    ft_check(!str_contains(json_encode($pdo->query("SELECT * FROM `$table`")->fetchAll(), JSON_INVALID_UTF8_SUBSTITUTE), 'private-fixture-link'), "no link in $table");
}
ft_check(!str_contains((string)@file_get_contents("$app/php-errors"), 'private-fixture-link'), 'no link in the error log');
ft_same([1], array_values(array_unique($deliveries)), 'no job ever received a second link');
ft_same(0, (int)$one("SELECT COUNT(*) n FROM (SELECT deployment_id FROM test_deliveries GROUP BY deployment_id HAVING COUNT(*)>1) x"),
    'no installation has two committed deliveries');
$launched = array_count_values(file("$app/launches.log", FILE_IGNORE_NEW_LINES));
ft_same([1], array_values(array_unique($launched)), 'no job ever started two installers');
ft_same([], array_diff(array_keys($launched), array_keys($deliveries)), 'and none without a delivered link');
$passed('the private link is never stored or logged, and every started installer had its own delivered link');
echo "$cases install recovery cases ran and passed\n";
