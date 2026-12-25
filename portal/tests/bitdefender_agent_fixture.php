<?php
/** A portal with everything the page of Bitdefender's agent needs, and a Gateway of its own that both the page and a test can ask. */
declare(strict_types=1);
require_once __DIR__ . '/computer_read_mysql_fixture.php';

/** @return array{0:PDO,1:string,2:array} the database, the portal's folder, and the settings of the Gateway with the three switches on */
function bd_agent_test_portal(array $pages): array
{
    $secret = static fn(): string => bin2hex(random_bytes(32));
    // Cutting computers off is another switch. It stays off: none of this may depend on it.
    $gateway = ['enabled' => true, 'base_url' => 'https://gateway.example.invalid', 'tenant_slugs' => ['8west', 'two'], 'key_id' => 'reader', 'hmac_secret' => $secret(),
        'customer_companies_enabled' => true, 'customer_tenant_slugs' => ['8west', 'two'], 'customer_actions_key_id' => 'changer', 'customer_actions_hmac_secret' => $secret(),
        'customer_provisioning_enabled' => true, 'customer_provisioning_key_id' => 'maker', 'customer_provisioning_hmac_secret' => $secret(), 'customer_isolation_enabled' => false,
        'customer_modules_enabled' => true, 'customer_logs_enabled' => true, 'customer_uninstall_enabled' => true];
    $store = core_test_root() . '/store';
    mkdir($store, 0700);
    [$pdo, $app] = computer_test_portal($pages, ['security_gateway' => $gateway, 'file_transfer' => ['storage_dir' => $store], 'alerts' => ['email_to' => []]]);
    if ($pages === []) mkdir("$app/public");
    foreach (glob(__DIR__ . '/../lib/tenant_ai/*.php') as $file) core_test_put("$app/lib/tenant_ai/" . basename($file), file_get_contents($file));
    foreach (['2026-09-11_bitdefender_deployments.sql', '2026-09-14_bitdefender_customer_deployments.sql', '2026-12-22_bitdefender_install_recovery.sql', '2026-12-23_bitdefender_saved_status.sql',
        '2026-12-24_bitdefender_actions.sql', '2026-07-01_phase2_alerting.sql', '2026-07-01_phase2_maint_webhook.sql', '2026-07-01_phase2_telemetry.sql', '2026-07-03_phase4_scripts_automations.sql',
        '2026-07-29_phase6a_script_signal.sql', '2026-08-21_self_healing_v2.sql', '2026-09-22_alert_ignores.sql', '2026-11-16_cron_heartbeats.sql', '2026-12-10_file_transfers.sql',
        '2026-12-24_bitdefender_agent_work.sql'] as $migration) mp_test_execute_sql_file($pdo, mp_test_migration($migration));
    foreach (mp_test_sql_statements(file_get_contents(mp_test_migration('2026-06-30_phase1_realtime.sql'))) as $sql) if (preg_match('/^CREATE TABLE IF NOT EXISTS agent_metrics_latest\b/im', $sql)) $pdo->exec($sql);
    $pdo->exec('ALTER TABLE clients ADD suite_customer_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NULL');
    foreach (['automations', 'scripts'] as $table) $pdo->exec("ALTER TABLE $table ADD tenant_id INT UNSIGNED DEFAULT 1");
    foreach (['alert_deliveries', 'maintenance_windows'] as $table) $pdo->exec("ALTER TABLE $table ADD tenant_id INT UNSIGNED NOT NULL DEFAULT 1");
    $pdo->exec("ALTER TABLE maintenance_windows ADD purpose ENUM('quiet_hours','restarts_only') NOT NULL DEFAULT 'quiet_hours'");
    $pdo->exec('ALTER TABLE agents ADD site_id INT UNSIGNED, ADD group_id INT UNSIGNED, ADD isolated TINYINT DEFAULT 0');
    $pdo->exec("ALTER TABLE jobs ADD queued_at DATETIME, ADD delivered_via VARCHAR(16) NOT NULL DEFAULT 'poll', ADD tool_action_id VARCHAR(64)");
    $pdo->exec('CREATE TABLE native_job_requests(job_id INT, agent_id INT, client_id INT, tenant_id INT)');
    $pdo->exec('CREATE TABLE policies(id INT UNSIGNED PRIMARY KEY, tenant_id INT UNSIGNED, doc_json JSON)');
    $pdo->exec('CREATE TABLE policy_assignments(id INT UNSIGNED PRIMARY KEY, tenant_id INT UNSIGNED, policy_id INT UNSIGNED, scope_type VARCHAR(20), scope_id INT UNSIGNED, priority INT, is_enabled TINYINT)');
    foreach ([1 => 'Acme', 2 => 'Birch'] as $id => $name) $pdo->prepare('UPDATE clients SET name=?, suite_customer_id=? WHERE id=?')->execute([$name, bd_agent_test_customer($id), $id]);
    $pdo->exec("UPDATE users SET full_name=CASE id WHEN 1 THEN 'Avery Quinn' WHEN 2 THEN 'Bo Lind' ELSE full_name END");
    $pdo->exec("INSERT INTO users(id,tenant_id,username,full_name,password_hash,role) VALUES(4,1,'four','Cleo <Marsh>','','admin')");
    $path = "$app/lib/security_gateway.php";
    core_test_put($path, str_replace('function mp_security_gateway_transport(', 'function unused_mp_security_gateway_transport(', file_get_contents($path), $count));
    ft_same(1, $count, 'the pages ask the Gateway of this test');
    core_test_put("$app/bitdefender_action_fixture.php", file_get_contents(__DIR__ . '/bitdefender_action_fixture.php'));
    core_test_put("$app/fake_gateway.php", <<<'PHP_FAKE'
<?php
/** The Gateway of bitdefender_action_fixture.php. More of its state: modules [name => state], can [kind => reason], plan, during (SQL that happens while it answers about the computer), down. */
function mp_security_gateway_transport(string $url, array $headers, int $timeout, int $max, string $method = 'GET', string $body = ''): array
{
    require_once __DIR__ . '/bitdefender_action_fixture.php';
    $g = unserialize((string)file_get_contents(__DIR__ . '/gateway.state'));
    if (str_ends_with((string)parse_url($url, PHP_URL_PATH), '/subscription')) {
        $g->asked[] = 'GET plan';
        preg_match('~/customers/([a-f0-9-]{36})/~', $url, $m);
        $binding = ['tenant' => '8west', 'customer_id' => $m[1], 'company_ref' => 'cmp_' . sprintf('%032d', (int)substr($m[1], 0, 8)), 'mapping_revision' => 1];
        $answer = $g->plan === null ? ['status' => 404, 'error' => '', 'body' => '{}'] : ['status' => 200, 'error' => '', 'body' => json_encode(['binding' => $binding, 'source_mode' => 'live',
            'subscription' => ['protection_model' => $g->plan, 'expired' => false, 'observed_at' => bd_test_time()], 'changeable_to' => []])];
    } else {
        $answer = bd_test_action_gateway($g)($url, $headers, $timeout, $max, $method, $body);
        if (end($g->asked) === 'GET control') {
            foreach ((array)$g->during as $sql) db()->exec($sql);
            $g->during = [];
            if ($answer['status'] === 200) {
                $data = json_decode($answer['body'], true);
                foreach ($data['modules'] as &$module) $module['state'] = $g->modules[$module['name']] ?? $module['state'];
                unset($module);
                $data['can'] = $g->can + $data['can'];
                $data['binding']['tenant'] = tenant_require() === 1 ? '8west' : 'two';
                $answer['body'] = json_encode($data);
            }
        }
    }
    file_put_contents(__DIR__ . '/gateway.state', serialize($g));
    return $g->down ? ['status' => 0, 'error' => 'timeout', 'body' => ''] : $answer;
}
PHP_FAKE);
    return [$pdo, $app, $gateway];
}

/** What the Gateway starts with: computers by their record. */
function bd_agent_test_gateway(array $computers): object
{
    return (object)['computers' => $computers, 'actions' => [], 'rules' => [], 'asked' => [], 'sent' => [], 'fail' => [], 'down' => false, 'modules' => [], 'can' => [], 'plan' => null, 'during' => []];
}

function bd_agent_test_customer(int $n): string { return sprintf('%08d-89ab-4def-8123-456789abcdef', $n); }
function bd_agent_test_ref(int $n): string { return 'ep_' . sprintf('%032d', $n); }

/** A computer that is on, with an Agent that can do all of this. */
function bd_agent_test_computer(PDO $pdo, int $id, int $tenant = 1, string $shown = '', string $os = 'Windows 11 Pro', int $archived = 0): void
{
    $pdo->prepare("INSERT INTO agents(id,tenant_id,client_id,agent_uid,auth_token_hash,hostname,display_name,os_name,agent_version,capabilities_json,last_seen_at,is_archived)
        VALUES(?,?,?,UUID(),?,?,?,?,'9.9.9','[\"powershell_jobs\",\"file_transfer\"]',UTC_TIMESTAMP(),?)")->execute([$id, $tenant, $tenant, bin2hex(random_bytes(32)), "PC-$id", $shown, $os, $archived]);
}

/** The saved list of a client's computers at Bitdefender, each linked to ours: record => computer. $ago: seconds since Bitdefender saw a record, a minute without; $more: other details of a record. */
function bd_agent_test_records(PDO $pdo, string $slug, array $raw, int $client, array $records, array $ago = [], array $more = []): void
{
    $company = 'cmp_' . sprintf('%032d', $client);
    $pdo->prepare('DELETE FROM bitdefender_match_decisions WHERE tenant_id=?')->execute([tenant_require()]);
    foreach ($records as $n => $agent) $pdo->prepare("INSERT INTO bitdefender_match_decisions(tenant_id,agent_id,client_id,company_ref,endpoint_ref,decision) VALUES(?,?,?,?,?,'same_computer')")
        ->execute([tenant_require(), $agent, $client, $company, bd_agent_test_ref($n)]);
    $ticket = mp_bd_saved_begin($pdo, mp_bd_saved_source($slug, $raw), $client, 'computers');
    mp_bd_saved_finish($pdo, $ticket, ['state' => 'ok', 'company_ref' => $company, 'data' => array_map(static fn(int $n): array => ($more[$n] ?? []) + ['endpoint_ref' => bd_agent_test_ref($n), 'name' => 'PC-' . $records[$n],
        'last_seen_at' => gmdate('Y-m-d\TH:i:s\Z', time() - ($ago[$n] ?? 60))], array_keys($records))]);
}

/** While Bitdefender answers, the list is refreshed and says that this computer is another record now. */
function bd_agent_test_moves(int $from, int $to): array
{
    return ["UPDATE bitdefender_match_decisions SET endpoint_ref='" . bd_agent_test_ref($to) . "' WHERE endpoint_ref='" . bd_agent_test_ref($from) . "'",
        "UPDATE bitdefender_saved_status SET payload=REPLACE(payload, '" . bd_agent_test_ref($from) . "', '" . bd_agent_test_ref($to) . "') WHERE kind='computers'"];
}

/** Bitdefender says what came of the last change it was sent. */
function bd_agent_test_ends(object $g, string $state, string $reason = '', array $modules = []): void
{
    $key = array_key_last($g->actions);
    $g->actions[$key] = bd_test_action_ended($g->actions[$key], $state, $reason);
    if ($modules !== []) $g->actions[$key]['after'] = ['isolated' => false, 'modules' => $modules];
}

/** The Agent's answer to the script a row of work waits for. */
function bd_agent_test_answers(PDO $pdo, array $work, string $output, string $status = 'done'): void
{
    $pdo->prepare('UPDATE jobs SET status=?, exit_code=0, output=?, picked_at=UTC_TIMESTAMP() WHERE id=?')->execute([$status, $output, $work['job_id']]);
}

/** The file has arrived. */
function bd_agent_test_fetched(PDO $pdo, array $work): void
{
    $pdo->prepare("UPDATE file_transfers SET state='ready', file_bytes=2097152 WHERE id=?")->execute([$work['transfer_id']]);
    $pdo->prepare("UPDATE jobs SET status='done' WHERE id=(SELECT job_id FROM file_transfers WHERE id=?)")->execute([$work['transfer_id']]);
}

/** Time goes by for the work: what waits is due now. */
function bd_agent_test_due(PDO $pdo): void
{
    $pdo->exec('UPDATE bitdefender_agent_work SET next_at = UTC_TIMESTAMP() - INTERVAL 1 SECOND WHERE ended_at IS NULL');
}

/** Something in the scope of another tenant, in a test that is bound to the first. */
function bd_agent_test_as(int $tenant, callable $do): mixed
{
    tenant_unbind();
    try {
        return tenant_scope($tenant, $do);
    } finally {
        tenant_bind(1);
    }
}
