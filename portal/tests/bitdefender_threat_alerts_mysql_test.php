<?php
/** Alerts for Bitdefender's threats: who gets one, when it closes, what leaves Milepost, and what Needs attention says about the rest. */
declare(strict_types=1);
require_once __DIR__ . '/computer_read_mysql_fixture.php';
require_once __DIR__ . '/bitdefender_incident_fixture.php';
if (($argv[1] ?? '') === '--sweep') {   // the same check in a second process
    require_once "$argv[2]/lib/bootstrap.php";
    require_once "$argv[2]/lib/bitdefender_threat_alerts.php";
    tenant_bind(1);
    exit(json_encode(array_values(mp_bd_threat_alerts_sweep(db(), '8west', cfg('security_gateway'), (int)$argv[3]))));
}
$now = time();
$stamp = static fn(int $at): string => gmdate('Y-m-d\TH:i:s\Z', $at);
$gateway = ['enabled' => true, 'base_url' => 'https://gateway.example.invalid', 'tenant_slugs' => ['8west', 'two'], 'key_id' => 'reader', 'hmac_secret' => bin2hex(random_bytes(32)),
    'customer_companies_enabled' => true, 'customer_tenant_slugs' => ['8west', 'two'], 'customer_incidents_enabled' => true, 'incident_alerts_since' => $stamp($now - 86400)];
[$pdo, $app] = computer_test_portal([], ['security_gateway' => $gateway, 'svc' => ['enabled' => true],
    'alerts' => ['enabled' => true, 'email_to' => ['desk@example.invalid']]]);
foreach (['2026-09-11_bitdefender_deployments.sql', '2026-09-14_bitdefender_customer_deployments.sql', '2026-12-22_bitdefender_install_recovery.sql',
    '2026-12-23_bitdefender_saved_status.sql', '2026-07-01_phase2_alerting.sql', '2026-07-01_phase2_maint_webhook.sql', '2026-07-28_svc_outbox.sql',
    '2026-09-22_alert_ignores.sql'] as $migration) mp_test_execute_sql_file($pdo, mp_test_migration($migration));
$pdo->exec('ALTER TABLE clients ADD suite_customer_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NULL');   // as in production
foreach (['alert_deliveries', 'svc_outbox', 'maintenance_windows'] as $table) $pdo->exec("ALTER TABLE $table ADD tenant_id INT UNSIGNED NOT NULL DEFAULT 1");
$pdo->exec('ALTER TABLE agents ADD isolated TINYINT NULL');
$pdo->exec("ALTER TABLE maintenance_windows ADD purpose ENUM('quiet_hours','restarts_only') NOT NULL DEFAULT 'quiet_hours'");
$pdo->exec('CREATE TABLE policies(id INT UNSIGNED PRIMARY KEY, tenant_id INT UNSIGNED, doc_json JSON)');
$pdo->exec('CREATE TABLE policy_assignments(id INT UNSIGNED PRIMARY KEY, tenant_id INT UNSIGNED, policy_id INT UNSIGNED, scope_type VARCHAR(20), scope_id INT UNSIGNED, priority INT, is_enabled TINYINT)');
$customer = static fn(int $n): string => sprintf('%08d-89ab-4def-8123-456789abcdef', $n);
$company = static fn(int $n): string => 'cmp_' . sprintf('%032d', $n);
$pdo->exec("INSERT INTO clients(id,tenant_id,name) VALUES(3,1,'Birch')");
foreach ([1, 2, 3] as $id) $pdo->prepare('UPDATE clients SET suite_customer_id=? WHERE id=?')->execute([$customer($id), $id]);
// Computers 10 to 39 belong to the first client, 40 to the third. Each is the record with its own number at Bitdefender.
$agent = $pdo->prepare("INSERT INTO agents(id,tenant_id,client_id,agent_uid,auth_token_hash,hostname,os_name,agent_version,last_seen_at) VALUES(?,?,?,UUID(),?,?,'Windows','1.40.2',UTC_TIMESTAMP())");
$decide = $pdo->prepare("INSERT INTO bitdefender_match_decisions(tenant_id,agent_id,client_id,company_ref,endpoint_ref,decision) VALUES(?,?,?,?,?,'same_computer')");
$link = static fn(int $id, int $client, int $tenant = 1, ?int $record = null) => $decide->execute([$tenant, $id, $client, $company($client), 'ep_' . sprintf('%032d', $record ?? $id)]);
foreach ([...range(10, 39), 40] as $id) {
    $agent->execute([$id, 1, $id === 40 ? 3 : 1, bin2hex(random_bytes(32)), "PC-$id"]);
    if ($id !== 39) $link($id, $id === 40 ? 3 : 1);
}
$link(2, 2, 2);

require_once "$app/lib/bootstrap.php";
require_once "$app/lib/bitdefender_threat_alerts.php";
$raw = cfg('security_gateway');
tenant_bind(1);
$rows = static fn(string $sql, array $args = []): array => (static function (PDOStatement $st) use ($args): array { $st->execute($args); return $st->fetchAll(PDO::FETCH_ASSOC); })($pdo->prepare($sql));

/* ── What the background check saved ── */
$connected = [];   // a client that is connected to another company than the one with its own number
$save = static function (int $client, string $kind, array|string $data, int $at, string $slug = '8west') use ($pdo, $raw, $company, &$connected): void {
    $ticket = mp_bd_saved_begin($pdo, mp_bd_saved_source($slug, $raw), $client, $kind, null, $at + 90000);
    ft_check(!isset($ticket['skip']), 'the question was taken');
    $answer = ['company_ref' => $client > 0 ? $company($connected[$client] ?? $client) : '', 'checked_at' => $at];
    ft_check(mp_bd_saved_finish($pdo, $ticket, match ($data) { 'failed' => ['failure' => 'unavailable'], 'refused' => ['state' => 'refused'] + $answer,
        default => ['state' => 'ok', 'data' => $data] + $answer }, $at), 'and answered');
};
$computers = static fn(array $ids): array => array_map(static fn(int $id): array => ['endpoint_ref' => 'ep_' . sprintf('%032d', $id), 'milepost_linked' => false, 'milepost_agent_id' => null,
    'name' => "PC-$id", 'last_seen_at' => $stamp($now), 'observed_at' => $stamp($now), 'online_state' => 'online'], $ids);
$list = static fn(array $items, array $over = []): array => array_intersect_key(bd_test_incident_list([], $items, $over), array_flip(['open_total', 'total', 'items']));
$incident = static fn(int $n, array $over = []): array => bd_test_incident($n, $over + ['created_at' => $stamp($now - 3600), 'name' => "Secret.Detection.$n", 'score' => 60]);
$bindings = static function (array $clients) use ($customer, $company, &$connected): array {
    return ['companies' => [], 'assigned' => [], 'bindings' => array_column(array_map(static fn(int $id): array => ['customer_id' => $customer($id),
        'company_ref' => $company($connected[$id] ?? $id), 'mapping_revision' => 1], $clients), null, 'customer_id')];
};
$sweep = static fn(int $at = 0, ?array $with = null): array => array_values(mp_bd_threat_alerts_sweep($pdo, '8west', $with ?? $raw, $at ?: $now));
$key = static fn(int $n, int $client = 1): string => "bitdefender_threat:$client:" . sprintf('%08d', $client) . ':' . bd_test_incident_ref($n);
$alert = static fn(int $n): ?array => $rows('SELECT agent_id,rule_key,metric_key,instance,severity,status,message FROM alerts WHERE instance=?', [bd_test_incident_ref($n)])[0] ?? null;
$state = static fn(int $n): ?string => ($found = $alert($n)) === null ? null : $found['status'] . ' ' . $found['severity'];
$events = static fn(int $n): array => array_column($rows("SELECT d.event FROM alert_deliveries d JOIN alerts a ON a.id=d.alert_id WHERE a.instance=? AND d.status='pending' ORDER BY d.id", [bd_test_incident_ref($n)]), 'event');
$tickets = static fn(int $n): array => array_column($rows('SELECT o.event FROM svc_outbox o JOIN alerts a ON a.id=o.alert_id WHERE a.instance=? ORDER BY o.id', [bd_test_incident_ref($n)]), 'event');
$notes = static fn(?array $with = null, int $at = 0): array => mp_bd_threat_alert_notes($pdo, $with ?? $raw, $at ?: $now);
$pdo->prepare("INSERT INTO maintenance_windows(name,scope_type,scope_id,starts_at,ends_at) VALUES('Quiet','device',30,?,?)")->execute([gmdate('Y-m-d H:i:s', $now - 60), gmdate('Y-m-d H:i:s', $now + 3600)]);
$save(0, 'companies', $bindings([1, 3]), $now - 200000);
$save(1, 'computers', $computers(range(10, 39)), $now);

/* ── The switch ── */
$first = [$incident(10, ['score' => 90]), $incident(11, ['score' => 90, 'action' => 'blocked']), $incident(12, ['score' => 90, 'action' => 'partially_blocked']),
    $incident(13), $incident(14, ['action' => 'blocked', 'status' => 'in_progress']), $incident(15, ['score' => null]), $incident(16, ['score' => 40]), $incident(17, ['score' => 40, 'action' => 'blocked']),
    $incident(18, ['status' => 'closed', 'closed_at' => $stamp($now)]), $incident(19, ['created_at' => $stamp($now - 86401)]), $incident(39), $incident(30, ['score' => 90]),
    bd_test_extended(50, ['created_at' => $stamp($now - 3600)]), $incident(51, ['computer' => null, 'computer_count' => null]), $incident(20)];
$save(1, 'incidents', $list($first), $now);
foreach (['without a time' => ['incident_alerts_since' => null], 'with a word for a time' => ['incident_alerts_since' => 'today'], 'with true' => ['incident_alerts_since' => true],
    'without the list' => ['customer_incidents_enabled' => false]] as $how => $off) ft_same([0, 0, 0], $sweep(with: $off + $raw), "no alerts $how");
global $CONFIG;
$CONFIG['alerts']['enabled'] = false;
ft_same([0, 0, 0], $sweep(), 'nor while all alerts are off');
$CONFIG['alerts']['enabled'] = true;
ft_same([], $rows('SELECT id FROM alerts'), 'and none is there');
ft_same([], $notes(['incident_alerts_since' => null] + $raw), 'nor a line about them');

/* ── Which ones open ── */
$pdo->prepare("INSERT INTO alert_ignores(tenant_id,scope,agent_id,rule_key,created_by) VALUES(1,'device',20,?,1)")->execute([$key(20)]);
ft_same([6, 0, 0], $sweep(), 'six of them');
ft_same(['agent_id' => 10, 'rule_key' => $key(10), 'metric_key' => 'bitdefender_threat', 'instance' => bd_test_incident_ref(10),
    'severity' => 'critical', 'status' => 'open', 'message' => 'Bitdefender found a threat on this computer. Severity High, not blocked. Incident 10 in GravityZone.'], $alert(10), 'High and not blocked');
ft_same(['open warning', 'open critical', 'open warning', 'open warning', 'open warning'], array_map($state, [11, 12, 13, 14, 15]), 'blocked, partly blocked, Medium, Medium and blocked, without a score');
ft_same(['Bitdefender found a threat on this computer. Severity High, blocked. Incident 11 in GravityZone.', 'Bitdefender found a threat on this computer. Severity High, partly blocked. Incident 12 in GravityZone.',
    'Bitdefender found a threat on this computer. Severity not rated, not blocked. Incident 15 in GravityZone.'], [$alert(11)['message'], $alert(12)['message'], $alert(15)['message']], 'each in its words');
foreach ([16 => 'Low', 17 => 'Low and blocked', 18 => 'closed', 19 => 'created before the start', 39 => 'a computer that is not linked', 30 => 'a computer in quiet hours',
    50 => 'several computers', 51 => 'an incident that names no computer', 20 => 'an ignored one'] as $n => $why) ft_same(null, $alert($n), "none for $why");
ft_same([['open'], ['opened']], [$events(10), $tickets(10)], 'an e-mail and a ticket');
ft_same([0, 0, 0], $sweep($now + 300), 'the same list again opens nothing');
ft_same(6, count($rows('SELECT id FROM alerts')), 'one alert each');

/* ── Nothing of Bitdefender's own text leaves Milepost ── */
define('MP_ALERTS_DISPATCH_SEAM_ONLY', true);
core_test_put("$app/cron/alerts_dispatch.php", file_get_contents(__DIR__ . '/../cron/alerts_dispatch.php'));
require_once "$app/cron/alerts_dispatch.php";
$row = $rows('SELECT a.*, ag.hostname, ag.display_name, ag.client_id FROM alerts a JOIN agents ag ON ag.id=a.agent_id WHERE a.instance=?', [bd_test_incident_ref(10)])[0];
[$subject, $body] = alert_email_render($row, 'open', 'https://portal.example.invalid');
ft_check(str_contains($subject, 'Severity High, not blocked. Incident 10 in GravityZone.'), 'the e-mail says it');
ft_check(str_contains($body, 'https://portal.example.invalid/bitdefender_threat.php?client_id=1&incident=' . bd_test_incident_ref(10) . "\n"), 'and leads to the threat');
$page = 'Open in Milepost: https://portal.example.invalid/bitdefender_threat.php?client_id=1&incident=' . bd_test_incident_ref(10);
ft_check(!str_contains($subject . str_replace($page, '', $body), 'inc_') && !str_contains($subject . $body, 'bitdefender_threat:'), 'no reference in its words, only in that link');
$ticket = json_decode($rows("SELECT o.payload_json FROM svc_outbox o JOIN alerts a ON a.id=o.alert_id WHERE a.instance=?", [bd_test_incident_ref(10)])[0]['payload_json'], true);
ft_same(['rule_key' => 'bitdefender_threat', 'metric_key' => 'bitdefender_threat', 'instance' => '', 'severity' => 'critical',
    'message' => 'Bitdefender found a threat on this computer. Severity High, not blocked. Incident 10 in GravityZone.'], $ticket['alert'], 'what the helpdesk gets about the threat');
ft_check(preg_match('/^alert:[1-9][0-9]*$/D', $ticket['external_key']) === 1 && !str_contains(json_encode($ticket), 'inc_'), 'its ticket is found by the number of the alert');
$sent = $subject . $body . implode('', array_column($rows('SELECT payload_json FROM svc_outbox'), 'payload_json')) . json_encode($rows('SELECT * FROM alerts'));
ft_check(!str_contains($sent, 'Secret') && !str_contains($sent, 'Malware'), 'no name of a detection in the e-mail, the ticket or the alert');

ft_same('Threat found by Bitdefender', alert_metric_label($row['metric_key'], $row['instance']), 'its name has no reference in it');
$words = mp_operator_alert_language($row);
ft_same([$row['message'], 'Open the threat to see what happened and what Bitdefender did about it.'], [$words['title'], $words['summary']], 'what a technician reads');
ft_same('Bitdefender found a threat', mp_operator_alert_language(['rule_key' => $row['rule_key']])['title'], 'also in the list of ignored alerts');
ft_same([null, null], [mp_operator_alert_page(['rule_key' => 'bitdefender_threat'] + $row), mp_operator_alert_page(['metric_key' => 'cpu'] + $row)], 'only a threat of a client has a page of its own');

/* ── Nothing automatic follows ── */
foreach (['automation', 'automation_dispatch', 'westy_automatic_queue', 'repair_recipes', 'westy_alert_queue', 'isolation'] as $lib) require_once "$app/lib/$lib.php";
$any = ['match_rule' => '', 'match_severity' => 'any', 'scope_type' => 'global', 'scope_id' => null];
foreach ([$any, ['match_rule' => 'bitdefender'] + $any, ['match_severity' => 'critical'] + $any, ['scope_type' => 'device', 'scope_id' => 10] + $any] as $automation) {
    ft_same(false, automation_matches($automation, $row), 'no automation runs for a threat, whatever it was set to match');
}
ft_same(true, automation_matches($any, ['rule_key' => 'cpu', 'metric_key' => 'cpu', 'instance' => ''] + $row), 'for any other alert it still does');
ft_same([false, null], [westy_automatic_rule_supported($row['rule_key']), westy_repair_recipe($row['rule_key'])], 'Westy neither starts by itself nor has a repair for it');
$refused = null;
try { westy_queue_rule_hash(['alert' => $row, 'agent' => $rows('SELECT * FROM agents WHERE id=10')[0]]); } catch (WestyQueueRefused $e) { $refused = $e->reason; }
ft_same('alert_changed', $refused, 'and its queue refuses one');
// The isolation watch closes its own alert of a computer that is not isolated, opens one for a silent one, and has no eye for the threat.
$watched = alert_insert($pdo, 10, 'isolated_device_silent', 'host_isolation', '', 'critical', 'gt', 15.0, 60.0, 'Isolated device silent', gmdate('Y-m-d H:i:s', $now));
$pdo->exec('UPDATE agents SET isolated=1, last_seen_at=UTC_TIMESTAMP() - INTERVAL 1 DAY WHERE id=12');
core_test_put("$app/cron/isolation_watch.php", file_get_contents(__DIR__ . '/../cron/isolation_watch.php'));
$before = [$alert(10), $alert(12)];
$process = proc_open([PHP_BINARY, "$app/cron/isolation_watch.php"], [['file', '/dev/null', 'r'], ['pipe', 'w'], ['redirect', 1]], $pipes);
$said = stream_get_contents($pipes[1]);
ft_same(0, proc_close($process), $said);
ft_check(str_contains($said, 'isolated=1 probed=1 opened=1 resolved=1'), "the isolation watch did its work: $said");
ft_same(['resolved', $before], [$rows('SELECT status FROM alerts WHERE id=?', [$watched])[0]['status'], [$alert(10), $alert(12)]], 'and left the threats alone');
ft_same([12], array_map('intval', array_column($rows('SELECT id FROM agents WHERE isolated=1'), 'id')), 'no other computer was isolated');
ft_same([], $rows('SELECT id FROM jobs'), 'no job was made: no script, no scan and no isolation');
$pdo->exec("DELETE FROM alerts WHERE metric_key='host_isolation'");

/* ── What can't be an alert ── */
ft_same([['text' => "3 open threats have no alert, because their computers aren't linked in Milepost or they are on several computers.",
    'href' => 'bitdefender.php?tab=threats&client_id=1']], $notes(), 'the one that is not linked, the one on several computers and the one that names none');

/* ── A later list ── */
$pdo->prepare("UPDATE alerts SET status='resolved', resolved_at=UTC_TIMESTAMP() WHERE instance=?")->execute([bd_test_incident_ref(11)]);
$pdo->prepare("UPDATE alerts SET status='acked' WHERE instance=?")->execute([bd_test_incident_ref(15)]);
$second = [$incident(10, ['score' => 90, 'status' => 'closed', 'closed_at' => $stamp($now)]), $first[1], $incident(12, ['score' => 90, 'action' => 'partially_blocked', 'status' => 'false_positive']),
    $incident(13, ['score' => 90]), $incident(14, ['status' => 'unknown']), $first[5], $incident(16, ['score' => 55])];
$save(1, 'incidents', $list($second), $now + 300);
ft_same([1, 1, 2], $sweep($now + 300), 'one opens, one gets worse, two close');
ft_same(['resolved critical', 'resolved warning', 'resolved critical', 'open critical', 'open warning', 'acked warning', 'open warning'], array_map($state, [10, 11, 12, 13, 14, 15, 16]),
    'closed at Bitdefender, by a person, as a false alarm, worse, not known, unchanged, a score that rose');
ft_same([['open', 'resolve'], ['opened', 'resolved'], ['open', 'escalate']], [$events(10), $tickets(10), $events(13)], 'each is said');
ft_same('Bitdefender found a threat on this computer. Severity High, not blocked. Incident 13 in GravityZone.', $alert(13)['message'], 'in the new words');
ft_same([0, 0, 0], $sweep($now + 600), 'the one a person closed stays closed, and nothing gets worse twice');

/* ── Not on the list any more ── */
$open = static fn(): int => count($rows("SELECT id FROM alerts WHERE status<>'resolved'"));
$save(1, 'incidents', $list([], ['open_total' => 1, 'total' => 1]), $now + 600);
ft_same([[0, 0, 0], 4], [$sweep($now + 600), $open()], 'a cut list closes nothing');
$save(1, 'incidents', $list([$second[3]]), $now + 600);
ft_same([[0, 0, 0], 4], [$sweep($now + 600 + 3601), $open()], 'nor one that is late');
ft_same([[0, 0, 0], 4], [$sweep($now + 600 + 86401), $open()], 'nor one that is too old');
$save(1, 'incidents', 'failed', $now + 700);
ft_same([[0, 0, 0], 4], [$sweep($now + 700), $open()], 'nor one after which a check failed');
$save(1, 'incidents', $list([$second[3]]), $now + 750);
ft_same([[0, 0, 3], 'open critical'], [$sweep($now + 750), $state(13)], 'a complete and current list closes what it no longer has');
$dealt = $incident(13, ['score' => 90, 'status' => 'closed', 'closed_at' => $stamp($now)]);
$save(1, 'incidents', $list([$dealt]), $now + 760);
ft_same([0, 0, 0], $sweep($now + 760 + 3601), 'an incident closed on a late list');
$save(1, 'incidents', 'failed', $now + 770);
ft_same([[0, 0, 0], 'open critical'], [$sweep($now + 770), $state(13)], 'or before a failed check keeps its alert too');
$save(1, 'incidents', 'refused', $now + 800);
ft_same([[0, 0, 0], 1], [$sweep($now + 800), $open()], 'no answer closes nothing');

/* ── A client that never had an answer ── */
$never = [];
foreach ([910, 920, 930] as $after) {
    $save(3, 'incidents', 'failed', $now + $after);
    $never[] = $notes(at: $now + $after);
}
ft_same([[], [], [['text' => 'Bitdefender threats of 1 client could not be checked yet.', 'href' => 'bitdefender.php?tab=threats&client_id=3']]], $never, 'is named once three checks failed');
$pdo->exec('DELETE FROM bitdefender_saved_status WHERE scope_id=3');

/* ── Three days without an answer ── */
$later = $now + 3 * 86400;
$save(1, 'incidents', 'failed', $later - 60);
ft_same([[], [0, 0, 0]], [array_column($notes(at: $now + 900), 'text'), $sweep($later)], 'the check fails');
ft_same([['text' => 'Bitdefender threats of 1 client have not been checked in the last day.', 'href' => 'bitdefender.php?tab=threats&client_id=1']], $notes(at: $later), 'which is said after a day');
$save(1, 'incidents', $list([$second[3], ...array_map(static fn(int $n): array => $incident($n, ['created_at' => $stamp($now + ($n - 20) * 40000)]), range(21, 26))]), $later);
ft_same([0, 0, 0], $sweep($later), 'without the computers nobody knows whose they are');
ft_same([['text' => "6 open threats have no alert yet, because Milepost could not read their clients' computers from Bitdefender. Milepost keeps trying.", 'href' => 'bitdefender.php?tab=threats&client_id=1']],
    $notes(at: $later), 'which is said');
$save(1, 'computers', $computers(range(10, 39)), $later);
ft_same([[6, 0, 0], []], [$sweep($later), $notes(at: $later)], 'then each of them gets its alert');

/* ── Another client, another tenant ── */
$pdo->exec('UPDATE agents SET client_id=3 WHERE id=27');
$save(1, 'incidents', $list([$incident(27), $incident(28)]), $later + 300);
$save(3, 'computers', $computers([40]), $later + 300);
$save(3, 'incidents', $list([$incident(40, ['score' => 100])]), $later + 300);
ft_same([2, 0, 7], $sweep($later + 300), 'two clients in one run');
ft_same([null, 'open warning', 'open critical'], array_map($state, [27, 28, 40]), 'a computer that moved to another client gets none');
// A computer that moves later takes its alert along. Whether the threat is dealt with, only the list it came from knows.
$pdo->exec('UPDATE agents SET client_id=3 WHERE id=28');
ft_same([[0, 0, 0], 'open warning'], [$sweep($later + 300), $state(28)], 'an alert outlives the move of its computer');
$save(1, 'incidents', 'refused', $later + 400);
ft_same([[0, 0, 0], 'open warning'], [$sweep($later + 400), $state(28)], 'the list of the new client does not close it');
ft_same('bitdefender_threat.php?client_id=1&incident=' . bd_test_incident_ref(28), mp_operator_alert_page($alert(28) + ['client_id' => 3]), 'and it leads to the client whose threat it is');
$save(1, 'incidents', $list([$incident(28, ['status' => 'closed', 'closed_at' => $stamp($later)])]), $later + 500);
ft_same([[0, 0, 1], 'resolved warning'], [$sweep($later + 500), $state(28)], 'the list it came from does');

/* ── A client that is connected to another company at Bitdefender ── */
$save(1, 'incidents', $list([$incident(34)]), $later + 510);
ft_same([1, 0, 0], $sweep($later + 510), 'a threat of the first company');
$connected[1] = 7;
$save(0, 'companies', $bindings([1, 3]), $later + 520);
$save(1, 'computers', $computers(range(10, 39)), $later + 520);
$save(1, 'incidents', $list([]), $later + 520);
ft_same([[0, 0, 0], 'open warning'], [$sweep($later + 520), $state(34)], 'the list of the new company says nothing about it');
$connected = [];
$save(0, 'companies', $bindings([1, 3]), $later + 530);
$save(1, 'computers', $computers(range(10, 39)), $later + 530);
$save(1, 'incidents', $list([]), $later + 530);
ft_same([[0, 0, 1], 'resolved warning'], [$sweep($later + 530), $state(34)], 'that of the first one does');

/* ── Someone says later that the record is not this computer ── */
$says = static fn(int $id, string $decision) => $pdo->prepare('UPDATE bitdefender_match_decisions SET decision=? WHERE agent_id=?')->execute([$decision, $id]);
$save(1, 'incidents', $list([$incident(17), $incident(35), $incident(36)]), $later + 540);
ft_same([[3, 0, 0], []], [$sweep($later + 540), $notes(at: $later + 540)], 'three threats have their alerts');
$says(35, 'old_record');
$worse = [$incident(17, ['score' => 90]), $incident(35, ['score' => 90])];
$save(1, 'incidents', $list([...$worse, $incident(36)]), $later + 550);
$wrong = [['text' => 'The alert of 1 open threat is on the wrong computer. Its Bitdefender record is an old one or belongs to another computer now. The alert does not move by itself.', 'href' => 'bitdefender.php?tab=threats&client_id=1']];
ft_same([[0, 1, 0], 'open critical', 'open warning', $wrong], [$sweep($later + 550), $state(17), $state(35), $notes(at: $later + 550)], 'that alert gets no worse there, and a person hears of it');
$link(37, 1, 1, 35);
ft_same([[0, 0, 0], 1, $wrong], [$sweep($later + 550), count($rows('SELECT id FROM alerts WHERE instance=?', [bd_test_incident_ref(35)])), $notes(at: $later + 550)],
    'also once it is known whose record it is: there is no second alert');
$pdo->prepare("UPDATE alerts SET status='resolved' WHERE instance=?")->execute([bd_test_incident_ref(35)]);
ft_same($wrong, $notes(at: $later + 550), 'nor does closing the wrong one hide the threat');
// The other computer went to another client, where the answer about its record counts no more, and a third one has that record now.
$pdo->exec('UPDATE agents SET client_id=3 WHERE id=36');
ft_same($wrong, $notes(at: $later + 550), 'an alert goes with its computer');
$link(38, 1, 1, 36);
$both = [['text' => 'The alerts of 2 open threats are on the wrong computers. Their Bitdefender records are old ones or belong to other computers now. The alerts do not move by themselves.', 'href' => 'bitdefender.php?tab=threats&client_id=1']];
ft_same($both, $notes(at: $later + 550), 'until its record is known to be another one\'s');
$pdo->exec("DELETE FROM bitdefender_saved_status WHERE scope_id=1 AND kind='computers'");
$save(1, 'incidents', $list([...$worse, $incident(36, ['score' => 90])]), $later + 555);
ft_same([[0, 0, 0], 'open warning', $both], [$sweep($later + 555), $state(36), $notes(at: $later + 555)], 'which stays known while the client\'s computers can\'t be read');
$save(1, 'computers', $computers(range(10, 39)), $later + 560);
$save(1, 'incidents', $list([]), $later + 560);
ft_same([[0, 0, 2], []], [$sweep($later + 560), $notes(at: $later + 560)], 'until it is dealt with');

/* ── An archived computer, and the same one enrolled again ── */
$of = static fn(int $n): array => array_map(static fn(array $row): array => [(int)$row['agent_id'], $row['status']], $rows('SELECT agent_id,status FROM alerts WHERE instance=? ORDER BY id', [bd_test_incident_ref($n)]));
$save(1, 'incidents', $list([$incident(29)]), $later + 600);
ft_same([[1, 0, 0], []], [$sweep($later + 600), $notes(at: $later + 600)], 'a threat has its alert');
$pdo->exec('UPDATE agents SET is_archived=1 WHERE id=29');
ft_same(1, alerts_resolve_archived($pdo, 1, gmdate('Y-m-d H:i:s', $later + 600)), 'which closes with its computer');
ft_same([[0, 0, 0], [[29, 'resolved']]], [$sweep($later + 600), $of(29)], 'and opens no other one');
ft_same(["1 open threat has no alert, because its computer isn't linked in Milepost or it is on several computers."], array_column($notes(at: $later + 600), 'text'), 'but the threat is still seen');
$agent->execute([129, 1, 1, bin2hex(random_bytes(32)), 'PC-29']);
$link(129, 1, 1, 29);
ft_same([[1, 0, 0], [[29, 'resolved'], [129, 'open']], []], [$sweep($later + 600), $of(29), $notes(at: $later + 600)], 'the computer that enrolled again has its own alert');
$pdo->exec("UPDATE alerts SET status='resolved' WHERE agent_id=129");
ft_same([[0, 0, 0], []], [$sweep($later + 600), $notes(at: $later + 600)], 'what a person closes there stays closed');

/* ── Whose computer it is must be proven ── */
$pdo->prepare("INSERT INTO bitdefender_deployments(tenant_id,agent_id,package_ref,package_name,state,correlation_id,idempotency_key,requested_by,ticket_hash,endpoint_ref,match_confidence)
    VALUES(1,39,'pkg','Package','installer_dispatched','c-39','i-39',1,?,?,'hostname')")->execute([str_repeat('a', 64), 'ep_' . sprintf('%032d', 39)]);
$save(1, 'incidents', $list([$incident(39)]), $later + 650);
ft_same([[0, 0, 0], 1], [$sweep($later + 650), count($notes(at: $later + 650))], 'a record with the same name gives no alert, and that is said');
$pdo->exec("UPDATE bitdefender_deployments SET match_confidence='confirmed' WHERE agent_id=39");
ft_same([[1, 0, 0], []], [$sweep($later + 650), $notes(at: $later + 650)], 'once it is confirmed the computer has its alert');

/* ── Someone else is at it in the same moment ── */
$db = (require "$app/config/config.php")['db'];
$other = new PDO("mysql:host={$db['host']};port={$db['port']};dbname={$db['name']};charset=utf8mb4", $db['user'], $db['pass'], [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
/** Start so many checks while the other connection holds what $hold took, and let them go on once all of them wait. */
$meanwhile = static function (int $checks, int $at, callable $hold) use ($app, $other): array {
    $other->beginTransaction();
    $hold($other);
    $running = [];
    for ($i = 0; $i < $checks; $i++) {
        $process = proc_open([PHP_BINARY, __FILE__, '--sweep', $app, (string)$at], [['file', '/dev/null', 'r'], ['pipe', 'w'], ['redirect', 1]], $pipes);
        $running[] = [$process, $pipes[1]];
    }
    for ($n = $i = 0; $n < $checks && $i < 60; $i++) {
        usleep(200000);   // MySQL refreshes this table only when nobody read it for a tenth of a second
        $n = (int)$other->query('SELECT COUNT(DISTINCT w.REQUESTING_ENGINE_TRANSACTION_ID) FROM performance_schema.data_lock_waits w
            JOIN information_schema.innodb_trx holding ON holding.trx_id = w.BLOCKING_ENGINE_TRANSACTION_ID WHERE holding.trx_mysql_thread_id = CONNECTION_ID()')->fetchColumn();
    }
    $other->commit();
    $said = array_map(static function (array $one): string { $said = stream_get_contents($one[1]); proc_close($one[0]); return $said; }, $running);
    sort($said);
    ft_same($checks, $n, 'they wait: ' . implode(' ', $said));
    return $said;
};
$save(1, 'incidents', $list([$incident(31), $incident(32)]), $later + 700);
ft_same([2, 0, 1], $sweep($later + 700), 'two more, and the last one is done');
$save(1, 'incidents', $list([$incident(31, ['score' => 90]), $incident(32, ['status' => 'closed', 'closed_at' => $stamp($later)])]), $later + 800);
$said = $meanwhile(1, $later + 800, static fn(PDO $by) => $by->prepare("UPDATE alerts SET status='resolved', resolved_at=UTC_TIMESTAMP() WHERE instance IN (?,?)")
    ->execute([bd_test_incident_ref(31), bd_test_incident_ref(32)]));
ft_same([['[0,0,0]'], 'resolved warning', 'resolved warning', ['open'], ['open'], ['opened'], ['opened']],
    [$said, $state(31), $state(32), $events(31), $events(32), $tickets(31), $tickets(32)], 'what a person closes meanwhile is neither raised nor announced');
$save(1, 'incidents', $list([$incident(33)]), $later + 900);
ft_same([['[0,0,0]', '[1,0,0]'], 1, ['open'], ['opened']], [$meanwhile(2, $later + 900, static fn(PDO $by) => $by->query('SELECT id FROM tenants WHERE id=1 FOR UPDATE')->fetchAll()),
    count($of(33)), $events(33), $tickets(33)], 'two checks at the same time give one alert and say it once');

/* ── Other alerts, of the same computer too, need not wait for a check ── */
$ordinary = array_map(static fn(string $rule): int => alert_insert($pdo, 33, $rule, $rule, '', 'warning', 'gt', 1.0, 2.0, 'Ordinary', gmdate('Y-m-d H:i:s', $later)), ['av_off', 'cpu']);
$other->exec('SET SESSION innodb_lock_wait_timeout=1');
$by = static function (string $sql, array $args = []) use ($other): string {
    try { $st = $other->prepare($sql); $st->execute($args); return $st->rowCount() . ' done'; } catch (PDOException $e) { return (int)$e->errorInfo[1] === 1205 ? 'waits' : throw $e; }
};
$pdo->beginTransaction();
ft_same([0, 0, 0], $sweep($later + 900), 'a check that is not finished yet');
$said = [$by("UPDATE alerts SET status='acked' WHERE instance=?", [bd_test_incident_ref(33)])];
foreach ($ordinary as $id) foreach (['acked', 'resolved'] as $to) $said[] = $by('UPDATE alerts SET status=? WHERE id=?', [$to, $id]);
foreach (['av_off', 'battery', 'bios', 'cpu', 'offline'] as $rule) foreach ([33, 34] as $on) $said[] = $by("INSERT INTO alerts(agent_id,rule_key,metric_key,severity,status,opened_at) VALUES(?,?,'ordinary','warning','open',UTC_TIMESTAMP())", [$on, $rule]);
$pdo->rollBack();
ft_same(['waits', ...array_fill(0, 14, '1 done')], $said, 'it holds the alerts for threats and no others');
$pdo->exec("DELETE FROM alerts WHERE metric_key IN ('av_off','cpu','ordinary')");
tenant_unbind();
tenant_scope(2, static function () use ($pdo, $raw, $save, $bindings, $computers, $list, $incident, $later): void {
    $save(0, 'companies', $bindings([2]), $later, 'two');
    $save(2, 'computers', $computers([2]), $later, 'two');
    $save(2, 'incidents', $list([$incident(2)]), $later, 'two');
    ft_same([1, 0, 0], array_values(mp_bd_threat_alerts_sweep($pdo, 'two', $raw, $later)), 'the second tenant has its own');
    ft_same([], mp_bd_threat_alert_notes($pdo, $raw, $later), 'and its own lines');
});
tenant_bind(1);
ft_same([0, 0, 0], $sweep($later + 300), 'which the first one leaves alone');
ft_same(['2', 'open'], [(string)$alert(2)['agent_id'], $alert(2)['status']], 'and does not close');

ft_same([], ft_test_errors($app), 'nothing was logged');
echo "PASS bitdefender threat alerts\n";
