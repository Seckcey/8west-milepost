<?php
declare(strict_types=1);
require_once __DIR__ . '/../lib/bitdefender_protection_store.php';

function protection_check(bool $ok, string $message): void
{
    if (!$ok) throw new RuntimeException($message);
}

$now = strtotime('2026-12-13T14:25:00Z');
$raw = ['enabled' => true, 'base_url' => 'https://gateway.example.invalid', 'key_id' => 'reader',
    'hmac_secret' => str_repeat('r', 32), 'tenant_slugs' => ['sample'], 'customer_companies_enabled' => true,
    'customer_tenant_slugs' => ['sample']];
$dead = 'ep_' . str_repeat('a', 32);
$live = 'ep_' . str_repeat('b', 32);
$links = [['agent_id' => 101, 'endpoint_ref' => $dead], ['agent_id' => 102, 'endpoint_ref' => $live]];
$account = [['endpoint_ref' => $dead, 'name' => 'LAB-101', 'milepost_linked' => false,
    'last_seen_at' => '2026-10-01T12:00:00Z', 'protection_state' => 'stale']];
$offline = ['tenant_id' => 'sample', 'provider' => 'bitdefender', 'endpoint_ref' => $live,
    'name' => 'LAB-102', 'machine_type' => 'computer', 'milepost_linked' => false,
    'observed_at' => gmdate('c', $now), 'detail_state' => 'complete', 'online_state' => 'unknown',
    'protection_state' => 'attention_required', 'product_outdated' => false, 'license_state' => 'active',
    'policy' => ['state' => 'applied'], 'malware' => ['infected' => 'no', 'detected_last_24h' => 'no'],
    'modules' => array_fill_keys(array_keys(mp_bd_workspace_module_labels()), 'enabled'),
    'security_agent' => ['signatures_outdated' => 'yes', 'last_update_at' => '2026-12-10T03:00:00Z']];
$agents = $clients = $fixtures = [];
foreach ([1, 2, 3] as $id) {
    $uuid = $id . '1234567-89ab-4def-8123-456789abcdef';
    $clients[$id] = ['id' => $id, 'suite_customer_id' => $uuid];
    $agents[] = ['id' => 100 + $id, 'tenant_id' => 7, 'client_id' => $id, 'is_archived' => 0,
        'hostname' => 'LAB-' . (100 + $id), 'display_name' => '', 'os_name' => 'Windows 11',
        'last_seen_at' => '2026-12-11 20:00:00'];
    $fixtures[$uuid] = ['binding' => ['tenant' => 'sample', 'customer_id' => $uuid,
        'company_ref' => 'cmp_' . str_repeat((string)$id, 32), 'mapping_revision' => 1],
        'observed_at' => gmdate('c', $now), 'source_mode' => 'live', 'items' => $id === 2 ? [$offline] : []];
}
$failed = null;
$calls = [];
$transport = static function ($url, $headers, $timeout, $max, $method, $body) use ($fixtures, &$failed, &$calls): array {
    $calls[] = basename(dirname($url));
    protection_check($method === 'GET' && $body === ''
        && preg_match('~/tenants/sample/customers/([^/]+)/endpoints$~', $url, $m) && isset($fixtures[$m[1]]), 'scoped reader only');
    return ['status' => $m[1] === $failed ? 503 : 200, 'body' => json_encode($fixtures[$m[1]]), 'error' => ''];
};

// Regression: the account has one dead receipt. All three individual company reports are readable.
$reports = [];
foreach ($clients as $id => $client) {
    $reports[$id] = bd_customer_read('sample', $client['suite_customer_id'], 'endpoints', $raw, $transport, $now);
    protection_check($reports[$id]['ok'], "fixture $id is a valid client report");
}
/** One client read now. An unexplained refusal is settled by the company list, as in bd_deploy_page_context(). */
$liveReport = static function (array $client, array $raw, callable $transport) use ($now): array {
    $read = mp_bd_customer_uuid_valid($client['suite_customer_id'] ?? null)
        ? bd_customer_read('sample', $client['suite_customer_id'], 'endpoints', $raw, $transport, $now) : [];
    return mp_bd_protection_from_read($client, $read, $now, mp_bd_customer_failure_ambiguous($read)
        ? mp_bd_customer_bound('sample', $client['suite_customer_id'], $raw, $transport, $now) : null);
};
$fixture = static function (int $id) use ($now, $clients, $raw, $transport, $agents, $links, $account, $liveReport): array {
    $local = ['client_id' => $id, 'agents' => [...$agents, ['id' => 199, 'tenant_id' => 8, 'client_id' => $id] + $agents[0]],
        'links' => $links, 'evidence' => []];
    $result = mp_bd_protection_client($local, $liveReport($clients[$id], $raw, $transport), $account, 7, $now);
    protection_check(array_keys($result['computers']) === [100 + $id], 'no other client or foreign tenant enters this result');
    return $result['computers'];
};
$calls = [];
foreach ($clients as $client) {
    $report = $liveReport($client, $raw, $transport);
    protection_check($report['state'] === 'ok' && mp_bd_protection_sources($report, 'sample', $raw, $transport) === [$report, null],
        'a validated client report needs no summary or account data');
}
protection_check($calls === array_column($clients, 'suite_customer_id'), 'one endpoint read per connected client');
$states = $fixture(1) + $fixture(2) + $fixture(3);
protection_check(array_column($states, 'key') === ['unprotected', 'look', 'unprotected'], 'readable company reports resolve every computer');
protection_check($states[101]['label'] === 'No 8 West Bitdefender' && in_array(
    'An earlier Bitdefender record for this computer is no longer current.', $states[101]['notes'], true),
    'a dead receipt becomes a note, never a verdict');
protection_check($states[102]['label'] === 'Needs attention' && $states[102]['why'] ===
    'Bitdefender is installed. This computer has been offline since Dec 11, so its virus definitions are from Dec 10. It should update when it is back online.',
    'the linked computer explains the offline signature age');
protection_check($states[103]['label'] === 'No 8 West Bitdefender', 'an empty, readable company report is meaningful');
$failed = $clients[2]['suite_customer_id'];
$outage = $fixture(1) + $fixture(2) + $fixture(3);
protection_check($outage[102]['key'] === 'unknown' && $outage[101] === $states[101] && $outage[103] === $states[103],
    'one failure changes only that company');
foreach ([[], ['suite_customer_id' => 'bad']] as $client) {
    protection_check($liveReport($client, $raw, $transport)['state'] === 'not_connected',
        'missing or invalid company identity does not call the gateway');
}
$endpoint = $fixtures[$clients[1]['suite_customer_id']];
$binding = $endpoint['binding'];
unset($binding['tenant']);
$binding['created_at'] = gmdate('c', $now);
$companies = ['source_mode' => 'live', 'connection' => ['display_name' => 'Example MSP', 'verified_at' => gmdate('c', $now)],
    'companies' => [['company_ref' => $binding['company_ref'], 'display_name' => 'Lab', 'verified_at' => gmdate('c', $now), 'available' => true]]];
foreach ([
    [409, 200, true, 'unavailable'], [409, 200, false, 'not_connected'], [409, 503, false, 'unavailable'], [409, 409, false, 'unavailable'],
    [200, null, false, 'ok'], [429, null, false, 'unavailable'], [403, null, false, 'unavailable'],
] as [$code, $listCode, $linked, $expected]) {
    $resources = [];
    $read = static function ($url) use (&$resources, $code, $listCode, $linked, $endpoint, $companies, $binding): array {
        $resources[] = $resource = basename($url);
        $list = $resource === 'customer-companies';
        return ['status' => $list ? $listCode : $code, 'error' => '',
            'body' => json_encode($list ? $companies + ['bindings' => $linked ? [$binding] : []] : $endpoint)];
    };
    $checked = $liveReport($clients[1], $raw, $read);
    protection_check($resources === ($code === 409 ? ['endpoints', 'customer-companies'] : ['endpoints'])
        && $checked['state'] === $expected, "endpoints $code, companies $listCode, expected $expected");
    if ($linked) $interrupted = $checked;
    if ($expected === 'not_connected') $unlinked = $checked;
}
foreach (['mock' => ['source_mode' => 'mock', 'bindings' => []] + $companies,
    'orphan' => ['companies' => [], 'bindings' => [$binding]] + $companies] as $case => $rejected) {
    $resources = [];
    $read = static function ($url) use (&$resources, $rejected): array {
        $resources[] = $resource = basename($url);
        return ['status' => $resource === 'endpoints' ? 409 : 200, 'error' => '', 'body' => json_encode($rejected)];
    };
    $checked = $liveReport($clients[1], $raw, $read);
    protection_check($resources === ['endpoints', 'customer-companies']
        && $checked['state'] === 'unavailable', "a 409 followed by a rejected $case catalogue is never proof of disconnection");
}
foreach ([true, false, null] as $bound) {
    // An unlinked catalogue explains only a refusal that gives no reason. A clear answer always wins over it.
    foreach ([['error' => 'conflict'], ['error' => 'transport_error'], ['error' => 'conflict', 'reason' => 'busy'],
        ['error' => 'provider_unavailable', 'reason' => 'provider_timeout']] as $case) {
        $checked = mp_bd_protection_from_read($clients[1], $case, $now, $bound);
        $noLink = $bound === false && $case === ['error' => 'conflict'];
        protection_check($checked['state'] === ($noLink ? 'not_connected' : 'unavailable'), 'binding evidence for ' . implode(' ', $case));
    }
    protection_check(mp_bd_protection_from_read($clients[1], $reports[1], $now, $bound)['state'] === 'ok'
        && mp_bd_protection_from_read($clients[1], $reports[2], $now, $bound)['state'] === 'unavailable'
        && mp_bd_protection_from_read(null, [], $now, $bound)['state'] === 'no_client'
        && mp_bd_protection_from_read([], [], $now, $bound)['state'] === 'not_connected'
        && mp_bd_protection_from_read($clients[1], ['error' => 'customer_connection_unavailable'], $now, $bound)['state'] === 'not_connected',
        'local facts and matching live reads take precedence');
}
// A reason from the Gateway settles the meaning, so the company list is not read.
foreach (['not_mapped' => 'not_connected', 'busy' => 'unavailable', 'provider_timeout' => 'unavailable', 'evidence_stale' => 'unavailable',
    'authorization_changed' => 'unavailable', 'service_failure' => 'unavailable', 'connection_required' => 'unavailable'] as $why => $expected) {
    $resources = [];
    $read = static function ($url) use (&$resources, $why): array {
        $resources[] = basename($url);
        return ['status' => 409, 'error' => '', 'body' => json_encode(['error' => ['message' => 'x', 'reason' => $why]])];
    };
    $checked = $liveReport($clients[1], $raw, $read);
    protection_check($resources === ['endpoints'] && $checked['state'] === $expected, "Gateway reason $why");
}
$report = $liveReport($clients[1], $raw, $transport);
$account[0]['last_seen_at'] = gmdate('c', $now);
$account[0]['protection_state'] = 'agent_current';
$local = ['client_id' => 1, 'agents' => $agents, 'links' => $links];
protection_check(mp_bd_protection_client($local, $report, $account, 7, $now)['computers'][101]['key'] === 'unprotected',
    'even a fresh account link cannot replace a connected client report');
protection_check(mp_bd_protection_client($local, ['state' => 'not_connected'], $account, 7, $now)['computers'][101]['key'] === 'protected',
    'a fresh linked account row is useful for a disconnected client');
$expired = ['endpoint_ref' => $live, 'last_seen_at' => '2026-10-01T12:00:00Z'] + $account[0];
$historic = ['links' => [$links[0], ['agent_id' => 101, 'endpoint_ref' => $live]]] + $local;
$dual = mp_bd_protection_client($historic, ['state' => 'not_connected'], [$expired, $account[0]], 7, $now)['computers'][101];
protection_check($dual['key'] === 'protected' && $dual['notes'] === ['From the 8 West account report; this client is not connected.'],
    'a dead receipt cannot conflict with a current account link for a disconnected client');
protection_check(mp_bd_protection_client($local, ['state' => 'unavailable'], $account, 7, $now)['computers'][101]['key'] === 'unknown',
    'an outage never falls through to the account');
$unexpectedReads = 0;
$never = static function () use (&$unexpectedReads): array {
    $unexpectedReads++;
    throw new RuntimeException('unexpected gateway read');
};
foreach ([['customer_companies_enabled' => false], ['customer_tenant_slugs' => ['other']]] as $off) {
    protection_check($liveReport($clients[1], $off + $raw, $never)['state'] === 'not_connected',
        'disabled or disallowed companies are disconnected');
}
protection_check(mp_bd_protection_sources($report, 'sample', $raw, $never, ['data' => ['last_source_mode' => 'mock']]) === [$report, null],
    'a cached summary cannot override a validated live client report');
foreach (['not_connected', 'unavailable'] as $state) {
    $input = ['state' => $state] + $report;
    [$mock, $accountData] = mp_bd_protection_sources($input, 'sample', $raw, $never, ['data' => ['last_source_mode' => 'mock']]);
    protection_check($input['state'] === $state && $mock['state'] === 'mock' && $accountData === null, 'mock evidence takes precedence without mutating input');
}
[$same, $accountData] = mp_bd_protection_sources($report, 'sample', $raw, $never, ['data' => ['last_source_mode' => 'live']]);
protection_check($accountData === null && mp_bd_protection_client($local, $same, null, 7, $now)['computers'][101] === $states[101],
    'a receipt absent from a connected company needs no account evidence for the stale note');
$capable = ['agent_version' => '1.25.2', 'capabilities_json' => '["bitdefender_install"]'] + $agents[0];
$fresh = ['data' => ['last_source_mode' => 'live', 'sync_health' => ['last_success_at' => gmdate('c'), 'stale_after_seconds' => 900]]];
protection_check(mp_bd_protection_sources($interrupted, 'sample', $raw, $never, $fresh) === [$interrupted, null] && $unexpectedReads === 0,
    'an interrupted check never reads the account');
$group = ['agents' => [$capable, ['id' => 104] + $capable]] + $local;
$unknown = mp_bd_protection_client($group, $interrupted, $account, 7, $now)['computers'];
protection_check(array_keys($unknown) === [101, 104], 'both computers are represented');
foreach ($unknown as $verdict) {
    protection_check($verdict['key'] === 'unknown' && $verdict['may_install'] === false
        && $verdict['why'] === mp_bd_protection_unavailable('14:25')
        && mp_bd_protection_install_step($capable, $verdict) === null, 'interruption cannot offer installation');
}
protection_check(mp_bd_protection_client($local, $unlinked, $account, 7, $now)['computers'][101]['key'] === 'protected',
    'confirmed missing link permits fresh account evidence');
protection_check(mp_bd_protection_install_step($capable, $states[101]) === 'install'
    && mp_bd_protection_install_step(['agent_version' => '1.24.0'] + $capable, $states[101]) === 'update_agent'
    && mp_bd_protection_install_step($capable, $states[102]) === null, 'both capability and verdict must allow installation');
$sameName = ['name' => $agents[0]['hostname'], 'milepost_linked' => true, 'milepost_agent_id' => 104] + $offline;
$twin = ['id' => 104] + $agents[0];
$otherReport = ['state' => 'ok', 'endpoints' => [$sameName]];
foreach ([[$agents[0]], [$agents[0], $twin]] as $visible) {
    $result = mp_bd_protection_client(['client_id' => 1, 'agents' => $visible, 'links' => []], $otherReport, null, 7, $now);
    protection_check($result['computers'][101]['key'] === 'unprotected', 'a linked namesake stays linked elsewhere in both list and panel');
}
// Whose record is it? One computer, its own records and what staff said about them.
$well = ['name' => 'LAB-101', 'online_state' => 'online', 'protection_state' => 'agent_current', 'security_agent' => ['signatures_outdated' => 'no']] + $offline;
$verdict = static fn(array $records, array $more, array $agent = []): array => mp_bd_protection_client(
    $more + ['client_id' => 1, 'agents' => [$agent + $agents[0]], 'links' => [['agent_id' => 101, 'endpoint_ref' => $live]]], ['state' => 'ok', 'endpoints' => $records], null, 7, $now)['computers'][101];
protection_check($verdict([$well], [])['key'] === 'protected', 'an installation linked this record');
$rejected = $verdict([$well], ['answers' => [['agent_id' => 101, 'endpoint_ref' => $live, 'decision' => 'old_record']]]);
protection_check($rejected['key'] === 'unprotected' && $rejected['may_install'], 'staff said later that it is an old record, so it protects nothing here');
$earlier = ['endpoint_ref' => $dead, 'online_state' => 'offline', 'last_seen_at' => '2026-10-01T12:00:00Z', 'protection_state' => 'attention_required'] + $well;
$both = [['agent_id' => 101, 'endpoint_ref' => $dead], ['agent_id' => 101, 'endpoint_ref' => $live]];
foreach ([[$earlier, $well], [$well, $earlier]] as $records) {
    protection_check($verdict($records, ['links' => $both])['key'] === 'protected', 'the computer is what its latest record says, not its earlier one');
}
$hint = $verdict([['name' => 'FRONT-DESK'] + $well], ['links' => []], ['display_name' => 'Front-desk']);
protection_check($hint['key'] === 'look' && ($hint['name_only'] ?? false) === true && !$hint['may_install'], 'a shared display name is a hint, and the verdict says so');
// The live review asks only about the computer's own name (bd_match_result()), so only then may the list offer a question.
protection_check($hint['own_name'] === false, 'nobody is asked about a display name');
$stranger = ['milepost_linked' => false] + $well;
$ask = static fn(array $record, array $more = [], array $agent = []): array => $verdict([$record + $stranger], $more + ['links' => []], $agent);
protection_check($ask([])['name_only'] && $ask([])['own_name'], 'a record with the computer\'s own name is asked about');
protection_check($ask(['name' => 'X', 'fqdn' => 'lab-101.example.test'])['own_name'], 'also when only its DNS name says so');
$old = ['answers' => [['agent_id' => 101, 'endpoint_ref' => $live, 'decision' => 'old_record']]];
protection_check($ask([], $old)['key'] === 'unprotected', 'an answered record asks nothing more');
$two = $verdict([$stranger, ['endpoint_ref' => $dead, 'name' => 'FRONT-DESK'] + $stranger], ['links' => []] + $old, ['display_name' => 'Front-desk']);
protection_check($two['name_only'] && !$two['own_name'], 'the own name is answered, and the display name still only a hint');
// Who claims a record decides whether its name may mean this computer. A claim can come from outside the selection, as 104 and 105 do.
$claims = static fn(array $ids, array $record = []): array => $verdict([$record + $stranger],
    ['links' => array_map(static fn(int $id): array => ['agent_id' => $id, 'endpoint_ref' => $live], $ids)]);
foreach ([[104], [104, 105]] as $others) protection_check($claims($others)['key'] === 'unprotected' && $claims($others)['may_install'], count($others) . ' other computers claim it, so it says nothing about this one');
foreach ([$claims([101, 104]), $claims([101], ['milepost_linked' => true, 'milepost_agent_id' => 104])] as $shared) {
    protection_check($shared['key'] === 'look' && $shared['name_only'] && !$shared['may_install'], 'this computer claims it too: someone has to look');
    protection_check(!$shared['own_name'], 'but the review asks nothing about a record that is claimed');
}
// A verdict that rests on one record names it.
protection_check($verdict([$well], [])['record']['endpoint_ref'] === $live && $ask([], ['links' => [['agent_id' => 101, 'endpoint_ref' => $live]]])['record']['name'] === 'LAB-101', 'the record this is about');
protection_check(!isset($hint['record']) && !isset($ask([])['record']) && !isset($rejected['record']), 'a hint or a rejected record is not the computer\'s own');
$both = ['links' => [['agent_id' => 101, 'endpoint_ref' => $live]], 'evidence' => [101 => ['software' => [['name' => 'Bitdefender Endpoint Security Tools']], 'software_at' => '2026-12-13 03:00:00']]];
$apart = mp_bd_protection_client($both + ['client_id' => 1, 'agents' => [$agents[0]]], ['state' => 'not_connected'], $account, 7, $now)['computers'][101];
protection_check($apart['key'] === 'look' && !isset($apart['record']), 'nor is an account record behind a verdict from the software list');
echo "BITDEFENDER PROTECTION CLIENT TESTS PASSED\n";
