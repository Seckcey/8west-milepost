<?php
declare(strict_types=1);
/**
 * The list of computers on the Protection pages: every managed computer with its verdict from the saved
 * answers and Milepost's own data, counted over the whole list and shown one page at a time.
 */
require_once __DIR__ . '/bitdefender_saved_status.php';
require_once __DIR__ . '/bitdefender_saved_software.php';
require_once __DIR__ . '/bitdefender_protection_store.php';
require_once __DIR__ . '/bitdefender_match_store.php';

const MP_BD_COMPUTERS_PER_PAGE = 100;

/** $clientId 0 is every client here. Newest protection sample per computer included: the grouped read takes one index step per computer. */
function mp_bd_saved_agents(PDO $pdo, int $clientId): array
{
    $st = $pdo->prepare("SELECT a.id, a.tenant_id, a.client_id, a.is_archived, a.hostname, a.display_name, a.os_name,
            a.agent_version, a.capabilities_json, a.last_seen_at, a.heartbeat_secs, m.value AS rtp, m.sampled_at
        FROM agents a
        LEFT JOIN (SELECT agent_id, MAX(sampled_at) AS sampled_at FROM agent_metric_samples
            WHERE metric_key = 'av_rtp_enabled' AND instance = '' GROUP BY agent_id) n ON n.agent_id = a.id
        LEFT JOIN agent_metric_samples m ON m.agent_id = a.id AND m.metric_key = 'av_rtp_enabled' AND m.instance = '' AND m.sampled_at = n.sampled_at
        WHERE a.tenant_id = :tenant AND a.is_archived = 0" . ($clientId > 0 ? ' AND a.client_id = :client' : '') . ' ORDER BY a.id');
    $st->execute(['tenant' => tenant_require()] + ($clientId > 0 ? ['client' => $clientId] : []));
    return $st->fetchAll(PDO::FETCH_ASSOC);
}

/** Every claim on a Bitdefender record in this tenant, except by archived computers. A claim by another client's computer can still veto one here. */
function mp_bd_saved_links(PDO $pdo): array
{
    $st = tenant_prepare($pdo, 'SELECT d.agent_id, d.endpoint_ref
        FROM bitdefender_deployments d JOIN agents a ON a.id = d.agent_id AND a.tenant_id = :agent_tenant
        WHERE d.tenant_id = :tenant AND d.endpoint_ref IS NOT NULL AND a.is_archived = 0');
    $st->execute(['tenant' => tenant_require(), 'agent_tenant' => tenant_require()]);
    return $st->fetchAll(PDO::FETCH_ASSOC);
}

/**
 * The saved answer about one client as the report mp_bd_protection_client() takes, and what to say when there is none.
 * Without client connections $answer is the account's own list: then no client is connected, and that list speaks for all.
 */
function mp_bd_saved_report(?array $client, ?array $answer, bool $customersOn, ?array $summary, int $now): array
{
    $report = ['client_id' => (int)($client['id'] ?? 0), 'checked_at' => gmdate('c', $answer['checked_at'] ?? $now), 'endpoints' => []];
    if ($client === null) return [['state' => 'no_client'] + $report, null];
    if ($customersOn && !mp_bd_customer_uuid_valid($client['suite_customer_id'] ?? null)) $state = 'not_connected';
    else {
        $level = $answer['level'] ?? 'none';
        if ($level === 'none') {
            return [['state' => 'unavailable'] + $report, ($answer['failed_at'] ?? null) === null
                ? 'Not checked yet. Milepost checks this client in the background.'
                : 'Bitdefender could not be read for this client yet. Milepost keeps trying.'];
        }
        if ($level === 'expired') {
            return [['state' => 'unavailable'] + $report,
                ($answer['state'] === 'ok' ? 'Last checked ' : "This client's connection was last checked ") . gmdate('M j, H:i', $answer['checked_at']) . ' UTC. That is too long ago to say whether this computer is protected.'];
        }
        $state = $customersOn ? $answer['state'] : 'not_connected';
    }
    // Only a live connection may speak for a computer. A test connection says so instead.
    if ($state !== 'ok' && ($summary['payload']['last_source_mode'] ?? '') === 'mock') $state = 'mock';
    return [['state' => $state, 'endpoints' => $state === 'ok' ? $answer['payload'] : []] + $report, null];
}

/**
 * A check is a list of computers from Bitdefender. That a client is not connected is no check.
 * covered is how many computers a check speaks for that still counts; oldest, newest and late are about those checks.
 * expired is the newest check that is too old to count. failed says for each client whether a check is shown all the same.
 * report is where one client stands (ok, not_connected, unavailable, mock), account the saved account report,
 * chosen the computer named in $view, whatever the list shows.
 *
 * @param array{state?:string,q?:string,page?:int,agent?:int} $view one state, a search text, a page from 1, one computer
 * @return array{rows:list<array>,counts:array<string,int>,total:int,covered:int,no_av:int,matches:int,page:int,pages:int,
 *   oldest:?int,newest:?int,expired:?int,late:int,failed:array<int,array{at:int,code:string,shown:bool}>,unlinked:?list<array>,reported:?int,active_licenses:?int,
 *   report:?string,account:?array,chosen:?array{agent:array,state:array}}
 */
function mp_bd_saved_computers(PDO $pdo, string $source, array $clients, int $clientId, bool $customersOn, array $view = [], ?int $now = null): array
{
    $now ??= time();
    $tenant = tenant_require();
    $clients = array_column($clients, null, 'id');
    $answers = mp_bd_saved_read($pdo, $source, $clientId > 0 ? [$clientId] : null, ['summary', 'account_computers', 'computers'], $now);
    $summary = ($answers[0]['summary']['level'] ?? 'none') === 'expired' ? null : ($answers[0]['summary'] ?? null);
    // The account's own list speaks for the computers of a client that is not connected.
    $account = $accountList = $answers[0]['account_computers'] ?? null;
    if (!isset($account['payload']) || $account['level'] === 'expired' || !mp_bd_workspace_report_fresh($summary['payload'] ?? null, $now)) $account = null;
    $groups = $clientId > 0 ? [$clientId => []] : [];
    foreach (mp_bd_saved_agents($pdo, $clientId) as $agent) $groups[(int)$agent['client_id']][(int)$agent['id']] = $agent;
    $software = mp_bd_software_facts($pdo, $clientId > 0 ? $clientId : null);
    $linksByRef = $linksByAgent = $answersByAgent = $answersByRef = [];
    foreach (mp_bd_saved_links($pdo) as $link) {
        $linksByRef[$link['endpoint_ref']][] = $link;
        $linksByAgent[(int)$link['agent_id']][] = $link;
    }
    try {
        foreach (bd_match_decision_rows($pdo) as $answer) {
            $answersByAgent[$answer['agent_id']][] = $answer;
            $answersByRef[$answer['endpoint_ref']][] = $answer;
        }
    } catch (BdMatchAnswersUnavailable) { /* This only words a status. Every decision reads the answers itself. */ }

    $order = array_flip(array_keys(MP_BD_COMPUTER_STATES));
    $result = ['counts' => array_fill_keys(array_keys(MP_BD_COMPUTER_STATES), 0), 'total' => 0, 'covered' => 0, 'no_av' => 0,
        'oldest' => null, 'newest' => null, 'expired' => null, 'late' => 0, 'failed' => [], 'unlinked' => null, 'reported' => null, 'active_licenses' => null,
        'report' => null, 'account' => $answers[0]['summary'] ?? null, 'chosen' => null];
    $rows = [];
    foreach ($groups as $id => $agents) {
        $client = $id > 0 ? ($clients[$id] ?? null) : null;
        $own = $customersOn ? ($answers[$id]['computers'] ?? null) : null;
        $answer = $customersOn ? $own : $accountList;
        [$report, $unread] = mp_bd_saved_report($client, $answer, $customersOn, $summary, $now);
        if ($clientId > 0 && $customersOn) $result['report'] = $report['state'];
        // The one list that this client's verdicts rest on. All that is said about its check is about this list.
        $check = match ($report['state']) { 'ok' => $own, 'not_connected' => $account, default => null };
        $endpoints = $report['endpoints'];
        if ($report['state'] === 'not_connected' && $account !== null) {
            $endpoints = $account['payload'];
            $report['checked_at'] = gmdate('c', $account['checked_at']);
        }
        // Only claims on these records or by these computers can matter for this client.
        $links = $decisions = [];
        foreach (array_keys($agents) as $agent) {
            array_push($links, ...($linksByAgent[$agent] ?? []));
            array_push($decisions, ...($answersByAgent[$agent] ?? []));
        }
        foreach ($endpoints as $endpoint) {
            foreach ($linksByRef[$endpoint['endpoint_ref']] ?? [] as $link) if (!isset($agents[(int)$link['agent_id']])) $links[] = $link;
            foreach ($answersByRef[$endpoint['endpoint_ref']] ?? [] as $other) if (!isset($agents[$other['agent_id']])) $decisions[] = $other;
        }
        $evidence = [];
        foreach ($agents as $agent => $row) {
            $evidence[$agent] = ($software[$agent] ?? ['software' => [], 'software_at' => null, 'has_software' => false])
                + ['defender' => ['rtp' => $row['rtp'], 'sampled_at' => $row['sampled_at']]];
        }
        $local = ['client_id' => $id, 'agents' => $agents, 'evidence' => $evidence, 'links' => $links, 'answers' => $decisions];
        $states = mp_bd_protection_client($local, $report, $account['payload'] ?? null, $tenant, $now)['computers'];
        if ($check !== null) {
            $result['oldest'] = min($result['oldest'] ?? PHP_INT_MAX, $check['checked_at']);
            $result['newest'] = max($result['newest'] ?? 0, $check['checked_at']);
            if ($check['level'] === 'late') $result['late']++;
        }
        $byAccount = !$customersOn || $report['state'] === 'not_connected';
        $last = $byAccount ? $accountList : (($own['state'] ?? '') === 'ok' ? $own : null);
        if (($last['level'] ?? '') === 'expired') $result['expired'] = max($result['expired'] ?? 0, $last['checked_at']);
        // Whatever this client depends on and failed is told, also when no check is shown. The account's own report decides whether its list counts.
        foreach ($byAccount ? [$own, $accountList, $answers[0]['summary'] ?? null] : [$own] as $one) {
            if (($one['failed_at'] ?? null) !== null) $result['failed'][$id] ??= ['at' => $one['failed_at'], 'code' => $one['failure_code'], 'shown' => $check !== null];
        }
        foreach ($agents as $agent => $row) {
            $state = $states[$agent];
            if ($unread !== null) $state = ['why' => $unread, 'since' => null] + $state;
            $result['total']++;
            $result['counts'][$state['key']]++;
            if ($check !== null) $result['covered']++;
            $warning = $state['av_status'] === 'none_seen';
            if ($warning) $result['no_av']++;
            $name = (string)($row['display_name'] ?: $row['hostname']);
            unset($row['rtp'], $row['sampled_at']);
            if ($agent === ($view['agent'] ?? 0)) $result['chosen'] = ['agent' => $row, 'state' => $state];
            $rows[] = ['agent' => $row, 'state' => $state, 'client' => (string)($client['name'] ?? 'Unassigned'), 'name' => $name,
                'sort' => [$order[$state['key']], !$warning, mb_strtolower($name), $agent]];
        }
        if ($clientId > 0 && $report['state'] === 'ok') {
            $refs = array_column($endpoints, null, 'endpoint_ref');
            // As in mp_bd_protection_client(): a link to a record staff called an old one counts no more.
            $rejected = [];
            foreach ($decisions as $decision) if ($decision['decision'] === 'old_record') $rejected[$decision['agent_id']][$decision['endpoint_ref']] = true;
            $known = array_filter([...$links, ...$decisions], static fn(array $link): bool =>
                isset($refs[$link['endpoint_ref']]) && !isset($rejected[(int)$link['agent_id']][$link['endpoint_ref']]));
            $result['unlinked'] = array_values(array_filter(mp_bd_workspace_links($endpoints, $known, $agents, $tenant),
                static fn(array $endpoint): bool => !$endpoint['milepost_linked']));
            $result['reported'] = count($endpoints);
            $result['active_licenses'] = count(array_filter($endpoints, static fn(array $e): bool =>
                ($e['detail_state'] ?? '') === 'complete' && ($e['license_state'] ?? '') === 'active'));
        }
    }

    $search = mb_strtolower(trim((string)($view['q'] ?? '')));
    $only = $view['state'] ?? '';
    $rows = array_values(array_filter($rows, static fn(array $row): bool => ($only === '' || $row['state']['key'] === $only)
        && ($search === '' || str_contains(mb_strtolower($row['name'] . "\n" . $row['agent']['hostname'] . "\n" . $row['client']), $search))));
    usort($rows, static fn(array $a, array $b): int => $a['sort'] <=> $b['sort']);
    $pages = max(1, (int)ceil(count($rows) / MP_BD_COMPUTERS_PER_PAGE));
    $page = min($pages, max(1, (int)($view['page'] ?? 1)));
    $shown = array_slice($rows, ($page - 1) * MP_BD_COMPUTERS_PER_PAGE, MP_BD_COMPUTERS_PER_PAGE);
    foreach ($shown as &$row) {
        unset($row['sort']);
        $row['next'] = mp_bd_protection_next($row['agent'], $row['state']);
    }
    return ['rows' => $shown, 'matches' => count($rows), 'page' => $page, 'pages' => $pages] + $result;
}
