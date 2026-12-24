<?php
declare(strict_types=1);
/**
 * The list of computers on the Protection pages: every managed computer with its status from the saved
 * answers and Milepost's own data, counted over the whole list and shown one page at a time.
 */
require_once __DIR__ . '/render.php';   // agent_is_online()
require_once __DIR__ . '/bitdefender_saved_status.php';
require_once __DIR__ . '/bitdefender_saved_software.php';
require_once __DIR__ . '/bitdefender_saved_view.php';   // mp_bd_saved_usable()
require_once __DIR__ . '/bitdefender_protection_store.php';
require_once __DIR__ . '/bitdefender_match_store.php';
require_once __DIR__ . '/bitdefender_computer_status.php';
require_once __DIR__ . '/bitdefender_customer_install_view.php';   // bd_install_other_av()
require_once __DIR__ . '/bitdefender_incidents.php';   // mp_bd_incident_is_open()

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

/**
 * Each computer's installation, as its own page picks it: the open one, else the newest. The approved package's parts
 * come along while one of them can keep it open, and only for the client that approved it: the computer may have moved.
 * For mp_bd_saved_named_record() there is what was kept with the approval (review), and whether another computer here has
 * the same name (name_shared, as bd_deploy_hostname_shared() says it: archived ones count).
 */
function mp_bd_saved_installations(PDO $pdo, int $clientId): array
{
    $in = static fn(array $states): string => "d.state IN ('" . implode("','", $states) . "')";
    $st = tenant_prepare($pdo, "SELECT d.agent_id, d.state, d.state_reason, d.idempotency_key, d.created_at, d.updated_at,
            r.company_ref, JSON_EXTRACT(r.package_facts, '$.modules') AS modules, v.evidence AS review, s.name IS NOT NULL AS name_shared
        FROM bitdefender_deployments d JOIN agents a ON a.id = d.agent_id AND a.tenant_id = :agent_tenant
        LEFT JOIN clients c ON c.id = a.client_id AND c.tenant_id = :client_tenant
        LEFT JOIN bitdefender_customer_deployments r ON r.tenant_id = d.tenant_id AND r.deployment_id = d.id
            AND r.client_id = c.id AND r.customer_id = c.suite_customer_id AND " . $in(BD_MISSING_PARTS_STATES) . '
        LEFT JOIN bitdefender_match_reviews v ON v.tenant_id = r.tenant_id AND v.review_key = CAST(d.idempotency_key AS CHAR(80) CHARACTER SET ascii)
        LEFT JOIN (SELECT LOWER(hostname) AS name FROM agents WHERE tenant_id = :name_tenant GROUP BY LOWER(hostname) HAVING COUNT(*) > 1) s ON s.name = LOWER(a.hostname)
        WHERE d.tenant_id = :tenant AND a.is_archived = 0' . ($clientId > 0 ? ' AND a.client_id = :client' : '') . '
        ORDER BY d.agent_id, ' . $in(bd_deploy_terminal_states()) . ', d.id DESC');
    $st->execute(array_fill_keys(['tenant', 'agent_tenant', 'client_tenant', 'name_tenant'], tenant_require()) + ($clientId > 0 ? ['client' => $clientId] : []));
    $out = [];
    while ($row = $st->fetch(PDO::FETCH_ASSOC)) $out[(int)$row['agent_id']] ??= $row;
    return $out;
}

/** mp_bd_workspace_links() for the computers of one client, with the staff answers about them. */
function mp_bd_saved_links(array $endpoints, array $links, array $decisions, array $agents, int $tenant): array
{
    $refs = array_column($endpoints, null, 'endpoint_ref');
    // As in mp_bd_protection_client(): a link to a record staff called an old one counts no more.
    $rejected = [];
    foreach ($decisions as $decision) if ($decision['decision'] === 'old_record') $rejected[$decision['agent_id']][$decision['endpoint_ref']] = true;
    $known = array_filter([...$links, ...$decisions], static fn(array $link): bool =>
        isset($refs[$link['endpoint_ref']]) && !isset($rejected[(int)$link['agent_id']][$link['endpoint_ref']]));
    return mp_bd_workspace_links($endpoints, $known, $agents, $tenant);
}

/**
 * The record of an installation that is not linked to one yet, chosen as the live check does (bd_customer_reconcile):
 * the only one with this computer's name, unless Milepost would have to ask (bd_customer_must_ask). For showing only, so
 * nothing is saved, and nothing is read here: the list may hold many of them.
 *
 * @param ?array $answers the staff answers, null when they could not be read
 */
function mp_bd_saved_named_record(array $agent, array $installation, array $endpoints, array $links, ?array $answers): ?array
{
    if ($answers === null) return null;
    $items = bd_match_items_from($links, $answers, (int)$agent['id'], $endpoints, $installation['company_ref']);
    $match = bd_deploy_match_confidence($agent, $items, $installation['name_shared'] || count($endpoints) >= MP_SECURITY_GATEWAY_MAX_ENDPOINTS
        || bd_customer_renamed(json_decode((string)$installation['review'], true), $agent));
    return bd_deploy_match_autolink($match) ? array_column($items, null, 'endpoint_ref')[$match['endpoint_ref']] : null;
}

/** What Milepost knows about one computer beside the report's verdict. $checkedAt is when that report was read, $record this computer's part of it. */
function mp_bd_saved_facts(array $agent, array $verdict, ?array $installation, ?array $record, string $report, int $checkedAt): array
{
    $decision = mp_agent_job_decision($agent, 'bitdefender_install');
    $modules = json_decode((string)($installation['modules'] ?? ''), true);
    return ['report' => $report, 'checked_at' => $checkedAt, 'platform' => mp_agent_platform($agent), 'online' => agent_is_online($agent),
        'refusal' => !empty($verdict['own_name']) ? 'match_needs_answer' : ($decision['ok'] ? null : $decision['reason']),
        'missing_parts' => is_array($modules) && $record !== null
            ? bd_customer_missing_parts($record, ['package' => ['modules' => $modules]], $installation, $checkedAt) : null];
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
 * A row's state is the report's verdict, its status what the list says about the computer. Everything is counted by status.
 *
 * @param array{state?:string,q?:string,page?:int,agent?:int} $view one status, a search text, a page from 1, one computer
 * @return array{rows:list<array>,counts:array<string,int>,total:int,covered:int,no_av:int,matches:int,page:int,pages:int,
 *   oldest:?int,newest:?int,expired:?int,late:int,failed:array<int,array{at:int,code:string,shown:bool}>,unlinked:?list<array>,reported:?int,active_licenses:?int,
 *   report:?string,account:?array,chosen:?array{agent:array,state:array}}
 *
 * With $threats a row also has threats: how many open ones the saved list has on that computer. threats_more: Bitdefender
 * has more than the list holds. threats_at: the time of the list when it is not current. With $detections the same for
 * detections: as many as the Detections tab shows for that computer.
 */
function mp_bd_saved_computers(PDO $pdo, string $source, array $clients, int $clientId, bool $customersOn, array $view = [], ?int $now = null, bool $threats = false, bool $detections = false): array
{
    $now ??= time();
    $tenant = tenant_require();
    $clients = array_column($clients, null, 'id');
    $answers = mp_bd_saved_read($pdo, $source, $clientId > 0 ? [$clientId] : null, ['summary', 'account_computers', 'computers', ...($threats ? ['incidents'] : []), ...($detections ? ['detections'] : [])], $now);
    $summary = ($answers[0]['summary']['level'] ?? 'none') === 'expired' ? null : ($answers[0]['summary'] ?? null);
    // The account's own list speaks for the computers of a client that is not connected.
    $account = $accountList = $answers[0]['account_computers'] ?? null;
    if (!isset($account['payload']) || $account['level'] === 'expired' || !mp_bd_workspace_report_fresh($summary['payload'] ?? null, $now)) $account = null;
    $groups = $clientId > 0 ? [$clientId => []] : [];
    foreach (mp_bd_saved_agents($pdo, $clientId) as $agent) $groups[(int)$agent['client_id']][(int)$agent['id']] = $agent;
    $software = mp_bd_software_facts($pdo, $clientId > 0 ? $clientId : null);
    $installations = mp_bd_saved_installations($pdo, $clientId);
    $linksByRef = $linksByAgent = $answersByAgent = $answersByRef = [];
    // A claim by another client's computer can still veto one here.
    foreach (bd_deploy_linked_installations($pdo) as $link) {
        $linksByRef[$link['endpoint_ref']][] = $link;
        $linksByAgent[(int)$link['agent_id']][] = $link;
    }
    try { $said = bd_match_decision_rows($pdo); }
    catch (BdMatchAnswersUnavailable) { $said = null; /* This only words a status. Every decision reads the answers itself. */ }
    foreach ($said ?? [] as $answer) {
        $answersByAgent[$answer['agent_id']][] = $answer;
        $answersByRef[$answer['endpoint_ref']][] = $answer;
    }

    $order = array_flip(array_keys(MP_BD_COMPUTER_STATUSES));
    $result = ['counts' => array_fill_keys(array_keys(MP_BD_COMPUTER_STATUSES), 0), 'total' => 0, 'covered' => 0, 'no_av' => 0,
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
        $incidents = $answers[$id]['incidents'] ?? null;
        if (!mp_bd_saved_usable($incidents) || $incidents['state'] !== 'ok') $incidents = null;
        $about = ['threats_more' => $incidents !== null && mp_bd_incidents_cut($incidents['payload']) !== null, 'threats_at' => $incidents === null ? null : mp_bd_saved_since($incidents)];
        $open = $incidents === null ? []
            : array_count_values(array_column(array_column(array_filter($incidents['payload']['items'], 'mp_bd_incident_is_open'), 'computer'), 'endpoint_ref'));
        $blocked = $answers[$id]['detections'] ?? null;
        if (!mp_bd_saved_usable($blocked) || $blocked['state'] !== 'ok') $blocked = null;
        [$found, $cut] = $blocked === null ? [[], null] : mp_bd_detections_recent($blocked['payload'], $now);
        $about += ['detections_more' => $cut !== null, 'detections_at' => $blocked === null ? null : mp_bd_saved_since($blocked)];
        $threatened = $detected = [];
        // Not without the answers from staff: one of them may say that a record is not this computer.
        if ($report['state'] === 'ok' && ($open !== [] || $found !== []) && $said !== null) {
            $owners = mp_bd_threat_links($endpoints, $links, $decisions, $agents, $tenant);
            foreach ($owners as $ref => $agent) $threatened[$agent] = ($threatened[$agent] ?? 0) + ($open[$ref] ?? 0);
            $computers = array_map(static fn(int $agent): array => $agents[$agent], $owners);
            foreach ($found as $detection) {
                $agent = mp_bd_detection_agent($detection, $computers)['id'] ?? null;
                if ($agent !== null) $detected[(int)$agent] = ($detected[(int)$agent] ?? 0) + 1;
            }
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
            unset($row['rtp'], $row['sampled_at']);
            $installation = $installations[$agent] ?? null;
            if (($installation['company_ref'] ?? '') !== ($own['company_ref'] ?? '')) unset($installation['modules']);   // approved for another company than this report is about
            $record = $state['record'] ?? (isset($installation['modules']) ? mp_bd_saved_named_record($row, $installation, $endpoints, $links, $said === null ? null : $decisions) : null);
            // The row names the same other antivirus as the review it leads to.
            $status = mp_bd_computer_status(['other_av' => bd_install_other_av(['protection' => $state])] + $state, $installation, ['connections' => $customersOn] + mp_bd_saved_facts($row, $state, $installation, $record, $report['state'], strtotime($report['checked_at'])));
            $result['total']++;
            $result['counts'][$status['key']]++;
            if ($check !== null) $result['covered']++;
            $noAv = $status['key'] === 'unprotected' && $state['av_status'] === 'none_seen';
            if ($noAv) $result['no_av']++;
            $name = (string)($row['display_name'] ?: $row['hostname']);
            if ($agent === ($view['agent'] ?? 0)) $result['chosen'] = ['agent' => $row, 'state' => $state];
            $rows[] = ['agent' => $row, 'state' => $state, 'status' => $status, 'no_av' => $noAv, 'threats' => $threatened[$agent] ?? 0, 'detections' => $detected[$agent] ?? 0] + $about + ['client' => (string)($client['name'] ?? 'Unassigned'), 'name' => $name,
                'sort' => [$order[$status['key']], !$noAv, mb_strtolower($name), $agent]];
        }
        if ($clientId > 0 && $report['state'] === 'ok') {
            $result['unlinked'] = array_values(array_filter(mp_bd_saved_links($endpoints, $links, $decisions, $agents, $tenant), static fn(array $endpoint): bool => !$endpoint['milepost_linked']));
            $result['reported'] = count($endpoints);
            $result['active_licenses'] = count(array_filter($endpoints, static fn(array $e): bool =>
                ($e['detail_state'] ?? '') === 'complete' && ($e['license_state'] ?? '') === 'active'));
        }
    }

    $search = mb_strtolower(trim((string)($view['q'] ?? '')));
    $only = $view['state'] ?? '';
    $rows = array_values(array_filter($rows, static fn(array $row): bool => ($only === '' || $row['status']['key'] === $only)
        && ($search === '' || str_contains(mb_strtolower($row['name'] . "\n" . $row['agent']['hostname'] . "\n" . $row['client']), $search))));
    usort($rows, static fn(array $a, array $b): int => $a['sort'] <=> $b['sort']);
    $pages = max(1, (int)ceil(count($rows) / MP_BD_COMPUTERS_PER_PAGE));
    $page = min($pages, max(1, (int)($view['page'] ?? 1)));
    $shown = array_slice($rows, ($page - 1) * MP_BD_COMPUTERS_PER_PAGE, MP_BD_COMPUTERS_PER_PAGE);
    return ['rows' => array_map(static fn(array $row): array => array_diff_key($row, ['sort' => true]), $shown), 'matches' => count($rows), 'page' => $page, 'pages' => $pages] + $result;
}
