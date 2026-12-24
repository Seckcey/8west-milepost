<?php
declare(strict_types=1);
/** Asks Bitdefender again and saves the answer. Only ever reads: no request here can change or install anything. */
require_once __DIR__ . '/bitdefender_saved_status.php';
require_once __DIR__ . '/bitdefender_provisioning.php';
require_once __DIR__ . '/bitdefender_edr_choice.php';
require_once __DIR__ . '/bitdefender_auto_provision.php';

/** Bitdefender allows 10 calls per second for the whole key. People and installations need most of them. */
const MP_BD_SAVED_CALLS_PER_SECOND = 3;
/** The background check can wait as long as the Gateway may take; a page visit cannot. */
const MP_BD_SAVED_BACKGROUND_SECONDS = 90;
const MP_BD_SAVED_VISIT_SECONDS = 25;
/** The Gateway makes the calls of one question one after the other, each in 0.18 to 0.28 seconds. */
const MP_BD_SAVED_SECONDS_PER_CALL = 0.28;
const MP_BD_SAVED_FASTEST_CALL = 0.18;
/** What is read only every few hours waits behind everything that is this long overdue: its first round, its next ones and its retries. */
const MP_BD_SAVED_GIVE_WAY_SECONDS = 900;
/**
 * Bitdefender gives three lists of incidents a minute for the whole key, never two at once, and refuses for a minute when
 * asked sooner. The Gateway keeps this distance between two lists, so a question may take this much longer.
 */
const MP_BD_SAVED_INCIDENT_PACE_SECONDS = 21;
/** So many clients are asked for their incidents in one run, the longest overdue first. The other questions need the rest of its time. */
const MP_BD_SAVED_INCIDENT_CLIENTS = 8;
/** At most three questions, each tried at most three times. */
const MP_BD_SAVED_INCIDENT_CALLS_MAX = 9;

/** The configuration a question needs, or null when it is switched off for this tenant. */
function mp_bd_saved_config(string $slug, array $raw, string $kind): ?array
{
    $customer = mp_bd_customer_config($raw);
    $config = match ($kind) {
        'summary', 'account_computers' => mp_security_gateway_config($raw),
        'account_packages' => mp_security_gateway_deploy_config($raw),
        'companies', 'computers' => $customer,
        'incidents' => mp_bd_incidents_config($slug, $raw),
        'detections' => mp_bd_events_config($slug, $raw),
        'packages' => $customer !== null && mp_security_gateway_tenant_allowed($slug, $customer) ? mp_security_gateway_deploy_config($raw) : null,
        'plan' => mp_bd_auto_config($raw),   // shown only beside the choice about EDR, which belongs to automatic setup
        'creations' => mp_bd_provision_config($raw),
        default => null,
    };
    return $config !== null && mp_security_gateway_tenant_allowed($slug, $config) ? $config : null;
}

/** GET only, with one time limit for everything this refresh asks. */
function mp_bd_saved_transport(int $seconds, ?callable $transport = null): callable
{
    $within = mp_security_gateway_within(mp_security_gateway_deadline($seconds), $transport);
    return static fn(string $url, array $headers, int $timeout, int $max, string $method = 'GET', string $body = ''): array =>
        $method === 'GET' ? $within($url, $headers, $seconds, $max, $method, $body) : ['status' => 0, 'body' => '', 'error' => 'transport_error'];
}

/** Questions about the company a client is connected to. Without one, "not connected" is their answer. */
const MP_BD_SAVED_ABOUT_COMPANY = ['computers', 'incidents', 'packages', 'plan', 'detections'];

/** One live read as an outcome for mp_bd_saved_finish(). "Not connected" and "refused" are answers, not failures. */
function mp_bd_saved_ask(string $slug, array $raw, string $kind, string $customer, array $config, callable $transport): array
{
    $read = match ($kind) {
        'summary' => mp_security_gateway_read_summary($slug, $raw, $transport),
        'account_computers' => mp_security_gateway_read_endpoints($slug, $raw, $transport),
        'account_packages' => mp_security_gateway_read_packages($slug, $raw, $transport),
        'companies' => mp_bd_customer_read($slug, $raw, $transport),
        'computers' => bd_customer_read($slug, $customer, 'status_computers', $raw, $transport),
        'packages' => bd_customer_read($slug, $customer, 'packages', $raw, $transport),
        'plan' => mp_bd_subscription_read($slug, $customer, $config, $transport),
        'creations' => mp_bd_provision_operations($slug, $customer, $config, $transport),
        'incidents' => mp_bd_incidents_read($slug, $customer, $raw, $transport),
        'detections' => mp_bd_detections_read($slug, $customer, $raw, $transport),
    };
    $asked = [];
    if ($kind === 'computers' && ($read['error'] ?? '') === 'not_found' && !isset($read['reason'])) {
        // An older Gateway does not know this cheaper question.
        $asked = ['asked' => 'endpoints'];
        $read = bd_customer_read($slug, $customer, 'endpoints', $raw, $transport);
    }
    if ($read['ok']) {
        $binding = $kind === 'plan' ? $read['data']['binding'] : ($read['binding'] ?? null);
        return $asked + ['state' => 'ok', 'data' => $kind === 'creations' ? $read['data']['operations'] : $read['data'], 'company_ref' => $binding['company_ref'] ?? ''];
    }
    // Our key has no right to this client's incidents, or its plan has none. Asking again soon would not change that.
    if (($read['reason'] ?? '') === 'incidents_refused') return ['state' => 'refused'];
    // An older Gateway refuses without a reason. Only the company list can then say "not connected".
    $about = in_array($kind, MP_BD_SAVED_ABOUT_COMPANY, true);
    $bound = $about && mp_bd_customer_failure_ambiguous($read) ? mp_bd_customer_bound($slug, $customer, $raw, $transport) : null;
    $failure = mp_bd_customer_failure($read, $bound);
    return $asked + ($about && $failure === 'not_mapped' ? ['state' => 'not_connected'] : ['failure' => $failure === 'not_mapped' ? 'unavailable' : $failure]);
}

/** About how many Bitdefender calls one refresh causes: the company list with every company, then the client itself. */
function mp_bd_saved_calls(string $kind, int $companies, int $items): int
{
    return match ($kind) {
        'summary', 'account_computers', 'creations', 'detections' => 0,   // the Gateway answers these from its own records
        'account_packages' => 1 + $items,
        'companies' => 3 + $companies,
        'plan' => 4 + $companies,
        'computers' => 2 + $items,   // the client's own company, the list, then each computer
        'incidents' => 2,            // the client's own company and the list, a second list only for a client with more than 300
        default => 4 + $companies + $items,
    };
}

/** About how many seconds one question takes, judged by what the last answers listed. A list of incidents mostly waits for its turn. */
function mp_bd_saved_seconds(string $kind, ?array $companies, ?array $answer): int
{
    return ($kind === 'incidents' ? 1 + MP_BD_SAVED_INCIDENT_PACE_SECONDS : 3)
        + (int)ceil(MP_BD_SAVED_SECONDS_PER_CALL * mp_bd_saved_calls($kind, count($companies['payload']['companies'] ?? []), count($answer['payload'] ?? [])));
}

/**
 * Ask one question again and save what came back. $minAge as in mp_bd_saved_begin(): null for the background check.
 * $companies is the saved company list. It says what a question costs and, while it is current, who is not
 * connected: asking Bitdefender once more would only repeat that list. $time is the time of day.
 *
 * @return array{result:string,calls:int} saved, failed, running, recent, no_client, dropped or off
 */
function mp_bd_saved_refresh(PDO $pdo, string $slug, array $raw, int $scope, string $kind, ?int $minAge = 0,
    ?callable $transport = null, int $seconds = MP_BD_SAVED_BACKGROUND_SECONDS, ?array $companies = null, ?callable $time = null): array
{
    $config = mp_bd_saved_config($slug, $raw, $kind);
    if ($config === null) return ['result' => 'off', 'calls' => 0];
    try {
        $ticket = mp_bd_saved_begin($pdo, mp_bd_saved_source($slug, $raw), $scope, $kind, $minAge, $time === null ? null : $time());
    } catch (PDOException $e) {
        if (mp_bd_saved_storage_missing($e)) return ['result' => 'off', 'calls' => 0];
        throw $e;
    }
    if (isset($ticket['skip'])) return ['result' => $ticket['skip'], 'calls' => 0];
    $current = ($companies['state'] ?? '') === 'ok' && time() - $companies['checked_at'] <= 2 * MP_BD_SAVED_KINDS['companies'][1];
    if ($current && in_array($kind, MP_BD_SAVED_ABOUT_COMPANY, true) && !isset($companies['payload']['bindings'][$ticket['customer_id']])) {
        $outcome = ['state' => 'not_connected', 'checked_at' => $companies['checked_at']];
        $calls = 0;
    } else {
        $seconds = min($seconds, MP_BD_SAVED_BACKGROUND_SECONDS);
        $end = mp_security_gateway_deadline($seconds);
        try {
            $outcome = mp_bd_saved_ask($slug, $raw, $kind, $ticket['customer_id'], $config, mp_bd_saved_transport($seconds, $transport));
        } catch (TenantScopeMissing|TenantNotScoped $e) {
            throw $e;
        } catch (Throwable $e) {
            error_log("Bitdefender status \"$kind\" could not be checked. " . get_class($e));
            $outcome = ['failure' => 'unavailable'];
        }
        // A refusal does not name the company it is about. The company list does.
        if (($outcome['state'] ?? '') === 'refused') {
            $known = $companies ?? mp_bd_saved_read($pdo, $ticket['source'], [], ['companies'])[0]['companies'] ?? null;
            $outcome['company_ref'] = $known['payload']['bindings'][$ticket['customer_id']]['company_ref'] ?? '';
        }
        // Ended by our own time limit, which looks like a lost connection.
        if (($outcome['failure'] ?? '') === 'unavailable' && hrtime(true) >= $end) $outcome['failure'] = 'slow';
        // The Gateway knows itself who is not connected, and then it asks nobody.
        $calls = $kind === 'incidents' && ($outcome['state'] ?? '') === 'not_connected' ? 0 : mp_bd_saved_calls($outcome['asked'] ?? $kind, $kind === 'companies' ? count($outcome['data']['companies'] ?? []) : count($companies['payload']['companies'] ?? []),
            is_array($outcome['data'] ?? null) && array_is_list($outcome['data']) ? count($outcome['data']) : 0);
    }
    $saved = mp_bd_saved_finish($pdo, $ticket, $outcome, $time === null ? null : $time());
    return ['result' => !$saved ? 'dropped' : (isset($outcome['failure']) ? 'failed' : 'saved'), 'calls' => $calls];
}

/** Every question of the bound tenant whose time has come, the longest overdue first (see MP_BD_SAVED_GIVE_WAY_SECONDS). */
function mp_bd_saved_due(PDO $pdo, string $slug, array $raw, int $now): array
{
    $source = mp_bd_saved_source($slug, $raw);
    $st = tenant_prepare($pdo, 'SELECT scope_id, kind, customer_id, source_hash, due_at FROM bitdefender_saved_status WHERE tenant_id = ?');
    $st->execute([tenant_require()]);
    $known = [];
    foreach ($st->fetchAll(PDO::FETCH_ASSOC) as $row) $known[$row['scope_id'] . ' ' . $row['kind']] = $row;
    $st = tenant_prepare($pdo, 'SELECT id, suite_customer_id FROM clients WHERE tenant_id = ? AND suite_customer_id IS NOT NULL ORDER BY id');
    $st->execute([tenant_require()]);
    $customers = array_filter($st->fetchAll(PDO::FETCH_KEY_PAIR), 'mp_bd_customer_uuid_valid');
    $due = [];
    $order = 0;
    foreach (MP_BD_SAVED_KINDS as $kind => [$aboutClient, $interval]) {
        if (mp_bd_saved_config($slug, $raw, $kind) === null) continue;
        foreach ($aboutClient ? $customers : [0 => ''] as $scope => $customer) {
            $row = $known["$scope $kind"] ?? null;
            // Never asked, or asked for another customer or Gateway: the longest overdue of its kind.
            $asked = $row !== null && $row['customer_id'] === $customer && $row['source_hash'] === $source;
            $since = $asked && $row['due_at'] !== null ? strtotime($row['due_at'] . ' UTC') : 0;
            // Asked before and without a time: someone is waiting for it, so nothing goes before it.
            $waitedFor = $asked && $row['due_at'] === null;
            $at = $interval > 600 && !$waitedFor ? max($since, $now - MP_BD_SAVED_GIVE_WAY_SECONDS) : $since;
            if ($at <= $now) $due[] = [$at, $since, $order++, (int)$scope, $kind];
        }
    }
    sort($due);
    return array_map(static fn(array $row): array => [$row[3], $row[4]], $due);
}

/**
 * One background pass for the bound tenant, until everything due was asked or $deadline (hrtime) is near.
 * It waits between questions so that it stays under MP_BD_SAVED_CALLS_PER_SECOND on average, and asks at most
 * $incidentClients clients for their incidents. left is what the next run has to do.
 *
 * @return array{saved:int,failed:int,skipped:int,calls:int,left:int,incidents:int}
 */
function mp_bd_saved_pass(PDO $pdo, string $slug, array $raw, int $deadline, ?callable $transport = null, ?callable $clock = null, ?callable $sleep = null,
    int $incidentClients = MP_BD_SAVED_INCIDENT_CLIENTS): array
{
    $clock ??= static fn(): int => hrtime(true);
    $sleep ??= static fn(int $ns) => usleep(intdiv($ns, 1000));
    $total = ['saved' => 0, 'failed' => 0, 'skipped' => 0, 'calls' => 0, 'left' => 0, 'incidents' => 0];
    $started = $clock();
    $source = mp_bd_saved_source($slug, $raw);
    $due = mp_bd_saved_due($pdo, $slug, $raw, time());
    $nextList = 0;
    while ($due !== []) {
        $first = array_key_first($due);
        if ($due[$first][1] === 'incidents' && $total['incidents'] >= $incidentClients) {
            unset($due[$first]);
            $total['left']++;
            continue;
        }
        $try = [$first];
        // The Gateway would only wait before the next list of incidents, so meanwhile another question goes first, if there is time for it.
        if ($due[$first][1] === 'incidents' && $clock() < $nextList) {
            $others = array_filter($due, static fn(array $question): bool => $question[1] !== 'incidents');
            if ($others !== []) array_unshift($try, array_key_first($others));
        }
        $wait = $started + intdiv($total['calls'] * 1_000_000_000, MP_BD_SAVED_CALLS_PER_SECOND) - $clock();
        $left = $deadline - $clock() - max(0, $wait);
        $fits = false;
        foreach ($try as $index) {
            [$scope, $kind] = $due[$index];
            $known = mp_bd_saved_read($pdo, $source, $scope > 0 ? [$scope] : [], [$kind, 'companies']);
            $companies = $known[0]['companies'] ?? null;
            $needs = min(MP_BD_SAVED_BACKGROUND_SECONDS, max(MP_BD_SAVED_VISIT_SECONDS, mp_bd_saved_seconds($kind, $companies, $known[$scope][$kind] ?? null)));
            $fits = $left >= $needs * 1_000_000_000;
            if ($fits) break;
        }
        // A question that could not finish in time is left for the next pass.
        if (!$fits) {
            $total['left'] += count($due);
            break;
        }
        unset($due[$index]);
        if ($wait > 0) $sleep($wait);
        $began = $clock();
        try {
            $done = mp_bd_saved_refresh($pdo, $slug, $raw, $scope, $kind, null, $transport, intdiv($left, 1_000_000_000), $companies);
        } catch (TenantScopeMissing|TenantNotScoped $e) {
            throw $e;
        } catch (Throwable $e) {
            // One damaged or contended row must not keep the others from being checked.
            if ($pdo->inTransaction()) $pdo->rollBack();
            error_log("Bitdefender status \"$kind\" could not be saved. " . get_class($e));
            $done = ['result' => 'failed', 'calls' => 0];
        }
        $total[in_array($done['result'], ['saved', 'failed'], true) ? $done['result'] : 'skipped']++;
        // One that failed does not say how far it came, so it counts as the most calls that fit into its time.
        if ($done['result'] === 'failed' && mp_bd_saved_calls($kind, 0, 0) > 0) {
            $done['calls'] = (int)ceil(($clock() - $began) / 1e9 / MP_BD_SAVED_FASTEST_CALL);
            // The Gateway waits its turn for these, which is no call.
            if ($kind === 'incidents') $done['calls'] = min($done['calls'], MP_BD_SAVED_INCIDENT_CALLS_MAX);
        }
        // One about a client that is not connected asks nobody and takes no one's turn.
        if ($kind === 'incidents' && ($done['calls'] > 0 || $done['result'] === 'failed')) {
            $total['incidents']++;
            // From the answer on: the Gateway may have waited for its turn before it asked.
            $nextList = $clock() + MP_BD_SAVED_INCIDENT_PACE_SECONDS * 1_000_000_000;
        }
        $total['calls'] += $done['calls'];
    }
    return $total;
}

/**
 * The tenants whose status is kept, in the order of this run. Every run begins with another one: a tenant with many
 * clients can use up the time, and the others must not wait for it every time.
 */
function mp_bd_saved_turns(array $tenants, int $now, int $every = MP_BD_SAVED_RUN_SECONDS): array
{
    $first = $tenants === [] ? 0 : intdiv($now, $every) % count($tenants);
    return [...array_slice($tenants, $first), ...array_slice($tenants, 0, $first)];
}

/** What each Protection tab shows: questions about the account, then about the chosen client. */
const MP_BD_SAVED_TABS = [
    'computers' => [['summary', 'account_computers'], ['computers']],
    'threats' => [[], ['incidents']],
    'detections' => [[], ['detections']],
    'products' => [['account_packages'], ['packages']],
    'billing' => [['summary'], []],
    'setup' => [['companies'], ['plan', 'creations']],
];
/** An answer younger than this is not asked again because someone opened the page or pressed Check now. */
const MP_BD_SAVED_VISIT_AGE = 120;
const MP_BD_SAVED_CHECK_NOW_AGE = 15;

/**
 * Someone opened a tab, or pressed Check now: ask its own questions again, for one client at most. Client 0
 * asks only about the account; it never starts a sweep over all clients. All questions share one time limit.
 * What takes longer (a client with many computers) is left to the background check, which then takes it first.
 *
 * @return array{result:string,checked_at:?int,failure:string} result: queued, partly (the rest is queued), running, failed, saved, recent,
 *   no_client or off
 */
function mp_bd_saved_visit(PDO $pdo, string $slug, array $raw, string $tab, int $clientId, bool $checkNow = false, ?callable $transport = null): array
{
    [$account, $client] = MP_BD_SAVED_TABS[$tab];
    $end = hrtime(true) + MP_BD_SAVED_VISIT_SECONDS * 1_000_000_000;
    $minAge = $checkNow ? MP_BD_SAVED_CHECK_NOW_AGE : MP_BD_SAVED_VISIT_AGE;
    $source = mp_bd_saved_source($slug, $raw);
    $clients = $clientId > 0 ? [$clientId] : [];
    $known = mp_bd_saved_read($pdo, $source, $clients, [...$client, ...$account]);
    $results = [];
    // The client's own answer is what the person waits for, so it comes first.
    foreach ([...($clientId > 0 ? $client : []), ...$account] as $kind) {
        // With companies per client, the account's packages belong to no client's page.
        if ($kind === 'account_packages' && $clientId > 0) continue;
        $left = intdiv($end - hrtime(true), 1_000_000_000);
        $scope = in_array($kind, $client, true) ? $clientId : 0;
        if (mp_bd_saved_config($slug, $raw, $kind) !== null && mp_bd_saved_seconds($kind, $known[0]['companies'] ?? null, $known[$scope][$kind] ?? null) > $left) {
            $ticket = mp_bd_saved_begin($pdo, $source, $scope, $kind, $minAge);
            $results[$kind] = $ticket['skip'] ?? (mp_bd_saved_leave($pdo, $ticket) ? 'queued' : 'failed');
            continue;
        }
        $results[$kind] = mp_bd_saved_refresh($pdo, $slug, $raw, $scope, $kind, $minAge, $transport, $left)['result'];
    }
    $saved = mp_bd_saved_read($pdo, $source, $clients, array_keys($results));
    // Every answer the tab shows counts. A connected client's computers need nothing from the account.
    if (($results['computers'] ?? 'off') !== 'off' && ($saved[$clientId]['computers']['state'] ?? '') === 'ok') $results = ['computers' => $results['computers']];
    $out = ['result' => 'off', 'checked_at' => null, 'failure' => ''];
    foreach ($results as $kind => $result) {
        // Of what is switched off, an old answer counts no more.
        if ($result === 'off') continue;
        $answer = $saved[in_array($kind, $client, true) ? $clientId : 0][$kind] ?? null;
        // Someone else asked a moment ago and got no answer: that is still the news.
        if ($result === 'recent' && ($answer['failed_at'] ?? null) !== null) $results[$kind] = 'failed';
        // Something changed while Bitdefender answered. The background check now takes this question first.
        if ($result === 'dropped') $results[$kind] = 'queued';
        // The oldest of the answers: nothing on the page is older than the time it shows.
        if (($answer['checked_at'] ?? null) !== null) $out['checked_at'] = min($out['checked_at'] ?? PHP_INT_MAX, $answer['checked_at']);
        if ($out['failure'] === '') $out['failure'] = $answer['failure_code'] ?? '';
    }
    foreach (['queued', 'running', 'failed', 'saved', 'recent', 'no_client'] as $result) {
        if (in_array($result, $results, true)) {
            $out['result'] = $result;
            break;
        }
    }
    // What was read stands on the page at once, whatever still waits.
    if ($out['result'] === 'queued' && array_intersect(['saved', 'failed'], $results) !== []) $out['result'] = 'partly';
    return $out;
}
