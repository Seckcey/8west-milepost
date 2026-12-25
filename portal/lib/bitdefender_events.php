<?php
declare(strict_types=1);
/**
 * What Bitdefender sent to the Security Gateway by itself: that something changed at a client (its marks), and what
 * was found or stopped on its computers (its detections).
 *
 * Only reads. The Gateway answers from its own records, so nothing here asks Bitdefender. Every key of an answer is
 * expected and every value is checked: one bad item refuses the whole answer. The names come from an attacker, so they
 * are only ever shown as escaped text. The pass and the run need bitdefender_saved_refresh.php, which loads this file.
 */
require_once __DIR__ . '/bitdefender_incidents.php';

const MP_BD_DETECTIONS_MAX = 200;
const MP_BD_DETECTIONS_DAYS = 30;
/** One in a saved answer that is older by now is not shown or counted. */
const MP_BD_DETECTIONS_SECONDS = MP_BD_DETECTIONS_DAYS * 86400;
/** The Gateway asks Bitdefender every hour whether it sends. An answer older than this says nothing any more. */
const MP_BD_DELIVERY_SECONDS = 10800;
const MP_BD_DETECTION_FIELDS = ['detection_ref', 'kind', 'at', 'computer', 'name', 'object', 'outcome', 'amount'];
const MP_BD_DETECTION_KINDS = ['malware', 'phishing', 'ransomware'];
const MP_BD_DETECTION_OUTCOMES = ['blocked', 'deleted', 'quarantined', 'cleaned', 'restored', 'ignored', 'present', 'reported', 'unknown'];
/** A client is connected to one company, and the company list holds at most as many. */
const MP_BD_EVENT_MARKS_MAX = 1000;
/** The Gateway only reads its own database for these answers. */
const MP_BD_EVENTS_SECONDS = 10;
/** The job asks for the marks this often, until so many seconds are over. */
const MP_BD_EVENTS_EVERY_SECONDS = 15;
const MP_BD_EVENTS_MARKS_SECONDS = 50;
/** What was noticed may take until then. The next run begins with the next minute and takes over what is left. */
const MP_BD_EVENTS_RUN_SECONDS = 57;
/**
 * A mark has the time a message arrived, and the Gateway stores the message up to so many seconds later. An answer from in
 * between may be without its detection. Not so for a threat: Bitdefender lists it before it sends the message.
 */
const MP_BD_DETECTION_STORED_SECONDS = 30;
/** A question that ran out of time stays with this job until its mark is so old. Then the 5-minute check has it. */
const MP_BD_EVENTS_SLOW_SECONDS = 120;
/** Saved detections nobody renewed are deleted after this. */
const MP_BD_DETECTIONS_SAVED_SECONDS = 172800;

/** The configuration for reading events, or null while they are switched off for this tenant. */
function mp_bd_events_config(string $slug, array $raw): ?array
{
    $config = ($raw['customer_events_enabled'] ?? null) === true ? mp_bd_customer_config($raw) : null;
    return $config !== null && mp_security_gateway_tenant_allowed($slug, $config) ? $config : null;
}

/** Whether Bitdefender still sends. "on" always says since when. */
function mp_bd_event_delivery_valid(mixed $delivery): bool
{
    return is_array($delivery) && mp_security_gateway_keys_exact($delivery, ['state', 'checked_at', 'since'])
        && in_array($delivery['state'], ['on', 'off', 'unknown'], true)
        && mp_bd_incident_time($delivery['checked_at']) && mp_bd_incident_time($delivery['since'])
        && ($delivery['state'] !== 'on' || ($delivery['checked_at'] !== null && $delivery['since'] !== null));
}

function mp_bd_detection_valid(mixed $item): bool
{
    if (!is_array($item) || !mp_security_gateway_keys_exact($item, MP_BD_DETECTION_FIELDS)) return false;
    $computer = $item['computer'];
    return mp_security_gateway_reference_valid($item['detection_ref'], 'detection')
        && in_array($item['kind'], MP_BD_DETECTION_KINDS, true)
        && $item['at'] !== null && mp_bd_incident_time($item['at'])
        // Bitdefender may give a computer two ids, so there are up to two references.
        && is_array($computer) && mp_security_gateway_keys_exact($computer, ['name', 'endpoint_refs']) && mp_bd_incident_text($computer['name'], 255)
        && mp_bd_incident_all($computer['endpoint_refs'], 2, static fn(mixed $ref): bool => mp_security_gateway_reference_valid($ref, 'endpoint'))
        && mp_bd_incident_text($item['name'], 200) && mp_bd_incident_text($item['object'], 255)
        && in_array($item['outcome'], MP_BD_DETECTION_OUTCOMES, true)
        && mp_bd_incident_count($item['amount']);
}

/** What of a saved answer still counts, and when Bitdefender sent more than the list holds: [in the last 30 days, of these in the list]. */
function mp_bd_detections_recent(array $payload, int $now): array
{
    $all = $payload['items'];
    $items = array_filter($all, static fn(array $item): bool => (int)strtotime($item['at']) >= $now - MP_BD_DETECTIONS_SECONDS);
    // The list holds the newest. When some of it is too old by now, everything it left out is too.
    return [$items, $payload['total'] > count($all) && count($items) === count($all) ? [$payload['total'], count($all)] : null];
}

/**
 * The computer a detection was on. Bitdefender names it in one or two ways, and the saved list of computers knows one of them.
 * Two that lead to different computers say nothing.
 *
 * @param array<string,array> $computers one client's part of mp_bd_threat_computers()
 */
function mp_bd_detection_agent(array $detection, array $computers): ?array
{
    $found = array_column(array_intersect_key($computers, array_flip($detection['computer']['endpoint_refs'])), null, 'id');
    return count($found) === 1 ? reset($found) : null;
}

/** One GET. The answer must be live, of just now, and hold these keys beside the ones both answers have. */
function mp_bd_events_ask(string $slug, string $operation, ?string $reference, array $keys, array $raw, ?callable $transport, ?int $now): array
{
    $config = mp_bd_events_config($slug, $raw);
    if ($config === null) return ['ok' => false, 'error' => 'customer_connection_unavailable'];
    $read = mp_security_gateway_request($slug, $operation, ['timeout_seconds' => MP_BD_EVENTS_SECONDS] + $config, $transport, $now, null, $reference);
    if (!$read['ok']) return $read;
    $data = $read['data'];
    return mp_security_gateway_keys_exact($data, ['source_mode', 'observed_at', 'delivery', ...$keys])
        && $data['source_mode'] === 'live' && bd_customer_fresh($data['observed_at'], $now) && mp_bd_event_delivery_valid($data['delivery'])
        ? $read : ['ok' => false, 'error' => 'invalid_response'];
}

/** The newest detections of one client. data: delivery, total (in the 30 days), items */
function mp_bd_detections_read(string $slug, string $customer, array $raw, ?callable $transport = null, ?int $now = null): array
{
    if (!mp_bd_customer_uuid_valid($customer)) return ['ok' => false, 'error' => 'customer_connection_unavailable'];
    $read = mp_bd_events_ask($slug, 'customer_detections', $customer, ['binding', 'kept_days', 'total', 'items'], $raw, $transport, $now);
    if (!$read['ok']) return $read;
    $data = $read['data'];
    if (!bd_customer_binding_valid($data['binding']) || $data['binding']['tenant'] !== $slug || $data['binding']['customer_id'] !== $customer
        || $data['kept_days'] !== MP_BD_DETECTIONS_DAYS
        || !mp_bd_incident_all($data['items'], MP_BD_DETECTIONS_MAX, 'mp_bd_detection_valid')
        || count(array_unique(array_column($data['items'], 'detection_ref'))) !== count($data['items'])
        || mp_security_gateway_nonnegative_int($data['total']) === null || $data['total'] < count($data['items'])) return ['ok' => false, 'error' => 'invalid_response'];
    return ['ok' => true, 'data' => ['delivery' => $data['delivery'], 'total' => $data['total'], 'items' => $data['items']],
        'binding' => $data['binding'], 'observed_at' => $data['observed_at']];
}

/** When something about each client of this tenant arrived last. data: delivery, items */
function mp_bd_event_marks_read(string $slug, array $raw, ?callable $transport = null, ?int $now = null): array
{
    $read = mp_bd_events_ask($slug, 'event_marks', null, ['tenant', 'items'], $raw, $transport, $now);
    if (!$read['ok']) return $read;
    $data = $read['data'];
    // The Gateway sets a mark when an event arrives. One from the future would have the client read again and again.
    $latest = strtotime($data['observed_at']) + 5;
    $time = static fn(mixed $at): bool => mp_bd_incident_time($at) && ($at === null || strtotime($at) <= $latest);
    $valid = static fn(mixed $mark): bool => is_array($mark) && mp_security_gateway_keys_exact($mark, ['customer_id', 'incidents_at', 'detections_at'])
        && mp_bd_customer_uuid_valid($mark['customer_id']) && $time($mark['incidents_at']) && $time($mark['detections_at']);
    return $data['tenant'] === $slug && mp_bd_incident_all($data['items'], MP_BD_EVENT_MARKS_MAX, $valid)
        && count(array_unique(array_column($data['items'], 'customer_id'))) === count($data['items'])
        ? ['ok' => true, 'data' => ['delivery' => $data['delivery'], 'items' => $data['items']], 'observed_at' => $data['observed_at']]
        : ['ok' => false, 'error' => 'invalid_response'];
}

/**
 * What the marks say has to be read again, for the bound tenant: all detections before all incidents, which wait for
 * their turn at Bitdefender, and the oldest mark first. Behind them comes what already ran out of time once, the longest ago
 * first, so that it keeps nothing else from being asked. A client Milepost doesn't know is left out.
 *
 * @return list<array{int,int,string}> since, client, kind: whoever asks from that second on asks late enough
 */
function mp_bd_events_due(PDO $pdo, string $slug, array $raw, array $marks, int $now): array
{
    $st = tenant_prepare($pdo, 'SELECT suite_customer_id, id FROM clients WHERE tenant_id = ? AND suite_customer_id IS NOT NULL');
    $st->execute([tenant_require()]);
    $clients = $st->fetchAll(PDO::FETCH_KEY_PAIR);
    $st = tenant_prepare($pdo, "SELECT scope_id, kind, customer_id, checked_at, attempted_at, failed_at, failure_code FROM bitdefender_saved_status
        WHERE tenant_id = ? AND source_hash = ? AND kind IN ('detections', 'incidents')");
    $st->execute([tenant_require(), mp_bd_saved_source($slug, $raw)]);
    $known = [];
    foreach ($st->fetchAll(PDO::FETCH_ASSOC) as $row) $known["{$row['kind']} {$row['scope_id']} {$row['customer_id']}"] = $row;
    $time = static fn(?string $at): int => $at === null ? 0 : strtotime($at . ' UTC');
    $due = [];
    // A mark is without its fraction of a second. So an answer from the very second is renewed once more: nobody knows which came first.
    foreach (['detections' => ['detections_at', MP_BD_DETECTION_STORED_SECONDS + 1], 'incidents' => ['incidents_at', 1]] as $kind => [$field, $settles]) {
        if (mp_bd_saved_config($slug, $raw, $kind) === null) continue;
        foreach ($marks as $mark) {
            $client = (int)($clients[$mark['customer_id']] ?? 0);
            if ($client === 0 || $mark[$field] === null) continue;
            $at = strtotime($mark[$field]);
            $row = $known["$kind $client {$mark['customer_id']}"] ?? ['checked_at' => null, 'attempted_at' => null, 'failed_at' => null];
            $checked = $time($row['checked_at']);
            $asked = max($checked, $time($row['attempted_at']));
            if ($checked >= $at + $settles) continue;
            if ($asked < $at || $row['failed_at'] === null) {
                if ($asked < $at + $settles) $due[] = [0, $kind, $at, $client, $at + $settles];
            } elseif ($row['failure_code'] === 'slow' && $now - $at < MP_BD_EVENTS_SLOW_SECONDS) {
                $due[] = [$asked, $kind, $at, $client, $asked + 1];
            }   // after any other failure the 5-minute check takes over
        }
    }
    sort($due);   // "detections" come before "incidents" in the alphabet too
    return array_map(static fn(array $one): array => [$one[4], $one[3], $one[1]], $due);
}

/**
 * How many seconds until Bitdefender gives the next list of incidents. Every question of the last two minutes had one list or
 * two, one after the other. Only the time a question began is saved, not when its lists came, so this counts from there.
 */
function mp_bd_events_list_wait(PDO $pdo, string $source, int $now): int
{
    $st = tenant_prepare($pdo, "SELECT attempted_at, IF(JSON_VALID(payload), JSON_EXTRACT(payload, '$.d.total') > 300, 0) AS two FROM bitdefender_saved_status
        WHERE tenant_id = ? AND source_hash = ? AND kind = 'incidents' AND state <> 'not_connected' AND attempted_at > ? ORDER BY attempted_at");
    $st->execute([tenant_require(), $source, mp_bd_saved_utc($now - 120)]);
    $next = 0;
    foreach ($st->fetchAll(PDO::FETCH_ASSOC) as $row) {
        $next = max($next, strtotime($row['attempted_at'] . ' UTC')) + ($row['two'] ? 2 : 1) * MP_BD_SAVED_INCIDENT_PACE_SECONDS;
    }
    return max(0, $next - $now);
}

/**
 * Ask once what changed at the clients of the bound tenant, and read that again. A question that could not finish before
 * $deadline (hrtime) is not begun: its mark is still newer than the answer, so the next run takes it. $time is the time of day.
 *
 * @return array{marks:int,unread:int,saved:int,failed:int,skipped:int,left:int}
 */
function mp_bd_events_pass(PDO $pdo, string $slug, array $raw, int $deadline, ?callable $transport = null, ?callable $clock = null, ?callable $time = null): array
{
    $clock ??= static fn(): int => hrtime(true);
    $time ??= time(...);
    $total = ['marks' => 0, 'unread' => 0, 'saved' => 0, 'failed' => 0, 'skipped' => 0, 'left' => 0];
    $left = static fn(): int => intdiv($deadline - $clock(), 1_000_000_000);
    if (mp_bd_events_config($slug, $raw) === null || $left() < 1) return $total;
    $read = mp_bd_event_marks_read($slug, $raw, mp_bd_saved_transport(min(MP_BD_EVENTS_SECONDS, $left()), $transport));
    $total[$read['ok'] ? 'marks' : 'unread']++;
    if (!$read['ok']) return $total;
    foreach (mp_bd_events_due($pdo, $slug, $raw, $read['data']['items'], $time()) as [$since, $client, $kind]) {
        $needs = mp_bd_saved_seconds($kind, null, null);
        if ($kind === 'incidents') {
            // That is time for one list to wait its turn. More than 300 come as two, so then the first one's wait is added.
            $source = mp_bd_saved_source($slug, $raw);
            $saved = mp_bd_saved_read($pdo, $source, [$client], ['incidents'])[$client]['incidents'] ?? null;
            if (($saved['payload']['total'] ?? 0) > 300) $needs += mp_bd_events_list_wait($pdo, $source, $time());
        }
        if ($left() < $needs) {
            $total['left']++;
            continue;
        }
        try {
            // Somebody may have asked since the list was made.
            $done = mp_bd_saved_refresh($pdo, $slug, $raw, $client, $kind, max(0, $time() - $since + 1), $transport, $left(), time: $time)['result'];
        } catch (TenantScopeMissing|TenantNotScoped $e) {
            throw $e;
        } catch (Throwable $e) {
            // One damaged or contended row must not keep the others from being read.
            if ($pdo->inTransaction()) $pdo->rollBack();
            error_log("Bitdefender status \"$kind\" could not be saved. " . get_class($e));
            $done = 'failed';
        }
        $total[in_array($done, ['saved', 'failed'], true) ? $done : 'skipped']++;
    }
    return $total;
}

/**
 * One run of the job: a pass over every tenant that has events, every 15 seconds. $slug names a tenant by its id, or null.
 *
 * @return array{marks:int,unread:int,saved:int,failed:int,skipped:int,left:int,failed_tenants:int} left: after the last pass
 */
function mp_bd_events_run(PDO $pdo, array $raw, callable $slug, ?callable $transport = null, ?callable $clock = null, ?callable $sleep = null, ?callable $time = null): array
{
    $clock ??= static fn(): int => hrtime(true);
    $sleep ??= static fn(int $ns) => usleep(intdiv($ns, 1000));
    $time ??= time(...);
    $started = $clock();
    $deadline = $started + MP_BD_EVENTS_RUN_SECONDS * 1_000_000_000;
    $every = MP_BD_EVENTS_EVERY_SECONDS * 1_000_000_000;
    $total = ['marks' => 0, 'unread' => 0, 'saved' => 0, 'failed' => 0, 'skipped' => 0, 'left' => 0, 'failed_tenants' => 0];
    $has = static fn(int $tenant): bool => ($name = $slug($tenant)) !== null && mp_bd_events_config($name, $raw) !== null;
    while (true) {
        $total['left'] = 0;
        $run = mp_run_active_tenants($pdo, static function () use ($pdo, $raw, $slug, $deadline, $transport, $clock, $time, &$total): void {
            $pass = mp_bd_events_pass($pdo, (string)$slug(tenant_require()), $raw, $deadline, $transport, $clock, $time);
            if ($pass['unread'] > 0 && $total['unread'] === 0) error_log('Bitdefender events: the Security Gateway did not say what changed.');
            foreach ($pass as $key => $value) $total[$key] += $value;
        }, static fn(array $tenants): array => mp_bd_saved_turns(array_values(array_filter($tenants, $has)), $time(), 60));
        $total['failed_tenants'] = max($total['failed_tenants'], $run['failed']);
        $wait = $every - ($clock() - $started) % $every;
        if ($run['attempted'] === 0 || $clock() + $wait - $started >= MP_BD_EVENTS_MARKS_SECONDS * 1_000_000_000) return $total;
        $sleep($wait);
    }
}

/** Saved detections are not kept longer than they are useful, for every tenant, whether events are switched on or not. */
function mp_bd_detections_delete_old(PDO $pdo, ?int $now = null): int
{
    $before = mp_bd_saved_utc(($now ?? time()) - MP_BD_DETECTIONS_SAVED_SECONDS);
    $deleted = 0;
    foreach ($pdo->query('SELECT id FROM tenants ORDER BY id')->fetchAll(PDO::FETCH_COLUMN) as $tenant) {
        $deleted += tenant_scope((int)$tenant, static fn(): int => mp_bd_saved_transaction($pdo, static function () use ($pdo, $before): int {
            $st = tenant_prepare($pdo, "DELETE FROM bitdefender_saved_status WHERE tenant_id = ? AND kind = 'detections' AND checked_at < ?");
            $st->execute([tenant_require(), $before]);
            return $st->rowCount();
        }));
    }
    return $deleted;
}
