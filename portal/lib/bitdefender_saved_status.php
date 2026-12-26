<?php
declare(strict_types=1);
/**
 * What Bitdefender last answered, saved so that the Protection pages open at once.
 *
 * For showing only. An installation, its approval, its installer link and its recovery always ask
 * Bitdefender themselves and never read this. The answer and the last failed attempt are kept apart: a
 * failure never changes the answer or its time. An answer counts only while the tenant, the client's
 * customer identity, the Gateway and the client's company are still the ones it was given for.
 */
require_once __DIR__ . '/tenancy.php';
require_once __DIR__ . '/bitdefender_customer_deployment.php';
require_once __DIR__ . '/bitdefender_incidents.php';
require_once __DIR__ . '/bitdefender_events.php';
require_once __DIR__ . '/bitdefender_protection_status.php';   // mp_bd_plain_policy()

const MP_BD_SAVED_VERSION = 1;              // raise it whenever a stored shape changes
const MP_BD_SAVED_LATE_SECONDS = 3600;      // older than usual: shown, with a notice
const MP_BD_SAVED_EXPIRED_SECONDS = 86400;  // too old to say anything about a computer
const MP_BD_SAVED_LEASE_SECONDS = 120;      // longer than any one refresh may take
const MP_BD_SAVED_BACKOFF_SECONDS = [300, 600, 1200, 1800];
const MP_BD_SAVED_SILENT_SECONDS = 1800;    // no answer to anything for this long: the background check itself has a problem

/** Bitdefender does not let Milepost read this at all: an answer too, and it seldom changes. */
const MP_BD_SAVED_REFUSED_SECONDS = 21600;
/** The same while no company list says whose answer it is: the first list makes it count no more. */
const MP_BD_SAVED_UNNAMED_SECONDS = 600;
/** The background check begins this often (cron/bitdefender_status_refresh.php). */
const MP_BD_SAVED_RUN_SECONDS = 300;

/** Kind => [about one client?, seconds until it is asked again]. For the incidents see mp_bd_saved_next(). */
const MP_BD_SAVED_KINDS = [
    'summary' => [false, 600], 'companies' => [false, 600], 'account_computers' => [false, 600], 'account_packages' => [false, 3600],
    'computers' => [true, 600], 'incidents' => [true, MP_BD_SAVED_RUN_SECONDS], 'creations' => [true, 21600], 'packages' => [true, 21600], 'plan' => [true, 21600],
    'detections' => [true, 600],
];

/** The fields a page shows. Anything else a read returns, package hashes included, is not stored. */
const MP_BD_SAVED_COMPUTER_FIELDS = ['endpoint_ref', 'milepost_agent_id', 'milepost_linked', 'name', 'fqdn', 'protection_state',
    'product_outdated', 'last_seen_at', 'observed_at', 'online_state', 'detail_state', 'license_state'];
const MP_BD_SAVED_PACKAGE_FIELDS = ['package_ref', 'name', 'description', 'modules', 'removes_competitors', 'observed_at'];

function mp_bd_saved_source(string $slug, array $raw): string
{
    return hash('sha256', $slug . "\0" . strtolower(rtrim((string)($raw['base_url'] ?? ''), '/')));
}

function mp_bd_saved_utc(int $time): string
{
    return gmdate('Y-m-d H:i:s', $time);
}

/** Before the migration ran nothing is saved. Any other database error is not "nothing saved". */
function mp_bd_saved_storage_missing(PDOException $e): bool
{
    return (int)($e->errorInfo[1] ?? 0) === 1146;
}

/** The closed shape of one validated answer. */
function mp_bd_saved_project(string $kind, array $data): array
{
    $only = static fn(array $fields): callable => static fn(array $row): array => array_intersect_key($row, array_flip($fields));
    return match ($kind) {
        'summary' => $data,   // already a closed projection of counts, states and times
        'companies' => ['companies' => array_map($only(['company_ref', 'display_name', 'verified_at', 'available']), $data['companies']),
            'bindings' => array_map($only(['customer_id', 'company_ref', 'mapping_revision']), $data['bindings']), 'assigned' => $data['assigned']],
        'computers', 'account_computers' => array_map(static fn(array $row): array => $only(MP_BD_SAVED_COMPUTER_FIELDS)($row)
            + (isset($row['malware']) ? ['malware' => ['infected' => $row['malware']['infected']]] : [])
            + (isset($row['security_agent']) ? ['security_agent' => $only(['signatures_outdated', 'last_update_at', 'product_version'])($row['security_agent'])] : [])
            // Only the plain policy is kept. The name of any other holds the name of a client.
            + (mp_bd_plain_policy($row) ? ['policy' => $row['policy']] : [])
            + (isset($row['modules']) ? ['modules' => $row['modules']] : []), array_values($data)),
        'packages', 'account_packages' => array_map($only(MP_BD_SAVED_PACKAGE_FIELDS), array_values($data)),
        'plan' => ['subscription' => $only(['protection_model', 'expired', 'observed_at'])($data['subscription']), 'changeable_to' => $data['changeable_to']],
        'creations' => array_map($only(['operation_ref', 'kind', 'name', 'state', 'error_code', 'rejection_code']), array_values($data)),
        // The list only. The details of an incident hold command lines and names of people and are never saved.
        'incidents' => ['open_total' => $data['open_total'], 'total' => $data['total'], 'items' => array_map($only(MP_BD_INCIDENT_FIELDS), $data['items'])],
        'detections' => ['delivery' => $data['delivery'], 'total' => $data['total'], 'items' => array_map($only(MP_BD_DETECTION_FIELDS), $data['items'])],
    };
}

/** none: nothing usable. current, late: shown with its time. expired: only the time is worth showing. $interval is how often it is asked. */
function mp_bd_saved_level(string $state, ?int $checked, int $now, int $interval): string
{
    if ($state === 'none' || $checked === null) return 'none';
    $age = $now - $checked;
    return match (true) {
        $age < -5, $age > MP_BD_SAVED_EXPIRED_SECONDS => 'expired',
        $age > max(MP_BD_SAVED_LATE_SECONDS, 2 * $interval) => 'late',
        default => 'current',
    };
}

/**
 * The saved answers of the bound tenant: [scope][kind] => state, payload, company_ref, checked_at, level,
 * failed_at, failure_code, failures. Times are Unix times. $clientIds null means every client; the account is always
 * included. A question nobody asked yet has no entry, and one that no longer counts has the level "none".
 *
 * The state is none, ok, not_connected or refused: Bitdefender does not let Milepost read this client's incidents. The
 * table knows the first three. A refusal stands there as ok with the payload {"refused":true}.
 */
function mp_bd_saved_read(PDO $pdo, string $source, ?array $clientIds, array $kinds, ?int $now = null): array
{
    $now ??= time();
    // The company list decides whose company an answer is about.
    $kinds = array_values(array_unique([...array_intersect($kinds, array_keys(MP_BD_SAVED_KINDS)), 'companies']));
    $scopes = $clientIds === null ? null : array_values(array_unique([0, ...array_map('intval', $clientIds)]));
    $marks = static fn(array $list): string => implode(',', array_fill(0, count($list), '?'));
    try {
        $st = tenant_prepare($pdo, 'SELECT s.scope_id, s.kind, s.customer_id, s.source_hash, s.state, s.company_ref, s.payload,
                s.checked_at, s.failed_at, s.failure_code, s.failures, c.suite_customer_id
            FROM bitdefender_saved_status s LEFT JOIN clients c ON c.id = s.client_id AND c.tenant_id = ?
            WHERE s.tenant_id = ? AND s.kind IN (' . $marks($kinds) . ')' . ($scopes === null ? '' : ' AND s.scope_id IN (' . $marks($scopes) . ')'));
        $st->execute([tenant_require(), tenant_require(), ...$kinds, ...($scopes ?? [])]);
        $rows = $st->fetchAll(PDO::FETCH_ASSOC);
    } catch (PDOException $e) {
        if (mp_bd_saved_storage_missing($e)) return [];
        throw $e;
    }
    $time = static fn(?string $at): ?int => $at === null ? null : strtotime($at . ' UTC');
    $out = [];
    foreach ($rows as $row) {
        $scope = (int)$row['scope_id'];
        // The account's rows have no client. A client's row counts only for the customer it was read for.
        if ($row['source_hash'] !== $source || ($scope > 0 && ($row['customer_id'] === '' || $row['customer_id'] !== $row['suite_customer_id']))) {
            $row = ['state' => 'none', 'payload' => null, 'company_ref' => '', 'checked_at' => null, 'failed_at' => null, 'failure_code' => '', 'failures' => 0] + $row;
        }
        $payload = $row['payload'] === null ? null : json_decode($row['payload'], true);
        if ($row['state'] === 'ok' && (($payload['v'] ?? null) !== MP_BD_SAVED_VERSION || !is_array($payload['d'] ?? null))) $row['state'] = 'none';
        if ($row['state'] === 'ok' && $payload['d'] === ['refused' => true]) $row['state'] = 'refused';
        $checked = $row['state'] === 'none' ? null : $time($row['checked_at']);
        $out[$scope][$row['kind']] = ['state' => $row['state'], 'payload' => $row['state'] === 'ok' ? $payload['d'] : null,
            'company_ref' => $row['company_ref'], 'customer_id' => $row['customer_id'], 'checked_at' => $checked,
            'level' => mp_bd_saved_level($row['state'], $checked, $now, $row['state'] === 'refused' ? MP_BD_SAVED_REFUSED_SECONDS : MP_BD_SAVED_KINDS[$row['kind']][1]),
            'failed_at' => $time($row['failed_at']), 'failure_code' => $row['failure_code'],
            'failures' => (int)$row['failures']];   // in a row, since the last answer
    }
    $companies = $out[0]['companies'] ?? null;
    if (($companies['state'] ?? '') === 'ok') {
        foreach ($out as $scope => $answers) {
            foreach ($scope === 0 ? [] : $answers as $kind => $answer) {
                // Creating a company is asked about before a client has one.
                if ($kind === 'creations' || $answer['state'] === 'none' || $answer['checked_at'] >= $companies['checked_at']) continue;
                $company = $companies['payload']['bindings'][$answer['customer_id']]['company_ref'] ?? '';
                if ($company !== $answer['company_ref']) {
                    $out[$scope][$kind] = ['state' => 'none', 'payload' => null, 'company_ref' => '', 'checked_at' => null, 'level' => 'none'] + $answer;
                }
            }
        }
    }
    return $out;
}

/**
 * When a question that was answered comes due again. The incidents do so with the beginning of the next run that is at
 * least a minute away: a run that asked late would otherwise make the next one miss them.
 */
function mp_bd_saved_next(string $kind, int $checked): int
{
    return $kind === 'incidents' ? (int)ceil(($checked + 60) / MP_BD_SAVED_RUN_SECONDS) * MP_BD_SAVED_RUN_SECONDS : $checked + MP_BD_SAVED_KINDS[$kind][1];
}

/** The time an answer stands for when it may not be true any more: it is late, or the last check failed. Null while it is current. */
function mp_bd_saved_since(array $answer): ?int
{
    return $answer['level'] === 'late' || $answer['failed_at'] !== null ? $answer['checked_at'] : null;
}

/**
 * Runs $work in its own short transaction. Bitdefender is never asked inside one. Another job may hold the tenant and
 * wait for the client this one holds. MySQL then undoes one of the two (1213), and here it runs again, at most three times.
 */
function mp_bd_saved_transaction(PDO $pdo, callable $work): mixed
{
    if ($pdo->inTransaction()) throw new LogicException('Saved status needs its own transaction');
    for ($try = 1; ; $try++) {
        $pdo->beginTransaction();
        try {
            $result = $work();
            $pdo->commit();
            return $result;
        } catch (Throwable $e) {
            if ($pdo->inTransaction()) $pdo->rollBack();
            if ($try === 3 || !$e instanceof PDOException || (int)($e->errorInfo[1] ?? 0) !== 1213) throw $e;
        }
    }
}

/** The client's customer identity right now, held until the transaction ends. Null when there is none. */
function mp_bd_saved_customer(PDO $pdo, int $clientId): ?string
{
    $st = tenant_prepare($pdo, 'SELECT suite_customer_id FROM clients WHERE tenant_id = ? AND id = ? FOR SHARE');
    $st->execute([tenant_require(), $clientId]);
    $customer = $st->fetchColumn();
    return mp_bd_customer_uuid_valid($customer) ? $customer : null;
}

const MP_BD_SAVED_CLEAR_SQL = "state = 'none', company_ref = '', payload = NULL, checked_at = NULL, failed_at = NULL, failure_code = '', failures = 0";

/**
 * Take one question before asking it. Only one refresh of it runs at a time; the owner loses it after
 * MP_BD_SAVED_LEASE_SECONDS. An answer for another customer or Gateway is deleted here.
 *
 * A person asks unless someone did less than $minAge seconds ago. The background check passes null: it asks
 * only what is still due, because someone may have asked since it made its list.
 *
 * retry: the background check failed and waits for its next try.
 *
 * @return array{skip:string}|array{owner:string,scope:int,kind:string,customer_id:string,source:string,started:int,background:bool,retry:bool}
 */
function mp_bd_saved_begin(PDO $pdo, string $source, int $scope, string $kind, ?int $minAge = 0, ?int $now = null): array
{
    [$aboutClient] = MP_BD_SAVED_KINDS[$kind];
    if ($scope < 0 || $aboutClient !== ($scope > 0)) throw new InvalidArgumentException('Unknown saved status');
    return mp_bd_saved_transaction($pdo, static function () use ($pdo, $source, $scope, $kind, $minAge, $now): array {
        $tenant = tenant_require();
        $customer = $scope > 0 ? mp_bd_saved_customer($pdo, $scope) : '';
        if ($customer === null) return ['skip' => 'no_client'];
        tenant_prepare($pdo, 'INSERT INTO bitdefender_saved_status (tenant_id, scope_id, kind, client_id) VALUES (?,?,?,?)
            ON DUPLICATE KEY UPDATE kind = VALUES(kind)')->execute([$tenant, $scope, $kind, $scope ?: null]);
        $st = tenant_prepare($pdo, 'SELECT customer_id, source_hash, refresh_owner, refresh_started_at, attempted_at, due_at, failures
            FROM bitdefender_saved_status WHERE tenant_id = ? AND scope_id = ? AND kind = ? FOR UPDATE');
        $st->execute([$tenant, $scope, $kind]);
        $row = $st->fetch(PDO::FETCH_ASSOC);
        $now ??= time();
        $same = $row['customer_id'] === $customer && $row['source_hash'] === $source;
        $since = static fn(?string $at): int => $at === null ? PHP_INT_MAX : $now - strtotime($at . ' UTC');
        if ($same && $row['refresh_owner'] !== null && $since($row['refresh_started_at']) < MP_BD_SAVED_LEASE_SECONDS) return ['skip' => 'running'];
        if ($same && ($minAge === null ? $since($row['due_at']) < 0 : $since($row['attempted_at']) < $minAge)) return ['skip' => 'recent'];
        $owner = bin2hex(random_bytes(16));
        tenant_prepare($pdo, 'UPDATE bitdefender_saved_status SET ' . ($same ? '' : MP_BD_SAVED_CLEAR_SQL . ', ') . 'customer_id = ?, source_hash = ?,
            refresh_owner = ?, refresh_started_at = ?, attempted_at = ? WHERE tenant_id = ? AND scope_id = ? AND kind = ?')
            ->execute([$customer, $source, $owner, mp_bd_saved_utc($now), mp_bd_saved_utc($now), $tenant, $scope, $kind]);
        return ['owner' => $owner, 'scope' => $scope, 'kind' => $kind, 'customer_id' => $customer, 'source' => $source, 'started' => $now, 'background' => $minAge === null,
            'retry' => $same && (int)$row['failures'] > 0 && $since($row['due_at']) < 0];
    });
}

/**
 * Give a question back unasked, because it takes longer than a visit may. True: the background check takes it first.
 * False: that failed as well, and its next try stays where it is.
 */
function mp_bd_saved_leave(PDO $pdo, array $ticket): bool
{
    tenant_prepare($pdo, 'UPDATE bitdefender_saved_status SET ' . ($ticket['retry'] ? '' : 'due_at = NULL, ') . 'attempted_at = NULL, refresh_owner = NULL, refresh_started_at = NULL
        WHERE tenant_id = ? AND scope_id = ? AND kind = ? AND refresh_owner = ?')
        ->execute([tenant_require(), $ticket['scope'], $ticket['kind'], $ticket['owner']]);
    return !$ticket['retry'];
}

/**
 * Save what the owner of a refresh found. False when it no longer owns the question or the client has
 * another customer identity by now; then nothing of the answer is kept.
 *
 * @param array{state?:string,data?:array,company_ref?:string,checked_at?:int,failure?:string} $outcome state: ok, not_connected or refused
 */
function mp_bd_saved_finish(PDO $pdo, array $ticket, array $outcome, ?int $now = null): bool
{
    $failure = $outcome['failure'] ?? null;
    $refused = ($outcome['state'] ?? '') === 'refused';
    if ($refused) $outcome = ['state' => 'ok', 'data' => ['refused' => true]] + $outcome;
    $payload = ($outcome['state'] ?? '') !== 'ok' ? null
        : json_encode(['v' => MP_BD_SAVED_VERSION, 'd' => $refused ? $outcome['data'] : mp_bd_saved_project($ticket['kind'], $outcome['data'])], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    if ($payload !== null && (mp_security_gateway_contains_installation_link($outcome['data']) || strlen($payload) > MP_SECURITY_GATEWAY_MAX_RESPONSE_BYTES)) {
        [$failure, $payload] = ['unavailable', null];
    }
    return mp_bd_saved_transaction($pdo, static function () use ($pdo, $ticket, $outcome, $failure, $refused, $payload, $now): bool {
        $now ??= time();
        $moved = $ticket['scope'] > 0 && mp_bd_saved_customer($pdo, $ticket['scope']) !== $ticket['customer_id'];
        $st = tenant_prepare($pdo, 'SELECT failures FROM bitdefender_saved_status
            WHERE tenant_id = ? AND scope_id = ? AND kind = ? AND refresh_owner = ? FOR UPDATE');
        $key = [tenant_require(), $ticket['scope'], $ticket['kind'], $ticket['owner']];
        $st->execute($key);
        $failures = $st->fetchColumn();
        if ($failures === false) return false;
        if ($moved) {
            $set = MP_BD_SAVED_CLEAR_SQL . ', due_at = NULL, attempted_at = NULL';
            $values = [];
        } elseif ($failure !== null && $ticket['background']) {
            $wait = MP_BD_SAVED_BACKOFF_SECONDS[min((int)$failures, count(MP_BD_SAVED_BACKOFF_SECONDS) - 1)];
            $set = 'failed_at = ?, failure_code = ?, failures = LEAST(failures + 1, 1000), due_at = ?';
            $values = [mp_bd_saved_utc($now), $failure, mp_bd_saved_utc($now + $wait)];
        } elseif ($failure !== null) {
            // A visit does not put off the background check. What took too long for a visit it takes first, unless it failed as well.
            $set = 'failed_at = ?, failure_code = ?' . ($failure === 'slow' && (int)$failures === 0 ? ', due_at = NULL' : '');
            $values = [mp_bd_saved_utc($now), $failure];
        } else {
            // The time the question was asked: the answer is never made to look newer than it is.
            $checked = $outcome['checked_at'] ?? $ticket['started'];
            $set = "state = ?, company_ref = ?, payload = ?, checked_at = ?, failed_at = NULL, failure_code = '', failures = 0, due_at = ?";
            $values = [$outcome['state'], $outcome['company_ref'] ?? '', $payload, mp_bd_saved_utc($checked),
                mp_bd_saved_utc(match (true) {
                    !$refused => mp_bd_saved_next($ticket['kind'], $checked),
                    ($outcome['company_ref'] ?? '') === '' => $checked + MP_BD_SAVED_UNNAMED_SECONDS,
                    default => $checked + MP_BD_SAVED_REFUSED_SECONDS,
                })];
        }
        tenant_prepare($pdo, "UPDATE bitdefender_saved_status SET $set, refresh_owner = NULL, refresh_started_at = NULL
            WHERE tenant_id = ? AND scope_id = ? AND kind = ? AND refresh_owner = ?")->execute([...$values, ...$key]);
        return !$moved;
    });
}

/** Whether anything about the bound tenant was read a short while ago. */
function mp_bd_saved_answered(PDO $pdo, ?int $now = null): bool
{
    $st = tenant_prepare($pdo, 'SELECT 1 FROM bitdefender_saved_status WHERE tenant_id = ? AND checked_at > ? LIMIT 1');
    $st->execute([tenant_require(), mp_bd_saved_utc(($now ?? time()) - MP_BD_SAVED_SILENT_SECONDS)]);
    return $st->fetchColumn() !== false;
}

/** Something was created for a client: keep its answers, ask again at the next visit. A refresh that is running now lost its question. */
function mp_bd_saved_ask_again(PDO $pdo, int $clientId, array $kinds): void
{
    try {
        tenant_prepare($pdo, 'UPDATE bitdefender_saved_status SET due_at = NULL, attempted_at = NULL, refresh_owner = NULL, refresh_started_at = NULL
            WHERE tenant_id = ? AND scope_id = ? AND kind IN (' . implode(',', array_fill(0, count($kinds), '?')) . ')')
            ->execute([tenant_require(), $clientId, ...$kinds]);
    } catch (PDOException $e) {
        if (!mp_bd_saved_storage_missing($e)) throw $e;
    }
}

/** After a client's connection changed: forget its answers and the company list, and ask again soon. */
function mp_bd_saved_forget(PDO $pdo, int $clientId): void
{
    try {
        // A refresh that is running now lost its question, so its answer is dropped.
        tenant_prepare($pdo, "DELETE FROM bitdefender_saved_status WHERE tenant_id = ? AND (scope_id = ? OR (scope_id = 0 AND kind = 'companies'))")
            ->execute([tenant_require(), $clientId]);
    } catch (PDOException $e) {
        if (!mp_bd_saved_storage_missing($e)) throw $e;
    }
}
