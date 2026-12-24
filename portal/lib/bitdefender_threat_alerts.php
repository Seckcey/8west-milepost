<?php
declare(strict_types=1);
/**
 * Alerts for the threats Bitdefender found, from the saved lists alone: Bitdefender is not asked here.
 *
 * The alert row is the memory. Its instance is the incident, and one incident has at most one alert on a computer: a row
 * in any status says that it had its alert. So what a person closed stays closed. An archived computer counts no more: all
 * its alerts close with it, and that says nothing about the threat. Its rule key also has the client whose list
 * the incident came from, and that client's company at Bitdefender: the computer may move to another client, the client may
 * be connected to another company, and only the list of the first one knows when the threat is dealt with.
 *
 * An alert goes out by e-mail and to the helpdesk. Of Bitdefender's own text nothing may be in it: no name, path, user
 * or command. Nothing automatic follows one either (automation_matches()).
 */
require_once __DIR__ . '/alerts.php';
require_once __DIR__ . '/bitdefender_incidents.php';
require_once __DIR__ . '/bitdefender_saved_status.php';
require_once __DIR__ . '/bitdefender_workspace.php';   // mp_bd_threat_links()
require_once __DIR__ . '/bitdefender_deploy_store.php';

/** Incidents created from this time on get an alert. Null while alerts for threats are off. */
function mp_bd_threat_alerts_since(string $slug, array $raw): ?int
{
    $since = mp_security_gateway_timestamp($raw['incident_alerts_since'] ?? null);
    return $since === null || !alerts_enabled() || mp_bd_incidents_config($slug, $raw) === null ? null : strtotime($since);
}

/** Null: too low for an alert. */
function mp_bd_threat_alert_severity(array $incident): ?string
{
    return match (mp_bd_incident_severity($incident['score'])) {
        'Low' => null,
        'High' => $incident['action'] === 'blocked' ? 'warning' : 'critical',
        default => 'warning',
    };
}

function mp_bd_threat_alert_message(array $incident): string
{
    $action = match ($incident['action']) {
        'blocked' => 'blocked', 'partially_blocked' => 'partly blocked', 'reported' => 'not blocked', default => 'not known whether it was blocked',
    };
    $severity = $incident['score'] === null ? 'not rated' : mp_bd_incident_severity($incident['score']);
    return "Bitdefender found a threat on this computer. Severity $severity, $action. Incident {$incident['number']} in GravityZone.";
}

/** Still to be looked at. One whose status is not known neither opens an alert nor closes one. */
function mp_bd_threat_alert_open(array $incident): bool
{
    return in_array($incident['status'], ['open', 'in_progress'], true);
}

/**
 * Each client's list while it still counts. whose: which computer of this client the record of a threat is for certain, by
 * what Milepost knows itself. agents: the same for the records on the client's own list of computers, which alone may get an
 * alert, or null while nobody can read that list. old: the computers that staff said a record is not. company: whose list it
 * is, as a rule key has it. closes: it is new and no check failed since, so it may close alerts.
 */
function mp_bd_threat_alert_lists(PDO $pdo, array $answers): array
{
    $usable = static fn(?array $answer): bool => ($answer['state'] ?? '') === 'ok' && in_array($answer['level'], ['current', 'late'], true);
    $agents = $lists = [];
    $st = $pdo->prepare('SELECT id, tenant_id, client_id, is_archived FROM agents WHERE tenant_id = ? AND is_archived = 0');
    $st->execute([tenant_require()]);
    foreach ($st->fetchAll(PDO::FETCH_ASSOC) as $agent) $agents[(int)$agent['client_id']][] = $agent;
    [$installations, $decisions] = [bd_deploy_linked_installations($pdo), bd_match_decision_rows($pdo)];
    $old = [];
    foreach ($decisions as $said) if ($said['decision'] === 'old_record') $old[$said['endpoint_ref']][$said['agent_id']] = true;
    foreach ($answers as $client => $answer) {
        if (!$usable($answer['incidents'] ?? null)) continue;
        $records = array_filter(array_column($answer['incidents']['payload']['items'], 'computer'));
        $whose = mp_bd_threat_links($records, $installations, $decisions, $agents[$client] ?? [], tenant_require());
        $linked = $usable($answer['computers'] ?? null) ? array_intersect_key($whose, array_column($answer['computers']['payload'], null, 'endpoint_ref')) : null;
        $lists[$client] = $answer['incidents']['payload'] + ['whose' => $whose, 'agents' => $linked, 'old' => $old, 'company' => substr($answer['incidents']['company_ref'], -8),
            'closes' => $answer['incidents']['level'] === 'current' && $answer['incidents']['failed_at'] === null];
    }
    return $lists;
}

/** Whether the computer with this incident's alert turned out not to be the one: staff said so, or its record is another computer's now. */
function mp_bd_threat_alert_misplaced(array $incident, array $row, array $list): bool
{
    [$record, $agent] = [$incident['computer']['endpoint_ref'] ?? '', (int)$row['agent_id']];
    return isset($list['old'][$record][$agent]) || ($list['whose'][$record] ?? $agent) !== $agent;
}

/**
 * The alert of each incident, in any status, on the computers that are not archived. client_id and company: whose list the
 * incident came from. Locked, they are as the last person left them and stay so until the transaction ends.
 */
function mp_bd_threat_alert_rows(PDO $pdo, bool $lock = false): array
{
    $st = $pdo->prepare("SELECT s.instance, s.id, s.agent_id, s.status, s.severity, SUBSTRING_INDEX(SUBSTRING_INDEX(s.rule_key, ':', 2), ':', -1) AS client_id,
            SUBSTRING_INDEX(SUBSTRING_INDEX(s.rule_key, ':', 3), ':', -1) AS company
        FROM agents a JOIN alerts s ON s.agent_id = a.id WHERE a.tenant_id = ? AND a.is_archived = 0 AND s.rule_key LIKE 'bitdefender\\_threat:%'");
    $st->execute([tenant_require()]);
    $rows = $st->fetchAll(PDO::FETCH_ASSOC | PDO::FETCH_UNIQUE);
    if (!$lock || $rows === []) return $rows;
    // By their numbers. A lock on what the query above looks through would hold up every other alert of these computers.
    $st = $pdo->prepare('SELECT id, status, severity FROM alerts FORCE INDEX (PRIMARY) WHERE id IN (' . implode(',', array_fill(0, count($rows), '?')) . ') FOR UPDATE');
    $st->execute(array_column($rows, 'id'));
    $now = array_column($st->fetchAll(PDO::FETCH_ASSOC), null, 'id');
    return array_map(static fn(array $row): array => ($now[$row['id']] ?? ['status' => 'resolved']) + $row, $rows);
}

/** Open, raise and close the alerts of the bound tenant. A client without a list that counts keeps its alerts as they are. */
function mp_bd_threat_alerts_sweep(PDO $pdo, string $slug, array $raw, ?int $now = null): array
{
    $totals = ['opened' => 0, 'escalated' => 0, 'resolved' => 0];
    $since = mp_bd_threat_alerts_since($slug, $raw);
    if ($since === null) return $totals;
    $now ??= time();
    return mp_active_tenant_write($pdo, tenant_require(), static function (PDO $tx) use ($slug, $raw, $since, $now, $totals): array {
        $lists = mp_bd_threat_alert_lists($tx, mp_bd_saved_read($tx, mp_bd_saved_source($slug, $raw), null, ['incidents', 'computers'], $now));
        $rows = mp_bd_threat_alert_rows($tx, true);
        $at = gmdate('Y-m-d H:i:s', $now);
        $close = static function (array $row) use ($tx, $at, $now, &$totals): void {
            if (maintenance_active_for_agent((int)$row['agent_id'], $now)) return;
            alert_resolve($tx, (int)$row['id'], null, $at);
            alert_enqueue($tx, (int)$row['id'], 'resolve', [], alert_dependency_reason($tx, (int)$row['agent_id']));
            svc_notify_alert_event($tx, (int)$row['id'], 'resolved');
            $totals['resolved']++;
        };
        foreach ($lists as $client => $list) {
            $listed = [];
            foreach ($list['items'] as $incident) {
                $ref = $incident['incident_ref'];
                $listed[$ref] = true;
                $row = $rows[$ref] ?? null;
                if ($row !== null && ($row['status'] === 'resolved' || (int)$row['client_id'] !== $client)) continue;
                $severity = mp_bd_threat_alert_severity($incident);
                if (!mp_bd_threat_alert_open($incident)) {
                    // Also on a cut list: this is what Bitdefender says about this incident.
                    if ($row !== null && $list['closes'] && $incident['status'] !== 'unknown') $close($row);
                } elseif ($row === null) {
                    $agent = (int)($list['agents'][$incident['computer']['endpoint_ref'] ?? ''] ?? 0);
                    $rule = "bitdefender_threat:$client:{$list['company']}:$ref";
                    if ($severity === null || $agent === 0 || strtotime($incident['created_at']) < $since || maintenance_active_for_agent($agent, $now)
                        || alert_ignore_blocks_open($tx, $agent, $rule, 'bitdefender_threat')) continue;
                    $id = alert_insert($tx, $agent, $rule, 'bitdefender_threat', $ref, $severity, 'gt', null, null, mp_bd_threat_alert_message($incident), $at);
                    alert_enqueue($tx, $id, 'open', [], alert_dependency_reason($tx, $agent));
                    svc_notify_alert_event($tx, $id, 'opened');
                    $totals['opened']++;
                } elseif ($severity === 'critical' && $row['severity'] !== 'critical' && !mp_bd_threat_alert_misplaced($incident, $row, $list)
                    && !maintenance_active_for_agent((int)$row['agent_id'], $now)) {
                    // As alerts_apply() does it.
                    $tx->prepare("UPDATE alerts SET severity = 'critical', message = ? WHERE id = ?")->execute([mp_bd_threat_alert_message($incident), (int)$row['id']]);
                    alert_enqueue($tx, (int)$row['id'], 'escalate', [], alert_dependency_reason($tx, (int)$row['agent_id']));
                    $totals['escalated']++;
                }
            }
            // A list that holds every open incident and not this one says that it is done.
            if (!$list['closes'] || $list['open_total'] > count(array_filter($list['items'], 'mp_bd_threat_alert_open'))) continue;
            foreach (array_diff_key($rows, $listed) as $row) {
                if ($row['status'] !== 'resolved' && (int)$row['client_id'] === $client && $row['company'] === $list['company']) $close($row);
            }
        }
        return $totals;
    });
}

/**
 * What Needs attention says about threats that no alert speaks for: the open ones that can't have one, or not yet, those
 * whose alert is on a computer that turned out not to be the one, and the clients whose threats nobody could check for a
 * day, or never yet in three tries.
 *
 * @return list<array{text:string,href:string}>
 */
function mp_bd_threat_alert_notes(PDO $pdo, array $raw, ?int $now = null): array
{
    $slug = (string)bd_deploy_tenant_slug($pdo, tenant_require());
    $since = mp_bd_threat_alerts_since($slug, $raw);
    if ($since === null) return [];
    $answers = mp_bd_saved_read($pdo, mp_bd_saved_source($slug, $raw), null, ['incidents', 'computers'], $now);
    $connected = $answers[0]['companies']['payload']['bindings'] ?? [];
    $rows = mp_bd_threat_alert_rows($pdo);
    $without = $unmatched = $misplaced = $unchecked = $never = [];
    foreach (mp_bd_threat_alert_lists($pdo, $answers) as $client => $list) {
        foreach ($list['items'] as $incident) {
            if (!mp_bd_threat_alert_open($incident) || mp_bd_threat_alert_severity($incident) === null) continue;
            $row = $rows[$incident['incident_ref']] ?? null;
            if ($row !== null) {
                if (mp_bd_threat_alert_misplaced($incident, $row, $list)) $misplaced[] = $client;
            } elseif (strtotime($incident['created_at']) < $since) {
                continue;
            } elseif ($incident['computer'] !== null && $list['agents'] === null) {
                $unmatched[] = $client;
            } elseif (!isset($list['agents'][$incident['computer']['endpoint_ref'] ?? ''])) {
                $without[] = $client;
            }
        }
    }
    foreach ($answers as $client => $answer) {
        $asked = $answer['incidents'] ?? null;
        if ($asked === null || !isset($connected[$asked['customer_id']])) continue;
        if ($asked['level'] === 'expired') $unchecked[] = $client;
        elseif ($asked['level'] === 'none' && $asked['failures'] >= 3) $never[] = $client;
    }
    $note = static fn(string $text, array $clients): array => ['text' => $text,
        'href' => 'bitdefender.php?' . http_build_query(['tab' => 'threats', 'client_id' => count(array_unique($clients)) === 1 ? $clients[0] : 0])];
    $notes = [];
    $n = count($without);
    if ($n > 0) $notes[] = $note($n === 1 ? "1 open threat has no alert, because its computer isn't linked in Milepost or it is on several computers."
        : "$n open threats have no alert, because their computers aren't linked in Milepost or they are on several computers.", $without);
    $n = count($unmatched);
    if ($n > 0) $notes[] = $note($n === 1 ? "1 open threat has no alert yet, because Milepost could not read its client's computers from Bitdefender. Milepost keeps trying."
        : "$n open threats have no alert yet, because Milepost could not read their clients' computers from Bitdefender. Milepost keeps trying.", $unmatched);
    $n = count($misplaced);
    if ($n > 0) $notes[] = $note($n === 1 ? 'The alert of 1 open threat is on the wrong computer. Its Bitdefender record is an old one or belongs to another computer now. The alert does not move by itself.'
        : "The alerts of $n open threats are on the wrong computers. Their Bitdefender records are old ones or belong to other computers now. The alerts do not move by themselves.", $misplaced);
    foreach ([['have not been checked in the last day.', $unchecked], ['could not be checked yet.', $never]] as [$what, $clients]) {
        $n = count($clients);
        if ($n > 0) $notes[] = $note("Bitdefender threats of $n " . ($n === 1 ? 'client' : 'clients') . " $what", $clients);
    }
    return $notes;
}
