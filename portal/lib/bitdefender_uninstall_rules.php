<?php
declare(strict_types=1);
/**
 * May Milepost uninstall Bitdefender from this computer? Plain reads without a lock, so a page may ask on a GET. The answer
 * can change until the uninstall is sent: whoever sends it asks again right before.
 *
 * An included place is never freed. It can only move to another computer, and only while it is confirmed. A paid order cannot
 * be ended here. An uninstall that ignored either would leave the client paying for a computer without protection.
 */
require_once __DIR__ . '/tenancy.php';
require_once __DIR__ . '/capabilities.php';
require_once __DIR__ . '/bitdefender_deploy_store.php';
require_once __DIR__ . '/customer_benefit_protection.php';

/**
 * 'place' and 'replacement' are filled in only once every rule before the included place is met. A replacement named here has the
 * state 'proposed', 'prepared' or 'failed', 'job_created' while its installation holds the place, or 'protected' when it got
 * Bitdefender in another way meanwhile, or is getting it. 'doubts' are for a person to look at before an uninstall that is allowed:
 * mp_bd_uninstall_doubts().
 *
 * @param array<string,mixed> $agent the computer; its id counts, everything else is read again
 * @param array<string,mixed> $raw   the security_gateway configuration
 * @param ?string             $ref   its record at Bitdefender now, besides those Milepost has written down for it
 * @return array{ok:bool,reason:string,place:bool,replacement:?array{agent_id:int,name:string,state:string},doubts:list<array{agent_id:int,name:string,paid:bool}>}
 */
function mp_bd_uninstall_check(PDO $pdo, array $agent, array $raw, ?string $ref = null): array
{
    $id = (int)($agent['id'] ?? 0);
    [$earlier, $client] = [[], 0];
    $answer = static function (string $reason, bool $place = false, ?array $replacement = null) use ($pdo, $id, &$client, &$earlier): array {
        return ['ok' => $reason === 'ok', 'reason' => $reason, 'place' => $place, 'replacement' => $replacement, 'doubts' => $reason === 'ok' ? mp_bd_uninstall_doubts($pdo, $client, [$id, ...$earlier]) : []];
    };
    $read = $pdo->prepare('SELECT os_name, client_id FROM agents WHERE id = :agent AND tenant_id = :tenant AND is_archived = 0');
    $read->execute(['agent' => $id, 'tenant' => tenant_require()]);
    $computer = $read->fetch(PDO::FETCH_ASSOC);
    // Without a computer nothing is found that speaks against it. That must never read as permission.
    if (!is_array($computer)) throw new RuntimeException('Computer unavailable');

    $client = (int)$computer['client_id'];
    $os = (string)$computer['os_name'];
    if (mp_os_name_is_server($os)) return $answer('server');
    if (!mp_os_name_is_workstation($os)) return $answer('edition_unknown');
    if (mp_bd_uninstall_installing($pdo, $id)) return $answer('installing');
    $earlier = mp_bd_uninstall_earlier($pdo, $id, $ref);
    foreach ([$id, ...$earlier] as $enrollment) if (mp_bd_uninstall_paid($pdo, $enrollment)) return $answer('paid_order');

    $found = mp_bd_uninstall_places($pdo, $id);
    if ($found['target']) return $answer('replacement_target');
    foreach ($earlier as $enrollment) {
        $before = mp_bd_uninstall_places($pdo, $enrollment);
        // The same place found twice is this computer's own. Anything else that may be one is for a person to look at.
        if ($before['target'] || $before['unclear'] || ($before['held'] !== null && $before['held']['intent_id'] !== ($found['held']['intent_id'] ?? null))) $found['unclear'] = true;
    }
    if ($found['unclear']) return $answer('place_unclear', $found['held'] !== null);
    if ($found['held'] === null) return $answer('ok');
    if (!$found['held']['confirmed']) return $answer('place_not_confirmed', true);
    // The Gateway moves a place only while it can read Bitdefender's record of the old computer. Not proved after an uninstall from here.
    if (($raw['customer_uninstall_moves_enabled'] ?? false) !== true) return $answer('place_by_hand', true);
    $replacement = mp_bd_uninstall_replacement($pdo, $found['held']);
    return $answer(match ($replacement['state'] ?? null) {
        null => 'replacement_first',
        'job_created' => 'installing',
        'protected' => 'replacement_protected',
        default => 'ok',
    }, true, $replacement);
}

/** Is this table there? Static metadata read: some came with a migration of their own. */
function mp_bd_uninstall_table(PDO $pdo, string $table): bool
{
    $st = $pdo->prepare('SELECT 1 FROM information_schema.tables WHERE table_schema=DATABASE() AND table_name=?');
    $st->execute([$table]);
    return $st->fetchColumn() !== false;
}

/**
 * The records at Bitdefender that are known to be, or to have been, these computers: by an installation, or because staff said so.
 *
 * @param non-empty-list<int> $agents
 * @return list<string>
 */
function mp_bd_uninstall_records(PDO $pdo, array $agents): array
{
    $in = implode(',', array_fill(0, count($agents), '?'));
    $with = [tenant_require(), ...$agents];
    return array_merge(
        tenant_query($pdo, "SELECT endpoint_ref FROM bitdefender_deployments WHERE tenant_id = ? AND endpoint_ref IS NOT NULL AND agent_id IN ($in)", $with)->fetchAll(PDO::FETCH_COLUMN),
        mp_bd_uninstall_table($pdo, 'customer_security_installations') ? tenant_query($pdo, "SELECT endpoint_ref FROM customer_security_installations WHERE tenant_id = ? AND endpoint_ref IS NOT NULL AND agent_id IN ($in)", $with)->fetchAll(PDO::FETCH_COLUMN) : [],
        mp_bd_uninstall_table($pdo, 'bitdefender_match_decisions') ? tenant_query($pdo, "SELECT endpoint_ref FROM bitdefender_match_decisions WHERE tenant_id = ? AND decision = 'same_computer' AND agent_id IN ($in)", $with)->fetchAll(PDO::FETCH_COLUMN) : []);
}

/**
 * The other way round: the computers that are known to be, or to have been, one of these records.
 *
 * @param list<string> $refs
 * @return list<int>
 */
function mp_bd_uninstall_computers(PDO $pdo, array $refs): array
{
    if ($refs === []) return [];
    $in = implode(',', array_fill(0, count($refs), '?'));
    $with = [tenant_require(), ...$refs];
    return array_map('intval', array_merge(
        tenant_query($pdo, "SELECT agent_id FROM bitdefender_deployments WHERE tenant_id = ? AND endpoint_ref IN ($in)", $with)->fetchAll(PDO::FETCH_COLUMN),
        mp_bd_uninstall_table($pdo, 'customer_security_installations') ? tenant_query($pdo, "SELECT agent_id FROM customer_security_installations WHERE tenant_id = ? AND endpoint_ref IN ($in)", $with)->fetchAll(PDO::FETCH_COLUMN) : [],
        mp_bd_uninstall_table($pdo, 'bitdefender_match_decisions') ? tenant_query($pdo, "SELECT agent_id FROM bitdefender_match_decisions WHERE tenant_id = ? AND decision = 'same_computer' AND endpoint_ref IN ($in)", $with)->fetchAll(PDO::FETCH_COLUMN) : []));
}

/**
 * Other enrollments in Milepost, archived ones too, that had a record at Bitdefender which this computer has or had: one that
 * enrolled again keeps its record, and what was paid for or included stays with the earlier entry. A new installation makes another
 * record, so each one that is written down for any of them counts, and not only the current one.
 *
 * @return list<int>
 */
function mp_bd_uninstall_earlier(PDO $pdo, int $agentId, ?string $ref): array
{
    [$agents, $refs] = [[$agentId], $ref === null ? [] : [$ref]];
    do {
        $before = count($agents);
        $refs = array_values(array_unique([...$refs, ...mp_bd_uninstall_records($pdo, $agents)]));
        $agents = array_values(array_unique([...$agents, ...mp_bd_uninstall_computers($pdo, $refs)]));
    } while (count($agents) > $before);
    return array_values(array_diff($agents, [$agentId]));
}

/**
 * Computers of this client whose record staff called an old one of this computer, and that have a paid order or an included place, by
 * themselves or by an enrollment before. Each can be this computer, or another one that only had the same name. Milepost can't tell, so
 * it is no refusal: a person has to know. A computer that belongs to another client by now is not named here, and nothing is said
 * about an order or a place of another client, also when it is for the same physical computer.
 *
 * @param list<int> $agents this computer and its other enrollments
 * @return list<array{agent_id:int,name:string,paid:bool}>
 */
function mp_bd_uninstall_doubts(PDO $pdo, int $client, array $agents): array
{
    $answers = bd_match_decision_rows($pdo, true);
    $refs = [];
    foreach ($answers as $row) if (in_array($row['agent_id'], $agents, true) && bd_match_called_old($answers, $row['agent_id'], $row['endpoint_ref'])) $refs[] = $row['endpoint_ref'];
    [$seen, $doubts] = [$agents, []];
    foreach (mp_bd_uninstall_computers($pdo, array_values(array_unique($refs))) as $other) {
        if (in_array($other, $seen, true)) continue;
        $group = [$other, ...mp_bd_uninstall_earlier($pdo, $other, null)];
        $seen = [...$seen, ...$group];
        $read = $pdo->prepare('SELECT id, hostname, display_name FROM agents WHERE tenant_id = ? AND client_id = ? AND id IN (' . implode(',', array_fill(0, count($group), '?')) . ') ORDER BY id = ? DESC, id DESC');
        $read->execute([tenant_require(), $client, ...$group, $other]);
        $computers = $read->fetchAll(PDO::FETCH_ASSOC);
        $paid = $place = false;
        foreach ($computers as $computer) {
            $found = mp_bd_uninstall_places($pdo, (int)$computer['id'], $client);
            $paid = $paid || mp_bd_uninstall_paid($pdo, (int)$computer['id'], $client);
            $place = $place || $found['held'] !== null || $found['unclear'] || $found['target'];
        }
        if ($paid || $place) $doubts[] = ['agent_id' => (int)$computers[0]['id'], 'name' => (string)($computers[0]['display_name'] ?: $computers[0]['hostname']), 'paid' => $paid];
    }
    return $doubts;
}

/** Is an installer on its way to this computer, or could one still be running there? */
function mp_bd_uninstall_installing(PDO $pdo, int $agentId): bool
{
    $latest = bd_deploy_latest_for_agent($pdo, $agentId);
    return ($latest !== null && (bd_deploy_state_in_flight((string)$latest['state']) || bd_deploy_other_may_run($pdo, $latest)))
        || bd_deploy_unproven_ending($pdo, $agentId) !== null
        || bd_paid_installation_open($pdo, $agentId);
}

/**
 * Does a paid order protect this computer, under this or an earlier enrollment of the same physical one? What was accepted stays
 * paid: a new setup of the same order replaces the earlier one and may itself end in review.
 * $client: only orders of this client, for the warning. What refuses an uninstall looks at all of them.
 */
function mp_bd_uninstall_paid(PDO $pdo, int $agentId, ?int $client = null): bool
{
    // Static metadata read, inline so the tenancy guards can see it. Orders came with a migration of their own.
    if ($pdo->query("SELECT 1 FROM information_schema.tables WHERE table_schema=DATABASE() AND table_name='customer_security_orders'")->fetchColumn() === false) return false;
    if (tenant_query($pdo, "SELECT 1 FROM customer_security_orders o WHERE o.tenant_id = ? AND o.agent_id = ? AND (? IS NULL OR o.client_id = ?)
        AND (o.state = 'accepted' OR (o.state = 'accepting' AND o.superseded_by_id IS NULL)) LIMIT 1",
        [tenant_require(), $agentId, $client, $client])->fetchColumn() !== false) return true;
    return mp_cbp_storage_ready($pdo) && tenant_query($pdo, "SELECT 1 FROM customer_security_orders o
        JOIN customer_physical_binding_aliases a ON a.tenant_id = o.tenant_id AND a.agent_id = o.agent_id AND a.agent_uid_sha256 = o.device_identity_sha256
        JOIN customer_physical_binding_aliases mine ON mine.tenant_id = a.tenant_id AND mine.binding_id = a.binding_id
        WHERE o.tenant_id = ? AND mine.agent_id = ? AND (? IS NULL OR o.client_id = ?)
          AND (o.state = 'accepted' OR (o.state = 'accepting' AND o.superseded_by_id IS NULL)) LIMIT 1",
        [tenant_require(), $agentId, $client, $client])->fetchColumn() !== false;
}

/**
 * What the included-protection records say about this physical computer:
 *  - target: it is the new computer of a replacement that can still be installed, or was and is not finished;
 *  - held: the one place this enrollment holds as its client's, as mp_cprp_leaf_intent would find it, and whether it is confirmed;
 *  - unclear: anything else that may be a place, such as one of an earlier client or enrollment.
 * $client: only records of this client, for the warning. What refuses an uninstall looks at all of them.
 *
 * @return array{target:bool,unclear:bool,held:?array<string,mixed>}
 */
function mp_bd_uninstall_places(PDO $pdo, int $agentId, ?int $client = null): array
{
    $none = ['target' => false, 'unclear' => false, 'held' => null];
    if (!mp_cbp_storage_ready($pdo)) return $none;
    $intents = tenant_query($pdo, 'SELECT i.*, a.id AS current_alias FROM customer_benefit_protection_intents i
        LEFT JOIN customer_physical_binding_aliases a ON a.tenant_id = i.tenant_id AND a.binding_id = i.physical_binding_id
          AND a.agent_id = i.agent_id AND a.id = i.physical_binding_revision AND a.superseded_at IS NULL
        WHERE i.tenant_id = ? AND (? IS NULL OR i.client_id = ?) AND (i.agent_id = ? OR i.physical_binding_id IN (SELECT m.binding_id FROM customer_physical_binding_aliases m
            WHERE m.tenant_id = ? AND m.agent_id = ?))', [tenant_require(), $client, $client, $agentId, tenant_require(), $agentId])->fetchAll(PDO::FETCH_ASSOC);
    $moves = mp_cprp_storage_ready($pdo);
    $target = $unclear = $conflict = false;
    $held = $answered = [];
    foreach ($intents as $intent) {
        $step = $moves ? tenant_query($pdo, 'SELECT * FROM customer_protection_replacement_steps WHERE tenant_id = ? AND new_intent_id = ?',
            [tenant_require(), $intent['intent_id']])->fetch(PDO::FETCH_ASSOC) : false;
        $open = strtotime((string)$intent['review_expires_at'] . ' UTC') > time();   // nothing starts once its review is over
        if (is_array($step)) {
            $state = mp_cprp_state(mp_cprp_events($pdo, (string)$step['step_id']));
            if ($state !== 'completed') {   // a request for the new computer of a replacement; the place is still with the old one
                $target = $target || match ($state) {
                    'job_created' => mp_cprp_underway($pdo, (string)$step['step_id']),
                    'withdrawn' => false,
                    default => $open && mp_cprp_last_recorded($pdo, (int)$step['new_agent_id']) === $step['step_id'],
                };
                continue;
            }
        }
        $head = $moves && $intent['protection_resource_id'] !== null ? mp_cprp_head($pdo, (string)$intent['protection_resource_id']) : null;
        if ($head !== null && $head['current_intent_id'] !== $intent['intent_id']) continue;   // its place is with another computer now
        if ($intent['disposition'] === 'job_created') {
            // A finished move is the confirmation of the new computer. The Gateway is never asked about it on its own.
            $held[] = ['confirmed' => $intent['gateway_outcome'] === 'active' || is_array($step), 'pending' => $head['pending_step_id'] ?? null] + $intent;
        } elseif (in_array($intent['gateway_outcome'], ['pending', 'unknown'], true)) {
            $unclear = $unclear || ($intent['disposition'] === 'recorded' && $open);
        } elseif ($intent['gateway_outcome'] === 'conflict') {
            $conflict = true;
        } elseif ($intent['gateway_outcome'] !== 'refused') {
            $answered[] = $intent['protection_resource_id'];   // the Gateway knows a place for it: this computer's own, held above, or one Milepost has not
        }
    }
    if ($held === [] && ($conflict || $answered !== [])) $unclear = true;
    if (array_diff($answered, array_column($held, 'protection_resource_id')) !== [] || count($held) > 1) $unclear = true;
    if (count($held) === 1) {
        $owner = bd_customer_agent_owner($pdo, $agentId);
        if ($owner === null || (int)$held[0]['agent_id'] !== $agentId || $held[0]['current_alias'] === null
            || (int)$held[0]['client_id'] !== (int)$owner['client_id'] || $held[0]['customer_id'] !== $owner['suite_customer_id']) $unclear = true;
    }
    return ['target' => $target, 'unclear' => $unclear, 'held' => $held[0] ?? null];
}

/**
 * The computer recorded to take over a held place, or null while there is none that can. Its 15 minutes may be over: it can be
 * recorded again. A later record for the same new computer replaces this one, whichever old computer that names.
 *
 * @return ?array{agent_id:int,name:string,state:string}
 */
function mp_bd_uninstall_replacement(PDO $pdo, array $held): ?array
{
    $step = $held['pending'] === null ? null : mp_cprp_step($pdo, (string)$held['pending']);
    if ($step === null) return null;
    $state = mp_cprp_state(mp_cprp_events($pdo, (string)$step['step_id']));
    if (in_array($state, ['completed', 'withdrawn'], true)) return null;   // since the place was read
    $underway = $state === 'job_created' && mp_cprp_underway($pdo, (string)$step['step_id']);
    $read = $pdo->prepare('SELECT hostname, display_name FROM agents WHERE id = :agent AND tenant_id = :tenant AND client_id = :client AND is_archived = 0');
    $read->execute(['agent' => (int)$step['new_agent_id'], 'tenant' => tenant_require(), 'client' => (int)$step['client_id']]);
    $new = $read->fetch(PDO::FETCH_ASSOC);
    // An installation under way holds the place, whatever became of its computer's name.
    if (!$underway && (!is_array($new) || !mp_cprp_replacement_enabled()
        || mp_cprp_last_recorded($pdo, (int)$step['new_agent_id']) !== $step['step_id'])) return null;
    // Someone installed Bitdefender there without the replacement, or is doing so. The place can't move to a computer that has it already.
    if (!$underway && mp_bd_uninstall_elsewhere($pdo, $step)) $state = 'protected';
    return ['agent_id' => (int)$step['new_agent_id'], 'name' => is_array($new) ? (string)($new['display_name'] ?: $new['hostname']) : '',
        'state' => $state === 'job_created' && !$underway ? 'failed' : $state];
}

/** Did the new computer of a replacement get a paid order, or Bitdefender without the replacement since that was recorded: installed from here or on its way, or by hand with staff saying which record it is? */
function mp_bd_uninstall_elsewhere(PDO $pdo, array $step): bool
{
    [$agentId, $at] = [(int)$step['new_agent_id'], (string)$step['created_at']];
    // The replacement's own installation is not another one. One that failed may be tried again.
    $own = (int)(mp_cprp_event(mp_cprp_events($pdo, (string)$step['step_id']), 'job_created')['deployment_id'] ?? 0);
    $latest = bd_deploy_latest_for_agent($pdo, $agentId);
    if (bd_paid_installation_open($pdo, $agentId) || ($latest !== null && (int)$latest['id'] !== $own && mp_bd_uninstall_installing($pdo, $agentId))) return true;
    if (mp_bd_uninstall_paid($pdo, $agentId)) return true;
    if (tenant_query($pdo, "SELECT 1 FROM bitdefender_deployments WHERE tenant_id = ? AND agent_id = ? AND state = 'succeeded' AND created_at > ? LIMIT 1", [tenant_require(), $agentId, $at])->fetchColumn() !== false) return true;
    return mp_bd_uninstall_table($pdo, 'bitdefender_match_decisions')
        && tenant_query($pdo, "SELECT 1 FROM bitdefender_match_decisions WHERE tenant_id = ? AND agent_id = ? AND decision = 'same_computer' AND decided_at > ? LIMIT 1", [tenant_require(), $agentId, $at])->fetchColumn() !== false;
}

/**
 * What a reason means and what to do next, as plain text that the page escapes. $replacementName is the name in the answer's
 * 'replacement', empty when that computer is not known any more, or null without one.
 */
function mp_bd_uninstall_reason_text(string $reason, ?string $replacementName = null): string
{
    $other = $replacementName === '' ? 'another computer' : $replacementName;
    return match ($reason) {
        'server' => "Milepost can't uninstall Bitdefender from a server yet. Ask 8 West if it has to be removed.",
        'edition_unknown' => "Milepost doesn't know yet whether this computer runs Windows for desktops or for servers. Keep it online until its Windows version shows on its page. Then open this page again.",
        'installing' => $other === null
            ? 'An installation of Bitdefender on this computer has not ended yet. Wait until the page of this computer shows its result. Then open this page again.'
            : "The installation on $other, which takes this computer's place, was already started. Finish the replacement there first. Then open this page again.",
        'paid_order' => "This computer has a paid Secure Plus order. The client may go on paying for it after an uninstall, and Milepost can't end the order. Ask 8 West before you remove the protection.",
        'replacement_target' => 'This computer is taking over the included protection of another computer. Finish that replacement on the installation page of this computer first. If its installation has not started, you can also wait 15 minutes until the record runs out. Then open this page again.',
        'place_not_confirmed' => "This computer has the client's included protection, but Bitdefender has not confirmed it yet. Without that, the protection could never move to another computer. Milepost checks by itself. Open this page again in an hour. If it still says this, ask 8 West.",
        'place_unclear' => "Milepost can't tell for certain whether this computer has the client's included protection. If someone asked for it in the last 15 minutes, wait and open this page again. Otherwise ask 8 West to check it before you remove anything.",
        'place_by_hand' => "This computer has the client's included protection. Remove Bitdefender on the computer itself. The protection can move to another computer only while Bitdefender still has its record of this one, and an uninstall from here could delete that record. The installation page of the new computer shows the next steps.",
        'replacement_first' => "This computer has the client's included protection, and it can't get it back after an uninstall. First record which computer takes its place: open the installation page of the new computer and press Record replacement. Then open this page again. If you can't record it there, ask 8 West.",
        'replacement_protected' => "This computer has the client's included protection. " . ($other ?? 'The computer') . ' was recorded to take its place, but has Bitdefender, another installation of it or a paid order by now, so the protection can\'t move there. Record another computer: open the installation page of that one and press Record replacement. Then open this page again.',
        'ok' => $other === null ? 'Milepost can uninstall Bitdefender from this computer.'
            : "Milepost can uninstall Bitdefender from this computer, because $other is recorded to take its place. The included protection moves only when you press Finish replacement there.",
        default => "Milepost can't uninstall Bitdefender from this computer now. Open this page again later. If it still says this, ask 8 West.",
    };
}
