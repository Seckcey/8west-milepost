<?php
declare(strict_types=1);
/**
 * Which computers were cut off from the network on purpose, for what Milepost says about a computer that is offline.
 * Milepost's own record only: it asks Bitdefender nothing (bitdefender_actions.php keeps the record up to date). A request for
 * a record at Bitdefender that this computer is no longer linked to says nothing about the computer.
 */
require_once __DIR__ . '/tenancy.php';

/** A computer that is cut off can't report. One that did, this long after, is offline for another reason. */
const MP_BD_CUT_OFF_SLACK_SECONDS = 900;

/** @return array<int,array{since:string,sure:bool,clock:string}> by computer: when, whether Bitdefender confirmed it, and what since is: when that was (confirmed), when Milepost read it (read), or when someone asked (asked) */
function mp_bd_cut_off_computers(PDO $pdo): array
{
    try {
        $st = tenant_prepare($pdo, "SELECT agent_id, target_ref, state, created_at, settled_at, result_json FROM bitdefender_actions
            WHERE tenant_id = :tenant AND agent_id IS NOT NULL AND kind = 'isolate' AND state NOT IN ('refused','failed') AND reason <> 'superseded' AND ended_at IS NULL ORDER BY id");
        $st->execute(['tenant' => tenant_require()]);
        $rows = $st->fetchAll(PDO::FETCH_ASSOC);
    } catch (PDOException $e) {
        if ((int)($e->errorInfo[1] ?? 0) === 1146 || str_contains($e->getMessage(), 'no such table')) return [];   // before the migration
        throw $e;
    }
    $out = [];
    if ($rows !== []) require_once __DIR__ . '/bitdefender_isolation.php';
    foreach ($rows as $row) {
        if (!mp_bd_isolation_counts($pdo, (int)$row['agent_id'], (string)$row['target_ref'])) continue;
        [$at, $theirs] = $row['state'] === 'done' ? mp_bd_action_confirmed($row) : [(string)$row['created_at'], false];
        $out[(int)$row['agent_id']] = ['since' => $at, 'sure' => $row['state'] === 'done', 'clock' => $theirs ? 'confirmed' : ($row['state'] === 'done' ? 'read' : 'asked')];
    }
    return $out;
}

/** What an open offline alert has to say by now, or null when it can stay. $plain: what it says when being cut off explains nothing. */
function mp_bd_cut_off_message(string $message, ?array $cut, ?string $lastSeenAt, string $plain): ?string
{
    $told = str_starts_with($message, 'Offline — cut off') || str_starts_with($message, 'Offline — someone asked');
    // It may have been offline before someone asked. Only a confirmed one explains an alert that was already open.
    if (!$told && !($cut['sure'] ?? false)) return null;
    $new = mp_bd_cut_off_offline($cut, $lastSeenAt) ?? ($told ? $plain : $message);
    return $new === $message ? null : $new;
}

/** What the alert for an offline computer says, or null when being cut off does not explain it. */
function mp_bd_cut_off_offline(?array $cut, ?string $lastSeenAt): ?string
{
    if ($cut === null || ($lastSeenAt !== null && strtotime($lastSeenAt . ' UTC') > strtotime($cut['since'] . ' UTC') + MP_BD_CUT_OFF_SLACK_SECONDS)) return null;
    $when = gmdate('M j, H:i', (int)strtotime($cut['since'] . ' UTC')) . ' UTC';
    return $cut['sure'] ? 'Offline — cut off from the network on purpose (' . (($cut['clock'] ?? '') === 'read' ? "Milepost saw it $when; when it was confirmed is not known" : $when) . ').'
        : "Offline — someone asked Bitdefender to cut it off from the network ($when), not confirmed.";
}
