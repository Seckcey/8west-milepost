<?php
declare(strict_types=1);

const MP_AGENT_VOLUME_FRESH_SECS = 900;
const MP_AGENT_VOLUME_MAX = 32;

// Read the newest fresh sample of each disk metric per volume for this tenant's computer.
function mp_agent_volume_samples(PDO $pdo, int $agentId, int $now): array
{
    $tenant = tenant_require();
    $latest = tenant_query($pdo, "
        SELECT metric_key, instance, value, sampled_at FROM (
            SELECT s.metric_key, s.instance, s.value, s.sampled_at,
                   ROW_NUMBER() OVER (PARTITION BY s.metric_key, s.instance ORDER BY s.sampled_at DESC) AS seq
            FROM agent_metric_samples s
            JOIN agents a ON a.id = s.agent_id
            LEFT JOIN clients c ON c.id = a.client_id AND c.tenant_id = ?
            WHERE s.agent_id = ? AND a.tenant_id = ? AND a.is_archived = 0
              AND (a.client_id IS NULL OR c.id IS NOT NULL) AND s.sampled_at >= ?
              AND s.metric_key IN ('disk_pct', 'disk_free_gb', 'disk_size_gb')
        ) ranked WHERE seq = 1 ORDER BY sampled_at DESC",
        [$tenant, $agentId, $tenant, gmdate('Y-m-d H:i:s', $now - MP_AGENT_VOLUME_FRESH_SECS)]);
    $samples = [];
    foreach ($latest as $row) {
        $drive = $row['instance'];
        $samples[$drive] ??= ['disk_pct' => null, 'disk_free_gb' => null, 'disk_size_gb' => null,
            'sampled_at' => $row['sampled_at']];
        $samples[$drive][$row['metric_key']] = $row['value'] === null ? null : (float)$row['value'];
    }
    return $samples;
}

// Read only the disk portion of the inventory for the tile and its live refresh.
function mp_agent_volume_readings(PDO $pdo, int $agentId, string $platform): array
{
    $tenant = tenant_require();
    $inventory = tenant_query($pdo, "SELECT i.updated_at,
            CASE WHEN JSON_VALID(i.data_json) THEN JSON_EXTRACT(i.data_json, '$.disks') END AS disks
        FROM inventory i JOIN agents a ON a.id = i.agent_id
        LEFT JOIN clients c ON c.id = a.client_id AND c.tenant_id = ?
        WHERE i.agent_id = ? AND a.tenant_id = ? AND a.is_archived = 0
          AND (a.client_id IS NULL OR c.id IS NOT NULL)", [$tenant, $agentId, $tenant])->fetch();
    $disks = json_decode($inventory['disks'] ?? '[]', true);
    return mp_agent_volumes(mp_agent_volume_samples($pdo, $agentId, time()),
        is_array($disks) ? $disks : [], $inventory['updated_at'] ?? null, $platform);
}

// Merge fresh samples and inventory into system-first rows and an overflow count.
function mp_agent_volumes(array $samples, array $inventoryDisks, ?string $inventoryAt, string $platform): array
{
    $byDrive = [];
    foreach ($inventoryDisks as $disk) {
        if (!is_string($disk['drive'] ?? null)) continue;
        $drive = rtrim($disk['drive'], '\\');
        if ($drive === '') continue;
        $byDrive[mb_strtolower($drive)] = ['drive' => $drive, 'disk' => $disk];
    }
    foreach ($samples as $instance => $sample) {
        $drive = rtrim((string)$instance, '\\');
        if ($drive === '') continue;
        $key = mb_strtolower($drive);
        $byDrive[$key] ??= ['drive' => $drive, 'disk' => []];
        $byDrive[$key]['sample'] = $sample;
    }
    $system = $platform === 'windows' ? 'c:' : '/';
    uksort($byDrive, static fn($a, $b) => (($b === $system) <=> ($a === $system))
        ?: strnatcasecmp((string)$a, (string)$b));

    // Inventory on all three platforms reports decimal GB. Telemetry already uses GiB.
    $gib = static fn($value) => is_numeric($value) ? $value * 1e9 / 1073741824 : null;
    $rows = [];
    foreach (array_slice($byDrive, 0, MP_AGENT_VOLUME_MAX) as $entry) {
        $disk = $entry['disk'];
        $sample = $entry['sample'] ?? null;
        $size = $sample['disk_size_gb'] ?? $gib($disk['size_gb'] ?? null);
        $free = $sample['disk_free_gb'] ?? $gib($disk['free_gb'] ?? null);
        $used = $sample['disk_pct'] ?? null;
        if ($used === null && $size > 0 && $free !== null) {
            $used = max(0, min(100, round(100 * (1 - $free / $size), 1)));
        }
        $rows[] = [
            'drive' => $entry['drive'],
            'label' => is_string($disk['label'] ?? null) ? $disk['label'] : '',
            'filesystem' => is_string($disk['filesystem'] ?? null) ? $disk['filesystem'] : '',
            'kind' => is_string($disk['kind'] ?? null) ? $disk['kind'] : '',
            'used_pct' => $used, 'free_gb' => $free, 'size_gb' => $size,
            'live' => $sample !== null, 'as_of' => $sample['sampled_at'] ?? $inventoryAt,
        ];
    }
    return [$rows, ['more' => count($byDrive) - count($rows)]];
}
