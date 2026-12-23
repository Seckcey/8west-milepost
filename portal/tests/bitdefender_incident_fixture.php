<?php
declare(strict_types=1);

/** Made-up incidents in the shape the Security Gateway answers with. Every key of the contract, nothing else. */
function bd_test_incident_ref(int $n): string
{
    return 'inc_' . sprintf('%032x', $n);
}

function bd_test_incident(int $n, array $over = []): array
{
    return array_replace(['incident_ref' => bd_test_incident_ref($n), 'number' => $n, 'kind' => 'endpoint', 'status' => 'open', 'action' => 'reported',
        'score' => 60, 'priority' => 'unknown', 'name' => "Sample.Detection.$n", 'attack_types' => ['Malware'],
        'created_at' => '2026-12-20T08:00:00Z', 'changed_at' => '2026-12-21T09:30:00Z', 'closed_at' => null,
        'computer' => ['endpoint_ref' => 'ep_' . sprintf('%032d', $n), 'name' => "PC-$n"], 'computer_count' => 1, 'part_of' => []], $over);
}

/** An incident that touched several computers. */
function bd_test_extended(int $n, array $over = []): array
{
    return bd_test_incident($n, $over + ['kind' => 'extended', 'computer' => null, 'computer_count' => 3]);
}

function bd_test_incident_node(int $n, array $over = []): array
{
    return array_replace(['id' => "n$n", 'kind' => 'process', 'what' => 'process', 'name' => "program$n.exe", 'trigger' => false, 'at' => '2026-12-21T09:00:00Z',
        'path' => '', 'parent' => '', 'command' => '', 'user' => '', 'pid' => null, 'size' => null, 'port' => null, 'sha256' => '', 'address' => '',
        'registry_path' => '', 'registry_value' => '', 'registry_data' => '', 'done' => []], $over);
}

function bd_test_incident_list(array $binding, array $items, array $over = []): array
{
    $open = count(array_filter($items, static fn(array $item): bool => in_array($item['status'], ['open', 'in_progress'], true)));
    return array_replace(['binding' => $binding, 'source_mode' => 'live', 'observed_at' => gmdate('Y-m-d\TH:i:s\Z'),
        'open_total' => $open, 'total' => count($items), 'items' => $items], $over);
}

function bd_test_incident_detail(array $binding, array $incident, array $over = []): array
{
    return array_replace(['binding' => $binding, 'source_mode' => 'live', 'observed_at' => gmdate('Y-m-d\TH:i:s\Z'), 'incident' => $incident,
        'summary' => [], 'cause' => [], 'techniques' => [], 'nodes' => [], 'links' => [], 'detections' => [], 'cut' => []], $over);
}
