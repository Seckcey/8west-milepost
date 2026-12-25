<?php
declare(strict_types=1);

/** Made-up detections in the shape the Security Gateway answers with. Every key of the contract, nothing else. */
function bd_test_detection(int $n, array $over = []): array
{
    return array_replace(['detection_ref' => 'det_' . sprintf('%032x', $n), 'kind' => 'malware', 'at' => gmdate('Y-m-d\TH:i:s\Z', time() - 60 * $n),
        'computer' => ['name' => "PC-$n", 'endpoint_refs' => ['ep_' . sprintf('%032d', $n)]],
        'name' => "Sample.Malware.$n", 'object' => "sample$n.exe", 'outcome' => 'quarantined', 'amount' => null], $over);
}

/** Bitdefender has been sending for two days, and that was seen a minute ago. */
function bd_test_delivery(array $over = []): array
{
    return array_replace(['state' => 'on', 'checked_at' => gmdate('Y-m-d\TH:i:s\Z', time() - 60), 'since' => gmdate('Y-m-d\TH:i:s\Z', time() - 172800)], $over);
}

function bd_test_detection_list(array $binding, array $items, array $over = []): array
{
    return array_replace(['binding' => $binding, 'source_mode' => 'live', 'observed_at' => gmdate('Y-m-d\TH:i:s\Z'), 'delivery' => bd_test_delivery(),
        'kept_days' => 30, 'total' => count($items), 'items' => $items], $over);
}
