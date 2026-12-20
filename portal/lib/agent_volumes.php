<?php
declare(strict_types=1);

const MP_AGENT_VOLUME_FRESH_SECS = 900;
const MP_AGENT_VOLUME_MAX = 32;

// Read the newest fresh sample of each disk metric per volume for this tenant's computer.
function mp_agent_volume_samples(PDO $pdo, int $agentId, int $now): array
{
    throw new RuntimeException('not implemented: mp_agent_volume_samples');
}

// Merge fresh samples and inventory into system-first rows and an overflow count.
function mp_agent_volumes(array $samples, array $inventoryDisks, ?string $inventoryAt, string $platform): array
{
    throw new RuntimeException('not implemented: mp_agent_volumes');
}
