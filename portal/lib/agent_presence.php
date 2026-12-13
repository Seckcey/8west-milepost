<?php
declare(strict_types=1);

/** Online if seen within 2.5x its heartbeat interval. */
function agent_is_online(array $a): bool
{
    if (empty($a['last_seen_at'])) return false;
    $hb = max(30, (int)($a['heartbeat_secs'] ?: 60));
    return (time() - strtotime($a['last_seen_at'] . ' UTC')) <= $hb * 2.5;
}
